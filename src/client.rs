//! Contains the TCP client to connect to an ADS server.

use std::collections::{BTreeMap, BTreeSet};
use std::convert::{TryFrom, TryInto};
use std::fmt::Display;
use std::io::{Read, Write};
use std::mem::size_of;
use std::net::{IpAddr, Shutdown, TcpStream, ToSocketAddrs};
use std::str::FromStr;
use std::sync::{
    atomic::{AtomicU32, Ordering},
    Arc, Mutex,
};
use std::thread::JoinHandle;
use std::time::Duration;

use byteorder::{ByteOrder, ReadBytesExt, LE};
use crossbeam_channel::{unbounded, Receiver, Sender};
use itertools::Itertools;
use oneshot::RecvTimeoutError;

use crate::errors::{ExpectOk, ExpectSome};
use crate::notif;
use crate::{AmsAddr, AmsNetId, Error, Result};

use zerocopy::byteorder::little_endian::{U16, U32};
use zerocopy::{FromBytes, FromZeros, Immutable, IntoBytes};

/// Identifies an ADS request and its matching reply.
pub type InvokeId = u32;

type PendingMap = Arc<Mutex<BTreeMap<InvokeId, oneshot::Sender<Result<(AdsHeader, Vec<u8>)>>>>>;

/// An ADS protocol command.
// https://infosys.beckhoff.com/content/1033/tc3_ads_intro/115847307.html?id=7738940192708835096
#[repr(u16)]
#[derive(Clone, Copy, Debug)]
pub enum Command {
    /// Return device info
    DevInfo = 1,
    /// Read some data
    Read = 2,
    /// Write some data
    Write = 3,
    /// Write some data, then read back some data
    /// (used as a poor-man's function call)
    ReadWrite = 9,
    /// Read the ADS and device state
    ReadState = 4,
    /// Set the ADS and device state
    WriteControl = 5,
    /// Add a notification for a given index
    AddNotification = 6,
    /// Add a notification for a given index
    DeleteNotification = 7,
    /// Change occurred in a given notification,
    /// can be sent by the PLC only
    Notification = 8,
}

impl Command {
    fn action(self) -> &'static str {
        match self {
            Command::DevInfo => "get device info",
            Command::Read => "read data",
            Command::Write => "write data",
            Command::ReadWrite => "write and read data",
            Command::ReadState => "read state",
            Command::WriteControl => "write control",
            Command::AddNotification => "add notification",
            Command::DeleteNotification => "delete notification",
            Command::Notification => "notification",
        }
    }
}

/// Size of the AMS/TCP + AMS headers
// https://infosys.beckhoff.com/content/1033/tc3_ads_intro/115845259.html?id=6032227753916597086
pub(crate) const AMS_TCP_HEADER_SIZE: usize = 6;
pub(crate) const AMS_HEADER_SIZE: usize = 32;
pub(crate) const ADS_HEADER_SIZE: usize = AMS_TCP_HEADER_SIZE + AMS_HEADER_SIZE; // including AMS/TCP header

fn sum_lengths(mut lengths: impl Iterator<Item = usize>) -> Result<usize> {
    lengths
        .try_fold(0usize, usize::checked_add)
        .ok_or_else(|| Error::other("encoding request", "combined buffer length exceeds usize"))
}

fn encode_u32(context: &str, value: impl Copy + Display + TryInto<u32>) -> Result<U32> {
    value.try_into().map(U32::new).map_err(|_| {
        let detail = format!("{value} exceeds the 32-bit limit of {}", u32::MAX);
        Error::other(context, detail)
    })
}

fn check_read_length(
    context: &str, id: InvokeId, reply_len: usize, reported: U32, capacity: usize,
) -> Result<usize> {
    // communicate guarantees that the first buffer (the length field) was filled.
    let received = reply_len - size_of::<U32>();
    let len = reported.get() as usize;

    if len > capacity || len != received {
        let detail = format!("reported {len} bytes, received {received} for a {capacity}-byte buffer");
        return Err(Error::reply(context, detail, Some(id)));
    }

    Ok(len)
}

fn check_length(context: &str, id: InvokeId, received: usize, expected: usize) -> Result<()> {
    if received != expected {
        let detail = format!("expected {expected} bytes, received {received}");
        return Err(Error::reply(context, detail, Some(id)));
    }

    Ok(())
}

/// Holds the different timeouts that will be used by the Client.
/// None means no timeout in every case.
#[derive(Clone, Copy, Debug)]
pub struct Timeouts {
    /// Connect timeout
    pub connect: Option<Duration>,
    /// Reply read timeout
    pub read: Option<Duration>,
    /// Socket write timoeut
    pub write: Option<Duration>,
}

impl Timeouts {
    /// Create a new `Timeouts` where all values are identical.
    pub fn new(duration: Duration) -> Self {
        Self { connect: Some(duration), read: Some(duration), write: Some(duration) }
    }

    /// Create a new `Timeouts` without any timeouts specified.
    pub fn none() -> Self {
        Self { connect: None, read: None, write: None }
    }
}

/// Specifies the source AMS address to use.
#[derive(Clone, Copy, Debug)]
pub enum Source {
    /// Auto-generate a source address from the local address and a random port.
    Auto,
    /// Use a specified source address.
    Addr(AmsAddr),
    /// Request to open a port in the connected router and get the address from
    /// it.  This is necessary when connecting to a local PLC on `127.0.0.1`.
    Request,
}

/// Represents a connection to a ADS server.
///
/// The Client's communication methods use `&self`, so that it can be freely
/// shared within one thread, or sent, between threads.  Wrappers such as
/// `Device` or `symbol::Handle` use a `&Client` as well.
#[derive(Debug)]
pub struct Client {
    /// TCP connection (duplicated with the reader)
    socket: Mutex<TcpStream>,
    /// Current invoke ID (identifies the request/reply pair), incremented
    /// after each request
    invoke_id: AtomicU32,
    /// Read timeout (actually receive timeout for the channel)
    read_timeout: Option<Duration>,
    /// The AMS address of the client
    source: AmsAddr,
    /// Active requests
    pending: PendingMap,
    /// Receiver for notifications: cloned and given out to interested parties
    notif_recv: Receiver<notif::Notification>,
    /// Active notification handles: these will be closed on Drop
    notif_handles: Mutex<BTreeSet<(AmsAddr, notif::Handle)>>,
    /// IO receiver
    receiver: ClientReceiver,
    /// If we opened our local port with the router
    source_port_opened: bool,
}

impl Drop for Client {
    fn drop(&mut self) {
        // the notif_handles lock should only be poisioned in panics coming
        // from std code, so a panic is probably acceptable here.
        let handles = self
            .notif_handles
            .get_mut()
            .expect("notification handle cache lock was poisoned");

        // Close all open notification handles.
        for (addr, handle) in std::mem::take(handles) {
            let _ = self.device(addr).delete_notification(handle);
        }

        if let Ok(ref mut socket) = self.socket.lock() {
            // Remove our port from the router, if necessary.
            if self.source_port_opened {
                let mut close_port_msg = [1, 0, 2, 0, 0, 0, 0, 0];
                LE::write_u16(&mut close_port_msg[6..], self.source.port());
                let _ = socket.write_all(&close_port_msg);
            }

            let _ = socket.shutdown(Shutdown::Both);
        }

        self.receiver.stop();
    }
}

impl Client {
    /// Open a new connection to an ADS server.
    ///
    /// If connecting to a remote machine, a route needs to be configured
    /// between the local machine and the server.  If there is no route set,
    /// then the behavior is undefined: the connection *may* fail immediately,
    /// however, it's also possible that a TCP connection can be made successfully
    /// and hang indefinitely, due to the incorrect route configuration.
    ///
    /// Routes can be added either from TwinCAT or dynamically via the
    /// `ads::udp::add_route` function. When utilizing dynamic routing, ensure that
    /// the target machine has it's firewall configured to allow connections via
    /// UDP port 48899.
    ///
    /// `source` is the AMS address to to use as the source; the NetID needs to
    /// match the route entry in the server.  If specified with `Source::Auto`,
    /// the NetID is constructed from the local IP address with .1.1 appended;
    /// if there is no IPv4 address, `127.0.0.1.1.1` is used.
    ///
    /// The AMS port of `source` is not important, as long as it is not a
    /// well-known service port; an ephemeral port number > 49152 is
    /// recommended.  If `Source::Auto` is used, the port is set to 58913.
    ///
    /// If you are connecting to the local ADS server or to a remote machine
    /// using the local ADS router, you need to set `source` to `Source::Request`.
    /// The router will issue an unused port number to the client, and the
    /// client will adopt the AMS NetID of the router for communication with
    /// the remote ADS server.
    ///
    /// Since all communications between endpoints are supposed to be handled by an ADS router,
    /// only one TCP/ADS connection can exist between two hosts. If the client
    /// is connecting directly to the remote ADS router, take care to properly
    /// configure a static route on the remote ADS router, and explicitly specify
    /// the AMS NetID using `Source::Addr(AmsNetId, u16)`. Non-TwinCAT clients
    /// should make sure to replicate this behavior, as opening a second connection
    /// will close the first.
    pub fn new(addr: impl ToSocketAddrs, timeouts: Timeouts, source: Source) -> Result<Self> {
        // Connect, taking the timeout into account.  Unfortunately
        // connect_timeout wants a single SocketAddr.
        let addr = addr
            .to_socket_addrs()
            .map_err(|e| Error::io("converting address to SocketAddr", e))?
            .next()
            .ok_or_else(|| Error::other("resolving destination address", "no addresses returned"))?;

        let mut socket = if let Some(timeout) = timeouts.connect {
            TcpStream::connect_timeout(&addr, timeout)
                .map_err(|e| Error::io("establishing connection to remote ADS router (with timeout)", e))?
        } else {
            TcpStream::connect(addr)
                .map_err(|e| Error::io("establishing connection to remote ADS router", e))?
        };

        // Disable Nagle to ensure small requests are sent promptly; we're
        // playing ping-pong with request reply, so no pipelining.
        socket
            .set_nodelay(true)
            .map_err(|e| Error::io("setting client socket NODELAY", e))?;

        socket
            .set_write_timeout(timeouts.write)
            .map_err(|e| Error::io("setting client socket write timeout", e))?;

        socket
            .set_read_timeout(timeouts.read)
            .map_err(|e| Error::io("setting client socket read timeout", e))?;

        // Determine our source AMS address.  If it's not specified, try to use
        // the socket's local IPv4 address, if it's IPv6 (not sure if Beckhoff
        // devices support that) use `127.0.0.1` as the last resort.
        //
        // If source is Request, send an AMS port open message to the connected
        // router to get our source address. This is required when using a local
        // ADS router (TwinCAT or AdsRouterConsole/AdsRouterWpf from the bhf .NET samples)
        let mut source_port_opened = false;
        let source = match source {
            Source::Addr(id) => id,

            Source::Auto => {
                let my_addr = socket
                    .local_addr()
                    .map_err(|e| Error::io("getting local socket address", e))?
                    .ip();

                if let IpAddr::V4(ip) = my_addr {
                    let [a, b, c, d] = ip.octets();
                    // use some random ephemeral port
                    AmsAddr::new(AmsNetId::new(a, b, c, d, 1, 1), 58913)
                } else {
                    AmsAddr::new(AmsNetId::new(127, 0, 0, 1, 1, 1), 58913)
                }
            }

            Source::Request => {
                let request_port_msg = [0, 16, 2, 0, 0, 0, 0, 0];
                let mut reply = [0; 14];

                socket
                    .write_all(&request_port_msg)
                    .map_err(|e| Error::io("requesting port from router", e))?;

                socket
                    .read_exact(&mut reply)
                    .map_err(|e| Error::io("requesting port from router", e))?;

                if reply[..6] != [0, 16, 8, 0, 0, 0] {
                    return Err(Error::reply("requesting port", "unexpected reply header", None));
                }

                let netid = AmsNetId::from_slice(&reply[6..12])
                    .expect_some("decoding router NetID", "expected a six-byte NetID")?;

                source_port_opened = true;
                AmsAddr::new(netid, LE::read_u16(&reply[12..14]))
            }
        };

        // Clone the socket for the reader thread and create our channels for
        // bidirectional communication.
        let (notif_tx, notif_rx) = unbounded();

        let pending = Arc::new(Mutex::new(BTreeMap::new()));

        // Start the reader thread.
        let mut receiver = ClientReceiver::default();

        receiver.start(notif_tx, &socket, pending.clone(), source);

        Ok(Client {
            source,
            receiver,
            source_port_opened,
            pending,
            socket: Mutex::new(socket),
            notif_recv: notif_rx,
            invoke_id: AtomicU32::new(1),
            read_timeout: timeouts.read,
            notif_handles: Mutex::default(),
        })
    }

    /// Return the source address the client is using.
    pub fn source(&self) -> AmsAddr {
        self.source
    }

    /// Get a receiver for notifications.
    pub fn get_notification_channel(&self) -> Receiver<notif::Notification> {
        self.notif_recv.clone()
    }

    /// Return a wrapper that executes operations for a target device (known by
    /// NetID and port).
    ///
    /// The local NetID `127.0.0.1.1.1` is mapped to the client's source NetID,
    /// so that you can connect to a local PLC using:
    ///
    /// ```ignore
    /// let client = Client::new("127.0.0.1", ..., Source::Request);
    /// let device = client.device(AmsAddr::new(AmsNetId::local(), 851));
    /// ```
    ///
    /// without knowing its NetID.
    pub fn device(&self, mut addr: AmsAddr) -> Device<'_> {
        if addr.netid() == AmsNetId::local() {
            addr = AmsAddr::new(self.source().netid(), addr.port());
        }
        Device { client: self, addr }
    }

    /// Execute an ADS command and return the invoke ID and reply length in bytes.
    ///
    /// The reply data after the ADS result code fills the output buffers in order.
    /// The first buffer must fit entirely in the reply. The returned length includes
    /// any data beyond the supplied buffers, or is zero if no buffers were supplied.
    pub fn communicate(
        &self, cmd: Command, target: AmsAddr, payload_bufs: &[&[u8]], result_bufs: &mut [&mut [u8]],
    ) -> Result<(InvokeId, usize)> {
        let dispatched_invoke_id = self.invoke_id.fetch_add(1, Ordering::Relaxed);

        let lengths = payload_bufs.iter().map(|buf| buf.len());
        let packet_len = sum_lengths(std::iter::once(ADS_HEADER_SIZE).chain(lengths))?;
        let ads_data_len = packet_len - AMS_TCP_HEADER_SIZE;
        let payload_len = packet_len - ADS_HEADER_SIZE;

        // Create outgoing header.
        let header = AdsHeader {
            ams_cmd: 0, // send command
            length: encode_u32("encoding AMS packet length", ads_data_len)?,
            dest_netid: target.netid(),
            dest_port: U16::new(target.port()),
            src_netid: self.source.netid(),
            src_port: U16::new(self.source.port()),
            command: U16::new(cmd as u16),
            state_flags: U16::new(4), // state flags (4 = send command)
            data_length: U32::new(payload_len as u32), // overflow checked above
            error_code: U32::new(0),
            invoke_id: U32::new(dispatched_invoke_id),
        };

        let mut request_buf = Vec::with_capacity(packet_len);
        request_buf.extend_from_slice(header.as_bytes());

        // Collect the outgoing data.  Note, allocating a Vec and calling
        // `socket.write_all` only once is faster than writing in multiple
        // steps, even with TCP_NODELAY.
        for buf in payload_bufs.iter() {
            request_buf.extend_from_slice(buf);
        }

        let (resp_tx, resp_rx) = oneshot::channel();

        self.insert_pending_request(dispatched_invoke_id, resp_tx);

        self.socket
            .lock()
            .expect("panicked during socket write")
            .write_all(&request_buf)
            .map_err(|e| Error::io("dispatching assembled command payload", e))?;

        let (resp_header, resp_buf) = match self.read_timeout {
            Some(timeout) => match resp_rx.recv_timeout(timeout) {
                Ok(Ok((header, payload))) => (header, payload),

                Ok(Err(e)) => {
                    self.discard_pending_request(&dispatched_invoke_id);
                    return Err(e);
                }

                Err(RecvTimeoutError::Disconnected) => {
                    self.discard_pending_request(&dispatched_invoke_id);
                    return Err(Error::other(
                        "waiting for response to dispatched request",
                        format!("response channel closed for invoke id {dispatched_invoke_id}"),
                    ));
                }

                Err(RecvTimeoutError::Timeout) => {
                    self.discard_pending_request(&dispatched_invoke_id);
                    return Err(Error::io(
                        "waiting for response to dispatched request",
                        std::io::ErrorKind::TimedOut.into(),
                    ));
                }
            },

            None => match resp_rx.recv() {
                Ok(Ok((header, payload))) => (header, payload),

                Ok(Err(e)) => {
                    self.discard_pending_request(&dispatched_invoke_id);
                    return Err(e);
                }

                Err(_) => {
                    self.discard_pending_request(&dispatched_invoke_id);
                    return Err(Error::reply(
                        "waiting for response to dispatched request",
                        "response channel closed",
                        Some(dispatched_invoke_id),
                    ));
                }
            },
        };

        // Validate the incoming reply. The reader thread already made sure that
        // it is consistent and addressed to us.

        let invoke_id = resp_header.invoke_id.get();

        // The source netid/port must match what we sent.
        if (resp_header.src_netid, resp_header.src_port.get()) != (target.netid(), target.port()) {
            return Err(Error::reply(
                cmd.action(),
                "response wasn't from commanded target",
                Some(invoke_id),
            ));
        }

        // Command must match.
        if resp_header.command != cmd as u16 {
            let detail = format!("unexpected command {}", resp_header.command);
            return Err(Error::reply(cmd.action(), detail, Some(invoke_id)));
        }

        // State flags must be "4 | 1".
        if resp_header.state_flags != 5 {
            let detail = format!("unexpected state flags {}", resp_header.state_flags);
            return Err(Error::reply(cmd.action(), detail, Some(invoke_id)));
        }

        // Invoke ID must match what we sent.
        if invoke_id != dispatched_invoke_id {
            return Err(Error::reply(cmd.action(), "unexpected invoke ID", Some(invoke_id)));
        }

        // Check error code in AMS header.
        if resp_header.error_code != 0 {
            return Err(Error::ads(cmd.action(), resp_header.error_code.get()));
        }

        let mut resp_buf = resp_buf.as_slice();
        let result = resp_buf
            .read_u32::<LE>()
            .map_err(|_| Error::reply(cmd.action(), "missing ADS result code", Some(invoke_id)))?;

        // Check result field in payload, only relevant if error_code == 0.
        if result != 0 {
            return Err(Error::ads(cmd.action(), result));
        }

        // If we don't want return data, we're done.
        if result_bufs.is_empty() {
            return Ok((invoke_id, 0));
        }

        if resp_buf.len() < result_bufs[0].len() {
            let detail =
                format!("expected at least {} bytes, received {}", result_bufs[0].len(), resp_buf.len());

            return Err(Error::reply(cmd.action(), detail, Some(invoke_id)));
        }

        // Distribute the data into the user output buffers, up to the returned
        // data length.
        let mut taken = 0;
        let mut rest_len = resp_buf.len();

        for buf in result_bufs {
            let n = buf.len().min(rest_len);
            let b = &resp_buf[taken..][..n];
            buf[..n].copy_from_slice(b);
            taken += n;
            rest_len -= n;
            if rest_len == 0 {
                break;
            }
        }

        Ok((invoke_id, resp_buf.len()))
    }

    fn insert_pending_request(&self, id: InvokeId, tx: oneshot::Sender<Result<(AdsHeader, Vec<u8>)>>) {
        self.pending.lock().expect("pending command map lock poisoned").insert(id, tx);
    }

    fn discard_pending_request(&self, id: &InvokeId) {
        self.pending.lock().expect("pending command map lock poisoned").remove_entry(id);
    }
}

// Implementation detail: reader thread that takes replies and notifications
// and distributes them accordingly.
#[derive(Debug, Default)]
struct ClientReceiver {
    handle: Option<JoinHandle<Result<()>>>,
}

impl ClientReceiver {
    fn start(
        &mut self, mut notif_tx: Sender<notif::Notification>, socket: &TcpStream, pending: PendingMap,
        source: AmsAddr,
    ) {
        let mut socket = socket.try_clone().expect("socket cloning failed");

        let rx_worker = std::thread::spawn(move || {
            let result = Self::reader_work(source, pending.clone(), &mut socket, &mut notif_tx);

            let _ = socket.shutdown(Shutdown::Both);

            if let Ok(ref mut pending) = pending.lock() {
                let keys = pending.keys().cloned().collect_vec();
                for key in keys {
                    if let Some(channel) = pending.remove(&key) {
                        let err = if let Err(e) = &result {
                            Err(e.clone())
                        } else {
                            Err(Error::other(
                                "handling clean shutdown",
                                format!("request with invoke id {key} still pending"),
                            ))
                        };

                        let _ = channel.send(err);
                    };
                }
            }

            result
        });

        let _ = self.handle.insert(rx_worker);
    }

    fn stop(&mut self) -> Option<Result<()>> {
        self.handle.take()?.join().ok()
    }

    fn reader_work(
        source: AmsAddr, pending: PendingMap, socket_rx: &mut TcpStream,
        notif_tx: &mut Sender<notif::Notification>,
    ) -> Result<()> {
        loop {
            let mut ads_header_buf = [0u8; ADS_HEADER_SIZE];

            socket_rx
                .read_exact(&mut ads_header_buf[..6])
                .map_err(|e| Error::io("receiving AMS/TCP header", e))?;

            let packet_len = LE::read_u32(&ads_header_buf[2..6]);

            let command = LE::read_u16(&ads_header_buf);
            if matches!(command, 1 | 4096..=4098) {
                // Router control messages have no AMS header.
                let mut control = socket_rx.take(u64::from(packet_len));
                std::io::copy(&mut control, &mut std::io::sink())
                    .map_err(|e| Error::io("receiving AMS control payload", e))?;

                continue;
            }

            if packet_len < AMS_HEADER_SIZE as u32 {
                // short frame: discard it and keep reading.
                let mut discard = [0u8; 31];

                socket_rx
                    .read_exact(&mut discard[..packet_len as usize])
                    .map_err(|e| Error::io("discarding short frame", e))?;

                continue;
            }

            socket_rx
                .read_exact(&mut ads_header_buf[AMS_TCP_HEADER_SIZE..])
                .map_err(|e| Error::io("receiving AMS header", e))?;

            let ads_header = AdsHeader::read_from_bytes(&ads_header_buf).expect_ok("decoding AMS header")?;
            let payload_len = ads_header.data_length.get();
            let invoke_id = ads_header.invoke_id.get();

            if command != 0 {
                let detail = format!("invalid AMS/TCP command {command}");
                return Err(Error::reply("interpreting received AMS packet", detail, Some(invoke_id)));
            }

            // If the header length fields aren't self-consistent, abort the connection.
            if payload_len != packet_len - AMS_HEADER_SIZE as u32 {
                return Err(Error::reply(
                    "interpreting received AMS packet",
                    "AMS/TCP header and AMS header contain inconsistent data",
                    Some(invoke_id),
                ));
            }

            let mut payload_buf = vec![0u8; payload_len as usize];

            socket_rx
                .read_exact(&mut payload_buf)
                .map_err(|e| Error::io("receiving ADS data payload", e))?;

            // Check that the packet is meant for us.
            if (ads_header.dest_netid, ads_header.dest_port.get()) != (source.netid(), source.port()) {
                continue;
            }

            // If it looks like a reply, send it back to the requesting thread,
            // it will handle further validation.
            if ads_header.command != Command::Notification as u16 {
                match pending.lock().expect("pending map lock poisoned").remove_entry(&invoke_id) {
                    Some((_, tx)) => {
                        if tx.send(Ok((ads_header, payload_buf))).is_err() {
                            return Err(Error::other(
                                "settling pending request",
                                format!("response channel closed for invoke id {invoke_id}"),
                            ));
                        }
                    }

                    _ => {
                        return Err(Error::reply(
                            "settling pending request",
                            "invalid invoke id received from server, aborting connection",
                            Some(invoke_id),
                        ))
                    }
                };
            } else {
                if ads_header.state_flags != 4 || ads_header.error_code != 0 {
                    continue;
                }

                // Send the notification to whoever wants to receive it.
                if let Ok(notif) =
                    notif::Notification::new([ads_header_buf.as_slice(), &payload_buf].concat())
                {
                    notif_tx.send(notif).expect("never disconnects");
                }
            }
        }
    }
}

impl Drop for ClientReceiver {
    fn drop(&mut self) {
        self.stop();
    }
}

/// A `Client` wrapper that talks to a specific ADS device.
#[derive(Clone, Copy, Debug)]
pub struct Device<'c> {
    /// The underlying `Client`.
    pub client: &'c Client,
    addr: AmsAddr,
}

impl Device<'_> {
    /// Read the device's name + version.
    pub fn get_info(&self) -> Result<DeviceInfo> {
        let mut data = DeviceInfoRaw::new_zeroed();
        self.client
            .communicate(Command::DevInfo, self.addr, &[], &mut [data.as_mut_bytes()])?;

        // Decode the name string, which is null-terminated.  Technically it's
        // Windows-1252, but in practice no non-ASCII occurs.
        let name = data
            .name
            .iter()
            .take_while(|&&ch| ch > 0)
            .map(|&ch| ch as char)
            .collect::<String>();

        Ok(DeviceInfo { major: data.major, minor: data.minor, version: data.version.get(), name })
    }

    /// Read some data at a given index group/offset.  Returned data can be shorter than
    /// the buffer, the length is the return value.
    pub fn read(&self, index_group: u32, index_offset: u32, data: &mut [u8]) -> Result<usize> {
        self.read_into(index_group, index_offset, data).map(|(_, len)| len)
    }

    fn read_into(&self, index_group: u32, index_offset: u32, data: &mut [u8]) -> Result<(InvokeId, usize)> {
        let header = IndexLength {
            index_group: U32::new(index_group),
            index_offset: U32::new(index_offset),
            length: encode_u32("encoding data length", data.len())?,
        };

        let mut read_len = U32::new(0);

        let (id, reply_len) = self.client.communicate(
            Command::Read,
            self.addr,
            &[header.as_bytes()],
            &mut [read_len.as_mut_bytes(), data],
        )?;

        let len = check_read_length(Command::Read.action(), id, reply_len, read_len, data.len())?;
        Ok((id, len))
    }

    /// Read some data at a given index group/offset, ensuring that the returned data has
    /// exactly the size of the passed buffer.
    pub fn read_exact(&self, index_group: u32, index_offset: u32, data: &mut [u8]) -> Result<()> {
        self.read_exact_into(index_group, index_offset, data).map(drop)
    }

    pub(crate) fn read_exact_into(
        &self, index_group: u32, index_offset: u32, data: &mut [u8],
    ) -> Result<InvokeId> {
        let (id, len) = self.read_into(index_group, index_offset, data)?;
        check_length(Command::Read.action(), id, len, data.len())?;
        Ok(id)
    }

    /// Read data of given type.
    ///
    /// Any type that supports `zerocopy::FromBytes` can be read.  You can also
    /// derive that trait on your own structures and read structured data
    /// directly from the symbol.
    ///
    /// Note: to be independent of the host's byte order, use the integer types
    /// defined in `zerocopy::byteorder`.
    pub fn read_value<T: Default + IntoBytes + FromBytes>(
        &self, index_group: u32, index_offset: u32,
    ) -> Result<T> {
        let mut buf = T::default();
        self.read_exact(index_group, index_offset, buf.as_mut_bytes())?;
        Ok(buf)
    }

    /// Read multiple index groups/offsets with one ADS request (a "sum-up" request).
    ///
    /// This function only returns Err on errors that cause the whole sum-up
    /// request to fail (e.g. if the device doesn't support such requests).  If
    /// the request as a whole succeeds, each single read can have returned its
    /// own error.
    ///
    /// The returned data can be shorter than the buffer in each request.  The
    /// [`ReadRequest::data`] method will return either the properly truncated
    /// returned data or the error for each read.
    ///
    /// Example:
    /// ```no_run
    /// # fn main() -> ads::Result<()> {
    /// # use ads::client::*;
    /// # let client = Client::new(("", ads::PORT), ads::Timeouts::none(), ads::Source::Auto)?;
    /// # let device = client.device(ads::AmsAddr::new(Default::default(), 0));
    /// # let (ix1, ix2, off1, off2) = (0, 0, 0, 0);
    /// // create buffers
    /// let mut buf_1 = [0; 128];  // request reading 128 bytes each,
    /// let mut buf_2 = [0; 128];  // from two indices
    /// // create the request structures
    /// let req_1 = ReadRequest::new(ix1, off1, &mut buf_1);
    /// let req_2 = ReadRequest::new(ix2, off2, &mut buf_2);
    /// let mut requests = [req_1, req_2];
    /// // execute the multi-request on the remote end
    /// device.read_multi(&mut requests)?;
    /// // extract the resulting data, checking individual reads for
    /// // errors and getting the returned data otherwise
    /// let res_1 = requests[0].data()?;
    /// let res_2 = requests[1].data()?;
    /// # Ok(())
    /// # }
    /// ```
    pub fn read_multi(&self, requests: &mut [ReadRequest]) -> Result<()> {
        let nreq = requests.len();
        let rlen = sum_lengths(requests.iter().map(|r| size_of::<ResultLength>() + r.rbuf.len()))?;
        let wlen = size_of::<IndexLength>() * nreq;

        let header = IndexLengthRW {
            // using SUMUP_READ_EX_2 since would return the actual returned
            // number of bytes, and no empty bytes if the read is short,
            // but then we'd have to reshuffle the buffers
            index_group: U32::new(crate::index::SUMUP_READ_EX),
            index_offset: U32::new(nreq as u32),
            read_length: encode_u32("encoding read length", rlen)?,
            write_length: encode_u32("encoding write length", wlen)?,
        };

        let mut read_len = U32::new(0);
        let mut w_buffers = vec![header.as_bytes()];
        let mut r_buffers = (0..2 * nreq + 1).map(|_| &mut [][..]).collect_vec();
        r_buffers[0] = read_len.as_mut_bytes();
        for (i, req) in requests.iter_mut().enumerate() {
            w_buffers.push(req.req.as_bytes());
            r_buffers[1 + i] = req.res.as_mut_bytes();
            r_buffers[1 + nreq + i] = req.rbuf;
        }

        let (id, reply_len) =
            self.client
                .communicate(Command::ReadWrite, self.addr, &w_buffers, &mut r_buffers)?;

        let len = check_read_length("multi-read data", id, reply_len, read_len, rlen)?;

        for req in requests.iter() {
            req.res.check_capacity(id, req.rbuf.len())?;
        }

        check_length("multi-read data", id, len, rlen)
    }

    /// Write some data to a given index group/offset.
    pub fn write(&self, index_group: u32, index_offset: u32, data: &[u8]) -> Result<()> {
        let header = IndexLength {
            index_group: U32::new(index_group),
            index_offset: U32::new(index_offset),
            length: encode_u32("encoding data length", data.len())?,
        };

        self.client
            .communicate(Command::Write, self.addr, &[header.as_bytes(), data], &mut [])?;
        Ok(())
    }

    /// Write data of given type.
    ///
    /// See `read_value` for details.
    pub fn write_value<T: IntoBytes + Immutable>(
        &self, index_group: u32, index_offset: u32, value: &T,
    ) -> Result<()> {
        self.write(index_group, index_offset, value.as_bytes())
    }

    /// Write multiple index groups/offsets with one ADS request (a "sum-up" request).
    ///
    /// This function only returns Err on errors that cause the whole sum-up
    /// request to fail (e.g. if the device doesn't support such requests).  If
    /// the request as a whole succeeds, each single write can have returned its
    /// own error.  To retrieve and handle them, the [`WriteRequest::ensure`]
    /// method should be called on each request.
    ///
    /// Example:
    /// ```no_run
    /// # fn main() -> ads::Result<()> {
    /// # use ads::client::*;
    /// # let client = Client::new(("", ads::PORT), ads::Timeouts::none(), ads::Source::Auto)?;
    /// # let device = client.device(ads::AmsAddr::new(Default::default(), 0));
    /// # let (ix1, ix2, off1, off2) = (0, 0, 0, 0);
    /// // create buffers
    /// let buf_1 = [1, 5, 7, 10];  // request writing 4 bytes each,
    /// let buf_2 = [0, 8, 9, 11];  // to two indices
    /// // create the request structures
    /// let req_1 = WriteRequest::new(ix1, off1, &buf_1);
    /// let req_2 = WriteRequest::new(ix2, off2, &buf_2);
    /// let mut requests = [req_1, req_2];
    /// // execute the multi-request on the remote end
    /// device.write_multi(&mut requests)?;
    /// // check the individual writes for errors
    /// requests[0].ensure()?;
    /// requests[1].ensure()?;
    /// # Ok(())
    /// # }
    /// ```
    pub fn write_multi(&self, requests: &mut [WriteRequest]) -> Result<()> {
        let nreq = requests.len();
        let rlen = size_of::<u32>() * nreq;
        let wlen = sum_lengths(requests.iter().map(|r| size_of::<IndexLength>() + r.wbuf.len()))?;

        let header = IndexLengthRW {
            index_group: U32::new(crate::index::SUMUP_WRITE),
            index_offset: U32::new(nreq as u32),
            read_length: encode_u32("encoding read length", rlen)?,
            write_length: encode_u32("encoding write length", wlen)?,
        };

        let mut read_len = U32::new(0);
        let mut w_buffers = vec![&[][..]; 2 * nreq + 1];
        let mut r_buffers = vec![read_len.as_mut_bytes()];
        w_buffers[0] = header.as_bytes();
        for (i, req) in requests.iter_mut().enumerate() {
            w_buffers[1 + i] = req.req.as_bytes();
            w_buffers[1 + nreq + i] = req.wbuf;
            r_buffers.push(req.res.as_mut_bytes());
        }

        let (id, reply_len) =
            self.client
                .communicate(Command::ReadWrite, self.addr, &w_buffers, &mut r_buffers)?;

        let len = check_read_length("multi-write data", id, reply_len, read_len, rlen)?;
        check_length("multi-write data", id, len, rlen)
    }

    /// Write some data to a given index group/offset and then read back some
    /// reply from there.  This is not the same as a write() followed by read();
    /// it is used as a kind of RPC call.
    pub fn write_read(
        &self, index_group: u32, index_offset: u32, write_data: &[u8], read_data: &mut [u8],
    ) -> Result<usize> {
        self.write_read_into(index_group, index_offset, write_data, read_data)
            .map(|(_, len)| len)
    }

    fn write_read_into(
        &self, index_group: u32, index_offset: u32, write_data: &[u8], read_data: &mut [u8],
    ) -> Result<(InvokeId, usize)> {
        let header = IndexLengthRW {
            index_group: U32::new(index_group),
            index_offset: U32::new(index_offset),
            read_length: encode_u32("encoding read length", read_data.len())?,
            write_length: encode_u32("encoding write length", write_data.len())?,
        };
        let mut read_len = U32::new(0);
        let (id, reply_len) = self.client.communicate(
            Command::ReadWrite,
            self.addr,
            &[header.as_bytes(), write_data],
            &mut [read_len.as_mut_bytes(), read_data],
        )?;

        let len = check_read_length(Command::ReadWrite.action(), id, reply_len, read_len, read_data.len())?;
        Ok((id, len))
    }

    /// Like `write_read`, but ensure the returned data length matches the output buffer.
    pub fn write_read_exact(
        &self, index_group: u32, index_offset: u32, write_data: &[u8], read_data: &mut [u8],
    ) -> Result<()> {
        let (id, len) = self.write_read_into(index_group, index_offset, write_data, read_data)?;
        check_length(Command::ReadWrite.action(), id, len, read_data.len())
    }

    /// Write multiple index groups/offsets with one ADS request (a "sum-up" request).
    ///
    /// This function only returns Err on errors that cause the whole sum-up
    /// request to fail (e.g. if the device doesn't support such requests).  If
    /// the request as a whole succeeds, each single write/read can have
    /// returned its own error.  The [`WriteReadRequest::data`] method will
    /// return either the returned data or the error for each write/read.
    ///
    /// See [`Device::read_multi`] or [`Device::write_multi`] for analogous usage examples.
    pub fn write_read_multi(&self, requests: &mut [WriteReadRequest]) -> Result<()> {
        let nreq = requests.len();
        let rlen = sum_lengths(requests.iter().map(|r| size_of::<ResultLength>() + r.rbuf.len()))?;
        let wlen = sum_lengths(requests.iter().map(|r| size_of::<IndexLengthRW>() + r.wbuf.len()))?;

        let header = IndexLengthRW {
            index_group: U32::new(crate::index::SUMUP_READWRITE),
            index_offset: U32::new(nreq as u32),
            read_length: encode_u32("encoding read length", rlen)?,
            write_length: encode_u32("encoding write length", wlen)?,
        };

        let mut read_len = U32::new(0);
        let mut w_buffers = vec![&[][..]; 2 * nreq + 1];
        let mut r_buffers = (0..2 * nreq + 1).map(|_| &mut [][..]).collect_vec();
        w_buffers[0] = header.as_bytes();
        r_buffers[0] = read_len.as_mut_bytes();
        for (i, req) in requests.iter_mut().enumerate() {
            w_buffers[1 + i] = req.req.as_bytes();
            w_buffers[1 + nreq + i] = req.wbuf;
            r_buffers[1 + i] = req.res.as_mut_bytes();
            r_buffers[1 + nreq + i] = req.rbuf;
        }

        let (id, reply_len) =
            self.client
                .communicate(Command::ReadWrite, self.addr, &w_buffers, &mut r_buffers)?;

        let len = check_read_length("multi-read/write data", id, reply_len, read_len, rlen)?;

        for req in requests.iter() {
            req.res.check_capacity(id, req.rbuf.len())?;
        }

        let lengths = requests
            .iter()
            .map(|req| size_of::<ResultLength>() + req.res.length.get() as usize);

        check_length("multi-read/write data", id, len, lengths.sum())?;

        // unfortunately SUMUP_READWRITE returns only the actual read bytes for each
        // request, so if there are short reads the buffers got filled wrongly
        fixup_write_read_return_buffers(requests);
        Ok(())
    }

    /// Return the ADS and device state of the device.
    pub fn get_state(&self) -> Result<(AdsState, u16)> {
        let mut state = ReadState::new_zeroed();
        let (id, _) =
            self.client
                .communicate(Command::ReadState, self.addr, &[], &mut [state.as_mut_bytes()])?;

        // Convert ADS state to the enum type
        let raw_state = state.ads_state.get();
        let ads_state = AdsState::try_from(raw_state)
            .map_err(|e| Error::reply(Command::ReadState.action(), format!("{e} ({raw_state})"), Some(id)))?;

        Ok((ads_state, state.dev_state.get()))
    }

    /// (Try to) set the ADS and device state of the device.
    pub fn write_control(&self, ads_state: AdsState, dev_state: u16) -> Result<()> {
        let data = WriteControl {
            ads_state: U16::new(ads_state as _),
            dev_state: U16::new(dev_state),
            data_length: U32::new(0),
        };
        self.client
            .communicate(Command::WriteControl, self.addr, &[data.as_bytes()], &mut [])?;
        Ok(())
    }

    /// Add a notification handle for some index group/offset.
    ///
    /// Notifications are delivered via a MPMC channel whose reading end can be
    /// obtained from `get_notification_channel` on the `Client` object.
    /// The returned `Handle` can be used to check which notification has fired.
    ///
    /// A notification length above `u32::MAX` bytes returns
    /// [`ErrorKind::Other`](crate::errors::ErrorKind::Other).
    ///
    /// If the notification is not deleted explicitly using `delete_notification`
    /// and the `Handle`, it is deleted when the `Client` object is dropped.
    pub fn add_notification(
        &self, index_group: u32, index_offset: u32, attributes: &notif::Attributes,
    ) -> Result<notif::Handle> {
        let data = AddNotif::new(index_group, index_offset, attributes)?;

        let mut handle = U32::new(0);
        self.client.communicate(
            Command::AddNotification,
            self.addr,
            &[data.as_bytes()],
            &mut [handle.as_mut_bytes()],
        )?;

        self.client
            .notif_handles
            .lock()
            .expect("notification handle cache lock poisoned")
            .insert((self.addr, handle.get()));

        Ok(handle.get())
    }

    /// Add multiple notification handles.
    ///
    /// If any notification length exceeds `u32::MAX` bytes, this
    /// returns [`ErrorKind::Other`](crate::errors::ErrorKind::Other) before sending the batch.
    /// If the batch succeeds, use [`AddNotifRequest::handle`] to check each result.
    pub fn add_notification_multi(&self, requests: &mut [AddNotifRequest]) -> Result<()> {
        let nreq = requests.len();
        let rlen = size_of::<ResultLength>() * nreq;
        let wlen = size_of::<AddNotif>() * nreq;

        let header = IndexLengthRW {
            index_group: U32::new(crate::index::SUMUP_ADDDEVNOTE),
            index_offset: U32::new(nreq as u32),
            read_length: encode_u32("encoding read length", rlen)?,
            write_length: encode_u32("encoding write length", wlen)?,
        };

        let mut read_len = U32::new(0);
        let mut w_buffers = vec![header.as_bytes()];
        let mut r_buffers = vec![read_len.as_mut_bytes()];

        for req in requests.iter_mut() {
            let data = req.req.as_ref().map_err(Clone::clone)?;
            w_buffers.push(data.as_bytes());
            r_buffers.push(req.res.as_mut_bytes());
        }

        let (id, reply_len) =
            self.client
                .communicate(Command::ReadWrite, self.addr, &w_buffers, &mut r_buffers)?;

        let len = check_read_length("multi-add notification", id, reply_len, read_len, rlen)?;
        check_length("multi-add notification", id, len, rlen)?;

        for req in requests {
            if let Ok(handle) = req.handle() {
                self.client
                    .notif_handles
                    .lock()
                    .expect("notification handle cache lock poisoned")
                    .insert((self.addr, handle));
            }
        }
        Ok(())
    }

    /// Delete a notification with given handle.
    pub fn delete_notification(&self, handle: notif::Handle) -> Result<()> {
        self.client.communicate(
            Command::DeleteNotification,
            self.addr,
            &[U32::new(handle).as_bytes()],
            &mut [],
        )?;

        self.client
            .notif_handles
            .lock()
            .expect("notification handle cache lock poisoned")
            .remove(&(self.addr, handle));

        Ok(())
    }

    /// Delete multiple notification handles.
    ///
    /// This function only returns Err on errors that cause the whole sum-up
    /// request to fail (e.g. if the device doesn't support such requests).  If
    /// the request as a whole succeeds, each single read can have returned its
    /// own error.  The [`DelNotifRequest::ensure`] method will return either the
    /// returned data or the error for each read.
    pub fn delete_notification_multi(&self, requests: &mut [DelNotifRequest]) -> Result<()> {
        let nreq = requests.len();
        let rlen = size_of::<u32>() * nreq;
        let wlen = size_of::<u32>() * nreq;

        let header = IndexLengthRW {
            index_group: U32::new(crate::index::SUMUP_DELDEVNOTE),
            index_offset: U32::new(nreq as u32),
            read_length: encode_u32("encoding read length", rlen)?,
            write_length: encode_u32("encoding write length", wlen)?,
        };

        let mut read_len = U32::new(0);
        let mut w_buffers = vec![header.as_bytes()];
        let mut r_buffers = vec![read_len.as_mut_bytes()];
        for req in requests.iter_mut() {
            w_buffers.push(req.req.as_bytes());
            r_buffers.push(req.res.as_mut_bytes());
        }

        let (id, reply_len) =
            self.client
                .communicate(Command::ReadWrite, self.addr, &w_buffers, &mut r_buffers)?;

        let len = check_read_length("multi-delete notification", id, reply_len, read_len, rlen)?;
        check_length("multi-delete notification", id, len, rlen)?;

        for req in requests {
            if req.ensure().is_ok() {
                self.client
                    .notif_handles
                    .lock()
                    .expect("notification handle cache lock poisoned")
                    .remove(&(self.addr, req.req.get()));
            }
        }

        Ok(())
    }
}

/// Device info returned from an ADS server.
#[derive(Debug)]
pub struct DeviceInfo {
    /// Name of the ADS device/service.
    pub name: String,
    /// Major version.
    pub major: u8,
    /// Minor version.
    pub minor: u8,
    /// Build version.
    pub version: u16,
}

/// The ADS state of a device.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[allow(missing_docs)]
#[repr(u16)]
pub enum AdsState {
    Invalid = 0,
    Idle = 1,
    Reset = 2,
    Init = 3,
    Start = 4,
    Run = 5,
    Stop = 6,
    SaveCfg = 7,
    LoadCfg = 8,
    PowerFail = 9,
    PowerGood = 10,
    Error = 11,
    Shutdown = 12,
    Suspend = 13,
    Resume = 14,
    Config = 15,
    Reconfig = 16,
    Stopping = 17,
    Incompatible = 18,
    Exception = 19,
}

impl TryFrom<u16> for AdsState {
    type Error = &'static str;

    fn try_from(value: u16) -> std::result::Result<Self, &'static str> {
        Ok(match value {
            0 => Self::Invalid,
            1 => Self::Idle,
            2 => Self::Reset,
            3 => Self::Init,
            4 => Self::Start,
            5 => Self::Run,
            6 => Self::Stop,
            7 => Self::SaveCfg,
            8 => Self::LoadCfg,
            9 => Self::PowerFail,
            10 => Self::PowerGood,
            11 => Self::Error,
            12 => Self::Shutdown,
            13 => Self::Suspend,
            14 => Self::Resume,
            15 => Self::Config,
            16 => Self::Reconfig,
            17 => Self::Stopping,
            18 => Self::Incompatible,
            19 => Self::Exception,
            _ => return Err("invalid state constant"),
        })
    }
}

impl FromStr for AdsState {
    type Err = &'static str;

    fn from_str(s: &str) -> std::result::Result<Self, Self::Err> {
        Ok(match &*s.to_ascii_lowercase() {
            "invalid" => Self::Invalid,
            "idle" => Self::Idle,
            "reset" => Self::Reset,
            "init" => Self::Init,
            "start" => Self::Start,
            "run" => Self::Run,
            "stop" => Self::Stop,
            "savecfg" => Self::SaveCfg,
            "loadcfg" => Self::LoadCfg,
            "powerfail" => Self::PowerFail,
            "powergood" => Self::PowerGood,
            "error" => Self::Error,
            "shutdown" => Self::Shutdown,
            "suspend" => Self::Suspend,
            "resume" => Self::Resume,
            "config" => Self::Config,
            "reconfig" => Self::Reconfig,
            "stopping" => Self::Stopping,
            "incompatible" => Self::Incompatible,
            "exception" => Self::Exception,
            _ => return Err("invalid state name"),
        })
    }
}

// Structures used in communication, not exposed to user,
// but pub(crate) for the test suite.

#[derive(FromBytes, IntoBytes, Immutable, Debug, Clone)]
#[repr(C)]
pub(crate) struct AdsHeader {
    /// 0x0 - ADS command
    /// 0x1 - close port
    /// 0x1000 - open port
    /// 0x1001 - note from router (router state changed)
    /// 0x1002 - get local netid
    pub ams_cmd: u16,
    pub length: U32,
    pub dest_netid: AmsNetId,
    pub dest_port: U16,
    pub src_netid: AmsNetId,
    pub src_port: U16,
    pub command: U16,
    /// 0x01 - response
    /// 0x02 - no return
    /// 0x04 - ADS command
    /// 0x08 - system command
    /// 0x10 - high priority
    /// 0x20 - with time stamp (8 bytes added)
    /// 0x40 - UDP
    /// 0x80 - command during init phase
    /// 0x8000 - broadcast
    pub state_flags: U16,
    pub data_length: U32,
    pub error_code: U32,
    pub invoke_id: U32,
}

#[derive(FromBytes, IntoBytes, Immutable)]
#[repr(C)]
pub(crate) struct DeviceInfoRaw {
    pub major: u8,
    pub minor: u8,
    pub version: U16,
    pub name: [u8; 16],
}

#[derive(FromBytes, IntoBytes, Immutable)]
#[repr(C)]
pub(crate) struct IndexLength {
    pub index_group: U32,
    pub index_offset: U32,
    pub length: U32,
}

#[derive(FromBytes, IntoBytes, Immutable)]
#[repr(C)]
pub(crate) struct ResultLength {
    pub result: U32,
    pub length: U32,
}

impl ResultLength {
    fn check_capacity(&self, id: InvokeId, capacity: usize) -> Result<()> {
        let len = self.length.get() as usize;
        if len > capacity {
            let detail = format!("reported {len} bytes for a {capacity}-byte buffer");
            return Err(Error::reply("decoding batch result", detail, Some(id)));
        }

        Ok(())
    }
}

#[derive(FromBytes, IntoBytes, Immutable)]
#[repr(C)]
pub(crate) struct IndexLengthRW {
    pub index_group: U32,
    pub index_offset: U32,
    pub read_length: U32,
    pub write_length: U32,
}

#[derive(FromBytes, IntoBytes, Immutable)]
#[repr(C)]
pub(crate) struct ReadState {
    pub ads_state: U16,
    pub dev_state: U16,
}

#[derive(FromBytes, IntoBytes, Immutable)]
#[repr(C)]
pub(crate) struct WriteControl {
    pub ads_state: U16,
    pub dev_state: U16,
    pub data_length: U32,
}

#[derive(FromBytes, IntoBytes, Immutable)]
#[repr(C)]
pub(crate) struct AddNotif {
    pub index_group: U32,
    pub index_offset: U32,
    pub length: U32,
    pub trans_mode: U32,
    pub max_delay: U32,
    pub cycle_time: U32,
    pub reserved: [u8; 16],
}

impl AddNotif {
    fn new(index_group: u32, index_offset: u32, attributes: &notif::Attributes) -> Result<Self> {
        let length = encode_u32("encoding notification length", attributes.length)?;

        Ok(Self {
            index_group: U32::new(index_group),
            index_offset: U32::new(index_offset),
            length,
            trans_mode: U32::new(attributes.trans_mode as u32),
            max_delay: U32::new(attributes.max_delay.as_ticks()),
            cycle_time: U32::new(attributes.cycle_time.as_ticks()),
            reserved: [0; 16],
        })
    }
}

/// A single request for a [`Device::read_multi`] request.
pub struct ReadRequest<'buf> {
    req: IndexLength,
    res: ResultLength,
    rbuf: &'buf mut [u8],
}

impl<'buf> ReadRequest<'buf> {
    /// Create the request with given index group, index offset and result buffer.
    pub fn new(index_group: u32, index_offset: u32, buffer: &'buf mut [u8]) -> Self {
        Self {
            req: IndexLength {
                index_group: U32::new(index_group),
                index_offset: U32::new(index_offset),
                length: U32::new(buffer.len() as u32),
            },
            res: ResultLength::new_zeroed(),
            rbuf: buffer,
        }
    }

    /// Get the actual returned data.
    ///
    /// If the request returned an error, returns Err.
    pub fn data(&self) -> Result<&[u8]> {
        if self.res.result.get() != 0 {
            Err(Error::ads("multi-read data", self.res.result.get()))
        } else {
            let len = self.res.length.get() as usize;
            self.rbuf
                .get(..len)
                .ok_or_else(|| Error::reply("decoding batch result", "invalid data length", None))
        }
    }
}

/// A single request for a [`Device::write_multi`] request.
pub struct WriteRequest<'buf> {
    req: IndexLength,
    res: U32,
    wbuf: &'buf [u8],
}

impl<'buf> WriteRequest<'buf> {
    /// Create the request with given index group, index offset and input buffer.
    pub fn new(index_group: u32, index_offset: u32, buffer: &'buf [u8]) -> Self {
        Self {
            req: IndexLength {
                index_group: U32::new(index_group),
                index_offset: U32::new(index_offset),
                length: U32::new(buffer.len() as u32),
            },
            res: U32::default(),
            wbuf: buffer,
        }
    }

    /// Verify that the data was successfully written.
    ///
    /// If the request returned an error, returns Err.
    pub fn ensure(&self) -> Result<()> {
        if self.res.get() != 0 {
            Err(Error::ads("multi-write data", self.res.get()))
        } else {
            Ok(())
        }
    }
}

/// A single request for a [`Device::write_read_multi`] request.
pub struct WriteReadRequest<'buf> {
    req: IndexLengthRW,
    res: ResultLength,
    wbuf: &'buf [u8],
    rbuf: &'buf mut [u8],
}

impl<'buf> WriteReadRequest<'buf> {
    /// Create the request with given index group, index offset and input and
    /// result buffers.
    pub fn new(
        index_group: u32, index_offset: u32, write_buffer: &'buf [u8], read_buffer: &'buf mut [u8],
    ) -> Self {
        Self {
            req: IndexLengthRW {
                index_group: U32::new(index_group),
                index_offset: U32::new(index_offset),
                read_length: U32::new(read_buffer.len() as u32),
                write_length: U32::new(write_buffer.len() as u32),
            },
            res: ResultLength::new_zeroed(),
            wbuf: write_buffer,
            rbuf: read_buffer,
        }
    }

    /// Get the actual returned data.
    ///
    /// If the request returned an error, returns Err.
    pub fn data(&self) -> Result<&[u8]> {
        if self.res.result.get() != 0 {
            Err(Error::ads("multi-read/write data", self.res.result.get()))
        } else {
            let len = self.res.length.get() as usize;
            self.rbuf
                .get(..len)
                .ok_or_else(|| Error::reply("decoding batch result", "invalid data length", None))
        }
    }
}

/// A single request for a [`Device::add_notification_multi`] request.
pub struct AddNotifRequest {
    req: Result<AddNotif>,
    res: ResultLength, // length is the handle
}

impl AddNotifRequest {
    /// Create the request with given index group, index offset and notification
    /// attributes. Validation errors are returned by [`Device::add_notification_multi`]
    /// and [`Self::handle`].
    pub fn new(index_group: u32, index_offset: u32, attributes: &notif::Attributes) -> Self {
        let req = AddNotif::new(index_group, index_offset, attributes);
        Self { req, res: ResultLength::new_zeroed() }
    }

    /// Get the returned notification handle.
    ///
    /// If the request returned an error, returns Err.
    pub fn handle(&self) -> Result<notif::Handle> {
        self.req.as_ref().map_err(Clone::clone)?;

        if self.res.result.get() != 0 {
            Err(Error::ads("multi-add notification", self.res.result.get()))
        } else {
            Ok(self.res.length.get())
        }
    }
}

/// A single request for a [`Device::delete_notification_multi`] request.
pub struct DelNotifRequest {
    req: U32,
    res: U32,
}

impl DelNotifRequest {
    /// Create the request with given index group, index offset and notification
    /// attributes.
    pub fn new(handle: notif::Handle) -> Self {
        Self { req: U32::new(handle), res: U32::default() }
    }

    /// Verify that the handle was successfully deleted.
    ///
    /// If the request returned an error, returns Err.
    pub fn ensure(&self) -> Result<()> {
        if self.res.get() != 0 {
            Err(Error::ads("multi-delete notification", self.res.get()))
        } else {
            Ok(())
        }
    }
}

fn fixup_write_read_return_buffers(requests: &mut [WriteReadRequest]) {
    // Calculate the initial (using buffer sizes) and actual (using result
    // sizes) offsets of each request.
    let offsets = requests
        .iter()
        .scan((0, 0), |(init_cum, act_cum), req| {
            let (init, act) = (req.rbuf.len(), req.res.length.get() as usize);
            let current = Some((*init_cum, *act_cum, init, act));
            *init_cum += init;
            *act_cum += act;
            current
        })
        .collect_vec();

    // Go through the buffers in reverse order.
    for i in (0..requests.len()).rev() {
        let (my_initial, my_actual, _, mut size) = offsets[i];
        if size == 0 {
            continue;
        }
        if my_initial == my_actual {
            // Offsets match, no further action required since all
            // previous buffers must be of full length too.
            break;
        }

        // Check in which buffer our last byte is.
        let mut j = offsets[..i + 1]
            .iter()
            .rposition(|r| r.0 < my_actual + size)
            .expect("index must be somewhere");
        let mut j_end = my_actual + size - offsets[j].0;

        // Copy the required number of bytes from every buffer from j up to i.
        loop {
            let n = j_end.min(size);
            size -= n;
            if i == j {
                requests[i].rbuf.copy_within(j_end - n..j_end, size);
            } else {
                let (first, second) = requests.split_at_mut(i);
                second[0].rbuf[size..][..n].copy_from_slice(&first[j].rbuf[j_end - n..j_end]);
            }
            if size == 0 {
                break;
            }
            j -= 1;
            j_end = offsets[j].2;
        }
    }
}

#[test]
fn test_fixup_buffers() {
    let mut buf0 = *b"12345678AB";
    let mut buf1 = *b"CDEFabc";
    let mut buf2 = *b"dxyUVW";
    let mut buf3 = *b"XYZY";
    let mut buf4 = *b"XW----";
    let mut buf5 = *b"-------------";
    let reqs = &mut [
        WriteReadRequest::new(0, 0, &[], &mut buf0),
        WriteReadRequest::new(0, 0, &[], &mut buf1),
        WriteReadRequest::new(0, 0, &[], &mut buf2),
        WriteReadRequest::new(0, 0, &[], &mut buf3),
        WriteReadRequest::new(0, 0, &[], &mut buf4),
        WriteReadRequest::new(0, 0, &[], &mut buf5),
    ];
    reqs[0].res.length.set(8);
    reqs[1].res.length.set(6);
    reqs[2].res.length.set(0);
    reqs[3].res.length.set(4);
    reqs[4].res.length.set(2);
    reqs[5].res.length.set(9);

    fixup_write_read_return_buffers(reqs);

    assert!(&reqs[5].rbuf[..9] == b"UVWXYZYXW");
    assert!(&reqs[4].rbuf[..2] == b"xy");
    assert!(&reqs[3].rbuf[..4] == b"abcd");
    assert!(&reqs[1].rbuf[..6] == b"ABCDEF");
    assert!(&reqs[0].rbuf[..8] == b"12345678");
}
