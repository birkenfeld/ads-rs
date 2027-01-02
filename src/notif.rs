//! Everything to do with ADS notifications.

use byteorder::{ReadBytesExt, LE};
use zerocopy::FromBytes;

use crate::client::{AdsHeader, ADS_HEADER_SIZE};
use crate::{AdsDuration, Error, Result};

/// A handle to the notification; this can be used to delete the notification later.
pub type Handle = u32;

/// Attributes for creating a notification.
pub struct Attributes {
    /// Length of data the notification is interested in.
    pub length: usize,
    /// When notification messages should be transmitted.
    pub trans_mode: TransmissionMode,
    /// The maximum delay between change and transmission.
    pub max_delay: AdsDuration,
    /// The cycle time for checking for changes.
    pub cycle_time: AdsDuration,
}

impl Attributes {
    /// Return new notification attributes.
    pub fn new(
        length: usize, trans_mode: TransmissionMode, max_delay: AdsDuration, cycle_time: AdsDuration,
    ) -> Self {
        Self { length, trans_mode, max_delay, cycle_time }
    }
}

/// When notifications should be generated.
#[repr(u32)]
#[derive(Clone, Copy, Debug)]
pub enum TransmissionMode {
    /// No transmission.
    NoTrans = 0,
    /// Notify each server cycle.
    ServerCycle = 3,
    /// Notify when the content changes.
    ServerOnChange = 4,
    // Other constants from the C++ library:
    // ClientCycle = 1,
    // ClientOnChange = 2,
    // ServerCycle2 = 5,
    // ServerOnChange2 = 6,
    // Client1Req = 10,
}

/// A notification message from the ADS server.
pub struct Notification {
    data: Vec<u8>,
    nstamps: u32,
}

impl std::fmt::Debug for Notification {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        writeln!(f, "Notification [")?;
        for sample in self.samples() {
            writeln!(f, "    {sample:?}")?;
        }
        write!(f, "]")
    }
}

impl Notification {
    /// Parse a notification message from an ADS message.
    pub fn new(data: impl Into<Vec<u8>>) -> Result<Self> {
        let data = data.into();
        let (header, mut ptr) = AdsHeader::read_from_prefix(&data)
            .map_err(|_| Error::reply("parsing notification", "truncated AMS header", None))?;

        let invoke_id = Some(header.invoke_id.get());
        let malformed = |detail| Error::reply("parsing notification", detail, invoke_id);
        let parse_error = |err: std::io::Error| malformed(err.to_string());
        let declared = ptr.read_u32::<LE>().map_err(parse_error)? as usize;

        if declared != ptr.len() {
            return Err(malformed(format!("declared {declared} bytes, received {}", ptr.len())));
        }

        let nstamps = ptr.read_u32::<LE>().map_err(parse_error)?;

        for _ in 0..nstamps {
            let _timestamp = ptr.read_u64::<LE>().map_err(parse_error)?;
            let nsamples = ptr.read_u32::<LE>().map_err(parse_error)?;

            for _ in 0..nsamples {
                let _handle = ptr.read_u32::<LE>().map_err(parse_error)?;
                let length = ptr.read_u32::<LE>().map_err(parse_error)? as usize;
                ptr = ptr.get(length..).ok_or_else(|| malformed("truncated sample".into()))?;
            }
        }

        if ptr.is_empty() {
            Ok(Self { data, nstamps })
        } else {
            Err(malformed(format!("{} trailing bytes", ptr.len())))
        }
    }

    /// Return an iterator over all data samples in this notification.
    pub fn samples(&self) -> SampleIter<'_> {
        SampleIter {
            data: &self.data[ADS_HEADER_SIZE + 8..],
            cur_timestamp: 0,
            stamps_left: self.nstamps,
            samples_left: 0,
        }
    }
}

/// A single sample in a notification message.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Sample<'a> {
    /// The notification handle associated with the data.
    pub handle: Handle,
    /// Timestamp of generation (nanoseconds since 01/01/1601).
    pub timestamp: u64, // TODO: better dtype?
    /// Data of the handle at the specified time.
    pub data: &'a [u8],
}

/// An iterator over all samples within a notification message.
pub struct SampleIter<'a> {
    data: &'a [u8],
    cur_timestamp: u64,
    stamps_left: u32,
    samples_left: u32,
}

impl<'a> Iterator for SampleIter<'a> {
    type Item = Sample<'a>;

    fn next(&mut self) -> Option<Self::Item> {
        if self.samples_left > 0 {
            // Read more samples from the current stamp.
            let handle = self.data.read_u32::<LE>().expect("size");
            let length = self.data.read_u32::<LE>().expect("size") as usize;
            let (data, rest) = self.data.split_at(length);
            self.data = rest;
            self.samples_left -= 1;
            Some(Sample { handle, data, timestamp: self.cur_timestamp })
        } else if self.stamps_left > 0 {
            // Go to next stamp.
            self.cur_timestamp = self.data.read_u64::<LE>().expect("size");
            self.samples_left = self.data.read_u32::<LE>().expect("size");
            self.stamps_left -= 1;
            self.next()
        } else {
            // Nothing else here.
            None
        }
    }
}
