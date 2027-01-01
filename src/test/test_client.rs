//! Test for the TCP client.

use std::convert::TryFrom;
use std::io::{Read, Write};
use std::time::Duration;

use crate::test::{config_test_server, ServerOpts};
use crate::{errors::ErrorKind, AdsDuration, AmsAddr, AmsNetId, Client, Device, Source, Timeouts};

fn run_test(opts: ServerOpts, f: impl Fn(Device)) {
    let timeouts = if let Some(tmo) = opts.timeout { Timeouts::new(tmo) } else { Timeouts::none() };
    let port = config_test_server(opts);
    let client = Client::new(("127.0.0.1", port), timeouts, Source::Auto).unwrap();
    f(client.device(AmsAddr::new(AmsNetId::new(1, 2, 3, 4, 5, 6), 851)));
}

#[test]
fn test_garbage_packet() {
    run_test(ServerOpts { garbage_header: true, ..Default::default() }, |device| {
        let err = device.get_info().unwrap_err();
        assert!(matches!(err.kind(), ErrorKind::Reply(_, Some(1))));
    })
}

#[test]
fn test_timeout() {
    run_test(
        ServerOpts { timeout: Some(Duration::from_millis(1)), ..Default::default() },
        |device| {
            use std::io::ErrorKind::{TimedOut, WouldBlock};
            let err = device.get_info().unwrap_err();

            match err.kind() {
                ErrorKind::Io(source) if matches!(source.as_ref().kind(), WouldBlock | TimedOut) => (),
                _ => panic!("unexpected error from timeout: {}", err),
            }
        },
    )
}

#[test]
fn test_wrong_invokeid() {
    run_test(ServerOpts { ignore_invokeid: true, ..Default::default() }, |device| {
        let err = device.get_info().unwrap_err();
        assert!(
            matches!(err.kind(), ErrorKind::Reply(detail, Some(0)) if detail.contains("invalid invoke id"))
        );
    })
}

#[test]
fn test_devinfo() {
    run_test(ServerOpts::default(), |device| {
        let info = device.get_info().unwrap();
        assert_eq!(info.version, 4024);
        assert_eq!(info.name, "Nice device");
    })
}

#[test]
fn test_state() {
    run_test(ServerOpts::default(), |device| {
        device.write_control(crate::AdsState::Config, 42).unwrap();
        assert_eq!(device.get_state().unwrap(), (crate::AdsState::Config, 42));
        assert!(device.write_control(crate::AdsState::Invalid, 42).is_err());
    })
}

#[test]
fn test_readwrite() {
    run_test(ServerOpts::default(), |device| {
        let data = [1, 6, 8, 9];
        let mut buf = [0; 4];
        device.write(0x4020, 7, &data).unwrap();
        device.read_exact(0x04020, 7, &mut buf).unwrap();
        assert_eq!(data, buf);

        let bad_group = device.read_exact(0x4021, 0, &mut buf).unwrap_err();
        let bad_offset = device.read_exact(0x4020, 98765, &mut buf).unwrap_err();
        assert!(matches!(bad_group.kind(), ErrorKind::Ads(0x702)));
        assert!(bad_group.to_string().contains("0x702"));
        assert!(matches!(bad_offset.kind(), ErrorKind::Ads(0x703)));
        assert!(bad_offset.to_string().contains("0x703"));

        device.write_value(0x4020, 7, &0xdeadbeef_u32).unwrap();
        assert!(device.read_value::<u32>(0x4020, 7).unwrap() == 0xdeadbeef);
    })
}

#[test]
fn test_multi_requests() {
    use crate::client::*;
    use crate::index::*;
    run_test(ServerOpts::default(), |device| {
        let mut buf1 = *b"ABCDEFGHIJ";
        let mut buf2 = *b"0123456789";
        let mut buf3 = *b"-----";
        let mut reqs = vec![
            WriteRequest::new(0x4020, 7, &buf1),
            WriteRequest::new(0x4020, 9, &buf2),
            WriteRequest::new(0x6789, 5, &buf3),
        ];
        device.write_multi(&mut reqs).unwrap();
        assert!(reqs[0].ensure().is_ok());
        assert!(reqs[1].ensure().is_ok());
        assert!(reqs[2].ensure().is_err());

        let mut reqs = vec![
            ReadRequest::new(0x4020, 7, &mut buf1),
            ReadRequest::new(0x4020, 9, &mut buf2),
            ReadRequest::new(0x7689, 5, &mut buf3),
        ];
        device.read_multi(&mut reqs).unwrap();
        assert!(reqs[0].data().unwrap() == b"AB01234567");
        assert!(reqs[1].data().unwrap() == b"0123456789");

        let mut reqs = vec![
            WriteReadRequest::new(FILE_OPEN, 0, b"/etc/passwd", &mut buf1),
            WriteReadRequest::new(FILE_READ, 0, b"", &mut buf2),
            WriteReadRequest::new(FILE_CLOSE, 42, b"", &mut []),
            WriteReadRequest::new(0x7689, 5, b"blub", &mut buf3),
        ];
        device.write_read_multi(&mut reqs).unwrap();
        assert!(reqs[0].data().unwrap() == 42u32.to_le_bytes());
        assert!(reqs[1].data().unwrap() == b"\0\0\0\0\0\0\0\0\0\0");
        assert!(reqs[2].data().unwrap() == b"");
        assert!(reqs[3].data().is_err());
    });
}

#[test]
fn test_fileaccess() {
    use crate::file::*;
    run_test(ServerOpts::default(), |device| {
        assert!(File::open(device, "blub", 0).is_err());
        let mut file = File::open(device, "/etc/passwd", WRITE).unwrap();
        assert!(File::open(device, "/etc/passwd", 0).is_err());

        let err = file.read(&mut [0; 4]).unwrap_err();
        assert_eq!(err.kind(), std::io::ErrorKind::InvalidInput);

        file.write_all(b"asdf").unwrap();
        file.flush().unwrap();
        drop(file);

        let mut file = File::open(device, "/etc/passwd", READ).unwrap();
        assert!(file.write(&[0; 4]).is_err());

        let mut vec = vec![];
        file.read_to_end(&mut vec).unwrap();
        assert!(vec.len() == 888);

        let err = File::delete(device, "/etc/passwd", 0).unwrap_err();
        assert!(matches!(err.kind(), ErrorKind::Ads(0xffff)));
        assert!(err.to_string().contains("0xffff"));

        drop(file);

        File::delete(device, "/etc/passwd", 0).unwrap();
    })
}

#[test]
fn test_symbolaccess() {
    use crate::symbol::*;
    run_test(ServerOpts::default(), |device| {
        assert!(Handle::new(device, "blub").is_err());
        let handle = Handle::new(device, "SYMBOL").unwrap();
        assert!(handle.write(&[1, 2, 3, 4, 5]).is_err());
        assert!(handle.read(&mut [0; 5]).is_err());

        assert!(handle.raw() == 77);

        handle.write(&[4, 3, 2, 1]).unwrap();
        let mut buf = [0; 4];
        handle.read(&mut buf).unwrap();
        assert!(buf == [4, 3, 2, 1]);

        handle.write_value(&0xdeadbeef_u32).unwrap();
        assert!(handle.read_value::<u32>().unwrap() == 0xdeadbeef);
    })
}

fn notification_fixture() -> (ServerOpts, crate::notif::Attributes) {
    use crate::notif::{Attributes, TransmissionMode};

    let max_delay = AdsDuration::from_millis(1_000);
    let cycle_time = AdsDuration::try_from(Duration::from_micros(1_500)).unwrap();
    let attrib = Attributes::new(4, TransmissionMode::ServerOnChange, max_delay, cycle_time);
    let opts = ServerOpts { expected_notification_ticks: Some((10_000_000, 15_000)), ..Default::default() };

    (opts, attrib)
}

#[test]
fn test_notification() {
    use crate::notif::*;

    let (opts, attrib) = notification_fixture();
    run_test(opts, |device| {
        let chan = device.client.get_notification_channel();

        device.write(0x4020, 0, &[4, 4, 1, 1]).unwrap();
        let handle = device.add_notification(0x4020, 0, &attrib).unwrap();
        device.write(0x4020, 0, &[8, 8, 1, 1]).unwrap();
        device.delete_notification(handle).unwrap();

        // Including the add_notification, each request generates a notification
        // from the test server.
        let first = chan.try_recv().unwrap();
        let second = chan.try_recv().unwrap();

        println!("{first:?}");

        let mut samples = first.samples();
        assert_eq!(
            samples.next().unwrap(),
            Sample { handle, timestamp: 0x9988776655443322, data: &[4, 4, 1, 1] }
        );

        assert_eq!(samples.next(), None);
        assert_eq!(
            second.samples().next().unwrap(),
            Sample { handle, timestamp: 0x9988776655443322, data: &[8, 8, 1, 1] }
        );
    })
}

#[test]
fn test_multi_notification() {
    use crate::client::*;

    let (opts, attrib) = notification_fixture();
    run_test(opts, |device| {
        let mut reqs = [
            AddNotifRequest::new(0x4020, 7, &attrib).unwrap(),
            AddNotifRequest::new(0x6789, 0, &attrib).unwrap(),
        ];

        device.add_notification_multi(&mut reqs).unwrap();
        let handle = reqs[0].handle().unwrap();
        assert!(reqs[1].handle().is_err());

        let mut reqs = [DelNotifRequest::new(handle), DelNotifRequest::new(42)];
        device.delete_notification_multi(&mut reqs).unwrap();
        assert!(reqs[0].ensure().is_ok());
        assert!(reqs[1].ensure().is_err());
    });
}

#[test]
fn test_bad_notification() {
    use crate::notif::*;

    run_test(ServerOpts { bad_notif: true, ..Default::default() }, |device| {
        let chan = device.client.get_notification_channel();

        let attrib =
            Attributes::new(4, TransmissionMode::ServerOnChange, AdsDuration::ZERO, AdsDuration::ZERO);

        let _ = device.add_notification(0x4020, 0, &attrib).unwrap();
        device.write(0x4020, 0, &[8, 8, 1, 1]).unwrap();

        // No notification should have come through.
        assert!(chan.try_recv().is_err());

        // Notification is automatically deleted at end of scope.
    })
}

#[test]
fn test_string_type() {
    type String5 = crate::strings::String<5>;

    run_test(ServerOpts::default(), |device| {
        let mut bstr = String5::try_from("abc").unwrap();
        assert!(<[u8; 5]>::from(bstr) == [b'a', b'b', b'c', 0, 0]);
        assert!(bstr == &b"abc"[..]);
        assert!(bstr == "abc");
        assert!(bstr.len() == 3);
        assert!(bstr.backing_array().len() == 5);

        assert!(String5::try_from("abcdef").is_err());

        let bstr2 = String5::try_from(&b"abc"[..]).unwrap();
        assert!(<[u8; 5]>::from(bstr2) == [b'a', b'b', b'c', 0, 0]);
        assert!(bstr == bstr2);

        assert!(format!("{bstr:?}") == "\"abc\"");

        device.write_value(0x4020, 7, &bstr).unwrap();

        let ret = device.read_value::<String5>(0x4020, 7).unwrap();
        assert!(<[u8; 5]>::from(ret) == [b'a', b'b', b'c', 0, 0]);
        assert!(String::try_from(ret).unwrap() == "abc");
        assert!(<Vec<u8>>::from(ret) == *b"abc");
    })
}

#[test]
fn test_wstring_type() {
    type WString5 = crate::strings::WString<5>;

    run_test(ServerOpts::default(), |device| {
        let mut wstr = WString5::try_from("abc").unwrap();
        assert!(<[u16; 5]>::from(wstr) == [b'a' as u16, b'b' as u16, b'c' as u16, 0, 0]);
        assert!(wstr == &[b'a' as u16, b'b' as u16, b'c' as u16][..]);
        assert!(wstr == "abc");
        assert!(wstr.len() == 3);
        assert!(wstr.backing_array().len() == 5);

        assert!(WString5::try_from(&[1, 2, 3, 4, 5, 6][..]).is_err());
        assert!(WString5::try_from("abcdef").is_err());

        assert!(format!("{wstr:?}") == "\"abc\"");

        let wstr2 = WString5::try_from(&[b'a' as u16, b'b' as u16, b'c' as u16][..]).unwrap();
        assert!(<[u16; 5]>::from(wstr2) == [b'a' as u16, b'b' as u16, b'c' as u16, 0, 0]);
        assert!(wstr == wstr2);

        device.write_value(0x4020, 7, &wstr).unwrap();

        let ret = device.read_value::<WString5>(0x4020, 7).unwrap();
        assert!(<[u16; 5]>::from(ret) == [b'a' as u16, b'b' as u16, b'c' as u16, 0, 0]);
        assert!(String::try_from(ret).unwrap() == "abc");
        assert!(<Vec<u16>>::from(ret) == [b'a' as u16, b'b' as u16, b'c' as u16]);
    })
}
