use std::time::Duration;

use ads::notif::{Attributes, TransmissionMode};
use ads::{AdsDuration, Client, Source, Timeouts};

fn main() {
    let client = Client::new(("127.0.0.1", ads::PORT), Timeouts::none(), Source::Request).unwrap();
    let recv_notify = client.get_notification_channel();
    std::thread::spawn(move || {
        for msg in recv_notify.iter() {
            for sample in msg.samples() {
                println!("notify: {sample:?}");
            }
        }
    });

    let interval = AdsDuration::try_from_millis(1_000).expect("one second fits in ADS ticks");
    let dev = client.device(ads::AmsAddr::new([5, 62, 215, 36, 1, 1].into(), 851));
    let attrs = Attributes::new(4, TransmissionMode::ServerCycle, interval, interval);
    let h1 = dev.add_notification(0x4020, 4, &attrs).unwrap();

    let dev2 = client.device(ads::AmsAddr::new([5, 62, 215, 36, 1, 1].into(), 852));
    let attrs = Attributes::new(4, TransmissionMode::ServerOnChange, interval, interval);
    let h2 = dev2.add_notification(0x4020, 0, &attrs).unwrap();

    println!("{h1} {h2}");
    loop {
        std::thread::sleep(Duration::from_secs(1));
    }
}
