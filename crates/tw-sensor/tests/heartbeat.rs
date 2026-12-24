//! The heartbeat: a synthetic event about the sensor itself, the only source until real sensors
//! land, so the whole path to the journal runs without root.

#![allow(
    clippy::unwrap_used,
    clippy::expect_used,
    reason = "test fixtures, a panic fails the test"
)]

use std::io::BufReader;
use std::sync::mpsc;
use std::time::Duration;

use tw_os::net::UnixListener;
use tw_schema::{Event, Target, framing};
use tw_sensor::client::{Client, ClientConfig};
use tw_sensor::heartbeat::{Heartbeat, SOURCE};

fn argv(event: &Event) -> Vec<String> {
    let Some(Target::Process(target)) = event.target() else {
        panic!("a heartbeat targets a process");
    };
    target
        .argv
        .args()
        .iter()
        .map(|arg| arg.as_str().to_owned())
        .collect()
}

#[test]
fn a_heartbeat_describes_the_sensor_and_counts() {
    let mut heartbeat = Heartbeat::for_this_process().unwrap();
    let first = heartbeat.next_event();
    let second = heartbeat.next_event();

    assert_eq!(first.source.as_str(), SOURCE);
    assert_eq!(SOURCE, "tw-sensor.heartbeat");
    assert_eq!(first.action.as_str(), "heartbeat");
    assert_eq!(first.actor().unwrap().pid, std::process::id());
    #[cfg(unix)]
    let parent = Some(std::os::unix::process::parent_id());
    #[cfg(windows)]
    let parent = None;
    assert_eq!(first.actor().unwrap().ppid, parent);
    assert_eq!(first.actor().unwrap().uid, tw_os::user_id());
    let exe = first.actor().unwrap().exe.as_str().to_owned();
    assert_eq!(argv(&first), [exe.as_str(), "heartbeat", "0"]);
    assert_eq!(argv(&second), [exe.as_str(), "heartbeat", "1"]);
    assert_ne!(first.id, second.id);
    // A valid event: it survives the same decoding tw-core applies.
    assert_eq!(
        Event::from_json(first.to_json().unwrap().as_bytes()).unwrap(),
        first
    );
}

#[test]
fn heartbeats_reach_tw_core_at_the_interval_in_order() {
    let dir = tempfile::tempdir().unwrap();
    let path = dir.path().join("sensor.sock");
    let listener = UnixListener::bind(&path).unwrap();
    let client = Client::start(ClientConfig::new(path)).unwrap();
    let beating = Heartbeat::for_this_process()
        .unwrap()
        .spawn(client.sender(), Duration::from_millis(20))
        .unwrap();

    let (stream, _) = listener.accept().unwrap();
    stream
        .set_read_timeout(Some(Duration::from_secs(5)))
        .unwrap();
    let mut reader = BufReader::new(stream);
    framing::read_preamble(&mut reader).unwrap();
    for n in 0..3 {
        let event = framing::read_frame(&mut reader).unwrap().unwrap();
        assert_eq!(argv(&event)[2], n.to_string());
    }
    beating.stop();
    client.stop();
}

#[test]
fn stop_is_prompt_even_with_a_long_interval() {
    let dir = tempfile::tempdir().unwrap();
    let client = Client::start(ClientConfig::new(dir.path().join("sensor.sock"))).unwrap();
    let beating = Heartbeat::for_this_process()
        .unwrap()
        .spawn(client.sender(), Duration::from_secs(60))
        .unwrap();
    let (done, stopped) = mpsc::channel();
    std::thread::spawn(move || {
        beating.stop();
        let _ = done.send(());
    });
    stopped
        .recv_timeout(Duration::from_secs(2))
        .expect("stop did not return promptly");
}
