//! Event bus behaviour: delivery to every subscriber, never blocking, exact counters.

// Clippy exempts `#[test]` functions but not their helpers; a panic here is a failed test.
#![allow(clippy::unwrap_used, reason = "test fixtures, a panic fails the test")]

use std::num::NonZeroUsize;
use std::sync::{Arc, mpsc};
use std::thread;
use std::time::Duration;

use tw_core::EventBus;
use tw_core::bus::{Bus, BusStats, Recv, SubscriberStats};

fn cap(n: usize) -> NonZeroUsize {
    NonZeroUsize::new(n).unwrap()
}

/// Everything waiting in a subscriber's queue, without blocking.
fn drain(subscriber: &tw_core::bus::Subscriber<u64>) -> Vec<u64> {
    std::iter::from_fn(|| subscriber.try_recv())
        .map(|m| *m)
        .collect()
}

#[test]
fn every_subscriber_receives_every_event_in_order() {
    let mut builder = Bus::builder();
    let subscribers: Vec<_> = ["engine", "storage", "graph"]
        .into_iter()
        .map(|name| builder.subscribe(name, cap(16)))
        .collect();
    let bus = builder.build();

    for n in 0..10 {
        bus.publish(n);
    }

    for subscriber in &subscribers {
        assert_eq!(
            drain(subscriber),
            (0..10).collect::<Vec<_>>(),
            "{}",
            subscriber.name()
        );
    }
    assert_eq!(
        bus.stats(),
        BusStats {
            published: 10,
            delivered: 30,
            dropped: 0
        }
    );
}

#[test]
fn subscribers_share_one_copy_of_each_event() {
    let mut builder = Bus::builder();
    let a = builder.subscribe("a", cap(1));
    let b = builder.subscribe("b", cap(1));
    let bus = builder.build();
    bus.publish(String::from("shared"));
    assert!(Arc::ptr_eq(&a.try_recv().unwrap(), &b.try_recv().unwrap()));
}

#[test]
fn publish_never_blocks_when_a_queue_is_full() {
    let mut builder = Bus::builder();
    let stuck = builder.subscribe("stuck", cap(2));
    let bus = builder.build();

    // Publish from another thread: if `publish` blocked, the test would fail on the timeout
    // below instead of hanging forever.
    let (done_tx, done_rx) = mpsc::channel();
    let publisher = bus.clone();
    thread::spawn(move || {
        for n in 0..10_000 {
            publisher.publish(n);
        }
        done_tx.send(()).unwrap();
    });
    assert!(
        done_rx.recv_timeout(Duration::from_secs(10)).is_ok(),
        "publish blocked on a full queue"
    );

    assert_eq!(
        bus.stats(),
        BusStats {
            published: 10_000,
            delivered: 2,
            dropped: 9_998
        }
    );
    // The oldest events were kept: the newest are the ones dropped.
    assert_eq!(drain(&stuck), vec![0, 1]);
}

#[test]
fn drops_are_counted_per_subscriber() {
    let mut builder = Bus::builder();
    let _fast = builder.subscribe("engine", cap(100));
    let _slow = builder.subscribe("storage", cap(3));
    let bus = builder.build();

    for n in 0..10 {
        bus.publish(n);
    }

    assert_eq!(
        bus.subscriber_stats(),
        vec![
            SubscriberStats {
                name: "engine",
                delivered: 10,
                dropped: 0
            },
            SubscriberStats {
                name: "storage",
                delivered: 3,
                dropped: 7
            },
        ]
    );
    assert_eq!(
        bus.stats(),
        BusStats {
            published: 10,
            delivered: 13,
            dropped: 7
        }
    );
}

#[test]
fn a_drained_queue_accepts_events_again() {
    let mut builder = Bus::builder();
    let subscriber = builder.subscribe("engine", cap(2));
    let bus = builder.build();

    bus.publish(0);
    bus.publish(1);
    bus.publish(2); // dropped: the queue holds 0 and 1
    assert_eq!(drain(&subscriber), vec![0, 1]);
    bus.publish(3);
    bus.publish(4);
    assert_eq!(drain(&subscriber), vec![3, 4]);
    assert_eq!(
        bus.stats(),
        BusStats {
            published: 5,
            delivered: 4,
            dropped: 1
        }
    );
}

#[test]
fn events_for_a_gone_subscriber_count_as_dropped() {
    let mut builder = Bus::builder();
    let alive = builder.subscribe("alive", cap(10));
    let gone = builder.subscribe("gone", cap(10));
    let bus = builder.build();
    drop(gone);

    for n in 0..5 {
        bus.publish(n);
    }

    assert_eq!(drain(&alive), vec![0, 1, 2, 3, 4]);
    assert_eq!(
        bus.subscriber_stats()[1],
        SubscriberStats {
            name: "gone",
            delivered: 0,
            dropped: 5
        }
    );
}

#[test]
fn a_bus_without_subscribers_only_counts_publications() {
    let bus: Bus<u64> = Bus::builder().build();
    bus.publish(1);
    assert_eq!(
        bus.stats(),
        BusStats {
            published: 1,
            delivered: 0,
            dropped: 0
        }
    );
}

#[test]
fn subscribers_see_the_end_once_every_publisher_is_gone() {
    let mut builder = Bus::builder();
    let subscriber = builder.subscribe("engine", cap(4));
    let bus = builder.build();
    let clone = bus.clone();
    bus.publish(7);
    drop(bus);
    clone.publish(8);
    drop(clone);

    // Queued events are still delivered, then `recv` reports the end instead of waiting.
    assert_eq!(subscriber.recv().map(|m| *m), Some(7));
    assert_eq!(subscriber.recv().map(|m| *m), Some(8));
    assert_eq!(subscriber.recv(), None);
}

#[test]
fn recv_timeout_reports_a_timeout_when_nothing_arrives() {
    let mut builder = Bus::<u64>::builder();
    let subscriber = builder.subscribe("engine", cap(1));
    let _bus = builder.build();
    assert_eq!(
        subscriber.recv_timeout(Duration::from_millis(10)),
        Recv::Timeout
    );
}

#[test]
fn recv_timeout_returns_a_waiting_message() {
    let mut builder = Bus::<u64>::builder();
    let subscriber = builder.subscribe("engine", cap(1));
    let bus = builder.build();
    bus.publish(5);
    assert_eq!(
        subscriber.recv_timeout(Duration::from_secs(10)),
        Recv::Message(Arc::new(5))
    );
}

#[test]
fn recv_timeout_reports_the_end_once_the_bus_is_gone_and_drained() {
    // A storage thread must tell "quiet, sync now" from "shut down": a timeout is not the end.
    let mut builder = Bus::<u64>::builder();
    let subscriber = builder.subscribe("storage", cap(4));
    let bus = builder.build();
    bus.publish(1);
    drop(bus);
    assert_eq!(
        subscriber.recv_timeout(Duration::from_secs(10)),
        Recv::Message(Arc::new(1))
    );
    assert_eq!(
        subscriber.recv_timeout(Duration::from_secs(10)),
        Recv::Closed
    );
}

#[test]
fn counters_stay_exact_with_concurrent_publishers() {
    const PUBLISHERS: u64 = 4;
    const PER_PUBLISHER: u64 = 10_000;
    const TOTAL: u64 = PUBLISHERS * PER_PUBLISHER;

    let mut builder = Bus::builder();
    let reader = builder.subscribe("reader", cap(64));
    let stuck = builder.subscribe("stuck", cap(64));
    let bus = builder.build();

    let consumer = thread::spawn(move || {
        let mut received = 0_u64;
        while reader.recv().is_some() {
            received += 1;
        }
        received
    });
    let publishers: Vec<_> = (0..PUBLISHERS)
        .map(|_| {
            let bus = bus.clone();
            thread::spawn(move || {
                for n in 0..PER_PUBLISHER {
                    bus.publish(n);
                }
            })
        })
        .collect();

    // Counters can be read at any time while events flow.
    let mut last = 0;
    while !publishers.iter().all(thread::JoinHandle::is_finished) {
        let published = bus.stats().published;
        assert!(published >= last, "published went backwards");
        last = published;
        thread::yield_now();
    }
    for publisher in publishers {
        publisher.join().unwrap();
    }

    let stats = bus.stats();
    let per_subscriber = bus.subscriber_stats();
    drop(bus); // lets the consumer see the end
    let received = consumer.join().unwrap();

    assert_eq!(stats.published, TOTAL);
    assert_eq!(stats.delivered + stats.dropped, TOTAL * 2);
    assert_eq!(per_subscriber[0].delivered, received);
    assert_eq!(
        per_subscriber[0].delivered + per_subscriber[0].dropped,
        TOTAL
    );
    assert_eq!(per_subscriber[1].delivered, 64);
    assert_eq!(per_subscriber[1].dropped, TOTAL - 64);
    drop(stuck);
}

#[test]
fn the_event_bus_carries_schema_events() {
    let json = r#"{"schema":"tw.event/1","id":"01JF7Q2X9M4K8T3V5B6N0P1R2S",
        "time":"2026-12-05T15:51:02.481Z","host":"fedora-laptop","source":"ebpf.exec",
        "category":"process","action":"exec",
        "actor":{"pid":4182,"ppid":4120,"uid":1000,"exe":"/usr/bin/bash"},
        "target":{"exe":"/tmp/.x/run","argv":["/tmp/.x/run","-d"]},
        "container":null,"caused_by":null}"#;
    let event = tw_schema::Event::from_json(json.as_bytes()).unwrap();

    let mut builder = EventBus::builder();
    let engine = builder.subscribe("engine", cap(8));
    let bus = builder.build();
    bus.publish(event.clone());
    assert_eq!(*engine.try_recv().unwrap(), event);
}

#[test]
fn a_monitor_reads_the_counters_but_never_keeps_the_bus_open() {
    let mut builder = Bus::builder();
    let storage = builder.subscribe("storage", cap(1));
    let bus = builder.build();
    let monitor = bus.monitor();
    bus.publish(1_u64);
    bus.publish(2);
    assert_eq!(
        monitor.stats(),
        Some(BusStats {
            published: 2,
            delivered: 1,
            dropped: 1,
        })
    );
    assert_eq!(
        monitor.subscriber_stats(),
        Some(vec![SubscriberStats {
            name: "storage",
            delivered: 1,
            dropped: 1,
        }])
    );

    drop(bus);
    assert_eq!(
        storage.recv_timeout(Duration::from_secs(5)),
        Recv::Message(Arc::new(1))
    );
    // With only the monitor left, the subscriber sees the bus closed.
    assert_eq!(storage.recv_timeout(Duration::from_secs(5)), Recv::Closed);
    assert_eq!(monitor.stats(), None);
    assert_eq!(monitor.subscriber_stats(), None);
}
