#![allow(clippy::unwrap_used, reason = "test fixtures, a panic fails the test")]

use super::*;

/// A minute at 100 ticks a second.
const MINUTE: u64 = 6000;

/// What a process that uses `share` hundredths of a processor makes of `looks` looks, on a machine with four of them.
fn looks(share: u64, looks: u32) -> Vec<(u32, Reason)> {
    let mut meter = Meter::new(100, 4);
    let start = Instant::now();
    let mut due = Vec::new();
    for look in 0..=looks {
        let used = u64::from(look) * share * MINUTE / 100;
        let samples = [Sample {
            pid: 7,
            since: 5,
            used,
        }];
        for (pid, reason) in meter.look(&samples, start + INTERVAL * look) {
            assert_eq!(pid, 7);
            due.push((look, reason));
        }
    }
    due
}

#[test]
fn who_works_a_lot_is_looked_at() {
    use Reason::{Shape, Time};
    assert_eq!(looks(50, 40), []);
    // Most of one of the four.
    assert_eq!(looks(85, 15), [(3, Shape), (6, Shape), (15, Shape)]);
    // One of them, but for what the others take now and then.
    assert_eq!(looks(97, 12), [(3, Shape), (6, Shape), (10, Time)]);
    // Half of them all.
    assert_eq!(looks(200, 12), [(3, Shape), (6, Shape), (10, Time)]);
}

#[test]
fn a_pause_starts_again_and_what_was_told_is_told_once() {
    let mut meter = Meter::new(100, 4);
    let start = Instant::now();
    let mut used = 0;
    let mut is_due = |meter: &mut Meter, at: u32, more: u64, since: u64| {
        used += more;
        let samples = [Sample {
            pid: 7,
            since,
            used,
        }];
        let due = meter.look(&samples, start + INTERVAL * at);
        due.contains(&(7, Reason::Time))
    };
    for at in 0..10 {
        assert!(!is_due(&mut meter, at, 2 * MINUTE, 5));
    }
    // One quiet minute.
    assert!(!is_due(&mut meter, 10, 0, 5));
    for at in 11..20 {
        assert!(!is_due(&mut meter, at, 2 * MINUTE, 5), "{at}");
    }
    assert!(is_due(&mut meter, 20, 2 * MINUTE, 5));
    meter.told(7, Reason::Time);
    for at in 21..60 {
        assert!(!is_due(&mut meter, at, 2 * MINUTE, 5));
    }
    // Another process with the same number.
    assert!(!is_due(&mut meter, 60, 2 * MINUTE, 6));
    assert_eq!(meter.known[&7].works, 0);
}

#[test]
fn the_times_of_a_process_are_read_whatever_its_name_is() {
    let stat = "42 (a) b (x) R 1 42 42 0 -1 4194304 1 0 0 0 250 50 0 0 20 0 9 0 777 1 1 1";
    assert_eq!(times(stat), Some((300, 777)));
    assert_eq!(times("42 (a) R 1"), None);
    assert_eq!(times(""), None);
    let ours = sample(std::process::id()).unwrap();
    assert!(ours.since > 0);
}

#[test]
fn the_memory_of_a_miner_is_known_by_its_shape() {
    let code = "7f1d00000000-7f1d00010000 rwxp 00000000 00:00 0 \n";
    let table = "7f1c00000000-7f1c82000000 rw-p 00000000 00:00 0 \n";
    let library = "7f1e00000000-7f1e00100000 r-xp 00000000 fd:01 1234   /usr/lib64/libc.so.6\n";
    let has = |parts: &[&str]| has_table_and_code(&parts.concat());
    assert!(has(&[table, code, library]));
    // With pages of 2 MiB, and of 1 GiB.
    for pages in [
        "7f1c00000000-7f1c92000000 rw-p 00000000 00:0f 99   /anon_hugepage (deleted)\n",
        "7f1c00000000-7f1cc0000000 rw-p 00000000 00:0f 99   /anon_hugepage (deleted)\n",
    ] {
        assert!(has(&[pages, code]), "{pages}");
    }
    for other in [
        // No code of its own.
        table,
        library,
        // 2 GiB, and 3 GiB of ordinary memory.
        "7f1c00000000-7f1c80000000 rw-p 00000000 00:00 0 \n",
        "7f1c00000000-7f1cc0000000 rw-p 00000000 00:00 0 \n",
        // Set aside, and not used.
        "7f1c00000000-7f1c82000000 ---p 00000000 00:00 0 \n",
        // A file of that size.
        "7f1c00000000-7f1c82000000 rw-p 00000000 fd:01 77   /home/al/model.bin\n",
        "x\n",
        "",
    ] {
        let code = if other == table { "" } else { code };
        assert!(!has(&[other, code]), "{other}");
    }
    let java =
        "7f1e00000000-7f1e00100000 r-xp 00000000 fd:01 1   /usr/lib/jvm/lib/server/libjvm.so\n";
    assert!(!has(&[table, code, java]));
    assert!(!is_laid_out_for_monero(std::process::id()));
}

#[test]
fn only_those_of_the_internet_count() {
    let listener = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
    let _near = std::net::TcpStream::connect(listener.local_addr().unwrap()).unwrap();
    assert!(!is_connected(std::process::id()));
    assert!(!uses_a_graphics_card(std::process::id()));
}

#[test]
fn a_command_is_read_as_it_was_given() {
    let ours = argv(std::process::id());
    assert_eq!(ours, std::env::args().collect::<Vec<_>>());
    assert_eq!(argv(0), Vec::<String>::new());
}
