//! The checks of what the machine offers to the network (TW-NET-001, TW-NET-003, TW-SVC-004).

#![cfg(unix)] // A made up Linux. The one of Windows is in `src/windows/checks/tests.rs`.
#![allow(
    clippy::unwrap_used,
    clippy::expect_used,
    reason = "test fixtures, a panic fails the test"
)]

mod common;

use std::net::SocketAddr;

use common::Files;
use tw_audit::Outcome;

const HEADER: &str = "  sl  local_address rem_address   st tx_queue rx_queue tr tm->when\n";

/// A line of `/proc/net/tcp` or `tcp6`, in the state `st`.
fn line(address: &str, st: &str) -> String {
    let address: SocketAddr = address.parse().unwrap();
    let bytes = match address {
        SocketAddr::V4(v4) => v4.ip().octets().to_vec(),
        SocketAddr::V6(v6) => v6.ip().octets().to_vec(),
    };
    let words = bytes.chunks(4).map(|word| {
        let word: [u8; 4] = word.try_into().unwrap();
        format!("{:08X}", u32::from_ne_bytes(word))
    });
    let ip: String = words.collect();
    let nobody = "0".repeat(ip.len());
    format!(
        "   0: {ip}:{:04X} {nobody}:0000 {st} 00000000:00000000 00:00000000 00000000     0        0 1\n",
        address.port()
    )
}

/// A machine that listens on `addresses`.
fn listening(addresses: &[&str]) -> Files {
    let table = |v6: bool| {
        let lines = addresses.iter().filter(|a| a.starts_with('[') == v6);
        lines.fold(HEADER.to_owned(), |text, a| text + &line(a, "0A"))
    };
    let files = Files::new();
    files
        .write("/proc/net/tcp", &table(false))
        .write("/proc/net/tcp6", &table(true));
    files
}

#[test]
fn a_database_open_to_the_network_is_found_and_one_for_this_machine_is_not() {
    let files = listening(&[
        "127.0.0.1:5432",
        "[::1]:5432",
        "[::ffff:127.0.0.1]:27017",
        "0.0.0.0:22",
    ]);
    assert_eq!(files.outcome("TW-SVC-004", "databases"), Outcome::Passed);
    let files = listening(&[
        "0.0.0.0:6379",
        "[::]:27017",
        "192.168.1.5:3306",
        "0.0.0.0:6379",
    ]);
    assert_eq!(
        files.found("TW-SVC-004", "databases"),
        "Redis on 0.0.0.0:6379, MySQL on 192.168.1.5:3306, MongoDB on [::]:27017"
    );
}

#[test]
fn docker_and_clear_text_services_are_found() {
    let files = listening(&["[::]:2375", "0.0.0.0:23"]);
    assert_eq!(
        files.found("TW-NET-001", "docker_api"),
        "Docker on [::]:2375"
    );
    assert_eq!(
        files.found("TW-NET-001", "clear_text"),
        "Telnet on 0.0.0.0:23"
    );
    assert_eq!(files.outcome("TW-SVC-004", "databases"), Outcome::Passed);
}

#[test]
fn a_connection_is_not_an_open_port() {
    let files = Files::new();
    // Connected to a database elsewhere, from a port that happens to be one of theirs.
    files.write(
        "/proc/net/tcp",
        &(HEADER.to_owned() + &line("192.168.1.5:6379", "01")),
    );
    assert_eq!(files.outcome("TW-SVC-004", "databases"), Outcome::Passed);
}

#[test]
fn without_the_table_nothing_is_guessed() {
    let outcome = Files::new().outcome("TW-NET-001", "docker_api");
    assert!(matches!(outcome, Outcome::Unknown { .. }));
}

#[test]
fn a_firewall_must_be_set_to_start() {
    let wants = "/etc/systemd/system/multi-user.target.wants";
    let found = |files: &Files| files.found("TW-NET-003", "firewall");
    let files = Files::new();
    assert!(matches!(
        files.outcome("TW-NET-003", "firewall"),
        Outcome::Unknown { .. }
    ));
    files.write(&format!("{wants}/cron.service"), "");
    assert!(found(&files).starts_with("none of firewalld"));
    files.write(&format!("{wants}/firewalld.service"), "");
    assert_eq!(files.outcome("TW-NET-003", "firewall"), Outcome::Passed);
    let files = Files::new();
    files.write(&format!("{wants}/cron.service"), "").write(
        "/etc/systemd/system/sysinit.target.wants/nftables.service",
        "",
    );
    assert_eq!(files.outcome("TW-NET-003", "firewall"), Outcome::Passed);

    // ufw is started by the system whether it is on or not.
    let files = Files::new();
    files
        .write(&format!("{wants}/ufw.service"), "")
        .write("/etc/ufw/ufw.conf", "# ENABLED=yes\nENABLED=no\n");
    assert_eq!(found(&files), "ufw is installed, and off");
    files.write("/etc/ufw/ufw.conf", "ENABLED=yes\nLOGLEVEL=low\n");
    assert_eq!(files.outcome("TW-NET-003", "firewall"), Outcome::Passed);
}
