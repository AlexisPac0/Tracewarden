//! `tracewarden ports`: what it prints, and the command on this machine.

#![allow(
    clippy::unwrap_used,
    clippy::expect_used,
    reason = "test fixtures, a panic fails the test"
)]

use std::net::TcpListener;
use std::process::Command;

use tw_audit::{OpenPort, Program, Protocol};
use tw_cli::ports::{render_json, render_text};

fn port(port: u16, protocol: Protocol, address: &str, program: Option<&str>) -> OpenPort {
    let address: std::net::IpAddr = address.parse().unwrap();
    OpenPort {
        port,
        protocol,
        address,
        local: address.is_loopback(),
        uid: Some(999),
        program: program.map(|name| Program {
            pid: 812,
            name: name.to_owned(),
        }),
    }
}

#[test]
fn what_the_network_can_reach_comes_first() {
    let ports = [
        port(22, Protocol::Tcp, "0.0.0.0", Some("/usr/sbin/sshd")),
        port(631, Protocol::Tcp, "127.0.0.1", Some("/usr/sbin/cupsd")),
        port(5353, Protocol::Udp, "::", None),
    ];
    assert_eq!(
        render_text(&ports, false),
        "\
open to the network, unless a firewall is in the way: 2
     22/tcp 0.0.0.0          /usr/sbin/sshd (pid 812)
   5353/udp ::               not seen, opened by uid 999
open to this machine only: 1
    631/tcp 127.0.0.1        /usr/sbin/cupsd (pid 812)
Run it as root to see every program.
"
    );
    assert!(!render_text(&ports[..2], false).contains("as root"));
    assert!(!render_text(&ports, true).contains("as root"));
}

#[test]
fn the_name_of_a_program_is_never_printed_raw() {
    let ports = [port(1, Protocol::Tcp, "::1", Some("x\u{1b}[2J\n  22/tcp"))];
    for text in [render_text(&ports, true), render_json(&ports)] {
        assert!(
            !text.contains('\u{1b}') && !text.contains("\n  22/tcp"),
            "{text:?}"
        );
    }
}

#[test]
fn the_command_shows_a_port_of_this_test() {
    let socket = TcpListener::bind("127.0.0.1:0").unwrap();
    let port = socket.local_addr().unwrap().port();
    let run = |args: &[&str]| {
        let output = Command::new(env!("CARGO_BIN_EXE_tracewarden"))
            .arg("ports")
            .args(args)
            .output()
            .unwrap();
        assert!(output.status.success());
        String::from_utf8(output.stdout).unwrap()
    };
    let pid = std::process::id();
    let text = run(&[]);
    let line = text
        .lines()
        .find(|line| line.contains(&format!("{port}/tcp")))
        .unwrap();
    assert!(line.ends_with(&format!("(pid {pid})")), "{line}");
    let json: serde_json::Value = serde_json::from_str(&run(&["--json"])).unwrap();
    let ports = json.as_array().unwrap();
    let ours = ports
        .iter()
        .find(|p| p["port"] == port && p["protocol"] == "tcp")
        .unwrap();
    assert_eq!(
        (&ours["local"], &ours["program"]["pid"]),
        (&true.into(), &pid.into())
    );
}
