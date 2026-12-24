//! `tracewarden ports` (TW-NET-001): the open ports, and the programs behind them.

use std::fmt::Write as _;

use tw_audit::OpenPort;

use crate::status;

/// The ports as indented JSON, ending with a newline.
#[must_use]
pub fn render_json(ports: &[OpenPort]) -> String {
    status::to_json(&ports)
}

/// One line per port: those the network can reach, then those only this machine can. Ends with a
/// newline. `root` says who asked: only root sees every program.
#[must_use]
pub fn render_text(ports: &[OpenPort], root: bool) -> String {
    let mut out = String::new();
    for (local, title) in [
        (
            false,
            "open to the network, unless a firewall is in the way",
        ),
        (true, "open to this machine only"),
    ] {
        let ports: Vec<&OpenPort> = ports.iter().filter(|port| port.local == local).collect();
        // Writing to a `String` cannot fail.
        let _ = writeln!(out, "{title}: {}", ports.len());
        for port in &ports {
            let _ = writeln!(
                out,
                "  {:>5}/{} {:<16} {}",
                port.port,
                port.protocol.as_str(),
                port.address,
                program(port)
            );
        }
    }
    if !root && ports.iter().any(|port| port.program.is_none()) {
        out.push_str("Run it as root to see every program.\n");
    }
    out
}

fn program(port: &OpenPort) -> String {
    match &port.program {
        Some(program) => format!("{} (pid {})", status::escape(&program.name), program.pid),
        // The kernel itself has some, for NFS or WireGuard.
        None => match port.uid {
            Some(uid) => format!("not seen, opened by uid {uid}"),
            None => "not seen".to_owned(),
        },
    }
}
