//! TW-NET-001, TW-NET-003 and TW-SVC-004: what this machine offers to the network.
//!
//! Which ports are open comes from `/proc/net/tcp` and `/proc/net/tcp6`, the source of `ss`. A
//! service that only listens on the loopback address is out of reach, and left alone. One that
//! listens on others counts even if a firewall is in front of it today: that is one rule away from
//! being open.

use std::net::SocketAddr;

use tw_schema::alert::Severity;

use super::{Check, failed_if, some_of};
use crate::machine::Unreadable;
use crate::ports::{self, Protocol};
use crate::{Finding, Machine, Outcome};

const DOCKER: Check = Check {
    feature: "TW-NET-001",
    name: "docker_api",
    goal: "Docker does not take orders from the network",
    severity: Severity::Critical,
    why: "Whoever reaches this port is root on the machine, without a password",
    fix: "remove `-H tcp://…` from Docker's configuration; to manage it from afar, use \
          `docker -H ssh://USER@HOST`",
};

const DATABASES: Check = Check {
    feature: "TW-SVC-004",
    name: "databases",
    goal: "Databases only answer to this machine",
    severity: Severity::High,
    why: "Scanners look for them all day, and several let anyone in as they are installed",
    fix: "make it listen on 127.0.0.1 only (`bind` or `listen_addresses` in its configuration), and \
          reach it from elsewhere through SSH or a VPN",
};

const CLEAR_TEXT: Check = Check {
    feature: "TW-NET-001",
    name: "clear_text",
    goal: "No service asks for passwords in clear text",
    severity: Severity::High,
    why: "Anyone on the same network can read the password as it goes by",
    fix: "stop the service and use SSH or SFTP instead",
};

const FIREWALL: Check = Check {
    feature: "TW-NET-003",
    name: "firewall",
    goal: "A firewall starts with the machine",
    severity: Severity::Medium,
    why: "Any program that opens a port, even by mistake, is open to the whole network",
    fix: "`sudo systemctl enable --now firewalld` (Fedora), or `sudo ufw allow ssh` then `sudo ufw \
          enable` (Debian, Ubuntu)",
};

const DATABASE_PORTS: &[(u16, &str)] = &[
    (1433, "SQL Server"),
    (1521, "Oracle"),
    (3306, "MySQL"),
    (5432, "PostgreSQL"),
    (5984, "CouchDB"),
    (6379, "Redis"),
    (8086, "InfluxDB"),
    (9042, "Cassandra"),
    (9200, "Elasticsearch"),
    (11211, "Memcached"),
    (27017, "MongoDB"),
];

const CLEAR_TEXT_PORTS: &[(u16, &str)] = &[
    (21, "FTP"),
    (23, "Telnet"),
    (512, "rexec"),
    (513, "rlogin"),
    (514, "rsh"),
];

const DOCKER_PORTS: &[(u16, &str)] = &[(2375, "Docker")];

pub(super) fn check(machine: &Machine) -> Vec<Finding> {
    let ports = open_to_others(machine);
    let by_port = |check: &Check, known: &[(u16, &str)]| {
        check.finding(match &ports {
            Ok(ports) => failed_if(named(ports, known)),
            Err(error) => Outcome::from(error.clone()),
        })
    };
    vec![
        by_port(&DOCKER, DOCKER_PORTS),
        by_port(&DATABASES, DATABASE_PORTS),
        by_port(&CLEAR_TEXT, CLEAR_TEXT_PORTS),
        FIREWALL.finding(firewall(machine)),
    ]
}

/// The `known` services among the open ports: `Redis on 0.0.0.0:6379`.
fn named(ports: &[SocketAddr], known: &[(u16, &str)]) -> Option<String> {
    let name = |port: u16| known.iter().find(|(p, _)| *p == port).map(|(_, name)| name);
    let one = |on: &SocketAddr| name(on.port()).map(|name| format!("{name} on {on}"));
    some_of(ports.iter().filter_map(one))
}

/// The TCP ports open to others than this machine, sorted.
fn open_to_others(machine: &Machine) -> Result<Vec<SocketAddr>, Unreadable> {
    let mut ports: Vec<SocketAddr> = ports::sockets(machine, Protocol::Tcp)?
        .iter()
        .map(|socket| socket.on)
        .filter(|on| !on.ip().is_loopback())
        .collect();
    ports.sort_unstable();
    // One line per process that shares the port.
    ports.dedup();
    Ok(ports)
}

/// Whether a firewall is set to start. What its rules say is not judged.
fn firewall(machine: &Machine) -> Outcome {
    const STARTED: &str = "/etc/systemd/system/multi-user.target.wants";
    let look = || -> Result<Option<String>, Unreadable> {
        if machine.inspect(STARTED)?.is_none() {
            return Err(Unreadable::because(
                "systemd does not start the services of this machine".to_owned(),
            ));
        }
        for name in ["firewalld", "nftables", "iptables"] {
            let path = format!("{STARTED}/{name}.service");
            if machine.inspect(&path)?.is_some() {
                return Ok(None);
            }
        }
        // Debian starts nftables earlier than the rest.
        let early = "/etc/systemd/system/sysinit.target.wants/nftables.service";
        if machine.inspect(early)?.is_some() {
            return Ok(None);
        }
        // ufw starts even when it is off: its own setting tells.
        let Some(ufw) = machine.read("/etc/ufw/ufw.conf")? else {
            return Ok(Some(
                "none of firewalld, nftables, iptables and ufw starts".to_owned(),
            ));
        };
        let on = ufw.lines().any(|line| {
            let line = line.trim().to_ascii_lowercase();
            line == "enabled=yes" || line == "enabled=\"yes\""
        });
        Ok((!on).then(|| "ufw is installed, and off".to_owned()))
    };
    match look() {
        Ok(found) => failed_if(found),
        Err(error) => error.into(),
    }
}
