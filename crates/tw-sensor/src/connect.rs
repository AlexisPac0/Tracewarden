//! The connections source: tells which programs go to other machines (TW-NET-004, ADR 0039, ADR 0040).
//!
//! On Linux, a small program of ours in the kernel says it (`linux`). On Windows, the firewall writes it, and the script of the `eventlog` module reads it.
//!
//! - **What an interpreter runs is told, not the interpreter**: everything written in Python is not one program.
//! - **It is told once an hour**, and as new once for each program: what a browser visits is nobody's business, and does not fill the journal.
//! - **It decides nothing**: rules do, in `tw-core`.

#[cfg(unix)]
mod linux;
#[cfg(unix)]
mod record;
pub(crate) mod script;

use std::io;
use std::net::IpAddr;
use std::sync::Arc;
use std::sync::atomic::AtomicBool;
use std::time::Duration;

use serde::{Deserialize, Serialize};
use tw_schema::{ConnectionTarget, FilePath, Process, Protocol, Target};

use crate::client::EventSender;
use crate::lasting::lasting;
use crate::store::Store;
use crate::teller::{self, Subject};
#[cfg(unix)]
pub use linux::{Connections, Line};

/// The `source` of every event of this module.
pub const SOURCE: &str = if cfg!(windows) {
    "firewall.connect"
} else {
    "ebpf.connect"
};

static CONNECTIONS: Subject = Subject {
    source: SOURCE,
    // The first is never used: there is no first look.
    actions: ["connect", "connect"],
    file: "connections.json",
    format: "tw.connections/1",
    quiet: Duration::from_secs(3600),
    what: "which programs go to other machines",
};

/// What makes a program that goes out the same as before.
#[derive(Debug, Clone, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
struct Way {
    program: String,
    /// The interpreter that runs it, or the program itself.
    exe: String,
    /// Whether it left the local network.
    far: bool,
    /// Whether PowerShell, told what to do without a script, goes elsewhere than to a site. It goes to sites every day, which must not hide the rest.
    #[serde(default, skip_serializing_if = "std::ops::Not::not")]
    odd: bool,
}

impl Way {
    fn of(exe: &str, program: &str, ip: IpAddr, port: u16) -> Self {
        Self {
            program: lasting(program),
            exe: lasting(exe),
            far: !is_near(ip),
            odd: program == exe && script::is_powershell(exe) && !matches!(port, 80 | 443),
        }
    }
}

/// Tells who goes out, and remembers whom it told.
pub(crate) struct Teller(teller::Teller<Way>);

impl Teller {
    pub(crate) fn new(
        store: Store,
        sender: EventSender,
        stop: Arc<AtomicBool>,
    ) -> io::Result<Self> {
        let mut teller = teller::Teller::new(&CONNECTIONS, store, sender, stop)?;
        // Nobody can say who went out before.
        teller.first_look_is_over();
        Ok(Self(teller))
    }

    /// Tells that `actor`, which runs `program`, goes there, if it is another machine; returns `false` if the source stopped first.
    pub(crate) fn tell(
        &mut self,
        actor: Process,
        program: FilePath,
        ip: IpAddr,
        port: u16,
    ) -> bool {
        if is_here(ip) {
            return true;
        }
        let way = Way::of(actor.exe.as_str(), program.as_str(), ip, port);
        self.0.tell(way, false, actor, |is_new| {
            Target::Connection(ConnectionTarget {
                protocol: Protocol::Tcp,
                program,
                ip,
                port,
                is_new,
            })
        })
    }

    /// See [`teller::Teller::save`].
    pub(crate) fn save(&mut self) {
        self.0.save();
    }

    /// See [`teller::Teller::finish`].
    pub(crate) fn finish(&mut self) {
        self.0.finish();
    }
}

/// Whether it is this machine.
fn is_here(ip: IpAddr) -> bool {
    ip.is_loopback() || ip.is_unspecified()
}

/// Whether it is on the local network, or a private one: a box, a printer, a container, a VPN.
fn is_near(ip: IpAddr) -> bool {
    match ip {
        IpAddr::V4(ip) => {
            let [a, b, ..] = ip.octets();
            // 100.64.0.0/10 is for providers, and for VPNs such as Tailscale.
            ip.is_private() || ip.is_link_local() || (a == 100 && (64..128).contains(&b))
        }
        IpAddr::V6(ip) => ip.is_unique_local() || ip.is_unicast_link_local(),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn near_is_what_no_provider_carries() {
        for (ip, near) in [
            ("192.168.1.1", true),
            ("10.8.0.1", true),
            ("172.17.0.2", true),
            ("172.32.0.1", false),
            ("169.254.1.1", true),
            ("100.64.0.1", true),
            ("100.128.0.1", false),
            ("fd00::1", true),
            ("fe80::1", true),
            ("203.0.113.7", false),
            ("2001:db8::1", false),
        ] {
            assert_eq!(is_near(ip.parse().unwrap()), near, "{ip}");
        }
        assert!(is_here("127.8.8.8".parse().unwrap()) && is_here("::1".parse().unwrap()));
        assert!(!is_here("192.168.1.1".parse().unwrap()));
    }

    #[test]
    fn a_powershell_that_goes_elsewhere_than_to_a_site_is_another_way() {
        let exe = r"C:\Windows\System32\WindowsPowerShell\v1.0\powershell.exe";
        let ip = "203.0.113.7".parse().unwrap();
        let site = Way::of(exe, exe, ip, 443);
        assert_eq!(site, Way::of(exe, exe, "203.0.113.9".parse().unwrap(), 80));
        assert_ne!(site, Way::of(exe, exe, ip, 4444));
        // Its script is known, and may go anywhere.
        let script = r"C:\x\a.ps1";
        assert_eq!(Way::of(exe, script, ip, 443), Way::of(exe, script, ip, 22));
        // What was written before this was told apart.
        let old = r#"{"program":"/usr/bin/a","exe":"/usr/bin/a","far":true}"#;
        let old: Way = serde_json::from_str(old).unwrap();
        assert_eq!(old, Way::of("/usr/bin/a", "/usr/bin/a", ip, 22));
    }
}
