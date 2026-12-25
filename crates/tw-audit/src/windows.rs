//! The checks of Windows (ADR 0031). They read the registry, and ask `netstat` which ports are open.
//!
//! Everything goes through [`Look`], so that the checks are tested on any system.

mod checks;
pub(crate) mod ports;

use crate::Outcome;

/// Why a check could not read what it needs. It becomes [`Outcome::Unknown`].
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) struct Unreadable(String);

impl From<Unreadable> for Outcome {
    fn from(Unreadable(reason): Unreadable) -> Self {
        Self::Unknown { reason }
    }
}

type Answer<T> = Result<T, Unreadable>;

/// What the checks look at. `None` is an answer: there is no such thing.
pub(crate) trait Look {
    /// A number of the registry, in the settings of the machine.
    fn number(&self, key: &str, name: &str) -> Answer<Option<u64>>;
    /// A text of the registry.
    fn text(&self, key: &str, name: &str) -> Answer<Option<String>>;
    /// The names of the keys in a key.
    fn keys(&self, key: &str) -> Answer<Option<Vec<String>>>;
    /// What `netstat -ano` says.
    fn netstat(&self) -> Answer<String>;
}

#[cfg(windows)]
pub use this::{Machine, open_ports};

#[cfg(windows)]
pub(crate) fn all(machine: &Machine) -> Vec<crate::Finding> {
    checks::all_from(machine)
}

/// The machine we are on.
#[cfg(windows)]
mod this {
    use std::io::{self, ErrorKind};

    use tw_os::registry::Hive;
    use tw_os::tools::{self, run};

    use super::{Answer, Look, Unreadable, ports};
    use crate::OpenPort;

    /// This machine.
    #[derive(Debug, Clone)]
    pub struct Machine(());

    impl Machine {
        /// This machine.
        #[must_use]
        pub fn this() -> Self {
            Self(())
        }
    }

    impl Look for Machine {
        fn number(&self, key: &str, name: &str) -> Answer<Option<u64>> {
            Hive::Machine.number(key, name).map_err(because(key))
        }

        fn text(&self, key: &str, name: &str) -> Answer<Option<String>> {
            Hive::Machine.text(key, name).map_err(because(key))
        }

        fn keys(&self, key: &str) -> Answer<Option<Vec<String>>> {
            Hive::Machine.keys(key).map_err(because(key))
        }

        fn netstat(&self) -> Answer<String> {
            run(tools::command("netstat").arg("-ano"))
                .map_err(|error| Unreadable(error.to_string()))
        }
    }

    fn because(key: &str) -> impl Fn(io::Error) -> Unreadable + '_ {
        move |error| {
            Unreadable(match error.kind() {
                ErrorKind::PermissionDenied => format!("only an administrator can read {key}"),
                _ => format!("cannot read {key}: {error}"),
            })
        }
    }

    /// The open ports, by port then protocol.
    ///
    /// # Errors
    ///
    /// A sentence that says what could not be read.
    pub fn open_ports(machine: &Machine) -> Result<Vec<OpenPort>, String> {
        let netstat = machine.netstat().map_err(|Unreadable(why)| why)?;
        let programs = run(tools::command("tasklist").args(["/fo", "csv", "/nh"]))
            .map_err(|error| error.to_string())?;
        Ok(ports::list(&netstat, &programs))
    }

    #[cfg(test)]
    mod tests {
        use super::{Machine, open_ports};
        use crate::{Outcome, Protocol};

        #[test]
        fn a_socket_of_this_test_is_found_with_this_program() {
            let tcp = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
            let udp = std::net::UdpSocket::bind("127.0.0.1:0").unwrap();
            let ports = open_ports(&Machine::this()).unwrap();
            for (protocol, on) in [
                (Protocol::Tcp, tcp.local_addr().unwrap()),
                (Protocol::Udp, udp.local_addr().unwrap()),
            ] {
                let found = ports
                    .iter()
                    .find(|p| (p.protocol, p.port) == (protocol, on.port()))
                    .unwrap();
                assert_eq!((found.address, found.local), (on.ip(), true));
                let program = found.program.as_ref().unwrap();
                assert_eq!(program.pid, std::process::id());
                assert!(program.name.ends_with(".exe"), "{program:?}");
            }
        }

        #[test]
        fn this_machine_can_be_audited() {
            let report = crate::audit(&Machine::this());
            let score = report.score.unwrap();
            assert!(score.value <= 100);
            // Whoever runs it, most can be read.
            let unknown = report
                .findings
                .iter()
                .filter(|finding| matches!(finding.outcome, Outcome::Unknown { .. }))
                .count();
            assert!(unknown <= 3, "{:#?}", report.findings);
            println!("{report:#?}");
        }
    }
}
