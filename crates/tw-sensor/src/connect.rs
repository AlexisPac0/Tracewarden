//! The connections source: tells which programs go to other machines (TW-NET-004, ADR 0039, ADR 0040).
//!
//! On Linux, a small program of ours in the kernel says it (`linux`). On Windows, the firewall writes it, and the script of the `eventlog` module reads it.
//!
//! - **What an interpreter runs is told, not the interpreter**: everything written in Python is not one program.
//! - **It is told once an hour**, and as new once for each program: what a browser visits is nobody's business, and does not fill the journal.
//! - **A process that opened a secret is told too, once**, even when its program was told already: see [`tw_os::pairs`] (TW-NET-024, ADR 0047).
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
use std::time::{Duration, Instant};

use serde::{Deserialize, Serialize};
use tw_os::pairs::{Pairs, is_near};
use tw_schema::{ConnectionTarget, Event, FilePath, Process, Protocol, Target};

use crate::client::EventSender;
use crate::lasting::lasting;
use crate::store::Store;
use crate::teller::{self, Subject, Told};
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
pub(crate) struct Teller {
    ways: teller::Teller<Way>,
    pairs: Pairs,
}

impl Teller {
    pub(crate) fn new(
        store: Store,
        sender: EventSender,
        stop: Arc<AtomicBool>,
        pairs: Pairs,
    ) -> io::Result<Self> {
        let mut ways = teller::Teller::new(&CONNECTIONS, store, sender, stop)?;
        // Nobody can say who went out before.
        ways.first_look_is_over();
        Ok(Self { ways, pairs })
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
        let who = actor.clone();
        let told = self.ways.tell(way, false, actor, |is_new| {
            Target::Connection(ConnectionTarget {
                protocol: Protocol::Tcp,
                program,
                ip,
                port,
                is_new,
            })
        });
        let untold = match told {
            Told::Stopped => return false,
            Told::Yes => None,
            Told::NotAgain(event) => Some(*event),
        };
        let events = self.pairs.gone(&who, ip, untold, Instant::now());
        self.send(&events)
    }

    /// Tells what a process that opened a secret did, and was not told; returns `false` if the source stopped first.
    pub(crate) fn send(&mut self, events: &[Event]) -> bool {
        events.iter().all(|event| self.ways.send(event).is_some())
    }

    /// See [`teller::Teller::save`].
    pub(crate) fn save(&mut self) {
        self.ways.save();
    }

    /// See [`teller::Teller::finish`].
    pub(crate) fn finish(&mut self) {
        self.ways.finish();
    }
}

/// Whether it is this machine.
fn is_here(ip: IpAddr) -> bool {
    ip.is_loopback() || ip.is_unspecified()
}

#[cfg(test)]
mod tests {
    use std::io::BufReader;

    use tw_os::net::{UnixListener, UnixStream};
    use tw_schema::{Body, framing};

    use super::*;
    use crate::client::{Client, ClientConfig};

    fn now() -> Instant {
        Instant::now()
    }

    #[test]
    fn this_machine_is_not_another_one() {
        assert!(is_here("127.8.8.8".parse().unwrap()) && is_here("::1".parse().unwrap()));
        assert!(!is_here("192.168.1.1".parse().unwrap()));
    }

    /// What a machine of its own sends to `tw-core`.
    struct Bench {
        teller: Teller,
        pairs: Pairs,
        conn: BufReader<UnixStream>,
        client: Client,
        _dir: tempfile::TempDir,
    }

    impl Bench {
        fn new() -> Self {
            let dir = tempfile::tempdir().unwrap();
            let socket = dir.path().join("sock");
            let listener = UnixListener::bind(&socket).unwrap();
            let client = Client::start(ClientConfig::new(socket)).unwrap();
            let (stream, _) = listener.accept().unwrap();
            let mut conn = BufReader::new(stream);
            framing::read_preamble(&mut conn).unwrap();
            let pairs = Pairs::default();
            let store = Store::open(&dir.path().join("state")).unwrap();
            let stop = Arc::new(AtomicBool::new(false));
            let teller = Teller::new(store, client.sender(), stop, pairs.clone()).unwrap();
            Self {
                teller,
                pairs,
                conn,
                client,
                _dir: dir,
            }
        }

        fn goes(&mut self, pid: u32, ip: &str) {
            self.tell(process(pid), ip);
        }

        fn tell(&mut self, who: Process, ip: &str) {
            let program = who.exe.clone();
            assert!(self.teller.tell(who, program, ip.parse().unwrap(), 443));
        }

        /// Every process told so far.
        fn told(mut self) -> Vec<u32> {
            // Nothing says the end but an event: a program that was never seen is told.
            let last = Process {
                exe: FilePath::new("/usr/bin/last").unwrap(),
                ..process(9999)
            };
            self.tell(last, FAR);
            let mut told = Vec::new();
            loop {
                let event = framing::read_frame(&mut self.conn).unwrap().unwrap();
                let Body::Act { actor, .. } = event.body else {
                    panic!("{event:?}");
                };
                if actor.pid == 9999 {
                    self.client.stop();
                    return told;
                }
                told.push(actor.pid);
            }
        }
    }

    fn process(pid: u32) -> Process {
        Process {
            pid,
            ppid: Some(2),
            uid: 1000,
            exe: FilePath::new("/usr/bin/python3").unwrap(),
        }
    }

    const FAR: &str = "203.0.113.7";

    #[test]
    fn a_program_is_told_once_and_a_process_that_opened_a_secret_too() {
        let mut bench = Bench::new();
        bench.goes(10, FAR);
        bench.goes(11, FAR);
        assert_eq!(bench.pairs.opened(&process(12), "/x", None, now()), []);
        bench.goes(12, FAR);
        bench.goes(12, FAR);
        assert_eq!(bench.told(), [10, 12]);
    }

    #[test]
    fn a_process_that_opens_a_secret_after_it_went_out_is_told() {
        let mut bench = Bench::new();
        bench.goes(10, FAR);
        bench.goes(11, FAR);
        let untold = bench.pairs.opened(&process(11), "/x", None, now());
        assert_eq!(untold.len(), 1);
        assert!(bench.teller.send(&untold));
        // The one that was told needs nothing more.
        assert_eq!(bench.pairs.opened(&process(10), "/x", None, now()), []);
        assert_eq!(bench.told(), [10, 11]);
    }

    #[test]
    fn who_only_goes_to_the_local_network_is_not_followed() {
        let mut bench = Bench::new();
        bench.goes(10, "192.168.1.1");
        bench.goes(11, "192.168.1.1");
        assert_eq!(bench.pairs.opened(&process(11), "/x", None, now()), []);
        assert_eq!(bench.pairs.opened(&process(12), "/x", None, now()), []);
        bench.goes(12, "192.168.1.1");
        assert_eq!(bench.told(), [10]);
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
