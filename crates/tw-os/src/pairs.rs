//! The processes that opened a secret and went to another network, whichever came first (ADR 0047).
//!
//! What a program does every day is told from time to time only: a browser reads its cookies and goes to sites all day long. So a process can do
//! both, and one of the two, or both, may not be told. This remembers what was not, for a while, and gives it back once the process did both. **It decides
//! nothing**: rules do, once `tw-core` has the two events.
//!
//! On Linux, the sensor knows both. On Windows, it knows who goes out, and `tw-core` who opens what: each has one of these.

use std::collections::{HashMap, VecDeque};
use std::net::IpAddr;
use std::sync::{Arc, Mutex, MutexGuard, PoisonError};
use std::time::{Duration, Instant};

use tw_schema::{Event, Process, Secret, Target};

/// How long what a process did is remembered: a little less than the hour that `tw-core` looks back.
const KEPT: Duration = Duration::from_secs(58 * 60);

/// Most openings remembered, then most processes that went out. The oldest go first.
const MOST_OPENED: usize = 1024;
const MOST_GONE: usize = 2048;

/// How many times in a while the same program is followed once it opened the same secret: `git` or `ssh` may run every ten seconds.
const MOST_TIMES: u32 = 6;

/// The same for the passwords of a browser or of the desktop, a wallet, a session or a decoy, that few programs read. A thief is stopped each time (ADR 0050): a few quick starts must not
/// hide the next one.
const MOST_TIMES_PASSWORDS: u32 = 60;

/// Most programs and secrets whose times are counted.
const MOST_COUNTED: usize = 4096;

/// Something that a process did.
#[derive(Debug)]
struct Done {
    who: Process,
    at: Instant,
    /// The event, if it was not told.
    untold: Option<Event>,
}

/// Remembers them. Clones share what they know.
#[derive(Debug, Clone, Default)]
pub struct Pairs(Arc<Mutex<Memory>>);

impl Pairs {
    /// `who` opened the secret at `path`. `untold` is the event if it was not told. Returns what is to be told now.
    #[must_use]
    pub fn opened(
        &self,
        who: &Process,
        path: &str,
        untold: Option<Event>,
        now: Instant,
    ) -> Vec<Event> {
        self.lock().opened(who, path, untold, now)
    }

    /// `who` went to `ip`. `untold` is the event if it was not told. Returns what is to be told now.
    ///
    /// The box at home and the printer are not where secrets go: nothing is remembered of them.
    #[must_use]
    pub fn gone(
        &self,
        who: &Process,
        ip: IpAddr,
        untold: Option<Event>,
        now: Instant,
    ) -> Vec<Event> {
        if is_near(ip) {
            return Vec::new();
        }
        self.lock().gone(who, untold, now)
    }

    fn lock(&self) -> MutexGuard<'_, Memory> {
        // Whatever a thread that panicked left there, the worst is something told twice.
        self.0.lock().unwrap_or_else(PoisonError::into_inner)
    }
}

#[derive(Debug, Default)]
struct Memory {
    /// Each secret that a process opened, with its path.
    opened: VecDeque<(String, Done)>,
    /// The last time that each process went out.
    gone: VecDeque<Done>,
    /// How many times each program opened each secret without it being told, since when.
    times: HashMap<(String, String), (Instant, u32)>,
}

impl Memory {
    fn opened(
        &mut self,
        who: &Process,
        path: &str,
        untold: Option<Event>,
        now: Instant,
    ) -> Vec<Event> {
        self.forget(now);
        let is_same = |(before, done): &(String, Done)| done.who == *who && before == path;
        if let Some(event) = &untold {
            let most = most_times(event);
            if self.opened.iter().any(is_same) || self.count(who, path, now) > most {
                return Vec::new();
            }
        }
        self.opened.retain(|before| !is_same(before));
        if self.opened.len() >= MOST_OPENED {
            self.opened.pop_front();
        }
        let done = Done {
            who: who.clone(),
            at: now,
            untold,
        };
        self.opened.push_back((path.to_owned(), done));
        let went = self
            .gone
            .iter_mut()
            .filter(|gone| gone.who.is_or_comes_from(who));
        // Its last one says best where it goes.
        let Some(went) = went.last() else {
            return Vec::new();
        };
        let mut told: Vec<Event> = went.untold.take().into_iter().collect();
        told.extend(
            self.opened
                .back_mut()
                .and_then(|(_, done)| done.untold.take()),
        );
        told
    }

    fn gone(&mut self, who: &Process, untold: Option<Event>, now: Instant) -> Vec<Event> {
        self.forget(now);
        // Told once, it says enough.
        let is_told = |gone: &Done| gone.who == *who && gone.untold.is_none();
        if untold.is_some() && self.gone.iter().any(is_told) {
            return Vec::new();
        }
        self.gone.retain(|gone| gone.who != *who);
        if self.gone.len() >= MOST_GONE {
            self.gone.pop_front();
        }
        self.gone.push_back(Done {
            who: who.clone(),
            at: now,
            untold,
        });
        let mut is_followed = false;
        let mut told = Vec::new();
        for (_, opened) in &mut self.opened {
            if who.is_or_comes_from(&opened.who) {
                is_followed = true;
                told.extend(opened.untold.take());
            }
        }
        if is_followed {
            told.extend(self.gone.back_mut().and_then(|gone| gone.untold.take()));
        }
        told
    }

    fn forget(&mut self, now: Instant) {
        let is_old = |at: Instant| now.duration_since(at) >= KEPT;
        while self.opened.front().is_some_and(|(_, done)| is_old(done.at)) {
            self.opened.pop_front();
        }
        while self.gone.front().is_some_and(|done| is_old(done.at)) {
            self.gone.pop_front();
        }
    }

    /// How many times this program opened this secret in a while, with this one.
    fn count(&mut self, who: &Process, path: &str, now: Instant) -> u32 {
        if self.times.len() >= MOST_COUNTED {
            let is_recent = |since: Instant| now.duration_since(since) < KEPT;
            self.times.retain(|_, (since, _)| is_recent(*since));
            if self.times.len() >= MOST_COUNTED {
                self.times.clear();
            }
        }
        let key = (who.exe.as_str().to_owned(), path.to_owned());
        let (since, times) = self.times.entry(key).or_insert((now, 0));
        if now.duration_since(*since) >= KEPT {
            (*since, *times) = (now, 0);
        }
        *times = times.saturating_add(1);
        *times
    }
}

/// How many times a program that opens this secret is followed.
fn most_times(event: &Event) -> u32 {
    let Some(Target::File(file)) = event.target() else {
        return MOST_TIMES;
    };
    match file.secret {
        Some(
            Secret::Browser
            | Secret::Keyring
            | Secret::GpgKey
            | Secret::Wallet
            | Secret::Session
            | Secret::Decoy,
        ) => MOST_TIMES_PASSWORDS,
        _ => MOST_TIMES,
    }
}

/// Whether it is on the local network, or a private one: a box, a printer, a container, a VPN.
#[must_use]
pub fn is_near(ip: IpAddr) -> bool {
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
    use tw_schema::{Action, Body, EventId, FilePath, FileTarget, Hostname, Source, Timestamp};

    use super::*;

    const COOKIES: &str = "/home/al/.mozilla/x/cookies.sqlite";

    fn process(pid: u32, ppid: u32, exe: &str) -> Process {
        Process {
            pid,
            ppid: Some(ppid),
            uid: 1000,
            exe: FilePath::new(exe).unwrap(),
        }
    }

    /// Any event: only its number and its secret are looked at here.
    fn event() -> Event {
        opening(Secret::Browser)
    }

    fn opening(secret: Secret) -> Event {
        let target = Target::File(FileTarget {
            path: FilePath::new(COOKIES).unwrap(),
            secret: Some(secret),
            scrambled: false,
            script: None,
            assistant: None,
        });
        Event {
            id: EventId::generate(),
            time: Timestamp::now(),
            host: Hostname::new("pc").unwrap(),
            source: Source::new("test").unwrap(),
            action: Action::new("x").unwrap(),
            body: Body::Act {
                actor: process(1, 0, "/x"),
                target,
            },
            container: None,
            caused_by: None,
            seals: Vec::new(),
        }
    }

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
        let (pairs, who) = (Pairs::default(), process(42, 1, "/tmp/a"));
        let now = Instant::now();
        let _ = pairs.opened(&who, COOKIES, None, now);
        let gone = |ip: &str| pairs.gone(&who, ip.parse().unwrap(), Some(event()), now);
        assert_eq!(gone("192.168.1.1"), []);
        assert_eq!(gone("203.0.113.7").len(), 1);
    }

    #[test]
    fn what_was_not_told_is_once_a_process_did_both() {
        let (who, now) = (process(42, 1, "/tmp/a"), Instant::now());
        let (read, way) = (event(), event());
        let mut pairs = Memory::default();
        assert_eq!(pairs.opened(&who, COOKIES, Some(read.clone()), now), []);
        let told = pairs.gone(&who, Some(way.clone()), now);
        assert_eq!(told, [read.clone(), way.clone()]);
        // Once is enough.
        assert_eq!(pairs.gone(&who, Some(event()), now), []);
        assert_eq!(pairs.opened(&who, COOKIES, Some(event()), now), []);
        let other = event();
        let told = pairs.opened(&who, "/home/al/.ssh/id", Some(other.clone()), now);
        assert_eq!(told, [other], "another secret");

        let mut pairs = Memory::default();
        assert_eq!(pairs.gone(&who, Some(way.clone()), now), []);
        assert_eq!(
            pairs.opened(&who, COOKIES, Some(read.clone()), now),
            [way, read],
            "in the other order"
        );
    }

    #[test]
    fn what_was_told_is_not_told_again() {
        let (who, now) = (process(42, 1, "/tmp/a"), Instant::now());
        let mut pairs = Memory::default();
        pairs.opened(&who, COOKIES, None, now);
        assert_eq!(pairs.gone(&who, None, now), []);
        let mut pairs = Memory::default();
        pairs.opened(&who, COOKIES, None, now);
        let way = event();
        assert_eq!(pairs.gone(&who, Some(way.clone()), now), [way]);
        let mut pairs = Memory::default();
        pairs.gone(&who, None, now);
        let read = event();
        assert_eq!(pairs.opened(&who, COOKIES, Some(read.clone()), now), [read]);
    }

    #[test]
    fn only_the_process_or_what_it_started_counts() {
        let (who, now) = (process(42, 1, "/tmp/a"), Instant::now());
        let mut pairs = Memory::default();
        pairs.opened(&who, COOKIES, Some(event()), now);
        let stranger = process(43, 1, "/tmp/a");
        assert_eq!(pairs.gone(&stranger, Some(event()), now), []);
        let child = process(44, 42, "/usr/bin/curl");
        assert_eq!(pairs.gone(&child, Some(event()), now).len(), 2);
    }

    #[test]
    fn only_the_last_place_of_a_process_is_kept() {
        let (who, now) = (process(42, 1, "/tmp/a"), Instant::now());
        let mut pairs = Memory::default();
        let last = event();
        for way in [event(), event(), last.clone()] {
            assert_eq!(pairs.gone(&who, Some(way), now), []);
        }
        let read = event();
        let told = pairs.opened(&who, COOKIES, Some(read.clone()), now);
        assert_eq!(told, [last, read]);
    }

    #[test]
    fn it_forgets_after_a_while() {
        let (who, now) = (process(42, 1, "/tmp/a"), Instant::now());
        let mut pairs = Memory::default();
        pairs.opened(&who, COOKIES, Some(event()), now);
        assert_eq!(pairs.gone(&who, Some(event()), now + KEPT), []);
        assert_eq!(pairs.opened(&who, COOKIES, None, now + 2 * KEPT), []);
        assert_eq!((pairs.opened.len(), pairs.gone.len()), (1, 0));
    }

    #[test]
    fn a_program_that_runs_all_the_time_is_followed_a_few_times() {
        for (secret, most) in [(Secret::GitToken, 6), (Secret::Browser, 60)] {
            let mut pairs = Memory::default();
            let now = Instant::now();
            let mut run = |pid, path: &str, now| {
                let who = process(pid, 1, "/usr/bin/git");
                pairs.opened(&who, path, Some(opening(secret)), now);
                pairs.gone(&who, Some(event()), now).len()
            };
            let told: usize = (100..600).map(|pid| run(pid, COOKIES, now)).sum();
            assert_eq!(told, 2 * most);
            // Another secret, or later: it is followed.
            assert_eq!(run(600, "/home/al/.ssh/id", now), 2);
            assert_eq!(run(601, COOKIES, now + KEPT), 2);
        }
    }

    #[test]
    fn what_is_remembered_is_bounded() {
        let mut pairs = Memory::default();
        let now = Instant::now();
        for pid in 10..5010 {
            let who = process(pid, u32::MAX, &format!("/tmp/{pid}"));
            pairs.opened(&who, COOKIES, Some(event()), now);
            let who = process(pid + 10_000, u32::MAX, "/usr/bin/curl");
            pairs.gone(&who, Some(event()), now);
        }
        assert_eq!(pairs.opened.len(), MOST_OPENED);
        assert_eq!(pairs.gone.len(), MOST_GONE);
        assert!(pairs.times.len() <= MOST_COUNTED);
        let last = process(5009, u32::MAX, "/tmp/5009");
        assert_eq!(pairs.gone(&last, Some(event()), now).len(), 2);
    }
}
