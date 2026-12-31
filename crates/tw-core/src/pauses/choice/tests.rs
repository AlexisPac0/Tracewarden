//! What the owner chooses, and the days that are counted before.

use tw_os::kept;
use tw_schema::act::{Answer, Outcome, Seen};
use tw_schema::alert::FeatureId;

use super::super::tests::{ALICE, Bench, at, wrote};
use super::super::{KeyValue, Request};
use super::*;

const DAY: i128 = 24 * 3600;

/// A bench whose modes are those of `written`, or of a file.
struct Chosen {
    bench: Bench,
    dir: tempfile::TempDir,
    clock: Instant,
}

impl Chosen {
    fn new(written: (Option<PauseMode>, Option<PauseMode>)) -> Self {
        let dir = tempfile::tempdir().unwrap();
        let clock = Instant::now();
        let mut new = Self {
            bench: Bench::with(PauseMode::Off, PauseMode::Off),
            dir,
            clock,
        };
        new.start(written);
        new
    }

    /// As a start of `tw-core`.
    fn start(&mut self, written: (Option<PauseMode>, Option<PauseMode>)) {
        let file = |name| self.dir.path().join(name);
        let choice = Choice::open(
            written.0,
            written.1,
            file("stopping.json"),
            file("trial.json"),
        );
        self.bench = Bench::with(PauseMode::Off, PauseMode::Off);
        self.bench.pauses.choice = Some(choice);
        self.bench.pauses.look(self.clock, at(0));
    }

    fn choose(&mut self, real: Stopping, time: i128) {
        kept::save(&self.dir.path().join("stopping.json"), &real).unwrap();
        self.look(time);
    }

    fn look(&mut self, time: i128) {
        self.clock += std::time::Duration::from_secs(2);
        self.bench.pauses.look(self.clock, at(time));
    }

    /// Something happens at `time`, that is no business of ours.
    fn lives(&mut self, time: i128) {
        self.bench.pauses.is_heard = true;
        self.look(time);
    }

    /// Alice's program encrypts, and the rule fires. Whether it is asked for, and then whether it is a simulation.
    fn encrypts(&mut self, time: i128) -> Option<bool> {
        for number in 0..5 {
            let path = format!("/home/a/{time}{number}.jpg");
            let event = wrote(ALICE, 42, 7, &path, time);
            self.bench.pauses.observe(&event, at(time));
        }
        let rule = FeatureId::new("TW-FIL-007").unwrap();
        let key = [("actor.uid", KeyValue::Integer(u64::from(ALICE)))];
        self.bench.pauses.fired(&rule, &key, &[], at(time));
        let asked = self.bench.asked();
        for ask in &asked {
            let answer = Answer {
                id: ask.id,
                outcome: match ask.simulate {
                    true => Outcome::WouldPause,
                    false => Outcome::Paused,
                },
                process: Some(Seen {
                    uid: ALICE,
                    exe: FilePath::new("/tmp/x").unwrap(),
                }),
                closed: 0,
                shut_out: false,
            };
            self.bench.answers.send(answer).unwrap();
        }
        self.bench.pauses.answers(at(time));
        asked.first().map(|ask| ask.simulate)
    }

    fn status(&self, threat: Threat) -> ThreatStatus {
        let all = self.bench.pauses.status().threats;
        let mut all = all.into_iter();
        all.find(|one| one.threat == threat.as_str()).unwrap()
    }

    fn quiet_days(&self, threat: Threat) -> u32 {
        self.status(threat).trial.unwrap().quiet_days
    }
}

fn real(threat: Threat) -> Stopping {
    let mut real = Stopping::default();
    real.set(threat, Some(at(0)));
    real
}

#[test]
fn what_the_owner_chooses_is_done_without_a_restart() {
    let mut chosen = Chosen::new((None, None));
    assert_eq!(chosen.encrypts(1), Some(true), "a simulation at first");
    assert_eq!(chosen.encrypts(2), None, "once");
    // The program goes on, and its owner has had enough: it is asked for again.
    chosen.choose(real(Threat::Ransomware), 3);
    let status = chosen.bench.pauses.status();
    assert_eq!(status.mode, PauseMode::REAL.as_str());
    assert_eq!(status.theft, "simulate", "each has its own");
    assert_eq!(chosen.encrypts(4), Some(false));
    let ransomware = chosen.status(Threat::Ransomware);
    assert_eq!(ransomware.real_since, Some(at(0)));
    assert!(!ransomware.is_written);
    // Back to a simulation, which begins again.
    chosen.lives(5);
    assert_eq!(chosen.status(Threat::Ransomware).trial, None);
    chosen.choose(Stopping::default(), 6);
    chosen.lives(7);
    assert_eq!(chosen.bench.pauses.status().mode, "simulate");
    let trial = chosen.status(Threat::Ransomware).trial.unwrap();
    assert_eq!((trial.since, trial.would), (at(7), 0));
}

#[test]
fn what_the_configuration_says_comes_first() {
    let mut chosen = Chosen::new((Some(PauseMode::Off), Some(PauseMode::Simulate)));
    chosen.choose(real(Threat::Ransomware), 1);
    chosen.choose(real(Threat::Theft), 2);
    chosen.lives(3);
    let status = chosen.bench.pauses.status();
    assert_eq!(
        (&*status.mode, &*status.theft),
        ("off", "simulate"),
        "the file changes nothing"
    );
    assert!(status.threats.iter().all(|one| one.is_written));
    assert!(status.threats.iter().all(|one| one.real_since.is_none()));
    assert_eq!(chosen.status(Threat::Ransomware).trial, None);
    assert!(chosen.status(Threat::Theft).trial.is_some());
}

#[test]
fn quiet_days_are_counted_until_something_would_be_stopped() {
    let mut chosen = Chosen::new((None, None));
    assert_eq!(chosen.status(Threat::Theft).trial, None, "nothing yet");
    for day in 0..14 {
        chosen.lives(day * DAY);
        chosen.lives(day * DAY + 60);
    }
    assert_eq!(chosen.quiet_days(Threat::Ransomware), 13);
    assert!(!chosen.status(Threat::Theft).trial.unwrap().is_enough());
    chosen.lives(14 * DAY);
    assert!(chosen.status(Threat::Theft).trial.unwrap().is_enough());
    assert_eq!(chosen.encrypts(14 * DAY + 5), Some(true));
    let trial = chosen.status(Threat::Ransomware).trial.unwrap();
    assert_eq!((trial.quiet_days, trial.would, trial.since), (0, 1, at(0)));
    let last = trial.last.unwrap();
    assert_eq!((last.exe.as_str(), last.time), ("/tmp/x", at(14 * DAY + 5)));
    assert_eq!(chosen.quiet_days(Threat::Theft), 14, "not its business");
    // It goes on after a restart.
    chosen.start((None, None));
    chosen.lives(15 * DAY);
    assert_eq!(chosen.quiet_days(Threat::Ransomware), 1);
    assert_eq!(chosen.quiet_days(Threat::Theft), 15);
}

#[test]
fn a_day_when_nothing_could_be_seen_does_not_count() {
    let mut chosen = Chosen::new((None, None));
    chosen.lives(0);
    // Off for a week, then on without a word from the sensor.
    chosen.look(7 * DAY);
    assert_eq!(chosen.quiet_days(Threat::Theft), 0);
    // Nobody is there to say what would be stopped.
    chosen.bench.link.set(None);
    chosen.lives(8 * DAY);
    assert_eq!(chosen.quiet_days(Threat::Theft), 0);
    // A clock that goes back makes no day.
    chosen.start((None, None));
    chosen.lives(9 * DAY);
    chosen.lives(2 * DAY);
    chosen.lives(3 * DAY);
    assert_eq!(chosen.quiet_days(Threat::Theft), 2);
}

#[test]
fn a_choice_that_cannot_be_read_stops_nothing_and_says_it() {
    let mut chosen = Chosen::new((None, None));
    chosen.choose(real(Threat::Theft), 1);
    assert_eq!(chosen.bench.pauses.status().trouble, "");
    std::fs::write(chosen.dir.path().join("stopping.json"), "{").unwrap();
    chosen.look(2);
    let status = chosen.bench.pauses.status();
    assert_eq!(status.theft, "simulate");
    assert_ne!(status.trouble, "");
}

/// The tests of the pauses read what is asked: nothing else may be.
#[test]
fn choosing_asks_nothing_by_itself() {
    let mut chosen = Chosen::new((None, None));
    chosen.choose(real(Threat::Ransomware), 1);
    let asked: Vec<Request> = chosen
        .bench
        .asked()
        .into_iter()
        .map(Request::Stop)
        .collect();
    assert_eq!(asked, []);
}
