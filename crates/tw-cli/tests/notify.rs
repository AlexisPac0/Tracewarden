//! Desktop notifications, with a script in place of `notify-send`.

#![cfg(unix)] // `notify-send` is the one of Linux.
#![allow(
    clippy::unwrap_used,
    clippy::expect_used,
    reason = "test fixtures, a panic fails the test"
)]

use std::fs;
use std::os::unix::fs::symlink;
use std::path::{Path, PathBuf};
use std::thread;
use std::time::{Duration, Instant};

use tw_api::{AlertStatus, ShownValue};
use tw_cli::capture::Spotted;
use tw_cli::capture::User;
use tw_cli::language::Language;
use tw_cli::notify::{
    self, MAX_PER_PERIOD, MAX_WAITING, Notification, Notifier, NotifyError, PERIOD, Urgency,
};
use tw_cli::screen::Screen;
use tw_cli::watch::News;
use tw_cli::words::Words;
use tw_schema::alert::{Severity, Value};
use tw_schema::{RawText, Timestamp};

fn alert(severity: &str, user: &[u8]) -> News {
    alert_of("TW-IDN-002", severity, user)
}

/// Alerts that are not of the same kind.
fn flood(severity: &str) -> Vec<News> {
    let one = |n| alert_of(&format!("TW-NEW-{n}"), severity, b"x");
    (100..130).map(one).collect()
}

fn alert_of(feature: &str, severity: &str, user: &[u8]) -> News {
    News::Alert(Box::new(AlertStatus {
        seq: 12,
        time: Timestamp::now(),
        feature: feature.to_owned(),
        severity: severity.to_owned(),
        title: "SSH login after many failures".to_owned(),
        key: Vec::new(),
        count: Some(5),
        repeat: false,
        values: vec![ShownValue {
            field: "target.user".to_owned(),
            value: Value::Text(RawText::new(user).unwrap()),
            cut: false,
        }],
        values_more: 0,
        note: String::new(),
        asked: None,
        process: None,
    }))
}

fn english() -> Words {
    Words::new(Language::English, "/home/alice").unwrap()
}

fn gone() -> News {
    News::Silent {
        reason: "tw-core is gone".to_owned(),
        refused: false,
    }
}

struct Desktop {
    dir: tempfile::TempDir,
    notifier: Notifier,
}

/// The script of `tests/fixtures` with this `name`, in `dir`. A link, not a copy: a file being written cannot be run.
fn script(name: &str, dir: &Path) -> PathBuf {
    let fixtures = Path::new(env!("CARGO_MANIFEST_DIR")).join("tests/fixtures");
    let link = dir.join(name);
    symlink(fixtures.join(name), &link).unwrap();
    link
}

impl Desktop {
    /// One without the application.
    fn new() -> Self {
        let mut desktop = Self::with_application();
        let program = desktop.dir.path().join("notify-send");
        desktop.notifier = Notifier::new(program, english(), notify::Desktop::default()).unwrap();
        desktop
    }

    fn with_application() -> Self {
        let dir = tempfile::tempdir().unwrap();
        let [program, app, launcher] =
            ["notify-send", "tracewarden-app", "systemd-run"].map(|name| script(name, dir.path()));
        let desktop = notify::Desktop::with_application(app, launcher);
        Self {
            notifier: Notifier::new(program, english(), desktop).unwrap(),
            dir,
        }
    }

    /// Tells the scripts something: see each of them.
    fn tell(&self, name: &str) {
        fs::write(self.dir.path().join(name), "").unwrap();
    }

    /// What opened the application, once there are `count` lines.
    fn opened(&self, count: usize) -> Vec<String> {
        let since = Instant::now();
        loop {
            let text = fs::read_to_string(self.dir.path().join("opened")).unwrap_or_default();
            let lines: Vec<String> = text.lines().map(str::to_owned).collect();
            if lines.len() >= count {
                return lines;
            }
            assert!(since.elapsed() < Duration::from_secs(10), "{lines:?}");
            thread::sleep(Duration::from_millis(10));
        }
    }

    /// The arguments of every notification so far.
    fn shown(&self) -> Vec<Vec<String>> {
        let text = fs::read_to_string(self.dir.path().join("calls")).unwrap_or_default();
        text.split_terminator("|\n\n")
            .map(|call| call.split("|\n").map(str::to_owned).collect())
            .collect()
    }

    fn summaries(&self) -> Vec<String> {
        self.shown()
            .into_iter()
            .map(|args| args[4].clone())
            .collect()
    }
}

fn spotted(program: &str) -> News {
    News::Spotted(Box::new(Spotted {
        time: Timestamp::now(),
        feature: "TW-PHY-006".to_owned(),
        severity: Severity::Medium,
        title: "A program opened the webcam or the microphone".to_owned(),
        user: User {
            device: "microphone",
            program: program.to_owned(),
            pid: Some(7),
            script: None,
            through_pipewire: true,
            by_its_word: true,
            expected: false,
        },
    }))
}

#[test]
fn a_program_seen_in_this_session_is_told_as_an_alert_is() {
    let mut desktop = Desktop::new();
    // Without PipeWire, there would be one at each login.
    let news = [News::Deaf("x".to_owned()), spotted("/tmp/<b>\u{7}")];
    desktop.notifier.show(&news, Instant::now()).unwrap();
    assert_eq!(
        desktop.shown(),
        [[
            "--app-name=Tracewarden",
            "--icon=security-high",
            "--urgency=normal",
            "--",
            "A program is using your microphone",
            "“/tmp/&lt;b&gt;\u{fffd}”, it is the name that it gives itself.\nFine if you are recording or in a call. Otherwise, close it.",
        ]]
    );
}

#[test]
fn an_alert_becomes_one_notification() {
    let mut desktop = Desktop::new();
    let news = [News::Started { raised: 3 }, alert("critical", b"root")];
    desktop.notifier.show(&news, Instant::now()).unwrap();
    assert_eq!(
        desktop.shown(),
        [[
            "--app-name=Tracewarden",
            "--icon=security-high",
            "--urgency=critical",
            "--",
            "SSH login after many failures",
            "accounts tried: root.\nIf it is not you, cut the network and change the password.",
        ]]
    );
}

#[test]
fn a_hostile_username_shows_as_it_is_and_cannot_hide_its_alert() {
    // Markup, then what notify-send reads as escapes: a byte that is not UTF-8 makes it fail.
    for (user, expected) in [
        (
            &b"<a href='http://evil'>x</a>"[..],
            "“&lt;a href='http://evil'&gt;x&lt;/a&gt;”.\n",
        ),
        (b"a&amp;b;", "“a&amp;amp;b;”.\n"),
        // Doubled for notify-send, which shows one.
        (br"\377", "\\\\377.\n"),
        (b"\x1b[31m\xff", "“\u{fffd}[31m\u{fffd}”.\n"),
    ] {
        let notification = Notification::of(&alert("high", user), &english()).unwrap();
        let arguments = notification.arguments(false);
        let body = arguments[5].to_str().unwrap();
        let start = format!("accounts tried: {expected}");
        assert!(body.starts_with(&start), "{body}");
    }
}

#[test]
fn it_has_our_icon_if_there_is_one() {
    let notification = Notification::of(&News::Back, &english()).unwrap();
    assert_eq!(notification.arguments(true)[1], "--icon=tracewarden");
}

#[test]
fn a_click_opens_the_application_on_what_was_told() {
    let mut desktop = Desktop::with_application();
    let now = Instant::now();
    desktop
        .notifier
        .show(&[alert("high", b"root")], now)
        .unwrap();
    let shown = desktop.shown().remove(0);
    assert_eq!(shown[..2], ["--print-id", "--action=default=Open"]);
    // GNOME would take it away as soon as we stop waiting for it.
    assert!(!shown.iter().any(|one| one.contains("desktop-entry")));
    assert!(desktop.opened(0).is_empty());
    desktop.tell("clicked");
    let apart = "apart --user --collect --quiet --slice=app.slice";
    assert_eq!(desktop.opened(2), [apart, "app --show alert/12"]);

    // Where there is no systemd, we were started by hand.
    desktop.tell("no-systemd");
    desktop.notifier.show(&[spotted("x")], now).unwrap();
    assert_eq!(desktop.opened(3)[2], "app --show machine");
}

#[test]
fn each_notification_opens_its_screen() {
    let screen = |news: &News| Notification::of(news, &english()).unwrap().screen;
    assert_eq!(screen(&alert("low", b"x")), Screen::Alert(12));
    assert_eq!(screen(&spotted("x")), Screen::Machine);
    assert_eq!(screen(&News::Missed(3)), Screen::Alerts);
    assert_eq!(screen(&gone()), Screen::Home);
    assert_eq!(screen(&News::Back), Screen::Home);
}

#[test]
fn one_that_is_closed_opens_nothing() {
    let mut desktop = Desktop::with_application();
    let now = Instant::now();
    desktop.tell("closed");
    desktop.notifier.show(&[News::Back], now).unwrap();
    // It is not told twice either.
    assert_eq!(desktop.shown().len(), 1);
    thread::sleep(Duration::from_millis(200));
    assert!(desktop.opened(0).is_empty());
}

#[test]
fn a_notify_send_that_cannot_wait_still_shows() {
    let mut desktop = Desktop::with_application();
    let now = Instant::now();
    // No desktop at all: that says nothing of what it can do.
    desktop.tell("fail");
    let result = desktop.notifier.show(&[News::Back], now);
    assert!(matches!(result, Err(NotifyError::Failed)), "{result:?}");
    fs::remove_file(desktop.dir.path().join("fail")).unwrap();
    fs::remove_file(desktop.dir.path().join("calls")).unwrap();

    desktop.tell("old");
    desktop.notifier.show(&[News::Back], now).unwrap();
    desktop.notifier.show(&[gone()], now).unwrap();
    let firsts: Vec<String> = desktop
        .shown()
        .into_iter()
        .map(|args| args[0].clone())
        .collect();
    // Refused once, and not tried again.
    let plain = "--app-name=Tracewarden";
    assert_eq!(firsts, ["--print-id", plain, plain]);
}

#[test]
fn without_the_application_there_is_nothing_to_click() {
    let mut desktop = Desktop::with_application();
    let now = Instant::now();
    let app = desktop.dir.path().join("tracewarden-app");
    fs::remove_file(&app).unwrap();
    desktop.notifier.show(&[News::Back], now).unwrap();
    // Installed since.
    script("tracewarden-app", desktop.dir.path());
    desktop.notifier.show(&[News::Back], now).unwrap();
    let shown = desktop.shown();
    assert_eq!(shown[0][0], "--app-name=Tracewarden");
    assert_eq!(shown[1][0], "--print-id");
}

#[test]
fn only_so_many_wait_for_a_click() {
    let mut desktop = Desktop::with_application();
    let now = Instant::now();
    for _ in 0..MAX_WAITING + 3 {
        desktop.notifier.show(&[News::Back], now).unwrap();
    }
    desktop.tell("no-systemd");
    desktop.tell("clicked");
    desktop.opened(MAX_WAITING);
    thread::sleep(Duration::from_millis(200));
    assert_eq!(desktop.opened(MAX_WAITING).len(), MAX_WAITING);
}

#[test]
fn it_speaks_the_language_of_the_session() {
    let words = Words::new(Language::French, "/home/alice").unwrap();
    let told = |news: &News| {
        let told = Notification::of(news, &words).unwrap();
        (told.summary, told.body)
    };
    let (title, body) = told(&alert("high", b"root"));
    assert_eq!(
        title,
        "Connexion SSH réussie après beaucoup d’échecs depuis la même adresse"
    );
    assert!(
        body.starts_with("comptes essayés : root.\nSi ce n’est pas toi"),
        "{body}"
    );
    let (title, body) = told(&gone());
    assert_eq!(title, "Tracewarden ne surveille plus");
    assert!(!body.contains("tw-core"), "{body}");
    assert_eq!(told(&News::Missed(3)).0, "3 autres alertes");
    assert_eq!(told(&News::Missed(1)).0, "Une autre alerte");
    let refused = News::Silent {
        reason: String::new(),
        refused: true,
    };
    let (title, body) = told(&refused);
    assert_eq!(title, "Tracewarden ne peut pas te montrer ses alertes");
    assert!(body.contains("tracewarden status"), "{body}");
}

#[test]
fn the_urgency_follows_the_severity() {
    let urgency = |severity| {
        let told = Notification::of(&alert(severity, b"x"), &english());
        told.unwrap().urgency
    };
    assert_eq!(urgency("info"), Urgency::Low);
    assert_eq!(urgency("low"), Urgency::Low);
    assert_eq!(urgency("medium"), Urgency::Normal);
    assert_eq!(urgency("high"), Urgency::Critical);
    assert_eq!(urgency("critical"), Urgency::Critical);
    assert_eq!(urgency("apocalyptic"), Urgency::Critical, "not missed");
}

#[test]
fn a_flood_is_told_in_one_notification_once_the_minute_is_over() {
    let mut desktop = Desktop::new();
    let start = Instant::now();
    let flood = flood("medium");
    desktop.notifier.show(&flood, start).unwrap();
    desktop
        .notifier
        .show(&[News::Missed(100)], start + PERIOD / 2)
        .unwrap();
    assert_eq!(desktop.shown().len(), MAX_PER_PERIOD as usize);

    // Nothing new: what was held back is told all the same.
    let next = start + PERIOD;
    desktop.notifier.show(&[], next).unwrap();
    assert_eq!(desktop.summaries().last().unwrap(), "125 more alerts");
    desktop.notifier.show(&[], next + PERIOD).unwrap();
    assert_eq!(desktop.shown().len(), MAX_PER_PERIOD as usize + 1, "once");

    // A new minute, a new share, in which that one counted.
    let mut desktop = Desktop::new();
    desktop.notifier.show(&flood, start).unwrap();
    desktop.notifier.show(&flood, next).unwrap();
    assert_eq!(desktop.shown().len(), 2 * MAX_PER_PERIOD as usize);
}

#[test]
fn small_alerts_do_not_take_the_place_of_a_serious_one() {
    let mut desktop = Desktop::new();
    let now = Instant::now();
    let mut news = flood("medium");
    news.push(alert("high", b"root"));
    desktop.notifier.show(&news, now).unwrap();
    let shown = desktop.summaries();
    assert_eq!(shown.len(), MAX_PER_PERIOD as usize + 1);
    assert_eq!(
        shown.last().unwrap(),
        "SSH login after many failures",
        "the rule says it in English"
    );
    // What is serious has its limit too.
    desktop.notifier.show(&flood("high"), now).unwrap();
    assert_eq!(desktop.shown().len(), 2 * MAX_PER_PERIOD as usize);
    desktop.notifier.show(&[], now + PERIOD).unwrap();
    assert_eq!(desktop.summaries().last().unwrap(), "51 more alerts");
}

#[test]
fn what_one_act_raised_is_one_notification() {
    let mut desktop = Desktop::new();
    let news = [
        alert_of("TW-IDN-002", "high", b"root"),
        alert_of("TW-IDN-013", "high", b"al"),
        alert_of("TW-IDN-002", "high", b"admin"),
        alert_of("TW-IDN-002", "high", b"x"),
        alert_of("TW-IDN-002", "critical", b"y"),
    ];
    desktop.notifier.show(&news, Instant::now()).unwrap();
    let first_lines: Vec<String> = desktop
        .shown()
        .into_iter()
        .map(|args| args[5].lines().next().unwrap().to_owned())
        .collect();
    assert_eq!(
        first_lines,
        [
            "accounts tried: root, and 2 more.",
            "Account al.",
            // More serious: on its own.
            "accounts tried: y.",
        ]
    );
}

#[test]
fn losing_tw_core_is_told_even_in_a_flood() {
    let mut desktop = Desktop::new();
    let now = Instant::now();
    let flood = flood("medium");
    desktop.notifier.show(&flood, now).unwrap();
    let news = [gone(), News::Back];
    desktop.notifier.show(&news, now).unwrap();
    assert_eq!(
        desktop.summaries()[MAX_PER_PERIOD as usize..],
        [
            "Tracewarden is not watching any more",
            "Tracewarden is watching again"
        ]
    );
}

#[test]
fn a_failure_is_an_error_and_does_not_stop_the_others() {
    let mut desktop = Desktop::new();
    desktop.tell("fail");
    let news = [alert("high", b"x"), alert_of("TW-IDN-013", "high", b"y")];
    let result = desktop.notifier.show(&news, Instant::now());
    assert!(matches!(result, Err(NotifyError::Failed)), "{result:?}");
    assert_eq!(desktop.shown().len(), 2);

    let desktop = notify::Desktop::default();
    let missing = Notifier::new("/nonexistent/notify-send".into(), english(), desktop).unwrap_err();
    assert!(missing.to_string().contains("install libnotify"));
}

#[test]
fn a_desktop_that_does_not_answer_is_left_after_a_few_seconds() {
    let mut desktop = Desktop::new();
    desktop.tell("hang");
    let before = Instant::now();
    let result = desktop.notifier.show(&[News::Back], before);
    assert!(before.elapsed() < Duration::from_secs(8));
    assert!(matches!(result, Err(NotifyError::TimedOut)), "{result:?}");
}
