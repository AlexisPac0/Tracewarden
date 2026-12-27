use proptest::prelude::*;
use serde_json::json;
use tw_schema::{AUTH_PROGRAMS, Hostname, LogRecord, Timestamp};

use super::*;

const SSHD: &str = "/usr/sbin/sshd";
const SUDO: &str = "/usr/bin/sudo";

/// A log event holding `record`, as the sensor sends it.
fn log(record: Vec<u8>) -> Event {
    Event {
        id: EventId::generate(),
        time: Timestamp::now(),
        host: Hostname::new("srv-01").unwrap(),
        source: Source::new("tw-sensor.journald").unwrap(),
        action: Action::new("record").unwrap(),
        body: Body::Log(LogRecord::truncating(record)),
        container: None,
        caused_by: None,
        seals: Vec::new(),
    }
}

/// The record of a program at `exe` run by `uid`, as journalctl writes it.
fn record(exe: &str, uid: u32, message: &[u8]) -> serde_json::Value {
    let message = match std::str::from_utf8(message) {
        Ok(text) => json!(text),
        Err(_) => json!(message),
    };
    json!({
        "MESSAGE": message, "_EXE": exe, "_PID": "812", "_UID": uid.to_string(),
        "_TRANSPORT": "syslog", "__REALTIME_TIMESTAMP": "1797000000123456"
    })
}

fn parse(record: &serde_json::Value) -> Vec<Event> {
    Parser::default().parse(&log(record.to_string().into_bytes()))
}

/// What the attempts reported by a message come to: outcome, user, method, address and port.
type Read = (Outcome, String, Option<String>, Option<String>);

fn target(event: &Event) -> Read {
    let Some(Target::Authentication(target)) = event.target() else {
        panic!("not an authentication event: {event:?}");
    };
    let source = target.source.map(|remote| match remote.port() {
        Some(port) => format!("{} {port}", remote.ip()),
        None => remote.ip().to_string(),
    });
    (
        target.outcome,
        String::from_utf8_lossy(target.user.name().as_bytes()).into_owned(),
        target.method.as_ref().map(|m| m.as_str().to_owned()),
        source,
    )
}

fn sshd(message: &str) -> Vec<Read> {
    let events = parse(&record(SSHD, 0, message.as_bytes()));
    events.iter().map(target).collect()
}

fn read(outcome: Outcome, user: &str, method: &str, source: Option<&str>) -> Vec<Read> {
    vec![(
        outcome,
        user.to_owned(),
        Some(method.to_owned()),
        source.map(str::to_owned),
    )]
}

use Outcome::{Failure, Success};

#[test]
fn an_event_carries_what_journald_says_of_the_program_and_points_at_its_record() {
    let log = log(record(
        "/usr/libexec/openssh/sshd-session",
        0,
        b"Failed password for root from 203.0.113.7 port 51234 ssh2",
    )
    .to_string()
    .into_bytes());
    let parser = Parser::default();
    let events = parser.parse(&log);
    assert_eq!(events.len(), 1);
    let event = &events[0];
    assert_eq!(event.caused_by, Some(log.id));
    assert_ne!(event.id, log.id);
    assert_eq!(event.host, log.host);
    // journald's own time, not when the sensor read it.
    let time = Timestamp::from_unix_nanos(1_797_000_000_123_456_000).unwrap();
    assert_eq!(event.time, time);
    assert_eq!(
        (event.source.as_str(), event.action.as_str()),
        ("tw-core.auth", "login")
    );
    let actor = event.actor().unwrap();
    assert_eq!((actor.pid, actor.ppid, actor.uid), (812, None, 0));
    assert_eq!(actor.exe.as_str(), "/usr/libexec/openssh/sshd-session");
    assert_eq!(
        target(event),
        read(Failure, "root", "password", Some("203.0.113.7 51234"))[0]
    );
    // It is a valid event.
    let json = event.to_json().unwrap();
    assert_eq!(&Event::from_json(json.as_bytes()).unwrap(), event);
    assert_eq!(parser.counts().events, 1);
}

#[test]
fn sshd_attempts_are_read() {
    let ip = Some("203.0.113.7 51234");
    for (message, expected) in [
        (
            "Failed password for invalid user admin from 203.0.113.7 port 51234 ssh2",
            read(Failure, "admin", "password", ip),
        ),
        (
            "Accepted password for alice from 203.0.113.7 port 51234 ssh2",
            read(Success, "alice", "password", ip),
        ),
        (
            "Failed keyboard-interactive/pam for root from 203.0.113.7 port 51234 ssh2",
            read(Failure, "root", "keyboard-interactive/pam", ip),
        ),
        (
            "Accepted publickey for alice from 203.0.113.7 port 51234 ssh2: ED25519 SHA256:Q0xp",
            read(Success, "alice", "publickey", ip),
        ),
        (
            "Failed publickey for root from 203.0.113.7 port 51234 ssh2: RSA SHA256:x [preauth]",
            read(Failure, "root", "publickey", ip),
        ),
        (
            "Accepted none for guest from 203.0.113.7 port 51234 ssh2",
            read(Success, "guest", "none", ip),
        ),
        (
            "Failed password for root from 2001:db8::7 port 22 ssh2",
            read(Failure, "root", "password", Some("2001:db8::7 22")),
        ),
        (
            "Failed password for root from ::ffff:203.0.113.7 port 51234 ssh2",
            read(Failure, "root", "password", ip),
        ),
        (
            "Failed password for root from fe80::1%eth0 port 22 ssh2",
            read(Failure, "root", "password", Some("fe80::1 22")),
        ),
        (
            "Failed password for root from ::1 port 1 ssh2",
            read(Failure, "root", "password", Some("::1 1")),
        ),
        (
            "Failed password for root from 203.0.113.7 port 51234 ssh2 [preauth]",
            read(Failure, "root", "password", ip),
        ),
        // The client left before sshd asked for its address.
        (
            "Failed password for root from UNKNOWN port 65535 ssh2",
            read(Failure, "root", "password", None),
        ),
        // An empty username, and one that is only spaces.
        (
            "Failed password for invalid user  from 203.0.113.7 port 51234 ssh2",
            read(Failure, "", "password", ip),
        ),
        (
            "Failed password for invalid user   x from 203.0.113.7 port 51234 ssh2",
            read(Failure, "  x", "password", ip),
        ),
    ] {
        assert_eq!(sshd(message), expected, "{message}");
    }
}

#[test]
fn a_username_cannot_forge_the_source() {
    let real = Some("203.0.113.7 51234");
    for name in [
        "root from 6.6.6.6 port 1 ssh2",
        "root from 6.6.6.6 port 1 ssh2 from 6.6.6.7 port 2 ssh2",
        "root from 6.6.6.6 port 1 ssh2: RSA SHA256:x",
        " from ",
        "a from b",
        "invalid user root",
        "x for y from 6.6.6.6",
        "x [preauth]",
    ] {
        let message =
            format!("Failed password for invalid user {name} from 203.0.113.7 port 51234 ssh2");
        assert_eq!(
            sshd(&message),
            read(Failure, name, "password", real),
            "{name}"
        );
    }
}

#[test]
fn with_a_key_an_ambiguous_source_is_dropped_never_guessed() {
    let forged = "from 6.6.6.6 port 1 ssh2: x";
    // In the username, before the real address.
    let message = format!(
        "Failed publickey for invalid user a {forged} from 203.0.113.7 port 5 ssh2: RSA SHA256:x"
    );
    assert_eq!(sshd(&message), read(Failure, "a", "publickey", None));
    // In the ID of a certificate, after it.
    let message = format!(
        "Failed publickey for invalid user a from 203.0.113.7 port 5 ssh2: \
         ED25519-CERT SHA256:x ID b {forged} (serial 0) CA ED25519 SHA256:y"
    );
    assert_eq!(sshd(&message), read(Failure, "a", "publickey", None));
}

#[test]
fn other_messages_of_sshd_are_ignored() {
    let parser = Parser::default();
    let long = format!(
        "Failed password for {} from 203.0.113.7 port 1 ssh2",
        "x".repeat(5000)
    );
    let messages = [
        "Invalid user admin from 203.0.113.7 port 51234",
        "Connection closed by authenticating user root 203.0.113.7 port 51234 [preauth]",
        "Failed none for invalid user admin from 203.0.113.7 port 51234 ssh2",
        "Postponed publickey for alice from 203.0.113.7 port 51234 ssh2 [preauth]",
        "Partial password for alice from 203.0.113.7 port 51234 ssh2",
        "error: maximum authentication attempts exceeded for root from 203.0.113.7 port 1 ssh2",
        // Reported by sshd too: counting both would count every attempt twice.
        "pam_unix(sshd:auth): authentication failure; logname= uid=0 euid=0 tty=ssh ruser= \
         rhost=203.0.113.7  user=root",
        "Failed password for root from 203.0.113.7 port 99999 ssh2",
        "Failed password for root from example.org port 22 ssh2",
        "Failed password for root from 203.0.113.7 port 22 ssh2 and more",
        "Failed PASSWORD for root from 203.0.113.7 port 22 ssh2",
        "Failed password",
        "Failed ",
        "",
        &long,
    ];
    for message in messages {
        let log = log(record(SSHD, 0, message.as_bytes()).to_string().into_bytes());
        assert_eq!(parser.parse(&log), [], "{message}");
    }
    let expected = AuthCounts {
        ignored: messages.len() as u64,
        ..AuthCounts::default()
    };
    assert_eq!(parser.counts(), expected);
}

fn pam(exe: &str, uid: u32, message: &str) -> Vec<Read> {
    let events = parse(&record(exe, uid, message.as_bytes()));
    events.iter().map(target).collect()
}

fn failure(user: &str, source: Option<&str>) -> Read {
    (Failure, user.to_owned(), None, source.map(str::to_owned))
}

#[test]
fn failures_of_sudo_su_and_login_are_read_from_pam_unix() {
    let sudo = "logname=al uid=1000 euid=0 tty=/dev/pts/1 ruser=al rhost=  user=al";
    let first = format!("pam_unix(sudo:auth): authentication failure; {sudo}");
    let more = format!("pam_unix(sudo:auth): 2 more authentication failures; {sudo}");
    let one_more = format!("pam_unix(sudo-i:auth): 1 more authentication failure; {sudo}");
    assert_eq!(pam(SUDO, 1000, &first), [failure("al", None)]);
    // Three wrong passwords: one message, then one for the two others.
    assert_eq!(pam(SUDO, 1000, &more), vec![failure("al", None); 2]);
    assert_eq!(pam(SUDO, 1000, &one_more), [failure("al", None)]);
    let many = format!("pam_unix(sudo:auth): 4000000000 more authentication failures; {sudo}");
    assert_eq!(pam(SUDO, 1000, &many).len(), 16);
    let su = "pam_unix(su-l:auth): authentication failure; logname=al uid=1000 euid=0 \
              tty=pts/0 ruser=al rhost=  user=root";
    assert_eq!(pam("/usr/bin/su", 1000, su), [failure("root", None)]);
    // An account that does not exist is not named; journald drops the spaces at the end.
    let login = "pam_unix(login:auth): authentication failure; logname=LOGIN uid=0 euid=0 \
                 tty=/dev/tty1 ruser= rhost=";
    assert_eq!(pam("/usr/bin/login", 0, login), [failure("", None)]);
    let remote = format!("{login}198.51.100.9  user=root");
    assert_eq!(
        pam("/usr/bin/login", 0, &remote),
        [failure("root", Some("198.51.100.9"))]
    );
    assert_eq!(
        pam("/usr/bin/login", 0, &format!("{login}198.51.100.9")),
        [failure("", Some("198.51.100.9"))]
    );
    // The service is the one PAM names.
    let events = parse(&record("/usr/bin/su", 1000, su.as_bytes()));
    let Some(Target::Authentication(target)) = events[0].target() else {
        panic!("not an authentication event");
    };
    assert_eq!(target.service.as_str(), "su-l");
}

#[test]
fn other_messages_of_pam_are_ignored() {
    for message in [
        "pam_unix(sudo:session): session opened for user root(uid=0) by al(uid=1000)",
        "pam_unix(sudo:auth): conversation failed",
        "al : 3 incorrect password attempts ; TTY=pts/1 ; PWD=/ ; USER=root ; COMMAND=/bin/ls",
        // A service this program does not have.
        "pam_unix(sshd:auth): authentication failure; logname= uid=0 euid=0 tty=ssh ruser= \
         rhost=203.0.113.7  user=root",
        "pam_unix(sudo:auth): x more authentication failures; tty= rhost=  user=al",
        "pam_unix(sudo:auth): authentication failure; tty=",
        // sudo logs the command line of the user: it is not at the start.
        "al : command not allowed ; COMMAND=pam_unix(sudo:auth): authentication failure; \
         tty= rhost=  user=bob",
    ] {
        assert_eq!(pam(SUDO, 1000, message), [], "{message}");
    }
}

#[test]
fn only_the_real_programs_are_believed() {
    let sshd = b"Accepted password for root from 203.0.113.7 port 51234 ssh2";
    let sudo = b"pam_unix(sudo:auth): authentication failure; tty= ruser= rhost=  user=al";
    let mut forged = vec![
        // `logger`, or any other program.
        record("/usr/bin/logger", 0, sshd),
        record("/home/al/usr/sbin/sshd", 0, sshd),
        record("/usr/sbin/sshd (deleted)", 0, sshd),
        // An sshd of one's own, on a high port.
        record(SSHD, 1000, sshd),
        record("/usr/bin/login", 1000, sudo),
    ];
    // Text of one's choice through the output of the real program: `systemd-cat sudo -p …`.
    for transport in ["stdout", "journal", "audit", "kernel", "Syslog", ""] {
        let mut record = record(SUDO, 1000, sudo);
        record["_TRANSPORT"] = json!(transport);
        forged.push(record);
    }
    let parser = Parser::default();
    for record in &forged {
        let log = log(record.to_string().into_bytes());
        assert_eq!(parser.parse(&log), [], "{record}");
    }
    assert_eq!(parser.counts().untrusted, forged.len() as u64);
    assert_eq!(parser.counts().events, 0);
}

#[test]
fn what_is_not_a_record_is_counted_and_other_events_are_left_alone() {
    let parser = Parser::default();
    for bad in [&b"not json"[..], b"{}", b"\xff\xfe"] {
        assert_eq!(parser.parse(&log(bad.to_vec())), []);
    }
    assert_eq!(parser.counts().malformed, 3);
    // An authentication event is not parsed again: no loop.
    let message = b"Failed password for root from 203.0.113.7 port 1 ssh2";
    let event = parse(&record(SSHD, 0, message)).remove(0);
    let before = parser.counts();
    assert_eq!(parser.parse(&event), []);
    assert_eq!(parser.counts(), before);
}

#[test]
fn a_password_refused_by_pam_is_read_whatever_the_account() {
    let pam = |rest: &str| sshd(&format!("error: PAM: {rest}"));
    let failure = |user, source| read(Failure, user, "keyboard-interactive/pam", source);
    let ip = Some("203.0.113.7");
    assert_eq!(
        pam("Authentication failure for alice from 203.0.113.7"),
        failure("alice", ip)
    );
    assert_eq!(
        pam(
            "User not known to the underlying authentication module for illegal user admin from \
             2001:db8::7"
        ),
        failure("admin", Some("2001:db8::7"))
    );
    // Chosen by the attacker, up to the real address.
    assert_eq!(
        pam("Authentication failure for illegal user x for y from 6.6.6.6 from 203.0.113.7"),
        failure("x for y from 6.6.6.6", ip)
    );
    // With `UseDNS yes`, a name.
    assert_eq!(
        pam("Authentication failure for alice from evil.example"),
        failure("alice", None)
    );
    for other in [
        "Authentication failure",
        "x for y",
        "x from 203.0.113.7",
        "",
    ] {
        assert_eq!(pam(other), [], "{other}");
    }
    assert_eq!(
        sshd("PAM: Authentication failure for a from 203.0.113.7"),
        []
    );
}

#[test]
fn an_attempt_told_twice_counts_once() {
    let parser = Parser::default();
    let count = |pid: u32, message: &str| {
        let mut record = record(SSHD, 0, message.as_bytes());
        record["_PID"] = json!(pid.to_string());
        parser.parse(&log(record.to_string().into_bytes())).len()
    };
    let pam = "error: PAM: Authentication failure for alice from 203.0.113.7";
    let failed = "Failed keyboard-interactive/pam for alice from 203.0.113.7 port 51234 ssh2";
    assert_eq!((count(1, pam), count(1, failed)), (1, 0));
    // Told once: when a PAM module had something to say, only the second line comes.
    assert_eq!(count(1, failed), 1);
    // Two connections at once, and one where only the first line comes.
    assert_eq!((count(1, pam), count(2, pam), count(3, pam)), (1, 1, 1));
    assert_eq!((count(2, failed), count(1, failed)), (0, 0));
    assert_eq!((count(2, failed), count(1, failed)), (1, 1));
    // Another method is another attempt, and so is a success.
    let password = failed.replace("keyboard-interactive/pam", "password");
    assert_eq!(
        (
            count(3, &password),
            count(3, &failed.replace("Failed", "Accepted"))
        ),
        (1, 1)
    );
    assert_eq!(count(3, failed), 0, "still the one PAM told of");
    // Bounded: the oldest is forgotten, and may then count twice.
    for pid in 0..=256 {
        assert_eq!(count(1000 + pid, pam), 1);
    }
    assert_eq!((count(1000, failed), count(1001, failed)), (1, 0));
}

#[test]
fn every_trusted_path_is_absolute_and_where_only_root_writes() {
    let paths = AUTH_PROGRAMS;
    assert!(paths.contains(&SSHD) && paths.contains(&SUDO));
    for path in &paths {
        assert!(path.starts_with("/usr/"), "{path}");
        assert!(!path.starts_with("/usr/local/"), "{path}");
    }
    // Each one is read as the program it is.
    for path in &paths {
        let service = match path.rsplit('/').next().unwrap() {
            pam @ ("sudo" | "su" | "login") => pam,
            _ => "sshd",
        };
        let message = match service {
            "sshd" => "Failed password for root from 203.0.113.7 port 1 ssh2".to_owned(),
            pam => format!("pam_unix({pam}:auth): authentication failure; tty= rhost=  user=root"),
        };
        let events = parse(&record(path, 0, message.as_bytes()));
        assert_eq!(events.len(), 1, "{path}");
        let Some(tw_schema::Target::Authentication(target)) = events[0].target() else {
            panic!("{path}: not an attempt");
        };
        assert_eq!(target.service.as_str(), service, "{path}");
    }
    // tw-core logs its own alerts: read back, they would raise new ones.
    assert!(!paths.iter().any(|path| path.contains("tw-core")));
}

proptest! {
    #[test]
    fn any_bytes_are_read_without_a_panic(bytes in proptest::collection::vec(any::<u8>(), 0..300)) {
        let parser = Parser::default();
        let _ = parser.parse(&log(bytes.clone()));
        let _ = parser.parse(&log(record(SSHD, 0, &bytes).to_string().into_bytes()));
        let _ = parser.parse(&log(record(SUDO, 0, &bytes).to_string().into_bytes()));
        let pam = [b"error: PAM: ", &bytes[..]].concat();
        let _ = parser.parse(&log(record(SSHD, 0, &pam).to_string().into_bytes()));
    }

    /// Whatever the username, a password refused by PAM has its real source and its whole name.
    #[test]
    fn no_username_changes_the_source_of_a_password_asked_by_pam(
        name in "( from |6\\.6\\.6\\.6| for |illegal user |: |[a-z]| ){0,12}",
    ) {
        let message = format!(
            "error: PAM: Authentication failure for illegal user {name} from 203.0.113.7"
        );
        let expected = read(Failure, &name, "keyboard-interactive/pam", Some("203.0.113.7"));
        prop_assert_eq!(sshd(&message), expected);
    }

    /// Whatever the username, a failed password has its real source and its whole name.
    #[test]
    fn no_username_changes_the_source_of_a_password(
        name in "( from |6\\.6\\.6\\.6| port |1| ssh2|: |[a-z]| |\\[preauth\\]|for |\\\\303){0,12}",
        ip in any::<std::net::Ipv4Addr>(),
        port in any::<u16>(),
    ) {
        let message = format!("Failed password for invalid user {name} from {ip} port {port} ssh2");
        prop_assert_eq!(
            sshd(&message),
            read(Failure, &name, "password", Some(&format!("{ip} {port}")))
        );
    }

    /// With a key, the source is the real one or none.
    #[test]
    fn no_username_or_certificate_frames_another_source(
        name in "( from |6\\.6\\.6\\.6| port |1| ssh2|: |[a-z]| ){0,12}",
        id in "( from |6\\.6\\.6\\.6| port |1| ssh2|: |[a-z]| ){0,12}",
    ) {
        let message = format!(
            "Failed publickey for invalid user {name} from 203.0.113.7 port 5 ssh2: \
             RSA-CERT SHA256:x ID {id} (serial 0) CA RSA SHA256:y"
        );
        let read = sshd(&message);
        prop_assert_eq!(read.len(), 1);
        let source = read[0].3.as_deref();
        prop_assert!(source.is_none() || source == Some("203.0.113.7 5"), "{:?}", source);
    }
}
