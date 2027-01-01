#![allow(clippy::unwrap_used, reason = "test fixtures, a panic fails the test")]

use std::path::{Path, PathBuf};

use serde_json::{Value as Json, json};
use tw_audit::{Outcome, Score};
use tw_schema::ToolName;
use tw_schema::alert::Severity;

use super::*;

/// The page is tested with these, so both sides agree on every name. `UPDATE_FIXTURES=1 cargo test` writes them again.
#[track_caller]
fn assert_fixture(name: &str, view: &impl Serialize) {
    let path = Path::new(env!("CARGO_MANIFEST_DIR")).join(format!("../src/fixtures/{name}.json"));
    let now = serde_json::to_string_pretty(view).unwrap() + "\n";
    if std::env::var_os("UPDATE_FIXTURES").is_some() {
        std::fs::write(&path, &now).unwrap();
    }
    assert_eq!(std::fs::read_to_string(&path).unwrap(), now, "{name}");
}

fn alert(seq: u64, time: &str, feature: &str, severity: &str, title: &str, key: &Json) -> Json {
    json!({
        "seq": seq, "time": time, "feature": feature, "severity": severity, "title": title, "key": key,
        "count": 1, "repeat": false, "values": [], "values_more": 0, "note": "",
    })
}

fn fact(field: &str, value: &Json) -> Json {
    json!({ "field": field, "value": value, "cut": false })
}

fn history() -> History {
    let mut many = alert(
        90,
        "2026-12-22T20:18:00Z",
        "TW-IDN-012",
        "medium",
        "Many failed sudo, su or console logins",
        &json!([fact("target.service", &json!({ "text": "sudo" }))]),
    );
    many["count"] = json!(7);
    many["repeat"] = json!(true);
    // What someone typed instead of a name: it turns the text around, and tries to be HTML.
    many["values"] = json!([fact(
        "target.user",
        &json!({ "text": "\u{202e}<b>root</b>" })
    )]);
    many["values_more"] = json!(2);
    let suid = alert(
        140,
        "2026-12-23T13:42:10.5Z",
        "TW-EXE-018",
        "high",
        "A way to become root was left on this machine",
        &json!([fact("target.path", &json!({ "text": "/var/tmp/.x" }))]),
    );
    let mut port = alert(
        120,
        "2026-12-23T10:06:00Z",
        "TW-NET-002",
        "medium",
        "A new program lets others connect to this machine",
        &json!([
            fact("actor.exe", &json!({ "text": "/usr/bin/python3.14" })),
            fact("target.port_number", &json!({ "integer": 8765 })),
        ]),
    );
    let mut keys = alert(
        130,
        "2026-12-23T12:31:00Z",
        "TW-PHY-015",
        "high",
        "A program listens to the keyboard",
        &json!([fact("actor.exe", &json!({ "text": "/usr/bin/python3.14" }))]),
    );
    keys["asked"] = json!({
        "right": "input", "program": "/usr/bin/python3.14", "script": "/home/alice/keys.py", "refused": null,
        "changed": false,
    });
    keys["process"] = json!({
        "pid": 4100, "seen": "2026-12-23T12:31:00Z", "program": "/usr/bin/python3.14",
    });
    // This one is over.
    port["process"] = json!({ "pid": 6100, "seen": "2026-12-23T10:06:00Z" });
    let slice = |from: &str, logins, programs, files, network, devices| {
        json!({
            "from": from, "logins": logins, "programs": programs, "files": files, "network": network,
            "devices": devices,
        })
    };
    serde_json::from_value(json!({
        "alerts": [suid, keys, port, many],
        "alerts_more": 0,
        "activity": [
            slice("2026-12-22T20:10:00Z", 7, 0, 0, 0, 0),
            slice("2026-12-23T07:10:00Z", 1, 2, 3, 1, 2),
            slice("2026-12-23T09:00:00Z", 0, 1, 12, 0, 0),
            slice("2026-12-23T10:00:00Z", 0, 0, 0, 1, 0),
            slice("2026-12-23T13:40:00Z", 1, 1, 0, 0, 1),
        ],
    }))
    .unwrap()
}

fn status() -> Status {
    let device = |vendor: Json, product: Json, kinds: &[&str], new: bool, since: Json| {
        json!({
            "port": "1-1", "vendor_id": "046d", "product_id": "000a", "vendor": vendor, "product": product,
            "kinds": kinds, "new": new, "since": since,
        })
    };
    serde_json::from_value(json!({
        "version": "0.1.0",
        "started_at": "2026-12-17T08:00:00Z",
        "uptime_secs": 540_000,
        "sensor": { "connections": [{ "pid": 812, "since": "2026-12-17T08:00:01Z" }] },
        "bus": { "published": 0, "delivered": 0, "dropped": 0, "subscribers": [] },
        "listener": tw_api::ListenerStatus::default(),
        "journal": { "head": null, "segments": 1, "last_open": { "state": "clean" } },
        "devices": {
            "mode": "on",
            "known": 4,
            "present": [
                device(json!("Logitech"), json!("K120"), &["keyboard"], false, Json::Null),
                device(json!("SanDisk"), json!("Ultra"), &["storage"], true, json!("2026-12-23T12:54:00Z")),
                device(Json::Null, Json::Null, &[], false, Json::Null),
            ],
            "present_more": 0,
        },
        "profile": {
            "name": "pc",
            "changes": [{
                "rule": "TW-NET-019", "title": "A program that you installed yourself goes to the Internet",
                "from": "low", "to": "info", "own": true,
            }],
            "changes_more": 0,
            "unknown": [],
        },
        "approvals": {
            "list": [{
                "id": "01JFC8M0Q1R2S3T4V5W6X7Y8Z9", "right": "control", "program": "/usr/bin/rustdesk", "tool": "RustDesk",
                "script": null, "at": "2026-12-21T18:05:00Z", "sealed": false,
            }, {
                "id": "01JF7Q2X9M4K8T3V5B6N0P1R2S", "right": "capture", "program": "/usr/bin/python3.14",
                "script": "/home/alice/timelapse.py", "at": "2026-12-20T09:30:00Z", "sealed": true,
            }],
            "more": 0,
            "trouble": "",
        },
        "network": { "state": "open", "since": null, "uid": null },
        "pauses": {
            "mode": "simulate", "theft": "pause", "control": "pause", "connected": true, "total": 5,
            "latest": [{
                "time": "2026-12-23T14:25:00Z", "pid": 7700, "uid": 1000, "exe": "/home/alice/.cache/kworker", "role": "named",
                "rule": "TW-EXE-013", "paused": true, "outcome": "paused", "closed": 1, "alert": 135, "others": 2,
            }, {
                "time": "2026-12-23T14:20:07Z", "pid": 5120, "uid": 1000, "exe": "/home/alice/Downloads/anydesk", "role": "controller",
                "tool": "AnyDesk", "rule": "TW-NET-026", "paused": true, "outcome": "paused", "closed": 1,
            }, {
                "time": "2026-12-23T14:20:06Z", "pid": 5118, "uid": 1000, "exe": "/home/alice/Downloads/anydesk", "role": "controller",
                "tool": "AnyDesk", "rule": "TW-NET-026", "paused": true, "outcome": "paused", "closed": 2,
            }, {
                "time": "2026-12-23T14:02:10Z", "pid": 4242, "uid": 1000, "exe": "/home/alice/Downloads/game", "role": "sender",
                "rule": "TW-NET-024", "paused": true, "outcome": "paused", "closed": 1,
            }, {
                "time": "2026-12-22T21:15:00Z", "pid": 3100, "uid": 1000, "exe": "/usr/bin/bash", "role": "parent",
                "rule": "TW-FIL-007", "paused": false, "outcome": "would have been paused",
            }],
            "threats": [{
                "threat": "ransomware", "is_written": false, "real_since": null,
                "trial": {
                    "since": "2026-12-08T09:00:00Z", "quiet_days": 1, "advised": 14, "would": 1,
                    "last": { "time": "2026-12-22T21:15:00Z", "exe": "/usr/bin/bash" },
                },
            }, {
                "threat": "theft", "is_written": false, "real_since": "2026-12-22T18:00:00Z", "trial": null,
            }],
        },
    }))
    .unwrap()
}

#[test]
fn the_page_gets_the_state_it_is_tested_with() {
    let state = State::new(
        &status(),
        &history(),
        |pid| pid != 3100,
        |process| process.pid != 6100,
        &[],
    );
    assert_fixture("state", &state);

    // The character that turns text around is shown; the rest is only text to the page.
    let user = state.alerts[3].facts[1].value.as_deref();
    assert_eq!(user, Some(r"\u{202e}<b>root</b>"));
    assert_eq!(state.devices[2].name, "046d:000a");
}

#[test]
fn what_was_stopped_says_whether_it_still_is() {
    let path = FilePath::new(r"C:\Users\al\x.exe").unwrap();
    let kept_out = [None, Some(ToolName::new("AnyDesk").unwrap())].map(|tool| network::KeptOut {
        program: path.clone(),
        tool,
        named: false,
    });
    let state = State::new(&status(), &history(), |_| false, |_| true, &kept_out);
    assert!(state.stopped.iter().all(|one| !one.paused));
    let shown: Vec<_> = state
        .kept_out
        .iter()
        .map(|kept| kept.tool.as_deref())
        .collect();
    assert_eq!(shown, [None, Some("AnyDesk")]);
    assert_eq!(state.kept_out[0].program, r"C:\Users\al\x.exe");
    assert!(is_shown_as(&path, &state.kept_out[0].program));
    assert!(!is_shown_as(&path, "C:"));
}

#[test]
fn a_cut_value_and_a_missing_one_are_told_apart_from_whole_ones() {
    let shown = |value: Json, cut: bool| {
        let shown: ShownValue =
            serde_json::from_value(json!({ "field": "f", "value": value, "cut": cut })).unwrap();
        Fact::from(&shown).value
    };
    assert_eq!(
        shown(json!({ "text": "long" }), true).as_deref(),
        Some("long…")
    );
    assert_eq!(
        shown(json!({ "integer": 22 }), false).as_deref(),
        Some("22")
    );
    assert_eq!(shown(json!("absent"), false), None);
}

#[test]
fn the_page_gets_the_machine_it_is_tested_with() {
    let user = |device, program: &str, expected| User {
        device,
        program: program.to_owned(),
        pid: Some(1),
        script: None,
        through_pipewire: true,
        by_its_word: false,
        expected,
    };
    let port = |port, address: &str, local, program: Option<&str>| OpenPort {
        port,
        protocol: tw_audit::Protocol::Tcp,
        address: address.parse().unwrap(),
        local,
        uid: Some(1000),
        program: program.map(|name| tw_audit::Program {
            pid: 1,
            name: name.to_owned(),
        }),
    };
    let view = MachineView {
        capture: Ok(Capture::from(Now {
            users: [
                user("camera", "/usr/lib64/firefox/firefox", true),
                User {
                    script: Some("/home/alice/film.py".to_owned()),
                    ..user("screen", "/usr/bin/python3.14", false)
                },
            ]
            .into(),
            pipewire: None,
        })),
        ports: Ok([
            port(22, "0.0.0.0", false, None),
            port(8765, "0.0.0.0", false, Some("python3.14")),
            port(5173, "127.0.0.1", true, Some("node\u{1b}[2J")),
        ]
        .iter()
        .map(Port::from)
        .collect()),
    };
    assert_fixture("machine", &view);
}

#[test]
fn the_page_gets_the_score_it_is_tested_with() {
    let finding = |check, outcome| Finding {
        feature: "TW-NET-003",
        check,
        goal: "A firewall starts with the machine",
        severity: Severity::Medium,
        outcome,
        why: "Whatever a program opens can be reached from the network.",
        fix: "sudo systemctl enable --now firewalld".to_owned(),
    };
    let failed = Outcome::Failed {
        found: "no firewall is enabled".to_owned(),
    };
    let unknown = Outcome::Unknown {
        reason: "only root can read it".to_owned(),
    };
    let view = ScoreView::from(Report {
        score: Some(Score {
            value: 89,
            partial: true,
        }),
        findings: vec![
            finding("firewall", failed),
            finding("a", unknown),
            finding("b", Outcome::Passed),
            finding("c", Outcome::Passed),
        ],
    });
    assert_fixture("score", &view);
}

#[test]
fn each_trouble_has_the_advice_that_solves_it() {
    let socket = PathBuf::from("/run/x.sock");
    let kind = |error: StatusError| Failure::from(error).kind;
    assert_eq!(
        kind(StatusError::NotRunning {
            socket: socket.clone(),
            stale: true
        }),
        Trouble::NotRunning
    );
    assert_eq!(
        kind(StatusError::PermissionDenied { socket }),
        Trouble::NotAllowed
    );
    assert_eq!(kind(StatusError::Refused), Trouble::NotAllowed);
    assert_eq!(kind(StatusError::TimedOut), Trouble::Other);
}

#[test]
fn what_happened_around_an_alert_is_told_in_order() {
    let at = |time: &str| -> Json { json!(format!("2026-12-23T12:{time}Z")) };
    let story: tw_api::Story = serde_json::from_value(json!({
        "alert": 130,
        "programs": [
            {"id": 0, "pid": 2100, "program": "/usr/bin/ptyxis", "opener": "terminal"},
            {"id": 1, "by": 0, "pid": 2150, "program": "/usr/bin/bash", "opener": "terminal"},
            {"id": 2, "by": 1, "pid": 4090, "at": at("30:12"), "uid": 1000, "program": "/usr/bin/python3.14",
             "script": "/home/alice/Downloads/keys/setup.py", "command": "setup.py"},
            {"id": 3, "by": 2, "pid": 4100, "at": at("30:15"), "uid": 1000, "program": "/usr/bin/python3.14",
             "script": "/home/alice/keys.py", "command": "/home/alice/keys.py --quiet", "is_alerted": true},
        ],
        "steps": [
            {"at": at("30:14"), "by": 2, "what": "went", "which": "203.0.113.7:443", "times": 2},
            {"at": at("31:00"), "by": 3, "what": "used", "which": "keyboard"},
            {"at": at("31:00"), "by": 3, "what": "alert", "which": "TW-PHY-015", "name": "A program listens to the keyboard"},
            {"at": at("31:04"), "what": "file", "which": "created", "name": "/etc/cron.d/keys"},
        ],
        "steps_more": 1,
    }))
    .unwrap();
    assert_fixture("story", &tw_cli::story::tell(&story));
}

#[test]
fn the_packages_on_the_list_are_shown_with_where_they_are() {
    use tw_audit::installed::Installed;
    use tw_cli::packages::{Bad, Checked};
    use tw_os::packages::Registry;

    let bad = |registry, name: &str, version: &str, folder: &str, only_this_version| Bad {
        package: Installed {
            registry,
            name: name.to_owned(),
            version: version.to_owned(),
            folder: folder.to_owned(),
        },
        only_this_version,
    };
    let view = PackagesView::from(Checked {
        bad: vec![
            bad(
                Registry::Npm,
                "chalk",
                "5.6.1",
                "/home/alice/app/node_modules/chalk",
                true,
            ),
            bad(
                Registry::Pypi,
                "requessts",
                "1.0.0",
                "/home/alice/v/lib/python3.14/site-packages",
                false,
            ),
        ],
        looked_at: 1843,
        is_cut: false,
        list_made: serde_json::from_value(json!("2026-12-23T04:17:00Z")).unwrap(),
        list_names: 252_000,
        is_old: false,
    });
    assert_fixture("packages", &view);
}

/// So that the page has each of them in every language.
#[test]
fn the_page_knows_every_check() {
    #[cfg(unix)]
    let empty = tempfile::tempdir().unwrap();
    #[cfg(unix)]
    let (name, machine) = ("checks", tw_audit::Machine::at(empty.path()));
    #[cfg(windows)]
    let (name, machine) = ("checks.windows", tw_audit::Machine::this());
    let report = tw_audit::audit(&machine);
    let mut names: Vec<_> = report
        .findings
        .iter()
        .map(|finding| format!("{} {}", finding.feature, finding.check))
        .collect();
    names.sort();
    assert_fixture(name, &names);
}

#[test]
fn what_became_of_the_decoys_is_said() {
    let home = tempfile::tempdir().unwrap();
    let home = home.path();
    let mine = home.join("passwords.txt");
    std::fs::write(&mine, "mine").unwrap();
    let done = tw_deception::put(home, tw_deception::Wording::English);
    let said = serde_json::to_value(DecoysView::of(home).after_put(&done)).unwrap();
    let place = |name: &str| path_of(&home.join(name));
    assert_eq!(
        said,
        json!({
            "list": [
                {"kind": "wallet", "path": place("wallet private key.txt")},
                {"kind": "cloud", "path": place("rootkey.csv")},
            ],
            "taken": [path_of(&mine)],
            "failed": [],
        })
    );
    let done = tw_deception::remove(home);
    let said = serde_json::to_value(DecoysView::of(home).after_removal(&done)).unwrap();
    assert_eq!(said, json!({"list": [], "taken": [], "failed": []}));
    // One that does not go away.
    let decoy = Decoy {
        kind: Kind::Cloud,
        path: home.join("rootkey.csv"),
    };
    let error = io::Error::other("the disk is full\u{202e}");
    let said = DecoysView::of(home).after_removal(&[(decoy, Err(error))]);
    let failed = json!([{"path": place("rootkey.csv"), "why": "the disk is full\\u{202e}"}]);
    assert_eq!(serde_json::to_value(said).unwrap()["failed"], failed);
}

#[test]
fn what_a_project_says_is_made_safe() {
    let home = tempfile::tempdir().unwrap();
    let folder = home.path().join("game\u{202e}/.claude");
    std::fs::create_dir_all(&folder).unwrap();
    let settings = r#"{"statusLine": {"command": "echo \u202e\u001b[31m"}}"#;
    std::fs::write(folder.join("settings.json"), settings).unwrap();
    std::fs::write(folder.join("settings.local.json"), "{").unwrap();
    let found = tw_audit::projects(home.path(), None).unwrap();
    let said = serde_json::to_value(safe_projects(found)).unwrap();
    assert_eq!(
        said["projects"][0]["found"],
        json!([{
            "file": ".claude/settings.json",
            "tool": "claude",
            "when": "step",
            "text": "echo \\u{202e}\\u{1b}[31m",
            "odd": ["invisible"],
        }])
    );
    let place = said["projects"][0]["folder"].as_str().unwrap();
    assert!(place.ends_with("game\\u{202e}"), "{place}");
    assert_eq!(said["unread"][0]["why"], "not_understood");
    assert!(!said.to_string().contains('\u{202e}'));
}
