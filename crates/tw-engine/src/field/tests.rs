//! The field table agrees with the event schema: every name is a JSON path of the events it
//! applies to, and holds the same value there.

#![allow(clippy::unwrap_used, reason = "test fixtures, a panic fails the test")]

use serde_json::Value as Json;
use tw_schema::{
    Action, Argv, AuthenticationTarget, Body, BrowserName, Category, Change, CommandLine,
    Container, ContainerId, ControlTarget, Device, DeviceId, DeviceKind, Event, EventId, Extension,
    ExtensionId, FileChange, FileKind, FileMode, FilePath, FileState, FileTarget, Hostname,
    Keyword, Origin, Outcome, PackageTarget, PortTarget, Privilege, Process, ProcessTarget,
    Protocol, RawText, Remote, RequestUri, Secret, Sign, SkillTarget, Source, Start, SystemChange,
    SystemName, Target, Timestamp, ToolName, Trace, Trap, UserName, WebRequest, Work,
};

use super::{Field, Value};

/// One event per category a rule can read, with every optional field present.
fn samples() -> Vec<(Category, Event)> {
    let actor = Process {
        pid: 4242,
        ppid: Some(1),
        uid: 1000,
        exe: FilePath::new("/usr/bin/bash").unwrap(),
    };
    let targets = [
        Target::Process(ProcessTarget {
            exe: FilePath::new("/bin/sh").unwrap(),
            argv: Argv::truncating(["sh", "-c", "id"]),
            start: Start {
                uid: Some(0),
                pid: None,
                script: Some(FilePath::new("/tmp/x.sh").unwrap()),
                fileless: true,
                gained_root: true,
                own_network: true,
                remote: Some(Remote::new("203.0.113.7".parse().unwrap(), Some(4444))),
                work: Some(Work::Busy),
                input: None,
                downloaded_from: Some(RawText::new("https://a.example/x").unwrap()),
                signed_by: Some(RawText::new("Example, Inc.").unwrap()),
            },
        }),
        Target::File(FileTarget {
            path: FilePath::new("/etc/shadow").unwrap(),
            secret: Some(Secret::Browser),
            scrambled: true,
            script: Some(FilePath::new("/tmp/x.py").unwrap()),
            assistant: Some(ToolName::new("Claude Code").unwrap()),
        }),
        Target::Authentication(AuthenticationTarget {
            service: Keyword::new("sshd").unwrap(),
            outcome: Outcome::Failure,
            user: UserName::new("root").unwrap(),
            method: Some(Keyword::new("password").unwrap()),
            source: Some(Remote::new("2001:db8::7".parse().unwrap(), Some(51234))),
        }),
        Target::Port(PortTarget {
            protocol: Protocol::Udp,
            address: "2001:db8::1".parse().unwrap(),
            number: 5353,
            is_new: true,
        }),
        Target::Skill(SkillTarget {
            path: FilePath::new("/home/a/.claude/skills/x").unwrap(),
            trap: Trap::HiddenCode,
            file: FilePath::new("/home/a/.claude/skills/x/run.mjs").unwrap(),
        }),
        Target::Package(PackageTarget {
            name: RawText::new("chalk@5.6.1").unwrap(),
            path: FilePath::new("/home/a/x/node_modules/chalk").unwrap(),
            trap: Trap::KnownMalicious,
            file: FilePath::new("/home/a/x/node_modules/chalk/package.json").unwrap(),
        }),
        Target::Control(ControlTarget {
            tool: ToolName::new("AnyDesk").unwrap(),
            is_new: true,
            is_found: true,
        }),
    ];
    let acts = targets.into_iter().map(|target| Body::Act {
        actor: actor.clone(),
        target,
    });
    let change = Body::FileChange(FileChange {
        path: FilePath::new("/etc/passwd").unwrap(),
        change: Change::Created {
            after: FileState {
                kind: FileKind::File,
                sha256: None,
                size: 0,
                mode: FileMode::new(0o644),
                uid: 0,
                gid: 0,
            },
        },
        privilege: Some(Privilege::Setuid),
    });
    let request = Body::WebRequest(WebRequest {
        log: FilePath::new("/var/log/nginx/access.log").unwrap(),
        source: Remote::new("203.0.113.7".parse().unwrap(), None),
        verb: None,
        uri: RequestUri::truncating("/.env"),
        status: 200,
        size: None,
        user_agent: None,
        sign: Some(Sign::SecretFile),
        is_fallback: true,
    });
    let said = |text: &str| Some(RawText::new(text).unwrap());
    let device = Body::Device(Device {
        port: Keyword::new("1-2").unwrap(),
        vendor_id: DeviceId::new(0x046d),
        product_id: DeviceId::new(0x00a1),
        vendor: said("Logitech"),
        product: said("Keyboard"),
        serial: said("0001"),
        kinds: DeviceKind::ALL.into_iter().collect(),
        is_new: true,
    });
    let system = Body::System(SystemChange {
        what: Trace::TaskCreated,
        name: Some(SystemName::truncating("Update")),
        exe: Some(FilePath::new(r"C:\Windows\System32\cmd.exe").unwrap()),
        pid: Some(7),
        command: Some(CommandLine::truncating("cmd /c x")),
        user: Some(UserName::truncating("al")),
        is_suspicious: true,
    });
    let extension = Body::Extension(Extension {
        browser: BrowserName::new("Chrome").unwrap(),
        id: ExtensionId::new("aaaa").unwrap(),
        name: said("X"),
        origin: Origin::Folder,
        sees_all: true,
        path: FilePath::new("/tmp/x").unwrap(),
    });
    acts.chain([change, request, device, system, extension])
        .map(|body| {
            let event = Event {
                id: EventId::generate(),
                time: Timestamp::from_unix_nanos(1_796_485_862_000_000_000).unwrap(),
                host: Hostname::new("srv-01").unwrap(),
                source: Source::new("test.sample").unwrap(),
                action: Action::new("sample").unwrap(),
                body,
                container: Some(Container {
                    id: ContainerId::new("c0ffee").unwrap(),
                }),
                caused_by: None,
                seals: Vec::new(),
            };
            (event.category(), event)
        })
        .collect()
}

#[test]
fn every_name_is_a_json_path_holding_the_same_value() {
    for (category, event) in samples() {
        let json: Json = serde_json::from_str(&event.to_json().unwrap()).unwrap();
        for field in Field::ALL {
            let value = field.value(&event);
            assert_eq!(
                value.is_some(),
                field.exists_in(category),
                "{field} in {category}"
            );
            let Some(value) = value else { continue };
            let found = field.name().split('.').fold(&json, |json, key| &json[key]);
            let expected = match value {
                Value::Bytes(bytes) => Json::from(std::str::from_utf8(bytes).unwrap()),
                Value::Integer(number) => Json::from(number),
                Value::Ip(ip) => Json::from(ip.to_string()),
                Value::Id(id) => Json::from(id.to_string()),
                Value::True => Json::from(true),
            };
            assert_eq!(found, &expected, "{field} in {category}");
        }
    }
}

#[test]
fn names_are_unique_and_found_back() {
    for field in Field::ALL {
        assert_eq!(Field::from_name(field.name()), Some(field));
    }
    assert_eq!(Field::from_name("target"), None);
}

#[test]
fn no_field_exists_in_log_events() {
    assert!(
        Field::ALL
            .into_iter()
            .all(|field| !field.exists_in(Category::Log))
    );
}

#[test]
fn the_attacker_chooses_what_is_said_and_never_what_is_seen() {
    let chosen: Vec<Field> = Field::ALL
        .into_iter()
        .filter(|field| field.is_attacker_chosen())
        .collect();
    assert_eq!(
        chosen,
        [
            Field::TargetUser,
            Field::TargetSourcePort,
            Field::TargetUri,
            Field::TargetVendor,
            Field::TargetProduct,
            Field::TargetSerial,
            Field::TargetPortNumber,
            Field::TargetRemotePort,
            Field::TargetName,
            Field::TargetCommand,
            Field::TargetId,
        ]
    );
}
