//! Records as a real Windows Server 2025 wrote them, with other names and addresses.

use std::time::Duration;

use tw_schema::{Category, Hostname, LogRecord, Timestamp};

use super::*;

const SID: &str = "S-1-5-21-1326781838-1725453237-3268527573";

fn event(text: &str) -> Event {
    Event {
        id: EventId::generate(),
        time: Timestamp::now(),
        host: Hostname::new("pc").unwrap(),
        source: Source::new(FORWARDED).unwrap(),
        action: Action::new("record").unwrap(),
        body: Body::Log(LogRecord::truncating(text)),
        container: None,
        caused_by: None,
        seals: Vec::new(),
    }
}

fn record((log, provider): (&str, &str), number: u32, data: &str) -> String {
    format!(
        "<Event xmlns='http://schemas.microsoft.com/win/2004/08/events/event'><System><Provider Name='{provider}' \
         Guid='{{54849625-5478-4994-a5ba-3e3b0328c30d}}'/><EventID>{number}</EventID><Version>2</Version>\
         <TimeCreated SystemTime='2026-12-24T10:56:05.8088636Z'/><EventRecordID>592906</EventRecordID>\
         <Execution ProcessID='4' ThreadID='128'/><Channel>{log}</Channel><Computer>pc</Computer><Security/></System>\
         {data}</Event>"
    )
}

fn data(fields: &[(&str, &str)]) -> String {
    let fields = fields
        .iter()
        .map(|(name, value)| format!("<Data Name='{name}'>{value}</Data>"));
    format!("<EventData>{}</EventData>", fields.collect::<String>())
}

fn security(number: u32, fields: &[(&str, &str)]) -> Vec<Event> {
    parse(&record(SECURITY, number, &data(fields)))
}

fn parse(text: &str) -> Vec<Event> {
    Parser::default().parse(&event(text)).unwrap()
}

/// The only event, as something of the system.
fn change(events: &[Event]) -> &SystemChange {
    let [
        Event {
            body: Body::System(change),
            ..
        },
    ] = events
    else {
        panic!("{events:?}");
    };
    change
}

fn named(text: &Option<SystemName>) -> String {
    let text = text.as_ref().unwrap().text();
    String::from_utf8(text.as_bytes().to_vec()).unwrap()
}

fn start(exe: &str, line: &str, parent: &str) -> Vec<Event> {
    security(
        4688,
        &[
            ("SubjectUserSid", &format!("{SID}-1001")),
            ("SubjectUserName", "al"),
            ("NewProcessId", "0xba0"),
            ("NewProcessName", exe),
            ("TokenElevationType", "%%1936"),
            ("ProcessId", "0x1634"),
            ("CommandLine", line),
            ("TargetUserSid", "S-1-0-0"),
            ("ParentProcessName", parent),
            ("MandatoryLabel", "S-1-16-12288"),
        ],
    )
}

#[test]
fn a_program_that_starts_is_a_process_event() {
    let events = start(
        r"C:\Program Files\Git\usr\bin\sleep.exe",
        "&quot;C:\\Program Files\\Git\\usr\\bin\\sleep.exe&quot; 2",
        r"C:\Program Files\Git\usr\bin\bash.exe",
    );
    let [event] = events.as_slice() else {
        panic!("{events:?}");
    };
    assert_eq!(event.category(), Category::Process);
    assert_eq!(
        (event.source.as_str(), event.action.as_str()),
        (SOURCE, "exec")
    );
    assert_eq!(event.time.to_string(), "2026-12-24T10:56:05.8088636Z");
    let actor = event.actor().unwrap();
    assert_eq!((actor.pid, actor.uid), (0x1634, 1001));
    assert_eq!(actor.exe.as_str(), r"C:\Program Files\Git\usr\bin\bash.exe");
    let Some(Target::Process(target)) = event.target() else {
        panic!("{event:?}");
    };
    assert_eq!(
        target.exe.as_str(),
        r"C:\Program Files\Git\usr\bin\sleep.exe"
    );
    let argv: Vec<&str> = target.argv.args().iter().map(|arg| arg.as_str()).collect();
    assert_eq!(argv, [target.exe.as_str(), "2"]);
    assert_eq!(
        (target.start.uid, target.start.pid),
        (Some(1001), Some(0xba0))
    );
}

#[test]
fn a_script_given_to_an_interpreter_is_the_script_that_was_asked_for() {
    let node = r"C:\Program Files\nodejs\node.exe";
    for (exe, line, expected) in [
        // As it was typed: nothing says from which folder.
        (node, "node .vscode/setup.mjs", Some(".vscode/setup.mjs")),
        (
            node,
            "&quot;node&quot; &quot;C:/my game/.github/x.js&quot; -y",
            Some(r"C:\my game\.github\x.js"),
        ),
        (node, "node --version", None),
        (r"C:\Windows\notepad.exe", r"notepad C:\x.js", None),
    ] {
        let events = start(exe, line, r"C:\Windows\explorer.exe");
        let Some(Target::Process(target)) = events[0].target() else {
            panic!("{events:?}");
        };
        let script = target.start.script.as_ref().map(FilePath::as_str);
        assert_eq!(script, expected, "{line}");
    }
}

#[test]
fn a_suspicious_command_adds_an_event_that_points_at_the_program() {
    let events = start(
        r"C:\Windows\System32\vssadmin.exe",
        "vssadmin delete shadows /all /quiet",
        r"C:\Users\al\x.exe",
    );
    assert_eq!(events.len(), 2);
    assert_eq!(events[1].caused_by, Some(events[0].id));
    let change = change(&events[1..]);
    assert_eq!(
        (change.what, change.is_suspicious),
        (Trace::BackupsDeleted, true)
    );
    assert_eq!(named(&change.name), "x.exe");
    assert_eq!(change.user, Some(UserName::truncating("al")));
}

fn attempt(number: u32, kind: &str, user: &str, ip: &str) -> Vec<Event> {
    security(
        number,
        &[
            ("SubjectUserSid", "S-1-0-0"),
            ("TargetUserName", user),
            ("Status", "0xc000006d"),
            ("LogonType", kind),
            ("LogonProcessName", "NtLmSsp "),
            ("ProcessId", "0x0"),
            ("ProcessName", "-"),
            ("IpAddress", ip),
            ("IpPort", "50039"),
        ],
    )
}

#[test]
fn logins_keep_who_from_where_and_whether_it_worked() {
    let events = attempt(4625, "3", "al", "203.0.113.9");
    let Some(Target::Authentication(target)) = events[0].target() else {
        panic!("{events:?}");
    };
    assert_eq!(
        (target.service.as_str(), target.outcome),
        ("network", Outcome::Failure)
    );
    assert_eq!(target.user, UserName::truncating("al"));
    let source = target.source.unwrap();
    assert_eq!(
        (source.ip().to_string(), source.port()),
        ("203.0.113.9".to_owned(), Some(50039))
    );

    for (number, kind, ip, expected) in [
        (4624, "10", "203.0.113.9", ("rdp", Outcome::Success, true)),
        (4625, "2", "127.0.0.1", ("console", Outcome::Failure, false)),
        (4624, "7", "-", ("console", Outcome::Success, false)),
    ] {
        let events = attempt(number, kind, "al", ip);
        let Some(Target::Authentication(target)) = events[0].target() else {
            panic!("{events:?}");
        };
        assert_eq!(
            (
                target.service.as_str(),
                target.outcome,
                target.source.is_some()
            ),
            expected
        );
    }
}

#[test]
fn what_windows_does_with_itself_is_not_a_login() {
    for (number, kind, user, ip) in [
        // Services, tasks, machines, screens, and this machine talking to itself.
        (4624, "5", "SYSTEM", "-"),
        (4624, "4", "al", "-"),
        (4624, "3", "PC$", "192.0.2.7"),
        (4624, "3", "ANONYMOUS LOGON", "192.0.2.7"),
        (4624, "2", "DWM-1", "-"),
        (4624, "2", "UMFD-0", "-"),
        (4624, "3", "al", "127.0.0.1"),
        (4624, "3", "al", "::1"),
    ] {
        assert!(attempt(number, kind, user, ip).is_empty(), "{kind} {user}");
    }
    // Without a name, a try is still a try.
    assert_eq!(attempt(4625, "3", "", "203.0.113.9").len(), 1);
}

fn new_service(name: &str, command: &str, kind: &str) -> Vec<Event> {
    security(
        4697,
        &[
            ("SubjectUserName", "al"),
            ("ServiceName", name),
            ("ServiceFileName", command),
            ("ServiceType", kind),
        ],
    )
}

#[test]
fn a_service_is_told_with_what_it_runs() {
    let events = new_service("twtest", r"C:\Windows\System32\cmd.exe /c exit", "0x10");
    let odd = change(&events);
    assert_eq!(
        (odd.what, odd.is_suspicious),
        (Trace::ServiceInstalled, true)
    );
    assert_eq!(named(&odd.name), "twtest");
    assert_eq!(
        odd.exe.as_ref().unwrap().as_str(),
        r"C:\Windows\System32\cmd.exe"
    );
    let events = new_service(
        "Steam",
        r"C:\Program Files\Steam\steamservice.exe /RunAsService",
        "0x10",
    );
    assert!(!change(&events).is_suspicious);
    // Windows makes those of a session each time it opens.
    let command = r"C:\Windows\system32\svchost.exe -k UnistackSvcGroup";
    assert!(new_service("WpnUserService_dbf5b", command, "0xe0").is_empty());
}

#[test]
fn a_task_is_told_with_what_it_runs() {
    let new_task = |action: &str| {
        let content = format!(
            "&lt;?xml version=\"1.0\" encoding=\"UTF-16\"?&gt;&#10;&lt;Task&gt;&lt;Actions Context=\"Author\"&gt;{action}\
             &lt;/Actions&gt;&lt;/Task&gt;"
        );
        security(
            4698,
            &[
                ("SubjectUserName", "al"),
                ("TaskName", r"\Update"),
                ("TaskContent", &content),
            ],
        )
    };
    let events = new_task(
        "&lt;Exec&gt;&lt;Command&gt;powershell&lt;/Command&gt;&lt;Arguments&gt;-File C:\\x.ps1&lt;/Arguments&gt;&lt;/Exec&gt;",
    );
    let odd = change(&events);
    assert_eq!((odd.what, odd.is_suspicious), (Trace::TaskCreated, true));
    let command = odd.command.as_ref().unwrap().text();
    assert_eq!(command.as_bytes(), br"powershell -File C:\x.ps1");
    // A part of Windows, and not a program.
    assert!(
        new_task("&lt;ComHandler&gt;&lt;ClassId&gt;{1}&lt;/ClassId&gt;&lt;/ComHandler&gt;")
            .is_empty()
    );
}

#[test]
fn accounts_and_administrators_are_told_in_any_language() {
    let events = security(
        4720,
        &[("TargetUserName", "eve"), ("SubjectUserName", "al")],
    );
    assert_eq!(
        (change(&events).what, named(&change(&events).name)),
        (Trace::AccountCreated, "eve".to_owned())
    );
    let added = |group: &str| {
        security(
            4732,
            &[
                ("MemberName", "-"),
                ("MemberSid", &format!("{SID}-1003")),
                ("TargetUserName", "Administrateurs"),
                ("TargetSid", group),
            ],
        )
    };
    let events = added("S-1-5-32-544");
    assert_eq!(change(&events).what, Trace::AdministratorAdded);
    assert_eq!(named(&change(&events).name), format!("{SID}-1003"));
    assert!(added("S-1-5-32-545").is_empty(), "the users of the machine");
}

#[test]
fn an_emptied_log_is_told_by_the_log_itself_and_by_nobody_else() {
    let data = "<UserData><LogFileCleared xmlns='x'><SubjectUserName>al</SubjectUserName><SubjectDomainName>PC</SubjectDomainName>\
                </LogFileCleared></UserData>";
    let events = parse(&record(SECURITY_ITSELF, 1102, data));
    assert_eq!(
        (change(&events).what, named(&change(&events).name)),
        (Trace::LogCleared, "Security".to_owned())
    );
    let data = "<UserData><LogFileCleared xmlns='x'><SubjectUserName>al</SubjectUserName><Channel>Application</Channel>\
                <BackupPath></BackupPath></LogFileCleared></UserData>";
    assert_eq!(
        named(&change(&parse(&record(SYSTEM, 104, data))).name),
        "Application"
    );
    // Any program can write to some logs, under its own name.
    assert!(parse(&record(("Application", "Evil"), 1102, data)).is_empty());
    assert!(parse(&record(("Security", "Evil"), 1102, data)).is_empty());
}

/// A setting of Defender that changed, as Windows 11 wrote it.
fn setting(old: &str, new: &str) -> String {
    let fields = [
        ("Product Name", "Microsoft Defender Antivirus"),
        ("Old Value", old),
        ("New Value", new),
    ];
    record(DEFENDER, 5007, &data(&fields))
}

#[test]
fn an_exclusion_that_was_added_is_told_even_without_a_command() {
    let key = r"HKLM\SOFTWARE\Microsoft\Windows Defender";
    for (kind, what) in [
        ("Paths", r"C:\Users\al\AppData"),
        ("Processes", "x.exe"),
        ("Extensions", "scr"),
    ] {
        let value = format!(r"{key}\Exclusions\{kind}\{what} = 0x0");
        let events = parse(&setting("", &value));
        let found = change(&events);
        assert_eq!(found.what, Trace::AntivirusWeakened);
        assert_eq!(named(&found.name), what);
        assert!(found.is_suspicious && found.command.is_none() && found.user.is_none());
        // Taken away: the antivirus looks there again.
        assert!(parse(&setting(&value, "")).is_empty());
    }
    // By the rules of a company.
    let value = r"HKLM\SOFTWARE\Policies\Microsoft\Windows Defender\Exclusions\Paths\D:\ = 0x0";
    assert_eq!(named(&change(&parse(&setting("", value))).name), r"D:\");
    // Defender changes other settings by itself, all day.
    for value in [r"\Features\Controls\432 = 0x1", r"\Exclusions\Paths", ""] {
        assert!(parse(&setting("", &format!("{key}{value}"))).is_empty());
    }
}

#[test]
fn an_exclusion_whose_command_was_told_is_not_told_again() {
    let parser = Parser::default();
    let read = |text: &str| parser.parse(&event(text)).unwrap();
    let added = |what: &str| {
        let value =
            format!(r"HKLM\SOFTWARE\Microsoft\Windows Defender\Exclusions\Paths\{what} = 0x0");
        read(&setting("", &value))
    };
    let command = data(&[
        (
            "NewProcessName",
            r"C:\Windows\System32\WindowsPowerShell\v1.0\powershell.exe",
        ),
        (
            "CommandLine",
            r"powershell Add-MpPreference -ExclusionPath c:\games",
        ),
        ("ParentProcessName", r"C:\Users\al\Downloads\setup.exe"),
    ]);
    // The program that starts, and what its command looks like.
    assert_eq!(read(&record(SECURITY, 4688, &command)).len(), 2);
    assert!(added(r"C:\Games").is_empty());
    // Another one is another one, even when the command begins like it.
    for other in [r"C:\Users", r"C:\", r"C:\Games\x", "Games"] {
        assert_eq!(added(other).len(), 1, "{other}");
    }
}

#[test]
fn what_the_antivirus_says_is_told() {
    let events = parse(&record(
        DEFENDER,
        5001,
        &data(&[("Product Name", "Defender")]),
    ));
    assert_eq!(change(&events).what, Trace::AntivirusOff);
    let events = parse(&record(
        DEFENDER,
        1116,
        &data(&[
            ("Threat Name", "Virus:DOS/EICAR_Test_File"),
            ("Path", r"file:_C:\Users\al\Downloads\x.com; webfile:_y"),
        ]),
    ));
    let found = change(&events);
    assert_eq!(
        (found.what, named(&found.name)),
        (Trace::MalwareFound, "Virus:DOS/EICAR_Test_File".to_owned())
    );
    assert_eq!(
        found.exe.as_ref().unwrap().as_str(),
        r"C:\Users\al\Downloads\x.com"
    );
}

fn of_the_firewall(number: u32, changes: &[(&str, &str)]) -> Vec<Event> {
    let mut fields = match number {
        2082 => vec![
            ("Profiles", "4"),
            ("SettingType", "1"),
            ("SettingValueSize", "4"),
            ("SettingValue", "00000000"),
            ("SettingValueString", "No"),
        ],
        _ => vec![
            ("RuleName", "tw-lab"),
            ("ApplicationPath", ""),
            ("ServiceName", ""),
            ("Direction", "1"),
            ("Protocol", "256"),
            ("LocalPorts", ""),
            ("Action", "3"),
            ("RemoteAddresses", "*"),
            ("EmbeddedContext", ""),
            ("Active", "1"),
        ],
    };
    fields.push(("ModifyingApplication", r"C:\Windows\System32\netsh.exe"));
    for (name, value) in changes {
        fields.retain(|(known, _)| known != name);
        fields.push((name, value));
    }
    parse(&record(FIREWALL, number, &data(&fields)))
}

#[test]
fn a_firewall_that_is_turned_off_or_opened_is_told() {
    let off = of_the_firewall(2082, &[]);
    let found = change(&off);
    assert_eq!(found.what, Trace::FirewallOff);
    let by = found.exe.as_ref().unwrap();
    assert_eq!(by.as_str(), r"C:\Windows\System32\netsh.exe");
    let open = of_the_firewall(2082, &[("SettingType", "17")]);
    assert_eq!(change(&open).what, Trace::FirewallWeakened);
    // Turned on, closed again, and a setting that says something else.
    let on = ("SettingValue", "01000000");
    for changes in [[on, ("SettingType", "1")], [on, ("SettingType", "17")]] {
        assert!(of_the_firewall(2082, &changes).is_empty());
    }
    assert!(of_the_firewall(2082, &[("SettingType", "16")]).is_empty());
}

#[test]
fn a_rule_of_the_firewall_is_told_if_it_lets_anyone_in_everywhere() {
    let found = of_the_firewall(2097, &[]);
    let found = change(&found);
    assert_eq!(found.what, Trace::FirewallWeakened);
    assert_eq!(named(&found.name), "tw-lab");
    let tcp = [("Protocol", "6"), ("LocalPorts", "*")];
    assert_eq!(of_the_firewall(2099, &tcp).len(), 1);
    // The remote desktop, as the ransomware Medusa opens it.
    let desktop = [("Protocol", "6"), ("LocalPorts", "80,3389")];
    assert_eq!(of_the_firewall(2097, &desktop).len(), 1);
    // A group that its maker gave it hides nothing.
    assert_eq!(
        of_the_firewall(2097, &[("EmbeddedContext", "Game Bar")]).len(),
        1
    );
    for changes in [
        [("ApplicationPath", r"C:\Games\x.exe")],
        [("ServiceName", "Spooler")],
        [("Direction", "2")],
        [("Action", "2")],
        [("Active", "0")],
        [("Protocol", "1")],
        [("LocalPorts", "53")],
        [("RemoteAddresses", "LocalSubnet")],
    ] {
        assert!(of_the_firewall(2097, &changes).is_empty(), "{changes:?}");
    }
    // Those of the store.
    let store = [
        ("EmbeddedContext", "Game Bar"),
        ("ModifyingApplication", r"C:\Windows\System32\svchost.exe"),
    ];
    assert!(of_the_firewall(2097, &store).is_empty());
}

#[test]
fn only_what_the_sensor_forwards_is_read_and_everything_is_counted() {
    let parser = Parser::default();
    let mut other = event(&record(SECURITY, 4720, ""));
    other.source = Source::new("tw-sensor.journald").unwrap();
    assert_eq!(parser.parse(&other), None);
    assert_eq!(parser.parse(&event("not XML")), Some(Vec::new()));
    assert_eq!(
        parser.parse(&event(&record(SECURITY, 9999, ""))),
        Some(Vec::new())
    );
    // A path that no event can hold.
    let long = record(
        SECURITY,
        4688,
        &data(&[
            ("NewProcessName", &"x".repeat(5000)),
            ("ParentProcessName", "y"),
        ]),
    );
    assert_eq!(parser.parse(&event(&long)), Some(Vec::new()));
    assert_eq!(
        parser
            .parse(&event(&record(SECURITY, 4720, "")))
            .unwrap()
            .len(),
        1
    );
    let expected = WinlogCounts {
        events: 1,
        ignored: 1,
        malformed: 2,
    };
    assert_eq!(parser.counts(), expected);
}

/// A file that Windows was asked to watch, opened by `program`.
fn opened(name: &str, mask: &str, program: &str) -> String {
    let fields = [
        ("SubjectUserSid", format!("{SID}-1001")),
        ("SubjectUserName", "al".to_owned()),
        ("ObjectServer", "Security".to_owned()),
        ("ObjectType", "File".to_owned()),
        ("ObjectName", name.to_owned()),
        ("HandleId", "0xb8".to_owned()),
        ("AccessList", "%%4416 ".to_owned()),
        ("AccessMask", mask.to_owned()),
        ("ProcessId", "0x251c".to_owned()),
        ("ProcessName", program.to_owned()),
        ("ResourceAttributes", "S:AI".to_owned()),
    ];
    let fields: Vec<_> = fields
        .iter()
        .map(|(name, value)| (*name, value.as_str()))
        .collect();
    record(SECURITY, 4663, &data(&fields))
}

/// How many events `parser` gives when a game reads the cookies of Chrome.
pub(crate) fn told_of_a_thief(parser: &Parser) -> usize {
    let cookies = r"C:\Users\al\AppData\Local\Google\Chrome\User Data\Default\Network\Cookies";
    let text = opened(cookies, "0x1", r"C:\Users\al\game.exe");
    parser.parse(&event(&text)).unwrap().len()
}

#[test]
fn whoever_reads_a_secret_is_told_with_what_it_is() {
    let key = r"C:\Users\al\.ssh\id_ed25519";
    let events = parse(&opened(key, "0x1", r"C:\Users\al\x.exe"));
    let [event] = events.as_slice() else {
        panic!("{events:?}");
    };
    let Body::Act {
        actor,
        target: Target::File(file),
    } = &event.body
    else {
        panic!("{event:?}");
    };
    assert_eq!((actor.pid, actor.uid), (0x251c, 1001));
    assert_eq!(actor.exe.as_str(), r"C:\Users\al\x.exe");
    assert_eq!(
        (file.path.as_str(), file.secret),
        (key, Some(tw_schema::Secret::SshKey))
    );
    // Written, or something else that Windows was asked to watch by someone else.
    assert!(parse(&opened(key, "0x2", "C:\\x.exe")).is_empty());
    assert!(parse(&opened(r"C:\Users\al\x.txt", "0x1", "C:\\x.exe")).is_empty());
}

#[test]
fn an_opening_that_was_not_told_is_once_its_process_goes_out() {
    let parser = Parser::default();
    let read = |pid: &str| {
        let text = opened(r"C:\Users\al\.ssh\id_ed25519", "0x1", r"C:\Users\al\x.exe");
        parser.parse(&event(&text.replace("0x251c", pid))).unwrap()
    };
    let goes = |pid: u32, ip: &str| {
        let exe = FilePath::new(r"C:\Users\al\x.exe").unwrap();
        let mut event = event("");
        event.body = Body::Act {
            actor: Process {
                pid,
                ppid: Some(8),
                uid: 1001,
                exe: exe.clone(),
            },
            target: Target::Connection(tw_schema::ConnectionTarget {
                protocol: tw_schema::Protocol::Tcp,
                program: exe,
                ip: ip.parse().unwrap(),
                port: 443,
                is_new: false,
            }),
        };
        parser.openings_behind(&event)
    };
    let who = |events: &[Event]| -> Vec<u32> {
        let pid = |event: &Event| match &event.body {
            Body::Act { actor, .. } => actor.pid,
            other => panic!("{other:?}"),
        };
        events.iter().map(pid).collect()
    };
    assert_eq!(who(&read("0x10")), [16]);
    assert_eq!(goes(16, "203.0.113.7"), [], "it was told");
    // The same program a moment later, in another process.
    assert_eq!(read("0x14"), []);
    assert_eq!(goes(20, "192.168.1.1"), []);
    assert_eq!(who(&goes(20, "203.0.113.7")), [20]);
    assert_eq!(goes(20, "203.0.113.7"), [], "once");
    // It went out first.
    assert_eq!(goes(24, "203.0.113.7"), []);
    assert_eq!(who(&read("0x18")), [24]);
    let counts = parser.counts();
    assert_eq!((counts.events, counts.ignored), (3, 1));
}

#[test]
fn a_thief_that_was_only_told_is_told_again_once_it_is_to_be_stopped() {
    use crate::pauses::{Choice, PauseMode, Pauses};
    use tw_schema::stopping::Stopping;
    let dir = tempfile::tempdir().unwrap();
    let [file, memory] = ["stopping.json", "trial.json"].map(|name| dir.path().join(name));
    let parser = Parser::default();
    let choice = Choice::open(None, None, file.clone(), memory).hearing(parser.clone());
    let off = PauseMode::Off;
    let mut pauses = Pauses::new(off, off, off, None).chosen_by(choice);
    let steals = || told_of_a_thief(&parser);
    let start = Instant::now();
    pauses.look(start, Timestamp::now());
    assert_eq!((steals(), steals()), (1, 0), "once in a while");
    let real = Stopping {
        theft: Some(Timestamp::now()),
        ..Stopping::default()
    };
    tw_os::kept::save(&file, &real).unwrap();
    pauses.look(start + Duration::from_secs(2), Timestamp::now());
    assert_eq!((steals(), steals()), (1, 0));
    // Nothing is done about it any more.
    tw_os::kept::save(&file, &Stopping::default()).unwrap();
    pauses.look(start + Duration::from_secs(4), Timestamp::now());
    assert_eq!(steals(), 0);
}

#[test]
fn what_starts_with_a_session_is_told() {
    let startup = r"C:\Users\al\AppData\Roaming\Microsoft\Windows\Start Menu\Programs\Startup";
    for (file, writer, odd) in [
        ("x.exe", r"C:\Windows\explorer.exe", true),
        ("Discord.lnk", r"C:\Users\al\Setup.exe", false),
        ("Update.lnk", r"C:\Windows\System32\cmd.exe", true),
    ] {
        let events = parse(&opened(&format!(r"{startup}\{file}"), "0x6", writer));
        let change = change(&events);
        assert_eq!(change.what, Trace::StartsAtLogin);
        assert_eq!(
            (named(&change.name).as_str(), change.is_suspicious),
            (file, odd)
        );
    }
    let written = |key: &str, how: &str, value: &str| {
        security(
            4657,
            &[
                ("SubjectUserName", "al"),
                ("ObjectName", key),
                ("ObjectValueName", "Updater"),
                ("OperationType", how),
                ("NewValue", value),
                ("ProcessName", r"C:\Windows\System32\reg.exe"),
            ],
        )
    };
    let run = r"\REGISTRY\USER\S-1-5-21-1-2-3-1001\SOFTWARE\Microsoft\Windows\CurrentVersion\Run";
    let events = written(run, "%%1904", r"C:\Users\Public\x.exe -a");
    assert_eq!(
        (
            named(&change(&events).name).as_str(),
            change(&events).is_suspicious
        ),
        ("Updater", true)
    );
    let events = written(
        run,
        "%%1905",
        r"&quot;C:\Program Files\Steam\steam.exe&quot; -silent",
    );
    assert!(!change(&events).is_suspicious);
    assert!(written(run, "%%1906", "-").is_empty(), "removed");
    assert!(written(r"\REGISTRY\MACHINE\SOFTWARE\x", "%%1904", "x").is_empty());
}

#[test]
fn whoever_changed_the_witnesses_wrote_the_noise() {
    let noise = |path: &str, exe: &str| {
        let mut event = event("");
        event.source = Source::new("windows.writes").unwrap();
        event.body = Body::Act {
            actor: Process {
                pid: 0,
                ppid: None,
                uid: 1002,
                exe: FilePath::new(exe).unwrap(),
            },
            target: Target::File(FileTarget {
                path: FilePath::new(path).unwrap(),
                secret: None,
                scrambled: true,
                script: None,
                assistant: None,
            }),
        };
        event
    };
    let writer = |event: &Event| {
        let Body::Act { actor, .. } = &event.body else {
            panic!("{event:?}");
        };
        (actor.exe.as_str().to_owned(), actor.uid)
    };
    let parser = Parser::default();
    let mut before = noise(r"C:\Users\al\a.jpg.locked", "unknown");
    parser.name_writer(&mut before);
    assert_eq!(writer(&before), ("unknown".to_owned(), 1002));
    for file in ["a.jpg", "b.jpg"] {
        let changed = opened(
            &format!(r"C:\Users\al\{file}"),
            "0x10000",
            r"C:\Users\al\evil.exe",
        );
        assert_eq!(parser.parse(&event(&changed)).unwrap(), []);
    }
    let mut after = noise(r"C:\Users\al\a.jpg.locked", "unknown");
    parser.name_writer(&mut after);
    assert_eq!(writer(&after), (r"C:\Users\al\evil.exe".to_owned(), 1002));
    let mut known = noise(r"C:\Users\al\a.jpg.locked", "/usr/bin/x");
    parser.name_writer(&mut known);
    assert_eq!(writer(&known).0, "/usr/bin/x");
}

#[test]
fn the_script_that_reads_a_secret_is_told_with_its_seal() {
    let parser = Parser::default();
    let node = r"C:\Program Files\nodejs\node.exe";
    let seal = |path: &str| tw_schema::approval::Seal {
        path: FilePath::new(path).unwrap(),
        sha256: "07".repeat(32).parse().unwrap(),
    };
    let starts = |pid: &str, line: &str, seals: Vec<tw_schema::approval::Seal>| {
        let fields = [
            ("SubjectUserSid", "S-1-5-21-1-2-3-1001"),
            ("NewProcessId", pid),
            ("NewProcessName", node),
            ("CommandLine", line),
        ];
        let mut start = event(&record(SECURITY, 4688, &data(&fields)));
        start.seals = seals;
        parser.parse(&start).unwrap();
    };
    let reads = |pid: &str| {
        let text = opened(r"C:\Users\al\.npmrc", "0x1", node);
        let events = parser.parse(&event(&text.replace("0x251c", pid))).unwrap();
        let of = |event: &Event| match event.target() {
            Some(Target::File(file)) => (
                file.script.as_ref().map(|path| path.as_str().to_owned()),
                event.seals.len(),
            ),
            other => panic!("{other:?}"),
        };
        events.iter().map(of).collect::<Vec<_>>()
    };
    let (gemini, other) = (r"C:\npm\gemini.js", r"C:\Users\al\x.js");
    starts("0x10", &format!("node {gemini} -p hi"), vec![seal(gemini)]);
    starts("0x14", &format!("node {other}"), Vec::new());
    assert_eq!(reads("0x10"), [(Some(gemini.to_owned()), 1)]);
    // The same interpreter a moment later: it is another script.
    assert_eq!(reads("0x14"), [(Some(other.to_owned()), 0)]);
    assert_eq!(reads("0x10"), []);
    // It started before us.
    assert_eq!(reads("0x18"), [(None, 0)]);
}
