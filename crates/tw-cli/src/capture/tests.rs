//! Who is named, on what a real PipeWire 1.0.5 printed (`tests/fixtures/pw-dump.json`), and with real processes.

use std::os::unix::fs::{PermissionsExt as _, symlink};
use std::process::Child;

use super::*;
use crate::capture::{render_json, render_text};

const DUMP: &str = include_str!("../../tests/fixtures/pw-dump.json");

fn update(graph: &mut Graph, json: &str) {
    graph.update(serde_json::from_str(json).unwrap());
}

/// Makes a program of `text`. Another process writes it: one that is still being written cannot be run, and a test beside
/// can hold it open by starting a program of its own.
pub(crate) fn script(path: &Path, text: &str) {
    let source = path.with_extension("source");
    fs::write(&source, format!("#!/bin/sh\n{text}\n")).unwrap();
    fs::set_permissions(&source, fs::Permissions::from_mode(0o755)).unwrap();
    let copied = Command::new("cp").arg("-p").arg(&source).arg(path).status();
    assert!(copied.unwrap().success());
}

fn client(peer: u32, says_pid: u32, says: &str) -> Client {
    Client {
        peer: Some(peer),
        says_pid: Some(says_pid),
        says_program: Some(says.to_owned()),
        flatpak: None,
    }
}

fn uses(kind: Secret, client: Client) -> Use {
    Use {
        kind,
        client,
        giver: None,
    }
}

fn judge(config: &str) -> Judge {
    let rules = concat!(env!("CARGO_MANIFEST_DIR"), "/../../rules/devices");
    let dir = tempfile::tempdir().unwrap();
    let file = dir.path().join("config.toml");
    fs::write(&file, config).unwrap();
    Judge::load(Path::new(rules), &file).unwrap()
}

/// A process that waits, stopped at the end of the test.
struct Waits(Child);

impl Waits {
    fn new() -> Self {
        Self(Command::new("sleep").arg("60").spawn().unwrap())
    }

    /// The path of its program, once it runs it.
    fn path(&self) -> String {
        let ours = fs::read_link("/proc/self/exe").unwrap();
        loop {
            let path = fs::read_link(format!("/proc/{}/exe", self.0.id())).unwrap();
            if path != ours {
                return path.to_str().unwrap().to_owned();
            }
            thread::sleep(Duration::from_millis(5));
        }
    }
}

impl Drop for Waits {
    fn drop(&mut self) {
        let _ = self.0.kill();
        let _ = self.0.wait();
    }
}

#[test]
fn those_linked_to_a_webcam_or_a_microphone_are_found_and_no_other() {
    let mut graph = Graph::default();
    update(&mut graph, DUMP);
    let found = Vec::from_iter(graph.users());
    // Not 17928, which records what the speakers play, nor those that give the picture or only look.
    assert_eq!(
        found,
        [
            uses(Secret::Camera, client(17937, 17937, "gst-launch-1.0")),
            uses(Secret::Microphone, client(17914, 1, "firefox")),
            uses(Secret::Microphone, client(17914, 17926, "pacat")),
            uses(Secret::Microphone, client(17927, 17927, "pw-cat")),
        ]
    );
}

#[test]
fn what_changes_is_followed() {
    let mut graph = Graph::default();
    update(&mut graph, DUMP);
    // A link that rests, a program that left, and a number given again to another.
    update(
        &mut graph,
        r#"[{"id":75,"type":"PipeWire:Interface:Link","info":{"output-node-id":57,"input-node-id":73,"state":"paused"}},
            {"id":67,"info":null},
            {"id":46,"type":"PipeWire:Interface:Client","info":{"props":{"pipewire.sec.pid":"99","application.name":"x"}}},
            {"id":59,"type":"PipeWire:Interface:Metadata","metadata":[]}]"#,
    );
    let found = Vec::from_iter(graph.users());
    let other = Client {
        peer: Some(99),
        says_pid: None,
        says_program: Some("x".to_owned()),
        flatpak: None,
    };
    assert_eq!(found, [uses(Secret::Microphone, other)]);
}

#[test]
fn a_shared_screen_is_not_a_webcam() {
    for (props, kind) in [
        (r#""media.class":"Video/Source""#, Some(Secret::Screen)),
        (
            r#""media.class":"Video/Source","media.role":"Screen""#,
            Some(Secret::Screen),
        ),
        // As GNOME and KDE.
        (
            r#""media.class":"Stream/Output/Video""#,
            Some(Secret::Screen),
        ),
        (r#""media.class":"Stream/Input/Video""#, None),
        (
            r#""media.class":"Video/Source","media.role":"Camera""#,
            Some(Secret::Camera),
        ),
        (
            r#""media.class":"Video/Source","device.api":"v4l2""#,
            Some(Secret::Camera),
        ),
        (
            r#""media.class":"Video/Source","device.api":"libcamera""#,
            Some(Secret::Camera),
        ),
        (r#""media.class":"Audio/Source""#, Some(Secret::Microphone)),
        (r#""media.class":"Audio/Duplex""#, Some(Secret::Microphone)),
        (r#""media.class":"Audio/Sink""#, None),
        (r#""media.class":"Stream/Output/Audio""#, None),
        (r#""media.name":"x""#, None),
    ] {
        let mut graph = Graph::default();
        update(
            &mut graph,
            &format!(
                r#"[{{"id":1,"type":"PipeWire:Interface:Node","info":{{"props":{{"client.id":3,{props}}}}}}},
                    {{"id":2,"type":"PipeWire:Interface:Node","info":{{"props":{{"client.id":3,"media.class":"Audio/Sink"}}}}}},
                    {{"id":3,"type":"PipeWire:Interface:Client","info":{{"props":{{"pipewire.sec.pid":7}}}}}},
                    {{"id":4,"type":"PipeWire:Interface:Link","info":{{"output-node-id":1,"input-node-id":2,"state":"active"}}}}]"#
            ),
        );
        let found = graph.users().first().map(|one| one.kind);
        assert_eq!(found, kind, "{props}");
    }
}

#[test]
fn the_kernel_is_believed_before_the_program() {
    let waits = Waits::new();
    let path = waits.path();
    let pid = waits.0.id();
    let ours = std::process::id();
    let mut finder = Finder::new(judge(""));
    let name = |finder: &mut Finder, client: &Client| {
        let user = finder.name(Secret::Microphone, client)?;
        assert!(user.through_pipewire);
        Some((user.program, user.pid, user.by_its_word))
    };
    // It connects by itself: what it says is not looked at.
    assert_eq!(
        name(&mut finder, &client(pid, ours, "firefox")),
        Some((path.clone(), Some(pid), false))
    );
    // Through a go-between, there is only its word.
    let between = finder.path(ours).unwrap();
    finder.between = vec![between];
    let program = path.rsplit('/').next().unwrap();
    assert_eq!(
        name(&mut finder, &client(ours, pid, program)),
        Some((path.clone(), Some(pid), true))
    );
    // A number from another world: the program there is another one.
    let unknown = Some(("unknown, says it is Discord".to_owned(), None, true));
    assert_eq!(name(&mut finder, &client(ours, pid, "Discord")), unknown);
    assert_eq!(
        name(&mut finder, &client(ours, u32::MAX, "Discord")),
        unknown
    );
    let silent = Client {
        peer: Some(ours),
        ..Client::default()
    };
    assert_eq!(
        name(&mut finder, &silent),
        Some(("unknown".to_owned(), None, true))
    );
    // Gone since.
    assert_eq!(name(&mut finder, &client(u32::MAX, pid, "x")), None);
    assert_eq!(name(&mut finder, &Client::default()), None);
}

#[test]
fn a_screen_is_what_those_that_draw_it_give() {
    let (draws, records) = (Waits::new(), Waits::new());
    let path = draws.path();
    let mut graph = Graph::default();
    update(
        &mut graph,
        &format!(
            r#"[{{"id":1,"type":"PipeWire:Interface:Node","info":{{"props":{{"client.id":2,"media.class":"Stream/Output/Video"}}}}}},
                {{"id":2,"type":"PipeWire:Interface:Client","info":{{"props":{{"pipewire.sec.pid":{}}}}}}},
                {{"id":3,"type":"PipeWire:Interface:Node","info":{{"props":{{"client.id":4,"media.class":"Stream/Input/Video"}}}}}},
                {{"id":4,"type":"PipeWire:Interface:Client","info":{{"props":{{"pipewire.sec.pid":{}}}}}}},
                {{"id":5,"type":"PipeWire:Interface:Link","info":{{"output-node-id":1,"input-node-id":3,"state":"active"}}}}]"#,
            draws.0.id(),
            records.0.id()
        ),
    );
    let mut finder = Finder::new(judge(""));
    // A program that sends its own drawing to another one.
    assert_eq!(finder.through_pipewire(&graph), BTreeSet::new());
    finder.screens = vec![path.clone()];
    let user = User {
        device: "screen",
        program: records.path(),
        pid: Some(records.0.id()),
        script: None,
        through_pipewire: true,
        by_its_word: false,
        expected: false,
    };
    assert_eq!(Vec::from_iter(finder.through_pipewire(&graph)), [user]);
}

#[test]
fn a_script_is_named_by_its_file() {
    let script = |program: &str, args: &[&str]| {
        let mut command = Command::new(program);
        let command = command.args(args).stdin(Stdio::piped());
        let child = Waits(command.spawn().unwrap());
        // Its command is ours until it runs, then nothing for an instant.
        child.path();
        let command = format!("/proc/{}/cmdline", child.0.id());
        while fs::read(&command).unwrap().is_empty() {
            thread::sleep(Duration::from_millis(5));
        }
        script_of(child.0.id())
    };
    let file = Some("/dev/stdin".to_owned());
    assert_eq!(script("sh", &["-e", "/dev/stdin", "/x"]), file);
    assert_eq!(script("sleep", &["60"]), None);
}

#[test]
fn a_flatpak_is_named_by_its_folder_if_it_is_installed() {
    let home = tempfile::tempdir().unwrap();
    let app = home.path().join(".local/share/flatpak/app/org.tw.Test");
    fs::create_dir_all(&app).unwrap();
    let mut finder = Finder::new(judge(""));
    finder.homes = vec![home.path().to_str().unwrap().to_owned()];
    assert_eq!(finder.flatpak("org.tw.Test").as_deref(), app.to_str());
    for id in [
        "org.tw.None",
        "../app/org.tw.Test",
        "..",
        ".",
        "org.tw.Test/../org.tw.Test",
    ] {
        assert_eq!(finder.flatpak(id), None, "{id}");
    }
    let ours = std::process::id();
    finder.between = vec![finder.path(ours).unwrap()];
    let mut client = client(ours, 2, "Test");
    client.flatpak = Some("org.tw.Test".to_owned());
    let user = finder.name(Secret::Camera, &client).unwrap();
    assert_eq!(
        (Some(user.program.as_str()), user.pid, user.by_its_word),
        (app.to_str(), None, true)
    );
}

#[test]
fn the_rule_and_the_owner_say_who_is_expected() {
    let judge = judge("[api]\ngroup = \"x\"\n[capture]\nallow = [\"/home/a/obs\"]\n");
    for (program, expected) in [
        ("/usr/bin/pipewire", true),
        ("/opt/zoom/zoom", true),
        ("/var/lib/flatpak/app/com.slack.Slack", true),
        ("/home/a/obs/bin/obs", true),
        ("/usr/bin/ffmpeg", false),
        ("unknown, says it is firefox", false),
        ("", false),
    ] {
        for kind in [Secret::Camera, Secret::Microphone] {
            assert_eq!(judge.expects(kind, program, None), expected, "{program}");
        }
    }
    // The screen has a rule of its own.
    for (program, expected) in [
        ("/usr/bin/spectacle", true),
        ("/home/a/obs/bin/obs", true),
        ("/usr/bin/cheese", false),
        ("unknown, says it is firefox", false),
        ("", false),
    ] {
        assert_eq!(
            judge.expects(Secret::Screen, program, None),
            expected,
            "{program}"
        );
    }
}

#[test]
fn what_the_owner_said_is_normal_is_expected_until_it_changes() {
    let rules = Path::new(env!("CARGO_MANIFEST_DIR")).join("../../rules/devices");
    let dir = tempfile::tempdir().unwrap();
    let judge = Judge::load(&rules, &dir.path().join("config.toml")).unwrap();
    let file = dir.path().join("film.py");
    let python = dir.path().join("python3.14");
    fs::write(&file, "1").unwrap();
    fs::write(&python, "").unwrap();
    let (python, script) = (python.to_str().unwrap(), file.to_str().unwrap());
    let expects = |script| judge.expects(Secret::Camera, python, script);
    assert!(!expects(Some(script)));
    let list = dir.path().join("approvals.json");
    let asked = tw_engine::approve::Asked {
        right: tw_schema::approval::Right::Capture,
        program: tw_schema::FilePath::new(python).unwrap(),
        script: Some(tw_schema::FilePath::new(script).unwrap()),
        tool: None,
    };
    crate::approve::give(&list, &asked).unwrap();
    assert!(expects(Some(script)));
    assert!(!expects(None));
    assert!(!judge.expects(Secret::Camera, "/tmp/python3.14", Some(script)));
    fs::write(&file, "2").unwrap();
    assert!(!expects(Some(script)));
}

#[test]
fn without_the_rule_or_with_a_bad_configuration_it_says_so() {
    let dir = tempfile::tempdir().unwrap();
    let missing = dir.path().join("missing");
    let load = |rules: &Path, config: &Path| Judge::load(rules, config).unwrap_err().to_string();
    assert!(load(&missing, &missing).starts_with("cannot read "));
    let rules = Path::new(env!("CARGO_MANIFEST_DIR")).join("../../rules/devices");
    Judge::load(&rules, &missing).expect("the configuration can be missing");
    assert!(load(&rules, dir.path()).starts_with("cannot read "));
    let config = dir.path().join("config.toml");
    fs::write(&config, "[capture]\nallow = [\"/\"]\n").unwrap();
    assert!(load(&rules, &config).contains("capture.allow"));
    fs::write(dir.path().join("TW-PHY-006.toml"), "").unwrap();
    assert!(load(dir.path(), &missing).contains("TW-PHY-006.toml"));
}

#[test]
fn whoever_has_a_device_open_is_found() {
    let waits = Waits::new();
    let path = waits.path();
    let proc = tempfile::tempdir().unwrap();
    let open = |pid: u32, devices: &[&str]| {
        let fd = proc.path().join(format!("{pid}/fd"));
        fs::create_dir_all(&fd).unwrap();
        for (number, device) in devices.iter().enumerate() {
            symlink(device, fd.join(number.to_string())).unwrap();
        }
    };
    open(
        waits.0.id(),
        &["/dev/video0", "/dev/video2", "/dev/snd/pcmC0D0c"],
    );
    let others = [
        "/dev/null",
        "/dev/video",
        "/dev/videos",
        "/dev/snd/pcmC0D0p",
        "/dev/snd/controlC0",
        "/home/a/video0",
        "socket:[1]",
    ];
    open(std::process::id(), &others);
    fs::create_dir(proc.path().join("sys")).unwrap();
    let found = Finder::new(judge("")).directly(proc.path());
    let user = |device| User {
        device,
        program: path.clone(),
        pid: Some(waits.0.id()),
        script: None,
        through_pipewire: false,
        by_its_word: false,
        expected: false,
    };
    assert_eq!(
        Vec::from_iter(found),
        [user("camera"), user("microphone")],
        "once for two webcams"
    );
}

#[test]
fn pipewire_is_asked_and_its_silence_is_an_error() {
    let dir = tempfile::tempdir().unwrap();
    let script = |name: &str, text: &str| {
        let path = dir.path().join(name);
        script(&path, text);
        path
    };
    let dump = concat!(env!("CARGO_MANIFEST_DIR"), "/tests/fixtures/pw-dump.json");
    let works = script("works", &format!("cat '{dump}'"));
    assert_eq!(ask(&works).unwrap().users().len(), 4);
    let failed = ask(&script("fails", "echo \"can't connect\" >&2; exit 1"));
    assert!(matches!(failed, Err(AskError::Failed)), "{failed:?}");
    let odd = ask(&script("odd", "echo hello"));
    assert!(matches!(odd, Err(AskError::Format(_))), "{odd:?}");
    let start = std::time::Instant::now();
    let stuck = ask(&script("stuck", "exec sleep 60"));
    assert!(matches!(stuck, Err(AskError::TimedOut)), "{stuck:?}");
    assert!(start.elapsed() < Duration::from_secs(30));
    let missing = ask(&dir.path().join("missing")).unwrap_err().to_string();
    assert!(missing.contains("install pipewire-utils"), "{missing}");
}

#[test]
fn it_reads_as_lines_for_people() {
    let user = |device, program: &str, pid, through_pipewire, by_its_word, expected| User {
        device,
        program: program.to_owned(),
        pid,
        script: None,
        through_pipewire,
        by_its_word,
        expected,
    };
    let nothing = render_text(&BTreeSet::new());
    assert_eq!(
        nothing,
        "Nothing uses the webcam or the microphone, or records the screen, now.\n"
    );
    let zoom = user("camera", "/opt/zoom/zoom", Some(7), false, false, true);
    let fine = render_text(&BTreeSet::from([zoom.clone()]));
    assert_eq!(
        fine,
        "What uses the webcam or the microphone, or records the screen, now:\n\n  camera      /opt/zoom/zoom (process 7)\n"
    );
    let spy = user("microphone", "/tmp/\u{1b}[2Jx", None, true, true, false);
    let text = render_text(&BTreeSet::from([zoom, spy]));
    assert!(
        text.contains("\n  microphone  /tmp/\\u{1b}[2Jx, through PipeWire, by its own word  NOT EXPECTED\n\nNOT EXPECTED: "),
        "{text}"
    );
    assert!(text.contains("learn webcam-microphone`"), "{text}");
    let spy = user("screen", "/tmp/x", Some(7), true, false, false);
    let text = render_text(&BTreeSet::from([spy]));
    assert!(text.contains("learn keyboard-screen-clipboard`"), "{text}");
    let json: serde_json::Value = serde_json::from_str(&render_json(&BTreeSet::from([user(
        "camera", "/a", None, true, true, false,
    )])))
    .unwrap();
    assert_eq!(
        json,
        serde_json::json!([{"device": "camera", "program": "/a", "script": null, "pid": null, "through_pipewire": true, "by_its_word": true, "expected": false}])
    );
}
