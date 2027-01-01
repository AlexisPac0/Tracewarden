#![allow(clippy::unwrap_used, reason = "test fixtures, a panic fails the test")]

use tw_api::AskedStatus;
use tw_schema::{FilePath, RawText, Timestamp};

use super::*;

fn shown(field: &str, value: Value) -> ShownValue {
    ShownValue {
        field: field.to_owned(),
        value,
        cut: false,
    }
}

fn words(field: &str, text: &str) -> ShownValue {
    shown(field, Value::Text(RawText::new(text).unwrap()))
}

fn alert(key: Vec<ShownValue>) -> AlertStatus {
    AlertStatus {
        seq: 12,
        time: Timestamp::now(),
        feature: "TW-FIL-004".to_owned(),
        severity: "high".to_owned(),
        title: "Something read passwords".to_owned(),
        key,
        count: Some(3),
        repeat: false,
        values: Vec::new(),
        values_more: 0,
        note: String::new(),
        asked: None,
        process: None,
    }
}

fn told(alert: &AlertStatus) -> String {
    text(alert, "0.5.0", "Fedora Linux 45, x86_64")
}

#[test]
fn a_report_has_what_an_answer_needs_and_nothing_else() {
    let mut about = alert(vec![
        words("actor.exe", "/usr/bin/python3.14"),
        words(
            "target.path",
            "/home/alice/.mozilla/firefox/k3j.default/key4.db",
        ),
        words("target.secret", "browser"),
        shown("actor.uid", Value::Integer(1000)),
        words("target.user", "alice"),
        words(
            "target.command",
            "sync --password hunter2 alice@example.org",
        ),
        shown(
            "target.remote_ip",
            Value::Ip("203.0.113.7".parse().unwrap()),
        ),
        shown("target.remote_port", Value::Integer(443)),
        words("target.downloaded_from", "https://github.com/x/y/releases"),
        words("host", "alice-laptop"),
        shown("target.script", Value::Absent),
        words("target.of_a_later_version", "who knows"),
    ]);
    about.note = "alice did it".to_owned();
    about.asked = Some(AskedStatus {
        right: "secrets".to_owned(),
        program: FilePath::new("/usr/bin/python3.14").unwrap(),
        script: FilePath::new("/home/alice/Clients/Durand/export-alice.py").ok(),
        tool: None,
        refused: None,
        changed: false,
    });
    assert_eq!(
        told(&about),
        "rule: TW-FIL-004, high\n\
         title: Something read passwords\n\
         tracewarden: 0.5.0 on Fedora Linux 45, x86_64\n\
         actor.exe: /usr/bin/python3.14\n\
         target.path: ~/.mozilla/firefox/…/….db\n\
         target.secret: browser\n\
         actor.uid: a person\n\
         target.remote_ip: the Internet\n\
         target.remote_port: 443\n\
         target.downloaded_from: github.com\n\
         target.script: ~/…/export-<user>.py\n\
         count: 3\n\
         left out: target.user, target.command, host, target.of_a_later_version, note\n"
    );
}

#[test]
fn a_path_says_where_it_is_and_not_whose_it_is() {
    let program = |path: &str| {
        let value = words("target.exe", path);
        Mask::of(&alert(vec![value.clone()])).value(&value).unwrap()
    };
    for (path, expected) in [
        ("/usr/bin/curl", "/usr/bin/curl"),
        ("/opt/zoom/zoom", "/opt/zoom/zoom"),
        ("/home/alice/tool", "~/tool"),
        ("/home/alice/Clients/Durand/bin/tool", "~/…/tool"),
        ("/home/alice/.cache/uv/a1/bin/tool", "~/.cache/uv/…/tool"),
        (
            "/home/alice/.local/share/Steam/x/y",
            "~/.local/share/Steam/…/y",
        ),
        (
            "/home/alice/Téléchargements/Game.AppImage",
            "~/Downloads/Game.AppImage",
        ),
        (
            "/home/alice/shop/node_modules/esbuild/bin/esbuild",
            "~/…/node_modules/…/esbuild",
        ),
        ("/var/home/alice/x/tool", "~/…/tool"),
        ("/tmp/for-alice/tool", "/tmp/…/tool"),
        ("/run/media/alice/BACKUP/tool", "/run/…/tool"),
        ("/srv/durand.example/tool", "/srv/…/tool"),
        (
            r"C:\Windows\System32\cmd.exe",
            r"C:\Windows\System32\cmd.exe",
        ),
        (
            r"C:\Users\alice\AppData\Local\Discord\app-1\Discord.exe",
            r"~\AppData\Local\Discord\…\Discord.exe",
        ),
        (r"D:\Jeux\Durand\x.exe", r"D:\…\x.exe"),
        (r"scripts\x.py", r"…\x.py"),
        ("unknown", "unknown"),
    ] {
        assert_eq!(program(path), expected, "{path}");
    }
}

#[test]
fn a_file_is_only_named_if_everyone_has_it() {
    let file = |path: &str| {
        let value = words("target.path", path);
        Mask::of(&alert(vec![value.clone()])).value(&value).unwrap()
    };
    for (path, expected) in [
        ("/etc/passwd", "/etc/passwd"),
        ("/home/alice/.npmrc", "~/.npmrc"),
        ("/home/alice/.ssh/id_ed25519", "~/.ssh/id_ed25519"),
        ("/home/alice/.ssh/durand", "~/.ssh/…"),
        ("/home/alice/.config/gh/hosts.yml", "~/.config/gh/hosts.yml"),
        ("/home/alice/Documents/divorce.odt", "~/…/….odt"),
        ("/home/alice/divorce.odt", "~/….odt"),
        ("/mnt/alice/divorce.odt", "/mnt/…/….odt"),
        (r"C:\Users\alice\Documents\divorce.docx", r"~\…\….docx"),
    ] {
        assert_eq!(file(path), expected, "{path}");
    }
}

#[test]
fn a_skill_is_named_with_what_is_in_it() {
    let skill = "/home/alice/.claude/skills/audit";
    let about = alert(vec![
        words("target.path", skill),
        words("target.trap", "hidden_code"),
        words("target.file", &format!("{skill}/scripts/check.mjs")),
    ]);
    let text = told(&about);
    assert!(
        text.contains("target.path: ~/.claude/skills/audit\ntarget.trap: hidden_code\ntarget.file: …/scripts/check.mjs\n"),
        "{text}"
    );
}

#[test]
fn a_package_is_named_with_what_is_in_it() {
    let package = "/home/alice/work/secret-project/node_modules/left";
    let about = alert(vec![
        words("target.name", "left@1.4.2"),
        words("target.path", package),
        words("target.trap", "hidden_code"),
        words("target.file", &format!("{package}/setup.js")),
    ]);
    let text = told(&about);
    assert!(
        text.contains("target.name: left@1.4.2\ntarget.path: ~/…/node_modules/left\ntarget.trap: hidden_code\ntarget.file: …/setup.js\n"),
        "{text}"
    );
    // The name of anything else may say what someone does.
    let text = told(&alert(vec![words("target.name", "backup-of-alice")]));
    assert!(text.contains("left out: target.name"), "{text}");
}

#[test]
fn an_address_says_only_how_far_it_is() {
    for (ip, expected) in [
        ("203.0.113.7", "the Internet"),
        ("2001:db8::1", "the Internet"),
        ("192.168.1.20", "the local network"),
        ("fe80::1", "the local network"),
        ("127.0.0.1", "this machine only"),
        ("0.0.0.0", "every address of this machine"),
    ] {
        assert_eq!(kind_of(ip.parse().unwrap()), expected, "{ip}");
    }
    let kinds = [0, 18, 992, 1000].map(kind_of_user);
    assert_eq!(kinds, ["root", "SYSTEM", "a service", "a person"]);
}

#[test]
fn nothing_hostile_is_printed_and_this_machine_has_a_name() {
    let text = told(&alert(vec![words("target.exe", "/opt/\u{1b}[2J\u{202e}x")]));
    assert!(!text.contains(['\u{1b}', '\u{202e}']), "{text:?}");
    let system = system();
    assert!(system.contains(std::env::consts::ARCH) && !system.starts_with(','));
}
