//! Rules on what happens to a Windows machine: its paths, and its `system` events (ADR 0032).

// Clippy exempts `#[test]` functions but not their helpers; a panic here is a failed test.
#![allow(clippy::unwrap_used, reason = "test fixtures, a panic fails the test")]

use std::path::Path;

use serde_json::json;
use tw_engine::Rule;
use tw_schema::Event;

fn rule(conditions: &str) -> Result<Rule, String> {
    let text = format!(
        "format = \"tw.rule/1\"\nid = \"TW-WIN-901\"\ntitle = \"t\"\nseverity = \"low\"\n\
         attack = [\"T1110\"]\nlearn = \"x\"\ncategory = \"system\"\nabout = [\"target.command\"]\n{conditions}\n"
    );
    Rule::from_toml(Path::new("TW-WIN-901.toml"), text.as_bytes()).map_err(|e| e.to_string())
}

/// A program of this path, that a service starts.
fn service(exe: &str) -> Event {
    let event = json!({
        "schema": "tw.event/2", "id": "01JF7Q2X9M4K8T3V5B6N0P1R2S", "time": "2026-12-24T15:51:02Z",
        "host": "pc", "source": "tw-core.windows", "category": "system", "action": "system",
        "target": { "what": "service_installed", "name": "Updater", "exe": exe },
        "container": null, "caused_by": null,
    });
    Event::from_json(event.to_string().as_bytes()).unwrap()
}

#[test]
fn windows_does_not_tell_capitals_apart_in_a_path() {
    for condition in [
        r"in = ['C:\Windows\System32\cmd.exe']",
        r"equals = 'c:\windows\system32\CMD.EXE'",
        r"under = 'C:\WINDOWS'",
        r"prefix = 'c:\Windows\'",
        r"suffix = '\System32\cmd.exe'",
    ] {
        let rule = rule(&format!("[[match]]\nfield = \"target.exe\"\n{condition}")).unwrap();
        assert!(
            rule.matches(&service(r"C:\windows\SYSTEM32\cmd.exe")),
            "{condition}"
        );
        assert!(
            !rule.matches(&service(r"C:\WindowsApps\cmd.exe")),
            "{condition}"
        );
        assert!(
            !rule.matches(&service("/windows/system32/cmd.exe")),
            "{condition}"
        );
    }
    // Linux does.
    let rule = rule("[[match]]\nfield = \"target.exe\"\nunder = \"/usr/bin\"").unwrap();
    assert!(!rule.matches(&service("/USR/bin/x")));
}

#[test]
fn an_exception_only_trusts_a_path_that_says_where_it_is() {
    let rule = rule(
        "[[match]]\nfield = \"target.what\"\nequals = \"service_installed\"\n\n\
         [[except]]\nfield = \"target.exe\"\nunder = 'C:\\Program Files'",
    )
    .unwrap();
    assert!(!rule.matches(&service(r"C:\Program Files\App\x.exe")));
    for elsewhere in [
        r"C:\Program Files\..\Users\Public\x.exe",
        r"C:\Program Files\App/../../Users/x.exe",
        r"C:\Program Files\App\\x.exe",
        r"C:\Program Files (x86)\x.exe",
        r"C:\Progra~1\x.exe",
        r"\\server\Program Files\x.exe",
    ] {
        assert!(rule.matches(&service(elsewhere)), "{elsewhere}");
    }
}

#[test]
fn a_star_stands_for_any_user_and_for_nothing_else() {
    for condition in [
        r"in = ['C:\Users\*\AppData\Local\App\app.exe']",
        r"under = 'C:\Users\*\AppData\Local\App'",
        r"prefix = 'c:\users\*\appdata\'",
    ] {
        let rule = rule(&format!("[[match]]\nfield = \"target.exe\"\n{condition}")).unwrap();
        for (exe, expected) in [
            (r"C:\Users\al\AppData\Local\App\app.exe", true),
            (r"C:\USERS\Bob B\appdata\local\app\APP.EXE", true),
            // Anyone writes there.
            (r"C:\Users\Public\AppData\Local\App\app.exe", false),
            (r"C:\Users\al\x\AppData\Local\App\app.exe", false),
            (r"D:\Users\al\AppData\Local\App\app.exe", false),
            (r"C:\Users\AppData\Local\App\app.exe", false),
        ] {
            assert_eq!(rule.matches(&service(exe)), expected, "{condition} {exe}");
        }
    }
    for refused in [
        r"in = ['C:\Windows\*\x.exe']",
        r"under = 'C:\Users\*\*\x'",
        r"under = 'C:\Users\a*\x'",
        r"prefix = 'C:\Users\al\*\'",
        r"equals = 'C:\Users\*'",
    ] {
        let error = rule(&format!("[[match]]\nfield = \"target.exe\"\n{refused}")).unwrap_err();
        assert!(
            error.contains("only stands for a user"),
            "{refused}: {error}"
        );
    }
}

#[test]
fn what_can_never_match_is_refused() {
    for (condition, expected) in [
        (r"under = 'C:\Windows\'", "`under` takes a full path"),
        (r"under = 'C:/Windows'", "`under` takes a full path"),
        (r"under = 'C:\'", "`under` takes a full path"),
        (r"prefix = 'C:\Windows'", "must end with"),
        (r"suffix = 'cmd.exe'", "must start with"),
        (r"suffix = '\cmd.exe\'", "can never match"),
    ] {
        let error = rule(&format!("[[match]]\nfield = \"target.exe\"\n{condition}")).unwrap_err();
        assert!(error.contains(expected), "{condition}: {error}");
    }
    for (condition, expected) in [
        (
            "field = \"target.what\"\nequals = \"magic\"",
            "backups_deleted",
        ),
        (
            "field = \"target.suspicious\"\nequals = \"true\"",
            "`present`",
        ),
        (
            "field = \"actor.exe\"\nequals = \"/x\"",
            "do not have this field",
        ),
        (
            "field = \"target.suspicious\"\npresent = true\n\n[[except]]\nfield = \"target.command\"\nprefix = \"a\"",
            "`prefix` is refused in [[except]]",
        ),
    ] {
        let error = rule(&format!("[[match]]\n{condition}")).unwrap_err();
        assert!(error.contains(expected), "{condition}: {error}");
    }
}
