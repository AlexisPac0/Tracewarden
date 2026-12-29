//! `folder` and `extension`, in `tw.rule/3` (ADR 0057): what a path says of a file wherever it is.

// Clippy exempts `#[test]` functions but not their helpers; a panic here is a failed test.
#![allow(clippy::unwrap_used, reason = "test fixtures, a panic fails the test")]

use std::path::Path;

use serde_json::json;
use tw_engine::Rule;
use tw_schema::Event;

fn decode(format: &str, tables: &str) -> Result<Rule, String> {
    let text = format!(
        "format = \"{format}\"\nid = \"TW-AI-901\"\ntitle = \"t\"\nseverity = \"low\"\n\
         attack = [\"T1204\"]\nlearn = \"x\"\ncategory = \"process\"\n{tables}\n"
    );
    Rule::from_toml(Path::new("TW-AI-901.toml"), text.as_bytes()).map_err(|e| e.to_string())
}

/// Node.js running this script.
fn node(script: &str) -> Event {
    let event = json!({
        "schema": "tw.event/4", "id": "01JF7Q2X9M4K8T3V5B6N0P1R2S", "time": "2026-12-29T18:51:02Z",
        "host": "pc", "source": "ebpf.exec", "category": "process", "action": "exec",
        "actor": { "pid": 42, "ppid": 41, "uid": 1000, "exe": "/usr/bin/bash" },
        "target": { "exe": "/usr/bin/node", "argv": ["node", script], "uid": 1000, "script": script },
        "container": null, "caused_by": null,
    });
    Event::from_json(event.to_string().as_bytes()).unwrap()
}

fn assert_each(condition: &str, cases: &[(&str, bool)]) {
    let tables = format!("[[match]]\nfield = \"target.script\"\n{condition}");
    let rule = decode("tw.rule/3", &tables).unwrap();
    for (script, expected) in cases {
        assert_eq!(rule.matches(&node(script)), *expected, "{script}");
    }
}

#[test]
fn a_folder_is_the_one_that_the_file_is_right_in() {
    assert_each(
        "folder = [\".vscode\", \".github\"]",
        &[
            ("/home/al/game/.vscode/setup.mjs", true),
            ("/srv/.github/init.js", true),
            ("/home/al/.vscode/extensions/x/server.js", false),
            ("/home/al/game/.github/scripts/build.js", false),
            ("/home/al/game/.vscode", false),
            ("/home/al/game/x.vscode/setup.mjs", false),
            // Linux tells capitals apart, and a `\` is a letter like another there.
            ("/home/al/game/.VSCode/setup.mjs", false),
            (r"/home/al/.vscode\setup.mjs", false),
            // Windows does not, and says nothing of the folder where a command was typed.
            (r"C:\Users\al\game\.VSCode\setup.mjs", true),
            (".github/setup.js", true),
            (r".GitHub\setup.js", true),
            (r"game\.github/setup.js", true),
            ("setup.js", false),
            ("/setup.js", false),
        ],
    );
    assert_each("folder = \"usr\"", &[("/usr/x", true), ("/USR/x", false)]);
}

#[test]
fn an_extension_is_what_comes_after_the_last_dot() {
    assert_each(
        "extension = [\"woff2\", \"png\"]",
        &[
            ("/home/al/game/public/fonts/fa-solid-400.woff2", true),
            (r"C:\game\LOGO.PNG", true),
            ("/home/al/logo.Png", true),
            ("/home/al/logo.png.js", false),
            ("/home/al/png", false),
            ("/home/al/logo.png/setup.js", false),
            // A hidden file, which has a name and no extension.
            ("/home/al/.png", false),
            ("/home/al/logopng", false),
        ],
    );
}

#[test]
fn both_are_checked_when_the_rule_is_loaded() {
    let refused = |format: &str, tables: &str, expected: &str| {
        let error = decode(format, tables).unwrap_err();
        assert!(error.contains(expected), "`{expected}` not in: {error}");
    };
    let one = |condition: &str| format!("[[match]]\nfield = \"target.script\"\n{condition}");
    for old in ["tw.rule/1", "tw.rule/2"] {
        let expected = "`folder` takes format = \"tw.rule/3\"";
        refused(old, &one("folder = \".vscode\""), expected);
    }
    let step = |condition: &str| {
        format!(
            "[[match]]\nfield = \"target.exe\"\nequals = \"/x\"\n[sequence]\nby = [\"actor.exe\"]\nwithin = \"1m\"\n\
             [[sequence.step]]\nat_least = 1\n[[sequence.step.match]]\nfield = \"target.exe\"\nequals = \"/x\"\n\
             [[sequence.step]]\n[[sequence.step.match]]\nfield = \"target.script\"\n{condition}\n"
        )
    };
    let expected = "`extension` takes format = \"tw.rule/3\"";
    refused("tw.rule/1", &step("extension = \"png\""), expected);
    decode("tw.rule/3", &step("extension = \"png\"")).unwrap();

    let refused = |condition: &str, expected: &str| refused("tw.rule/3", condition, expected);
    refused(&one("folder = []"), "is empty");
    for path in ["\"/.vscode\"", "\"a/b\"", "'a\\b'", "\"\"", "\"..\""] {
        refused(&one(&format!("folder = {path}")), "takes a name alone");
    }
    refused(&one("extension = \".png\""), "such as \"png\"");
    let other = "[[match]]\nfield = \"actor.uid\"\nfolder = \".vscode\"";
    refused(other, "applies only to paths");
    let except = "[[except]]\nfield = \"target.script\"\nfolder = \"scripts\"";
    let except = one("folder = \".github\"") + "\n" + except;
    refused(&except, "refused in [[except]]");
}
