//! Which programs are coding assistants that act by themselves (TW-AI-003, ADR 0069).
//!
//! What they start works for them: a command that one runs has it among the programs above. Editors are not here, even those with an assistant in them: their terminal
//! has them above too, and there it is a person who types.

/// The one that a program is, by its name, and the one that a script is, by the package that it comes from.
struct Assistant {
    name: &'static str,
    /// Its program, without `.exe`.
    programs: &'static [&'static str],
    /// Folders of its versions, where the program has the name of one: `claude/versions/2.1.4`.
    versions: &'static [&'static str],
    /// Its packages of npm or of Python.
    packages: &'static [&'static str],
}

const ASSISTANTS: &[Assistant] = &[
    Assistant {
        name: "Claude Code",
        programs: &["claude"],
        versions: &["claude/versions"],
        packages: &["@anthropic-ai/claude-code"],
    },
    Assistant {
        name: "Codex",
        programs: &["codex"],
        versions: &[],
        packages: &["@openai/codex"],
    },
    Assistant {
        name: "Gemini CLI",
        programs: &["gemini"],
        versions: &[],
        packages: &["@google/gemini-cli"],
    },
    Assistant {
        name: "Qwen Code",
        programs: &["qwen"],
        versions: &[],
        packages: &["@qwen-code/qwen-code"],
    },
    Assistant {
        name: "GitHub Copilot",
        programs: &["copilot"],
        versions: &[],
        packages: &["@github/copilot"],
    },
    Assistant {
        name: "Cursor",
        programs: &["cursor-agent"],
        versions: &["cursor-agent/versions"],
        packages: &[],
    },
    Assistant {
        name: "OpenCode",
        programs: &["opencode"],
        versions: &[],
        packages: &["opencode-ai"],
    },
    Assistant {
        name: "Kiro",
        programs: &["kiro-cli"],
        versions: &[],
        packages: &[],
    },
    Assistant {
        name: "Aider",
        programs: &["aider"],
        versions: &[],
        packages: &[],
    },
];

/// The name of the assistant that `program` is, or that the script `script` is when `program` runs one.
#[must_use]
pub fn named(program: &str, script: Option<&str>) -> Option<&'static str> {
    std::iter::once(program)
        .chain(script)
        .find_map(named_by_path)
}

fn named_by_path(path: &str) -> Option<&'static str> {
    let path = path.replace('\\', "/").to_ascii_lowercase();
    let file = path.rsplit('/').next().unwrap_or(&path);
    // `gemini` is a link to `gemini.js`.
    let file = file
        .strip_suffix(".exe")
        .or_else(|| file.strip_suffix(".js"))
        .unwrap_or(file);
    let holds = |folder: &&str| {
        let mut found = path.match_indices(folder);
        found.any(|(at, _)| path[..at].ends_with('/') && path[at + folder.len()..].starts_with('/'))
    };
    let is_it = |one: &&Assistant| {
        one.programs.contains(&file) || one.versions.iter().chain(one.packages).any(holds)
    };
    ASSISTANTS.iter().find(is_it).map(|one| one.name)
}

/// Every name.
pub fn names() -> impl Iterator<Item = &'static str> {
    ASSISTANTS.iter().map(|one| one.name)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn an_assistant_is_known_wherever_it_was_installed() {
        for (program, script, expected) in [
            ("/home/al/.local/bin/claude", None, Some("Claude Code")),
            (
                "/home/al/.local/share/claude/versions/2.1.4",
                None,
                Some("Claude Code"),
            ),
            (
                "/home/al/.vscode/extensions/anthropic.claude-code-2.1.4-linux-x64/resources/native-binary/claude",
                None,
                Some("Claude Code"),
            ),
            (
                "/usr/bin/node-22",
                Some("/usr/local/lib/node_modules/@google/gemini-cli/dist/index.js"),
                Some("Gemini CLI"),
            ),
            (
                "/usr/bin/node-22",
                Some("/usr/local/bin/gemini"),
                Some("Gemini CLI"),
            ),
            (
                "/usr/lib/node_modules/@openai/codex/vendor/x86_64-unknown-linux-musl/codex/codex",
                None,
                Some("Codex"),
            ),
            (
                r"C:\Users\al\.local\bin\claude.exe",
                None,
                Some("Claude Code"),
            ),
            (
                r"C:\Program Files\nodejs\node.exe",
                Some(
                    r"C:\Users\al\AppData\Roaming\npm\node_modules\@Google\gemini-cli\bundle\gemini.js",
                ),
                Some("Gemini CLI"),
            ),
            (
                "/home/al/.local/share/cursor-agent/versions/2026.12/node",
                Some("/home/al/.local/share/cursor-agent/versions/2026.12/index.js"),
                Some("Cursor"),
            ),
            (
                "/usr/bin/python3",
                Some("/home/al/.local/bin/aider"),
                Some("Aider"),
            ),
        ] {
            assert_eq!(named(program, script), expected, "{program} {script:?}");
        }
    }

    #[test]
    fn what_only_looks_like_one_is_not() {
        for (program, script) in [
            ("/usr/bin/bash", None),
            ("/usr/share/cursor/cursor", None),
            ("/usr/bin/code", None),
            ("/usr/bin/node", Some("/home/al/claude/app.js")),
            ("/home/al/my-claude-code/x", None),
            ("/usr/bin/vim", Some("")),
            ("unknown", None),
        ] {
            assert_eq!(named(program, script), None, "{program}");
        }
        assert_eq!(names().count(), ASSISTANTS.len());
    }
}
