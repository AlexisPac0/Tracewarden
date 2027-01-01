//! Which processes work for a coding assistant, from the record of their start: the one of a file that is opened does not say what started its program (ADR 0069).

use std::collections::{HashMap, VecDeque};

use tw_os::{assistants, command, script};
use tw_schema::ToolName;

/// Most processes kept. The oldest go first.
const MOST: usize = 4096;

/// The processes of assistants and all that they started, by their number.
#[derive(Debug, Default)]
pub(super) struct Assistants {
    works: HashMap<u32, &'static str>,
    order: VecDeque<u32>,
}

impl Assistants {
    /// The process `pid` was started by `parent`: it is `exe`, with this command line.
    pub(super) fn started(&mut self, pid: u32, parent: u32, exe: &str, line: &str) {
        let name = named(exe, line).or_else(|| self.works.get(&parent).copied());
        // A number is given again: what the one before did says nothing of this one.
        if self.works.remove(&pid).is_some() {
            self.order.retain(|other| *other != pid);
        }
        let Some(name) = name else { return };
        if self.order.len() >= MOST {
            if let Some(oldest) = self.order.pop_front() {
                self.works.remove(&oldest);
            }
        }
        self.order.push_back(pid);
        self.works.insert(pid, name);
    }

    /// The assistant for which the process `pid` of `exe` works. One that started before Tracewarden is only known by its name.
    pub(super) fn of(&self, pid: u32, exe: &str) -> Option<ToolName> {
        let known = self.works.get(&pid).copied();
        ToolName::new(known.or_else(|| assistants::named(exe, None))?).ok()
    }
}

fn named(exe: &str, line: &str) -> Option<&'static str> {
    let script = script::is_interpreter(exe)
        .then(|| script::typed_on_windows(exe, &command::words(line)))
        .flatten();
    assistants::named(exe, script.as_deref())
}

#[cfg(test)]
mod tests {
    use super::*;

    const CLAUDE: &str = r"C:\Users\al\.local\bin\claude.exe";
    const SHELL: &str = r"C:\Program Files\Git\usr\bin\bash.exe";
    const NODE: &str = r"C:\Program Files\nodejs\node.exe";

    fn of(known: &Assistants, pid: u32, exe: &str) -> Option<String> {
        known.of(pid, exe).map(|name| name.to_string())
    }

    #[test]
    fn what_an_assistant_starts_works_for_it_until_its_number_is_given_again() {
        let mut known = Assistants::default();
        known.started(8, 4, CLAUDE, "claude");
        known.started(12, 8, SHELL, "bash -c x");
        known.started(16, 12, r"C:\Python314\python.exe", "python x.py");
        known.started(20, 4, SHELL, "bash");
        let python = r"C:\Python314\python.exe";
        assert_eq!(of(&known, 16, python).as_deref(), Some("Claude Code"));
        assert_eq!(of(&known, 20, SHELL), None);
        known.started(12, 20, SHELL, "bash");
        assert_eq!(of(&known, 12, SHELL), None);
        // By the script of an interpreter, and by its name if nobody saw it start.
        let gemini = r#"node "C:\Users\al\AppData\Roaming\npm\node_modules\@google\gemini-cli\bundle\gemini.js""#;
        known.started(24, 4, NODE, gemini);
        assert_eq!(of(&known, 24, NODE).as_deref(), Some("Gemini CLI"));
        assert_eq!(of(&known, 99, CLAUDE).as_deref(), Some("Claude Code"));
    }

    #[test]
    fn there_are_only_so_many() {
        let mut known = Assistants::default();
        for pid in 1..10_000 {
            known.started(pid, 0, CLAUDE, "claude");
            known.started(pid, 0, CLAUDE, "claude");
        }
        assert_eq!((known.works.len(), known.order.len()), (MOST, MOST));
    }
}
