//! Which script each interpreter runs, from the record of its start: the one of a file that it opens names Python, and says no more (ADR 0049).

use std::collections::{HashMap, VecDeque};

use tw_os::{command, script};
use tw_schema::FilePath;
use tw_schema::approval::Seal;

/// Most processes kept. The oldest go first.
const MOST: usize = 4096;

/// What an interpreter runs.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(super) struct Runs {
    /// The interpreter.
    exe: String,
    pub(super) script: FilePath,
    /// The seal of the script when it started, if the owner approved it once.
    pub(super) seal: Option<Seal>,
}

/// The interpreters that started, by the number of their process.
#[derive(Debug, Default)]
pub(super) struct Scripts {
    runs: HashMap<u32, Runs>,
    order: VecDeque<u32>,
}

impl Scripts {
    /// The process `pid` started: it is `exe`, with this command line.
    pub(super) fn started(&mut self, pid: u32, exe: &str, line: &str, seals: &[Seal]) {
        // A number is given again: what the one before ran says nothing of this one.
        if self.runs.remove(&pid).is_some() {
            self.order.retain(|other| *other != pid);
        }
        if !script::is_interpreter(exe) {
            return;
        }
        let args = command::words(line);
        let typed = script::typed(exe, &args).map(script::placed_on_windows);
        // `python x.py` does not say in which folder: no script rather than half of one.
        let Some(script) = typed
            .filter(|path| path.get(1..3) == Some(":\\"))
            .and_then(|path| FilePath::new(path).ok())
        else {
            return;
        };
        let is_it = |seal: &&Seal| seal.path.as_str().eq_ignore_ascii_case(script.as_str());
        let seal = seals.iter().find(is_it).cloned();
        if self.order.len() >= MOST {
            if let Some(oldest) = self.order.pop_front() {
                self.runs.remove(&oldest);
            }
        }
        self.order.push_back(pid);
        let exe = exe.to_owned();
        self.runs.insert(pid, Runs { exe, script, seal });
    }

    /// What the process `pid` runs, if it is still `exe`.
    pub(super) fn of(&self, pid: u32, exe: &str) -> Option<&Runs> {
        let runs = self.runs.get(&pid)?;
        runs.exe.eq_ignore_ascii_case(exe).then_some(runs)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    const NODE: &str = r"C:\Program Files\nodejs\node.exe";
    const GEMINI: &str =
        r"C:\Users\al\AppData\Roaming\npm\node_modules\@google\gemini-cli\bundle\gemini.js";

    #[test]
    fn an_interpreter_is_followed_by_its_number() {
        let mut scripts = Scripts::default();
        let line = format!(r#""{NODE}" --max-old-space-size=3963 "{GEMINI}" -p hi"#);
        scripts.started(8, NODE, &line, &[]);
        let script = |scripts: &Scripts, pid, exe| -> Option<String> {
            scripts
                .of(pid, exe)
                .map(|runs| runs.script.as_str().to_owned())
        };
        let shouted = NODE.to_uppercase();
        assert_eq!(script(&scripts, 8, &shouted).as_deref(), Some(GEMINI));
        assert_eq!(script(&scripts, 12, NODE), None);
        // Its number was given to another.
        assert_eq!(script(&scripts, 8, r"C:\Python314\python.exe"), None);
        scripts.started(8, NODE, "node -e 1", &[]);
        assert_eq!(script(&scripts, 8, NODE), None);
        // No folder, or no interpreter.
        scripts.started(16, NODE, "node x.js", &[]);
        scripts.started(20, r"C:\x.exe", r"x.exe C:\y.js", &[]);
        assert_eq!(script(&scripts, 16, NODE), None);
        assert_eq!(script(&scripts, 20, r"C:\x.exe"), None);
    }

    #[test]
    fn there_are_only_so_many() {
        let mut scripts = Scripts::default();
        for pid in 0..10_000 {
            scripts.started(pid, NODE, r"node C:\x.js", &[]);
            scripts.started(pid, NODE, r"node C:\x.js", &[]);
        }
        assert_eq!((scripts.runs.len(), scripts.order.len()), (MOST, MOST));
        assert!(scripts.of(9_999, NODE).is_some() && scripts.of(0, NODE).is_none());
    }
}
