//! What an interpreter runs: `python3 agent.py` is `agent.py`, for whoever wants to know which program goes to the Internet.

use std::path::{Component, Path, PathBuf};

use tw_program::readable;

/// How an interpreter reads its arguments, until its script.
struct Habits {
    /// These are the program itself, or lead to one that is not a file: no script follows.
    inline: &'static [&'static str],
    /// These take the next argument.
    takes_one: &'static [&'static str],
    /// The script comes after this word, or right away without it.
    verb: &'static [&'static str],
    /// These lead to the script. If there are any, what comes without them is no file.
    leads: &'static [&'static str],
}

const PYTHON: Habits = Habits {
    inline: &["-c", "-m"],
    takes_one: &["-W", "-X", "--check-hash-based-pycs"],
    verb: &[],
    leads: &[],
};
const NODE: Habits = Habits {
    inline: &["-e", "--eval", "-p", "--print", "-pe"],
    takes_one: &[
        "-r",
        "--require",
        "--import",
        "--loader",
        "-C",
        "--conditions",
    ],
    verb: &["run"],
    leads: &[],
};
const PERL: Habits = Habits {
    inline: &["-e", "-E"],
    takes_one: &["-I", "-C"],
    verb: &[],
    leads: &[],
};
const PHP: Habits = Habits {
    inline: &["-r", "-S"],
    takes_one: &["-c", "-d", "-z"],
    verb: &[],
    leads: &[],
};
const SHELL: Habits = Habits {
    inline: &["-c", "-s"],
    takes_one: &["-o", "-O", "+O", "--rcfile", "--init-file"],
    verb: &[],
    leads: &[],
};
const JAVA: Habits = Habits {
    inline: &["-m", "--module"],
    takes_one: &[
        "-cp",
        "-classpath",
        "--class-path",
        "-p",
        "--module-path",
        "--add-modules",
    ],
    verb: &[],
    leads: &["-jar"],
};

/// The habits of the interpreter at `exe`; `None` if it is another program.
fn habits(exe: &str) -> Option<&'static Habits> {
    let name = exe.rsplit('/').next()?;
    // `python3.14`, `perl5.40`, `php8`.
    let name = name.trim_end_matches(|c: char| c.is_ascii_digit() || c == '.');
    Some(match name {
        "python" | "pypy" => &PYTHON,
        "node" | "nodejs" | "deno" | "bun" => &NODE,
        "perl" | "ruby" | "lua" | "luajit" => &PERL,
        "php" => &PHP,
        "bash" | "sh" | "dash" | "zsh" | "ksh" => &SHELL,
        "java" => &JAVA,
        _ => return None,
    })
}

/// The script among the arguments `args` of the program `exe`, as it was typed; `None` if there is none, or if `exe` is no interpreter.
///
/// `args` is what the process says: whoever starts it can lie to an interpreter only by making it run something else.
pub(crate) fn typed<'a>(exe: &str, args: &'a [String]) -> Option<&'a str> {
    let habits = habits(exe)?;
    let mut rest = args.iter().skip(1).map(String::as_str);
    let mut said_verb = false;
    while let Some(arg) = rest.next() {
        if arg == "--" || habits.leads.contains(&arg) {
            return rest.next();
        }
        if habits.inline.contains(&arg) {
            return None;
        }
        if habits.takes_one.contains(&arg) {
            rest.next();
        } else if arg.starts_with('-') && arg.len() > 1 {
            // Another option, or `-u` and its like.
        } else if !said_verb && habits.verb.contains(&arg) {
            said_verb = true;
        } else {
            // The name of a class of Java, or `-` for what is typed.
            return (habits.leads.is_empty() && arg != "-").then_some(arg);
        }
    }
    None
}

/// `path` from the root, seen from `folder()`, and without what goes up: `/usr/../tmp/x` is in `/tmp`. As it is if that folder is not known any more.
pub(crate) fn placed(path: &str, folder: impl Fn() -> Option<PathBuf>) -> String {
    let path = Path::new(path);
    let whole = if path.is_absolute() {
        path.to_owned()
    } else {
        match folder() {
            Some(folder) => folder.join(path),
            None => return readable(path.as_os_str()),
        }
    };
    let mut placed = PathBuf::new();
    for part in whole.components() {
        match part {
            Component::ParentDir => {
                placed.pop();
            }
            Component::CurDir => {}
            part => placed.push(part),
        }
    }
    readable(placed.as_os_str())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn the_script_is_found_among_the_arguments() {
        for (command, expected) in [
            ("/usr/bin/python3.14 agent.py --fast", Some("agent.py")),
            (
                "/usr/bin/python3 -u -W ignore /x/agent.py",
                Some("/x/agent.py"),
            ),
            ("/usr/bin/python3 -c import_x agent.py", None),
            ("/usr/bin/python3 -m http.server", None),
            ("/usr/bin/python3 -", None),
            ("/usr/bin/python3", None),
            (
                "/home/al/.nvm/v22/bin/node --require a.js b.js",
                Some("b.js"),
            ),
            ("/usr/bin/node -e code b.js", None),
            ("/home/al/.deno/bin/deno run -A x.ts", Some("x.ts")),
            ("/usr/bin/perl -w x.pl", Some("x.pl")),
            ("/usr/bin/bash -x x.sh", Some("x.sh")),
            ("/usr/bin/bash -c x", None),
            ("/usr/bin/bash -- -x.sh", Some("-x.sh")),
            (
                "/usr/lib/jvm/21/bin/java -Xmx2G -cp a.jar -jar b.jar",
                Some("b.jar"),
            ),
            ("/usr/bin/java -cp a.jar Main x", None),
            // Not interpreters.
            ("/usr/bin/cat x.py", None),
            ("/usr/bin/pythonic x.py", None),
        ] {
            let args: Vec<String> = command.split(' ').map(str::to_owned).collect();
            assert_eq!(typed(&args[0], &args), expected, "{command}");
        }
    }

    #[test]
    fn a_script_is_where_it_really_is() {
        let folder = || Some(PathBuf::from("/home/al/x"));
        for (path, expected) in [
            ("agent.py", "/home/al/x/agent.py"),
            ("./agent.py", "/home/al/x/agent.py"),
            ("../agent.py", "/home/al/agent.py"),
            ("/usr/../tmp/./a", "/tmp/a"),
            ("/../../a", "/a"),
        ] {
            assert_eq!(placed(path, folder), expected);
        }
        assert_eq!(placed("a.py", || None), "a.py");
    }
}
