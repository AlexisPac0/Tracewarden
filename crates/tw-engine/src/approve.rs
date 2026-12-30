//! What the owner said is normal (ADR 0049): what an event would need to be left alone, whether that can be approved, and whether it was.

use tw_os::script::{is_interpreter, is_same_interpreter};
use tw_schema::approval::{Approval, Approvals, Approved, Right, Seal};
use tw_schema::escape::is_printable;
use tw_schema::{Body, Event, FilePath, Secret, Target, ToolName};

/// Longest path that can be approved, in bytes.
const LONGEST: usize = 256;

/// Tools that everyone has, and that thieves use as they are: they do what they are told, for whoever tells them. Interpreters whose arguments are not known to
/// [`tw_os::script`] are here too.
const TOOLS: &[&str] = &[
    // To read and to copy.
    "awk base64 busybox cat coreutils cp dd find gawk grep head install less mawk more mv od rsync sed sort split strings tail tee xargs xxd",
    // To pack and to encrypt.
    "7z 7za age bzip2 gpg gzip openssl tar xz zip zstd",
    // To send.
    "curl ftp nc ncat netcat rclone scp sftp socat ssh wget",
    // To look in the files of programs.
    "sqlite3",
    // To record, and to read the keys.
    "arecord evtest ffmpeg grim gst-launch-1.0 libinput parec pw-cat pw-record wf-recorder",
    // To start others.
    "bwrap chroot docker env flatpak gdb gjs-console nohup nsenter podman setsid strace sudo systemd-run timeout unshare",
    "ld-linux-aarch64.so.1 ld-linux-x86-64.so.2",
    // To run what is elsewhere.
    "dotnet electron mono wine wine64 wine64-preloader wine-preloader wsl",
    "csh expect fish guile julia nu octave rscript tclsh tcsh wish xonsh",
];

/// What an event would need to be left alone.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Asked {
    /// The right.
    pub right: Right,
    /// The program.
    pub program: FilePath,
    /// The script that it runs, if it is an interpreter.
    pub script: Option<FilePath>,
    /// The tool that it is, if it lets someone elsewhere control this machine. It is approved by its name: one that is downloaded is copied elsewhere when it
    /// starts, and one that is installed has several programs.
    pub tool: Option<ToolName>,
}

/// Why something cannot be approved from an alert. The configuration still can, for whoever writes it by hand.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Refusal {
    /// The program runs scripts, and which one is not known: it would be all of them.
    Interpreter,
    /// A tool that does what it is told, for a thief too.
    Tool,
    /// A script asks for what no script is given.
    Script,
    /// The program has no place of its own: it is not known, or it is in memory, or in another world than this one. Or its path cannot be shown as it is.
    Place,
}

impl Refusal {
    /// Its name, for the local API.
    #[must_use]
    pub fn as_str(self) -> &'static str {
        match self {
            Self::Interpreter => "interpreter",
            Self::Tool => "tool",
            Self::Script => "script",
            Self::Place => "place",
        }
    }
}

impl Asked {
    /// What `event` would need; `None` if nothing makes it normal.
    #[must_use]
    pub fn by(event: &Event) -> Option<Self> {
        let Body::Act { actor, target } = &event.body else {
            return None;
        };
        let asks = |right, program: &FilePath, script: Option<&FilePath>| {
            Some(Self {
                right,
                program: program.clone(),
                script: script.cloned(),
                tool: None,
            })
        };
        match target {
            Target::File(file) => {
                let right = if file.scrambled {
                    Right::Encryption
                } else {
                    right_to(file.secret?)
                };
                asks(right, &actor.exe, file.script.as_ref())
            }
            // Nobody has a good reason to become root this way, or to give a shell to another machine.
            Target::Process(process) => {
                let start = &process.start;
                if start.gained_root || start.fileless || start.remote.is_some() {
                    return None;
                }
                // What an AppImage has inside is in a new folder each time.
                if start.work.is_none() && process.exe.as_str().starts_with("/tmp/.mount_") {
                    return asks(Right::Programs, &actor.exe, None);
                }
                // Being allowed to start is not being allowed to mine.
                let right = if start.work.is_some() {
                    Right::Mining
                } else {
                    Right::Programs
                };
                asks(right, &process.exe, start.script.as_ref())
            }
            Target::Connection(connection) => {
                let script = Some(&connection.program).filter(|program| **program != actor.exe);
                asks(Right::Programs, &actor.exe, script)
            }
            Target::Control(control) => Some(Self {
                right: Right::Control,
                program: actor.exe.clone(),
                script: None,
                tool: Some(control.tool.clone()),
            }),
            _ => None,
        }
    }

    /// Whether its paths can be shown whole, and as they are: nobody says yes to what they do not see.
    #[must_use]
    pub fn can_be_shown(&self) -> bool {
        let mut paths = std::iter::once(&self.program).chain(&self.script);
        paths.all(|path| path.as_str().len() <= LONGEST && path.as_str().chars().all(is_printable))
    }

    /// Why this cannot be approved; `None` if it can.
    #[must_use]
    pub fn refusal(&self) -> Option<Refusal> {
        let exe = self.program.as_str();
        // Its name says it all.
        if self.tool.is_some() {
            return None;
        }
        if !has_a_place(exe) || !self.can_be_shown() {
            return Some(Refusal::Place);
        }
        if let Some(script) = &self.script {
            if !has_a_place(script.as_str()) {
                return Some(Refusal::Place);
            }
            return (!self.right.is_for_scripts()).then_some(Refusal::Script);
        }
        if is_interpreter(exe) {
            return Some(Refusal::Interpreter);
        }
        let is_of_windows = exe.to_ascii_lowercase().starts_with(r"c:\windows\");
        let name = exe
            .rsplit(['/', '\\'])
            .next()
            .unwrap_or(exe)
            .to_ascii_lowercase();
        let name = name.strip_suffix(".exe").unwrap_or(&name);
        (is_of_windows || is_a_tool(name)).then_some(Refusal::Tool)
    }
}

/// Whether it is one of [`TOOLS`].
fn is_a_tool(name: &str) -> bool {
    TOOLS
        .iter()
        .any(|tools| tools.split(' ').any(|tool| tool == name))
}

/// The right to read this.
fn right_to(secret: Secret) -> Right {
    match secret {
        Secret::Camera | Secret::Microphone | Secret::Screen => Right::Capture,
        Secret::Keyboard | Secret::Clipboard => Right::Input,
        Secret::PackageToken | Secret::GitToken | Secret::ServerKey | Secret::AiToken => {
            Right::Tokens
        }
        Secret::Browser | Secret::SshKey | Secret::Keyring | Secret::GpgKey => Right::Secrets,
        Secret::Wallet => Right::Wallets,
        Secret::Session => Right::Sessions,
        Secret::Decoy => Right::Decoys,
    }
}

/// Whether it is a whole path on this machine, that stays the same.
fn has_a_place(path: &str) -> bool {
    let is_whole = path.starts_with('/')
        || matches!(path.as_bytes(), [disk, b':', b'\\', ..] if disk.is_ascii_alphabetic());
    let ends_with_a_name = !path.ends_with(['/', '\\']);
    let is_elsewhere = ["/proc/", "/dev/", "/memfd:", "/tmp/.mount_"]
        .into_iter()
        .any(|start| path.starts_with(start));
    is_whole && ends_with_a_name && !is_elsewhere && !path.ends_with(" (deleted)")
}

/// What the approvals say of an event.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Verdict {
    /// It was approved.
    Normal,
    /// It was, but the file is not the same any more.
    Changed,
    /// Nobody said anything of it.
    Unknown,
}

/// What `approvals` say of `event`.
#[must_use]
pub fn judge(approvals: &Approvals, event: &Event) -> Verdict {
    if approvals.0.is_empty() {
        return Verdict::Unknown;
    }
    let Some(asked) = Asked::by(event) else {
        return Verdict::Unknown;
    };
    let verdicts = approvals
        .0
        .iter()
        .filter(|approval| is_about(approval, &asked))
        .map(|approval| is_sealed(approval, &asked, &event.seals));
    let mut verdict = Verdict::Unknown;
    for is_sealed in verdicts {
        if is_sealed {
            return Verdict::Normal;
        }
        verdict = Verdict::Changed;
    }
    verdict
}

/// Whether `approval` is for this, whatever is in the files.
fn is_about(approval: &Approval, asked: &Asked) -> bool {
    let has_the_right = approval.right.gives(asked.right);
    if approval.tool.is_some() || asked.tool.is_some() {
        return has_the_right && approval.tool == asked.tool;
    }
    has_the_right
        && match (&approval.script, &asked.script) {
            (Some(approved), Some(script)) => {
                let program = &approval.program;
                // An update of Python is another file. Only an administrator makes one where only they can write.
                let is_updated = program.sha256.is_none()
                    && is_same_interpreter(program.path.as_str(), asked.program.as_str());
                is_same(&approved.path, script)
                    && (is_same(&program.path, &asked.program) || is_updated)
            }
            (None, None) => is_same(&approval.program.path, &asked.program),
            _ => false,
        }
}

/// Whether the files are those that were approved.
fn is_sealed(approval: &Approval, asked: &Asked, seals: &[Seal]) -> bool {
    if approval.tool.is_some() {
        return true;
    }
    let holds = |approved: &Approved, file: &FilePath| {
        approved.sha256.is_none_or(|sha256| {
            seals
                .iter()
                .any(|seal| seal.sha256 == sha256 && is_same(&seal.path, file))
        })
    };
    let script = approval.script.as_ref().zip(asked.script.as_ref());
    holds(&approval.program, &asked.program)
        && script.is_none_or(|(approved, file)| holds(approved, file))
}

/// Capitals do not count on Windows, whose paths begin with a disk.
fn is_same(one: &FilePath, other: &FilePath) -> bool {
    let (one, other) = (one.as_str(), other.as_str());
    one == other || (!one.starts_with('/') && one.eq_ignore_ascii_case(other))
}

#[cfg(test)]
mod tests {
    use tw_schema::alert::Sha256;
    use tw_schema::{ControlTarget, EventId, Process, Timestamp};

    use super::*;

    const KEYS: &str = "/home/a/keys.py";
    const PYTHON: &str = "/usr/bin/python3.14";

    /// An event on a file, with what follows its path in the target, and seals.
    fn file(exe: &str, more: &str, seals: &str) -> Event {
        let json = format!(
            r#"{{"schema":"tw.event/3","id":"01JF7Q2X9M4K8T3V5B6N0P1R2S","time":"2026-12-28T08:00:00Z","host":"pc","source":"test",
            "category":"file","action":"open","actor":{{"pid":2,"ppid":1,"uid":1000,"exe":{exe:?}}},"target":{{"path":"/x"{more}}},
            "container":null,"caused_by":null,"seals":[{seals}]}}"#
        );
        Event::from_json(json.as_bytes()).unwrap()
    }

    fn start(exe: &str, more: &str) -> Event {
        let json = format!(
            r#"{{"schema":"tw.event/3","id":"01JF7Q2X9M4K8T3V5B6N0P1R2S","time":"2026-12-28T08:00:00Z","host":"pc","source":"test",
            "category":"process","action":"exec","actor":{{"pid":2,"ppid":1,"uid":1000,"exe":"/home/a/x.AppImage"}},
            "target":{{"exe":{exe:?},"argv":[]{more}}},"container":null,"caused_by":null}}"#
        );
        Event::from_json(json.as_bytes()).unwrap()
    }

    fn listens(exe: &str, script: &str, sha256: u8) -> Event {
        let seal = Sha256::from_bytes([sha256; 32]);
        file(
            exe,
            &format!(r#","secret":"keyboard","script":{script:?}"#),
            &format!(r#"{{"path":{script:?},"sha256":"{seal}"}}"#),
        )
    }

    fn approved(path: &str, sha256: Option<u8>) -> Approved {
        Approved {
            path: FilePath::new(path).unwrap(),
            sha256: sha256.map(|byte| Sha256::from_bytes([byte; 32])),
        }
    }

    fn approvals(right: Right, program: Approved, script: Option<Approved>) -> Approvals {
        Approvals(vec![Approval {
            tool: None,
            id: EventId::generate(),
            right,
            program,
            script,
            at: Timestamp::now(),
        }])
    }

    #[test]
    fn a_script_is_normal_until_it_changes_and_alone() {
        let list = approvals(
            Right::Input,
            approved(PYTHON, None),
            Some(approved(KEYS, Some(7))),
        );
        for (event, verdict) in [
            (listens(PYTHON, KEYS, 7), Verdict::Normal),
            // After an update of Python.
            (listens("/usr/bin/python3.15", KEYS, 7), Verdict::Normal),
            (listens(PYTHON, KEYS, 8), Verdict::Changed),
            // Nobody could read it.
            (
                file(
                    PYTHON,
                    &format!(r#","secret":"keyboard","script":{KEYS:?}"#),
                    "",
                ),
                Verdict::Changed,
            ),
            (listens(PYTHON, "/home/a/other.py", 7), Verdict::Unknown),
            // A program that calls itself Python says what it wants of what it runs.
            (listens("/tmp/python3.14", KEYS, 7), Verdict::Unknown),
            (listens("/usr/bin/perl", KEYS, 7), Verdict::Unknown),
            (
                file(PYTHON, r#","secret":"keyboard""#, ""),
                Verdict::Unknown,
            ),
            // Another right.
            (
                file(
                    PYTHON,
                    &format!(r#","secret":"screen","script":{KEYS:?}"#),
                    "",
                ),
                Verdict::Unknown,
            ),
        ] {
            assert_eq!(judge(&list, &event), verdict, "{event:?}");
        }
        assert_eq!(
            judge(&Approvals::default(), &listens(PYTHON, KEYS, 7)),
            Verdict::Unknown
        );
    }

    #[test]
    fn a_program_of_the_system_is_normal_whatever_its_version_and_one_of_a_user_is_not() {
        let list = approvals(Right::Secrets, approved("/usr/bin/restic", None), None);
        assert_eq!(
            judge(
                &list,
                &file("/usr/bin/restic", r#","secret":"browser""#, "")
            ),
            Verdict::Normal
        );
        // Who may read passwords may read tokens.
        assert_eq!(
            judge(
                &list,
                &file("/usr/bin/restic", r#","secret":"git_token""#, "")
            ),
            Verdict::Normal
        );
        assert_eq!(
            judge(&list, &file("/usr/bin/restic", r#","scrambled":true"#, "")),
            Verdict::Unknown
        );
        let list = approvals(Right::Tokens, approved("/home/a/tool", Some(1)), None);
        assert_eq!(
            judge(&list, &file("/home/a/tool", r#","secret":"git_token""#, "")),
            Verdict::Changed
        );
        assert_eq!(
            judge(&list, &file("/home/a/tool", r#","secret":"browser""#, "")),
            Verdict::Unknown
        );
        // Capitals do not count on Windows.
        let list = approvals(
            Right::Capture,
            approved(r"C:\Program Files\X\x.exe", None),
            None,
        );
        let event = file(r"c:\program files\x\X.exe", r#","secret":"screen""#, "");
        assert_eq!(judge(&list, &event), Verdict::Normal);
    }

    #[test]
    fn what_starts_from_an_odd_place_can_be_normal_and_what_becomes_root_cannot() {
        let asked = |event: &Event| {
            Asked::by(event).map(|asked| (asked.right, asked.program.as_str().to_owned()))
        };
        assert_eq!(
            asked(&start("/tmp/x", "")),
            Some((Right::Programs, "/tmp/x".to_owned()))
        );
        // The folder of an AppImage changes each time: it is the AppImage that is normal.
        let inside = start("/tmp/.mount_x1y2/AppRun", "");
        assert_eq!(
            asked(&inside),
            Some((Right::Programs, "/home/a/x.AppImage".to_owned()))
        );
        for more in [
            r#","gained_root":true"#,
            r#","fileless":true"#,
            r#","remote_ip":"203.0.113.7""#,
        ] {
            assert_eq!(asked(&start("/tmp/x", more)), None, "{more}");
        }
        assert_eq!(asked(&file("/tmp/x", "", "")), None);
    }

    #[test]
    fn what_would_open_the_door_to_anyone_cannot_be_approved() {
        let refusal = |right, program: &str, script: Option<&str>| {
            let asked = Asked {
                tool: None,
                right,
                program: FilePath::new(program).unwrap(),
                script: script.map(|path| FilePath::new(path).unwrap()),
            };
            asked.refusal()
        };
        for (right, program, script, expected) in [
            (Right::Input, PYTHON, Some(KEYS), None),
            (Right::Input, PYTHON, None, Some(Refusal::Interpreter)),
            (
                Right::Tokens,
                "/usr/bin/bash",
                None,
                Some(Refusal::Interpreter),
            ),
            (Right::Secrets, PYTHON, Some(KEYS), Some(Refusal::Script)),
            (Right::Encryption, PYTHON, Some(KEYS), Some(Refusal::Script)),
            (Right::Input, PYTHON, Some("keys.py"), Some(Refusal::Place)),
            (Right::Secrets, "/usr/bin/cat", None, Some(Refusal::Tool)),
            (Right::Secrets, "/usr/bin/restic", None, None),
            (Right::Secrets, "unknown", None, Some(Refusal::Place)),
            (
                Right::Programs,
                "/proc/7/root/x",
                None,
                Some(Refusal::Place),
            ),
            (
                Right::Programs,
                "/home/a/x (deleted)",
                None,
                Some(Refusal::Place),
            ),
            (Right::Input, r"C:\Users\a\keys.exe", None, None),
            (
                Right::Input,
                "/home/a/x\u{202e}yp.sh",
                None,
                Some(Refusal::Place),
            ),
            (
                Right::Input,
                &format!("/{}", "a".repeat(LONGEST)),
                None,
                Some(Refusal::Place),
            ),
            (Right::Input, "/home/a/Téléchargements/x", None, None),
            (
                Right::Input,
                r"C:\Windows\System32\cmd.exe",
                None,
                Some(Refusal::Tool),
            ),
            (
                Right::Input,
                r"C:\tools\CURL.exe",
                None,
                Some(Refusal::Tool),
            ),
        ] {
            assert_eq!(
                refusal(right, program, script),
                expected,
                "{program} {script:?}"
            );
        }
    }

    #[test]
    fn a_tool_is_allowed_by_its_name_and_for_nothing_else() {
        let runs = |tool: &str, exe: &str| Event {
            body: Body::Act {
                actor: Process {
                    pid: 42,
                    ppid: Some(1),
                    uid: 1000,
                    exe: FilePath::new(exe).unwrap(),
                },
                target: Target::Control(ControlTarget {
                    tool: ToolName::new(tool).unwrap(),
                    is_new: true,
                    is_found: false,
                }),
            },
            ..file(PYTHON, "", "")
        };
        let event = runs("AnyDesk", r"C:\Users\al\Downloads\AnyDesk.exe");
        let asked = Asked::by(&event).unwrap();
        assert_eq!((asked.right, asked.refusal()), (Right::Control, None));
        let yes = |tool: Option<ToolName>, right| {
            Approvals(vec![Approval {
                id: EventId::generate(),
                right,
                program: Approved {
                    path: asked.program.clone(),
                    sha256: None,
                },
                script: None,
                tool,
                at: Timestamp::now(),
            }])
        };
        let list = yes(asked.tool.clone(), Right::Control);
        assert_eq!(judge(&list, &event), Verdict::Normal);
        // It copied itself elsewhere.
        let copy = runs("AnyDesk", r"C:\ProgramData\AnyDesk\AnyDesk.exe");
        assert_eq!(judge(&list, &copy), Verdict::Normal);
        let other = runs("TeamViewer", asked.program.as_str());
        assert_eq!(judge(&list, &other), Verdict::Unknown);
        // The path of a program is not the name of a tool.
        let path_only = yes(None, Right::Control);
        assert_eq!(judge(&path_only, &event), Verdict::Unknown);
        let programs = yes(None, Right::Programs);
        assert_eq!(judge(&programs, &event), Verdict::Unknown);
    }
}
