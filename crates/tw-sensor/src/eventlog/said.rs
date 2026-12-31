//! What the lines of the script say.

use std::net::SocketAddr;

use tw_os::command::words;
use tw_os::{accounts, control, mining, script};
use tw_schema::{FilePath, Process, Protocol, Secret, ToolName, Work};

use super::LOGS;
use crate::ports::UNKNOWN;
use crate::work::{Worker, is_far};

/// The number of a record: the script keeps it in 64 bits with a sign.
pub(super) fn number(word: &str) -> Option<u64> {
    word.parse()
        .ok()
        .filter(|number| i64::try_from(*number).is_ok())
}

/// The longest reason that is kept, in characters.
const MAX_WHY: usize = 300;

/// What a line of the script says.
#[derive(Debug, PartialEq, Eq)]
pub(super) enum Said {
    /// That it is there.
    Alive,
    /// How many files Windows could not be asked to watch.
    Unwatched(u32),
    /// That this log cannot be read, and why.
    Unreadable(usize, String),
    /// This program waits there.
    Waits(Protocol, SocketAddr, Process),
    /// All that waited when the script started was said.
    Waited,
    /// That the ports cannot be read.
    PortsUnreadable,
    /// This program goes there; then what it runs, if it is an interpreter.
    Goes(SocketAddr, Process, FilePath),
    /// This process read this file.
    Opens(Process, String),
    /// Whether the firewall of Windows says who goes out.
    Tells(bool),
    /// This process listens to the keyboard, records the screen, or read the copy with this number; then what it runs, if it is an interpreter.
    Listens(Secret, u64, Process, Option<FilePath>),
    /// This process runs, and what it is known to be.
    Runs(Box<Running>),
    /// A program of Windows opens a script or an installer.
    Reads(Box<Worker>),
    /// This process mines, or takes a good part of the processor while it is connected to a machine of the Internet; `None` if it is not.
    Works(Option<(Work, Worker)>),
    /// All that ran when the script started was said.
    Ran,
    /// Windows says who does.
    Hears,
    /// It does not, and why.
    Deaf(String),
    /// The record of this log with this number; empty when it is only where the log ends.
    Record(usize, u64, Vec<u8>),
}

/// A process that runs.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(super) struct Running {
    /// It, with the program that started it.
    pub(super) worker: Worker,
    /// Which tool that lets someone else control this machine it is, if it is one.
    pub(super) tool: Option<ToolName>,
    /// Whether its maker wrote that it mines.
    pub(super) is_miner: bool,
}

pub(super) fn said(line: &[u8]) -> Option<Said> {
    let line = line.strip_suffix(b"\r").unwrap_or(line);
    if line == b"." {
        return Some(Said::Alive);
    }
    if let Some(count) = line.strip_prefix(b"= ") {
        let count = std::str::from_utf8(count).ok()?.parse().ok()?;
        return Some(Said::Unwatched(count));
    }
    if let Some(port) = line.strip_prefix(b"+") {
        return match port {
            b"" => Some(Said::Waited),
            b" !" => Some(Said::PortsUnreadable),
            _ => waits(std::str::from_utf8(port).ok()?.strip_prefix(' ')?),
        };
    }
    if let Some(way) = line.strip_prefix(b">") {
        return match way {
            b"" => Some(Said::Tells(true)),
            b" !" => Some(Said::Tells(false)),
            _ => goes(std::str::from_utf8(way).ok()?.strip_prefix(' ')?),
        };
    }
    if let Some(listener) = line.strip_prefix(b"*") {
        return match listener {
            b"" => Some(Said::Hears),
            _ => match listener.strip_prefix(b" ! ") {
                Some(why) => Some(Said::Deaf(reason(why))),
                None => listens(std::str::from_utf8(listener).ok()?.strip_prefix(' ')?),
            },
        };
    }
    if line == b"&" {
        return Some(Said::Ran);
    }
    if let Some(running) = line.strip_prefix(b"& ") {
        return runs(std::str::from_utf8(running).ok()?);
    }
    if let Some(reading) = line.strip_prefix(b"^ ") {
        return reads(std::str::from_utf8(reading).ok()?);
    }
    if let Some(working) = line.strip_prefix(b"% ") {
        return works(std::str::from_utf8(working).ok()?);
    }
    if let Some(opening) = line.strip_prefix(b"< ") {
        return opens(std::str::from_utf8(opening).ok()?);
    }
    let mut parts = line.splitn(3, |byte| *byte == b' ');
    let mut word = || parts.next().and_then(|part| std::str::from_utf8(part).ok());
    let log = word()?.parse().ok().filter(|log| *log < LOGS.len())?;
    match word()? {
        "!" => Some(Said::Unreadable(
            log,
            reason(parts.next().unwrap_or_default()),
        )),
        at => Some(Said::Record(
            log,
            number(at)?,
            parts.next().unwrap_or_default().to_vec(),
        )),
    }
}

/// What Windows gives as a reason, cut.
fn reason(why: &[u8]) -> String {
    String::from_utf8_lossy(why).chars().take(MAX_WHY).collect()
}

/// `tcp 0.0.0.0 8765 4242 S-1-5-21-…-1001 C:\Program Files\x.exe`: the program is last, as it can have spaces.
fn waits(line: &str) -> Option<Said> {
    let mut parts = line.splitn(6, ' ');
    let protocol = match parts.next()? {
        "tcp" => Protocol::Tcp,
        "udp" => Protocol::Udp,
        _ => return None,
    };
    let on = SocketAddr::new(parts.next()?.parse().ok()?, parts.next()?.parse().ok()?);
    let pid = parts.next()?.parse().ok()?;
    // Nobody is known: neither is the account.
    let uid = accounts::number(parts.next()?).unwrap_or_default();
    // A path too long to be told must not hide the port.
    let exe = FilePath::new(parts.next()?)
        .or_else(|_| FilePath::new(UNKNOWN))
        .ok()?;
    let actor = Process {
        pid,
        ppid: None,
        uid,
        exe,
    };
    Some(Said::Waits(protocol, on, actor))
}

/// `203.0.113.7 443 4242 4120 S-1-5-21-…-1001 C:\Program Files\x.exe|x.exe --fast`: no path can have a `|`.
fn goes(line: &str) -> Option<Said> {
    let mut parts = line.splitn(6, ' ');
    let to = SocketAddr::new(parts.next()?.parse().ok()?, parts.next()?.parse().ok()?);
    let pid = parts.next()?.parse().ok()?;
    let ppid = parts.next()?.parse().ok()?;
    let uid = accounts::number(parts.next()?).unwrap_or_default();
    let (exe, command) = parts.next()?.split_once('|')?;
    let exe = FilePath::new(exe)
        .or_else(|_| FilePath::new(UNKNOWN))
        .ok()?;
    let program = script_of(&exe, command).unwrap_or_else(|| exe.clone());
    let actor = Process {
        pid,
        ppid: Some(ppid),
        uid,
        exe,
    };
    Some(Said::Goes(to, actor, program))
}

/// The script that `exe` runs with this command, if it is an interpreter.
fn script_of(exe: &FilePath, command: &str) -> Option<FilePath> {
    FilePath::new(script::typed_on_windows(exe.as_str(), &words(command))?).ok()
}

/// `4242 0 S-1-5-21-…-1001 C:\Program Files\x.exe|C:\Users\al\.ssh\id_ed25519`: as above, the file in place of the command, and nobody says who started it.
fn opens(line: &str) -> Option<Said> {
    let mut parts = line.splitn(4, ' ');
    let pid = parts.next()?.parse().ok()?;
    let _ = parts.next()?;
    let uid = accounts::number(parts.next()?).unwrap_or_default();
    let (exe, file) = parts.next()?.split_once('|')?;
    let actor = Process {
        pid,
        ppid: None,
        uid,
        exe: FilePath::new(exe).ok()?,
    };
    Some(Said::Opens(actor, file.to_owned()))
}

/// `clipboard 37 4242 4120 S-1-5-21-…-1001 C:\Program Files\x.exe|x.exe --fast`: the number of a copy, 0 for the others, then as in `goes`.
fn listens(line: &str) -> Option<Said> {
    let mut parts = line.splitn(6, ' ');
    let kind = match parts.next()? {
        "keyboard" => Secret::Keyboard,
        "screen" => Secret::Screen,
        "clipboard" => Secret::Clipboard,
        _ => return None,
    };
    let copy = parts.next()?.parse().ok()?;
    let pid = parts.next()?.parse().ok()?;
    let ppid = parts.next()?.parse().ok()?;
    let uid = accounts::number(parts.next()?).unwrap_or_default();
    let (exe, command) = parts.next()?.split_once('|')?;
    let exe = FilePath::new(exe)
        .or_else(|_| FilePath::new(UNKNOWN))
        .ok()?;
    let script = script_of(&exe, command);
    let actor = Process {
        pid,
        ppid: Some(ppid),
        uid,
        exe,
    };
    Some(Said::Listens(kind, copy, actor, script))
}

/// `4242 4120 S-1-5-21-…-1001 C:\Program Files\x.exe|x.exe|X|C:\Windows\explorer.exe`: then the first name of the program and its product, that its maker wrote
/// in it, and the program that started it.
fn runs(line: &str) -> Option<Said> {
    let mut parts = line.splitn(4, ' ');
    let pid = parts.next()?.parse().ok()?;
    let ppid = parts.next()?.parse().ok()?;
    let uid = accounts::number(parts.next()?).unwrap_or_default();
    let (exe, written) = parts.next()?.split_once('|')?;
    let (written, by) = written.rsplit_once('|')?;
    let written: Vec<&str> = written.split('|').collect();
    let tool = control::tool_of(exe, &written);
    let is_miner = tool.is_none() && written.iter().any(|text| mining::is_miner(text));
    let actor = Process {
        pid,
        ppid: Some(ppid),
        uid,
        exe: program(by)?,
    };
    Some(Said::Runs(Box::new(Running {
        worker: Worker {
            actor,
            exe: program(exe)?,
            argv: Vec::new(),
            script: None,
            own_network: false,
        },
        tool,
        is_miner,
    })))
}

/// `4242 4120 S-1-5-21-…-1001 C:\Windows\System32\wscript.exe|C:\Windows\explorer.exe|C:\Users\al\Downloads\x.js`: then the program that started it, and what it opens.
fn reads(line: &str) -> Option<Said> {
    let mut parts = line.splitn(4, ' ');
    let pid = parts.next()?.parse().ok()?;
    let ppid = parts.next()?.parse().ok()?;
    let uid = accounts::number(parts.next()?).unwrap_or_default();
    let mut paths = parts.next()?.split('|');
    let (exe, by, file) = (paths.next()?, paths.next()?, paths.next()?);
    let actor = Process {
        pid,
        ppid: Some(ppid),
        uid,
        exe: program(by)?,
    };
    Some(Said::Reads(Box::new(Worker {
        actor,
        exe: program(exe)?,
        argv: Vec::new(),
        script: Some(FilePath::new(file).ok()?),
        own_network: false,
    })))
}

/// `203.0.113.7,10.0.0.2 4242 4120 S-1-5-21-…-1001 C:\x y.exe|"x y.exe" --fast|C:\Windows\explorer.exe`: the machines that it is connected to, then as in `goes`,
/// with the program that started it last.
fn works(line: &str) -> Option<Said> {
    let mut parts = line.splitn(5, ' ');
    let mut to = parts.next()?.split(',').map(str::parse);
    let pid = parts.next()?.parse().ok()?;
    let ppid = parts.next()?.parse().ok()?;
    let uid = accounts::number(parts.next()?).unwrap_or_default();
    let (exe, rest) = parts.next()?.split_once('|')?;
    let (command, by) = rest.rsplit_once('|')?;
    if !to.any(|ip| ip.is_ok_and(is_far)) {
        return Some(Said::Works(None));
    }
    let exe = program(exe)?;
    let worker = Worker {
        actor: Process {
            pid,
            ppid: Some(ppid),
            uid,
            exe: program(by)?,
        },
        argv: words(command),
        script: script_of(&exe, command),
        own_network: false,
        exe,
    };
    Some(Said::Works(Some((Work::Busy, worker))))
}

/// The path of a program; one that is too long to be told must not hide the rest.
fn program(path: &str) -> Option<FilePath> {
    FilePath::new(path).or_else(|_| FilePath::new(UNKNOWN)).ok()
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn a_line_says_one_thing() {
        assert_eq!(said(b"."), Some(Said::Alive));
        assert_eq!(said(b"= 3"), Some(Said::Unwatched(3)));
        assert_eq!(said(b"2 !"), Some(Said::Unreadable(2, String::new())));
        let why = "The system cannot find the file specified.".to_owned();
        let line = format!("2 ! {why}");
        assert_eq!(said(line.as_bytes()), Some(Said::Unreadable(2, why)));
        let long = format!("2 ! {}", "é".repeat(MAX_WHY + 1));
        let cut = Said::Unreadable(2, "é".repeat(MAX_WHY));
        assert_eq!(said(long.as_bytes()), Some(cut));
        assert_eq!(said(b"1 42 "), Some(Said::Record(1, 42, Vec::new())));
        let record = b"0 7 <Event a='b c'> </Event>";
        let found = Said::Record(0, 7, b"<Event a='b c'> </Event>".to_vec());
        assert_eq!(said(record), Some(found));
        for bad in [&b""[..], b"4 7 x", b"0", b"0 -7 x", b"x 7 x", b"0 \xff x"] {
            assert_eq!(said(bad), None, "{bad:?}");
        }
    }

    #[test]
    fn who_waits_is_read_and_a_program_can_have_spaces() {
        let line = r"+ tcp :: 8765 4242 S-1-5-21-1-2-3-1001 C:\Program Files\x y.exe";
        let Some(Said::Waits(Protocol::Tcp, on, actor)) = said(line.as_bytes()) else {
            panic!("{:?}", said(line.as_bytes()));
        };
        assert_eq!((on.to_string().as_str(), actor.pid), ("[::]:8765", 4242));
        assert_eq!(actor.uid, 1001);
        assert_eq!(actor.exe.as_str(), r"C:\Program Files\x y.exe");
        let nobody = said(b"+ udp 0.0.0.0 53 0 - unknown");
        assert!(matches!(nobody, Some(Said::Waits(_, _, actor)) if actor.uid == 0));
        assert_eq!(said(b"+\r"), Some(Said::Waited));
        assert_eq!(said(b"+ !"), Some(Said::PortsUnreadable));
        for bad in [
            "+ tcp 0.0.0.0 99999 1 - x",
            "+ icmp :: 1 1 - x",
            "+ tcp :: 1 1 -",
            "+x",
        ] {
            assert_eq!(said(bad.as_bytes()), None, "{bad}");
        }
    }

    #[test]
    fn who_reads_a_file_is_read_with_the_file() {
        let line = r"< 4242 0 S-1-5-21-1-2-3-1001 C:\Program Files\x y.exe|C:\Users\al\.ssh\id a";
        let Some(Said::Opens(actor, file)) = said(line.as_bytes()) else {
            panic!("{:?}", said(line.as_bytes()));
        };
        assert_eq!((actor.pid, actor.ppid, actor.uid), (4242, None, 1001));
        assert_eq!(actor.exe.as_str(), r"C:\Program Files\x y.exe");
        assert_eq!(file, r"C:\Users\al\.ssh\id a");
        for bad in ["< ", "< x 0 - a|b", "< 1 0 - ab", "< 1 0 - |b"] {
            assert_eq!(said(bad.as_bytes()), None, "{bad}");
        }
    }

    #[test]
    fn who_listens_is_read_with_the_number_of_the_copy() {
        let line = r"* clipboard 37 4242 4120 S-1-5-21-1-2-3-1001 C:\x y\a b.exe|a b.exe -x";
        let Some(Said::Listens(Secret::Clipboard, 37, actor, None)) = said(line.as_bytes()) else {
            panic!("{:?}", said(line.as_bytes()));
        };
        assert_eq!((actor.pid, actor.ppid, actor.uid), (4242, Some(4120), 1001));
        assert_eq!(actor.exe.as_str(), r"C:\x y\a b.exe");
        for (line, kind) in [
            ("* keyboard 0 7 0 - unknown|", Secret::Keyboard),
            ("* screen 0 7 0 - unknown|", Secret::Screen),
        ] {
            let found = said(line.as_bytes());
            assert!(matches!(&found, Some(Said::Listens(one, 0, _, None)) if *one == kind));
        }
        let line = r"* keyboard 0 7 0 - C:\Python\python.exe|python -u C:\x\keys.py";
        let Some(Said::Listens(.., Some(script))) = said(line.as_bytes()) else {
            panic!("{:?}", said(line.as_bytes()));
        };
        assert_eq!(script.as_str(), r"C:\x\keys.py");
        assert_eq!(said(b"*"), Some(Said::Hears));
        let why = Said::Deaf("logman: 5".to_owned());
        assert_eq!(said(b"* ! logman: 5"), Some(why));
        for bad in [
            "* webcam 0 7 0 - x|",
            "* screen 0 7 0 - x",
            "* screen 7 0 - x|",
            "*x",
        ] {
            assert_eq!(said(bad.as_bytes()), None, "{bad}");
        }
    }

    #[test]
    fn what_runs_is_a_tool_by_its_name_or_by_what_its_maker_wrote() {
        let line = r"& 4242 4120 S-1-5-21-1-2-3-1001 C:\x y\my invoice.exe||AnyDesk|C:\Windows\explorer.exe";
        let runs = |line: &str| match said(line.as_bytes()) {
            Some(Said::Runs(running)) => *running,
            other => panic!("{line}: {other:?}"),
        };
        let Running { worker, tool, .. } = runs(line);
        assert_eq!(tool.unwrap().as_str(), "AnyDesk");
        let actor = &worker.actor;
        assert_eq!((actor.pid, actor.ppid, actor.uid), (4242, Some(4120), 1001));
        assert_eq!(worker.exe.as_str(), r"C:\x y\my invoice.exe");
        assert_eq!(actor.exe.as_str(), r"C:\Windows\explorer.exe");
        let service = runs(r"& 7 4 S-1-5-18 C:\TeamViewer\TeamViewer_Service.exe|||unknown");
        assert!(service.tool.is_some() && service.worker.actor.uid == 0);
        let other = runs(r"& 7 4 - C:\x\firefox.exe|firefox.exe|Firefox|unknown");
        assert!(other.tool.is_none() && !other.is_miner);
        assert_eq!(said(b"&"), Some(Said::Ran));
        for bad in ["& ", "& x 4 - a|b|c", "& 7 4 - ab", "& 7 4 - a|b", "&x"] {
            assert_eq!(said(bad.as_bytes()), None, "{bad}");
        }
    }

    #[test]
    fn a_script_that_windows_opens_is_the_program() {
        let line = r"^ 42 41 S-1-5-21-1-2-3-1001 C:\Windows\System32\wscript.exe|C:\Windows\explorer.exe|C:\Users\al\Downloads\my invoice.js";
        let Some(Said::Reads(worker)) = said(line.as_bytes()) else {
            panic!("{:?}", said(line.as_bytes()));
        };
        let script = worker.script.unwrap();
        assert_eq!(script.as_str(), r"C:\Users\al\Downloads\my invoice.js");
        assert_eq!(worker.actor.exe.as_str(), r"C:\Windows\explorer.exe");
        for bad in ["^ ", "^ 42 41 - a|b", "^ x 41 - a|b|c"] {
            assert_eq!(said(bad.as_bytes()), None, "{bad}");
        }
    }

    #[test]
    fn a_miner_is_known_whatever_its_file_is_called() {
        let line =
            r"& 4242 4120 S-1-5-21-1-2-3-1001 C:\x y\svc host.exe|xmrig.exe|XMRig|C:\x\setup.exe";
        let Some(Said::Runs(running)) = said(line.as_bytes()) else {
            panic!("{:?}", said(line.as_bytes()));
        };
        assert!(running.is_miner && running.tool.is_none());
        let worker = running.worker;
        assert_eq!(worker.exe.as_str(), r"C:\x y\svc host.exe");
        assert_eq!(worker.actor.exe.as_str(), r"C:\x\setup.exe");
        assert_eq!((worker.actor.pid, worker.actor.uid), (4242, 1001));
    }

    #[test]
    fn who_keeps_the_processor_busy_counts_if_it_goes_to_the_internet() {
        let line = |to: &str| {
            format!(
                "% {to} 4242 4120 S-1-5-21-1-2-3-1001 {}",
                r"C:\Python\python.exe|python C:\x\a|b.py|C:\Windows\explorer.exe"
            )
        };
        let far = line("192.168.1.2,203.0.113.7");
        let Some(Said::Works(Some((Work::Busy, worker)))) = said(far.as_bytes()) else {
            panic!("{:?}", said(far.as_bytes()));
        };
        assert_eq!(worker.exe.as_str(), r"C:\Python\python.exe");
        assert_eq!(worker.argv, ["python", r"C:\x\a|b.py"]);
        assert_eq!(worker.script.unwrap().as_str(), r"C:\x\a|b.py");
        assert_eq!(worker.actor.exe.as_str(), r"C:\Windows\explorer.exe");
        for near in ["192.168.1.2", "::1,fe80::1", "x", ""] {
            assert_eq!(
                said(line(near).as_bytes()),
                Some(Said::Works(None)),
                "{near}"
            );
        }
        for bad in ["% ", "% 203.0.113.7 x 4 - a|b|c", "% 203.0.113.7 7 4 - a|b"] {
            assert_eq!(said(bad.as_bytes()), None, "{bad}");
        }
    }

    #[test]
    fn who_goes_out_is_read_with_its_script() {
        let line = r"> 203.0.113.7 443 4242 4120 S-1-5-21-1-2-3-1001 C:\Program Files\Python\python.exe|python -u C:/x/../agent.py";
        let Some(Said::Goes(to, actor, program)) = said(line.as_bytes()) else {
            panic!("{:?}", said(line.as_bytes()));
        };
        assert_eq!(to.to_string(), "203.0.113.7:443");
        assert_eq!((actor.pid, actor.ppid, actor.uid), (4242, Some(4120), 1001));
        assert_eq!(actor.exe.as_str(), r"C:\Program Files\Python\python.exe");
        assert_eq!(program.as_str(), r"C:\agent.py");
        for alone in [
            r"> 2001:db8::1 80 8 4 S-1-5-18 C:\x\a b.exe|",
            r"> 2001:db8::1 80 8 4 - C:\x\a b.exe|a b.exe c|d",
        ] {
            let Some(Said::Goes(_, actor, program)) = said(alone.as_bytes()) else {
                panic!("{alone}");
            };
            assert_eq!((actor.exe.as_str(), actor.uid), (r"C:\x\a b.exe", 0));
            assert_eq!(program, actor.exe);
        }
        assert_eq!(said(b">"), Some(Said::Tells(true)));
        assert_eq!(said(b"> !"), Some(Said::Tells(false)));
        for bad in [
            "> 1.2.3.4 80 8 4 - x",
            "> 1.2.3 80 8 4 - x|",
            "> 1.2.3.4 80 8 - x|",
            ">x",
        ] {
            assert_eq!(said(bad.as_bytes()), None, "{bad}");
        }
    }
}
