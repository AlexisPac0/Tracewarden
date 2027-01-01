//! `tracewarden report`: what to say of a false alarm, for whoever makes Tracewarden (ADR 0068). Nothing is sent: it is a text, that its reader copies.
//!
//! An alert holds paths, names, addresses and commands. Only what is named here goes in the text, and in a form that does not say whose machine it is. The rest is
//! listed by its name.

use std::net::IpAddr;
use std::path::Path;

use tw_api::{AlertStatus, ShownValue};
use tw_schema::UNKNOWN_ADDRESS;
use tw_schema::alert::Value;

use crate::status::{self, escape};

/// Where to paste it.
pub const PAGE: &str =
    "https://github.com/AlexisPac0/Tracewarden/issues/new?template=false-alarm.yml";

/// Folders whose content is the same on every machine.
const OF_LINUX: &[&str] = &[
    "app", "bin", "boot", "dev", "etc", "lib", "lib64", "nix", "opt", "proc", "run", "sbin",
    "snap", "sys", "usr", "var",
];
const OF_WINDOWS: &[&str] = &[
    "windows",
    "program files",
    "program files (x86)",
    "programdata",
];

/// Folders that say what is in them, wherever they are.
const PACKAGES: &[&str] = &["node_modules", "site-packages"];

/// The files of `~/.ssh` that everyone has. Others are often called as what they open.
const OF_SSH: &[&str] = &[
    "authorized_keys",
    "config",
    "id_ecdsa",
    "id_ed25519",
    "id_rsa",
    "known_hosts",
];

/// What takes the place of a name that was left out.
const LEFT_OUT: &str = "…";

/// What is said of the values of a field.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Said {
    /// As it is: one of a list of ours, or something that is public.
    Whole,
    /// A program or a script: its name is what an answer needs.
    Program,
    /// A file: its name may say what someone does.
    File,
    /// The name of a site, without the page.
    Site,
    /// Whether it is on the Internet.
    Address,
    /// What kind of user.
    User,
    /// Nothing.
    Nothing,
}

impl Said {
    /// Of `field`. One that is not known here is left out.
    fn of(field: &str) -> Self {
        match field {
            "action" | "target.after.kind" | "target.assistant" | "target.browser"
            | "target.fallback" | "target.fileless" | "target.found" | "target.gained_root"
            | "target.id" | "target.method" | "target.new" | "target.origin" | "target.outcome"
            | "target.port_number" | "target.privilege" | "target.product_id"
            | "target.protocol" | "target.remote_port" | "target.scrambled" | "target.secret"
            | "target.sees_all" | "target.service" | "target.sign" | "target.signed_by"
            | "target.status" | "target.suspicious" | "target.tool" | "target.trap"
            | "target.vendor_id" | "target.what" | "target.work" => Self::Whole,
            "actor.exe" | "target.exe" | "target.program" | "target.script" => Self::Program,
            "target.path" | "target.file" => Self::File,
            "target.downloaded_from" => Self::Site,
            "target.address" | "target.remote_ip" | "target.source_ip" => Self::Address,
            "actor.uid" | "target.uid" => Self::User,
            _ => Self::Nothing,
        }
    }
}

/// The text about the alert `alert`, that the `tw-core` behind `socket` has.
///
/// # Errors
///
/// Fails if it cannot be asked, or if it has no such alert any more.
pub fn of(socket: &Path, alert: u64) -> Result<String, String> {
    let status = status::fetch(socket).map_err(|error| error.to_string())?;
    let history = status::fetch_history(socket).map_err(|error| error.to_string())?;
    let latest = history.alerts.iter().chain(&status.alerts.latest);
    let found = latest
        .into_iter()
        .find(|known| known.seq == alert)
        .ok_or_else(|| format!("there is no alert {alert} among the last ones"))?;
    Ok(text(found, &status.version, &system()))
}

/// What to print of the alert `alert`: the text, and where to paste it.
///
/// # Errors
///
/// As [`of`].
pub fn show(socket: &Path, alert: u64) -> Result<String, String> {
    let text = of(socket, alert)?;
    Ok(format!(
        "{text}\nNothing was sent. Read it, then paste it there, and say what this program is:\n{PAGE}\n"
    ))
}

/// What is said of `alert`, on a machine with this `version` of Tracewarden and this `system`.
#[must_use]
pub fn text(alert: &AlertStatus, version: &str, system: &str) -> String {
    let mask = Mask::of(alert);
    let mut lines = vec![
        format!("rule: {}, {}", alert.feature, alert.severity),
        format!("title: {}", alert.title),
        format!("tracewarden: {version} on {system}"),
    ];
    let mut left: Vec<&str> = Vec::new();
    for value in alert.key.iter().chain(&alert.values) {
        let line = mask
            .value(value)
            .map(|shown| format!("{}: {shown}", value.field));
        match line {
            Some(line) if !lines.contains(&line) => lines.push(line),
            Some(_) => {}
            None if value.value == Value::Absent || left.contains(&&*value.field) => {}
            None => left.push(&value.field),
        }
    }
    let script = alert.asked.as_ref().and_then(|asked| asked.script.as_ref());
    if let Some(script) = script {
        let line = format!("target.script: {}", mask.path(script.as_str(), true));
        if !lines.contains(&line) {
            lines.push(line);
        }
    }
    if let Some(count) = alert.count {
        lines.push(format!("count: {count}"));
    }
    if alert.values_more > 0 {
        lines.push(format!("more values: {}", alert.values_more));
    }
    if !alert.note.is_empty() {
        left.push("note");
    }
    if !left.is_empty() {
        let left: Vec<String> = left.into_iter().map(escape).collect();
        lines.push(format!("left out: {}", left.join(", ")));
    }
    let lines = lines.iter().map(|line| mask.names(&escape(line)) + "\n");
    lines.collect()
}

/// The system and its processor, as in `Fedora Linux 45 (Workstation Edition), x86_64`.
#[must_use]
pub fn system() -> String {
    let name = name_of_the_system().unwrap_or_else(|| std::env::consts::OS.to_owned());
    format!("{name}, {}", std::env::consts::ARCH)
}

#[cfg(unix)]
fn name_of_the_system() -> Option<String> {
    let files = ["/etc/os-release", "/usr/lib/os-release"];
    let text = files
        .iter()
        .find_map(|file| std::fs::read_to_string(file).ok())?;
    let name = text
        .lines()
        .find_map(|line| line.strip_prefix("PRETTY_NAME="))?;
    let name = name.trim().trim_matches('"');
    (!name.is_empty()).then(|| name.to_owned())
}

#[cfg(windows)]
fn name_of_the_system() -> Option<String> {
    use tw_os::registry::Hive;

    const VERSION: &str = r"SOFTWARE\Microsoft\Windows NT\CurrentVersion";
    /// The first one of Windows 11, which still calls itself Windows 10 there.
    const ELEVEN: u32 = 22_000;
    let read = |name: &str| Hive::Machine.text(VERSION, name).ok().flatten();
    let (name, build) = (read("ProductName")?, read("CurrentBuildNumber")?);
    let is_eleven = build.parse::<u32>().is_ok_and(|build| build >= ELEVEN);
    let name = if is_eleven {
        name.replace("Windows 10", "Windows 11")
    } else {
        name
    };
    Some(format!("{name} ({build})"))
}

/// Takes out of an alert what says whose machine it is.
struct Mask {
    /// The names of people that the alert has.
    people: Vec<String>,
    /// The folder of the skill or of the package that it is about.
    trap: Option<String>,
}

impl Mask {
    fn of(alert: &AlertStatus) -> Self {
        let all = || alert.key.iter().chain(&alert.values);
        let text = |value: &ShownValue| match &value.value {
            Value::Text(text) => Some(String::from_utf8_lossy(text.as_bytes()).into_owned()),
            _ => None,
        };
        let mut people: Vec<String> = all()
            .filter_map(|value| match &*value.field {
                "target.user" => text(value),
                _ => text(value).and_then(|path| Some(in_a_home(&parts(&path))?.0.to_owned())),
            })
            // Shorter ones are in every word.
            .filter(|name| name.chars().count() > 2 && name != "root")
            .collect();
        people.sort_by_key(|name| std::cmp::Reverse(name.len()));
        people.dedup();
        let is_a_trap = all().any(|value| value.field == "target.trap");
        let trap = all().find(|value| is_a_trap && value.field == "target.path");
        Self {
            people,
            trap: trap.and_then(text),
        }
    }

    /// What is said of `value`; `None` if it is left out.
    fn value(&self, value: &ShownValue) -> Option<String> {
        let said = match &*value.field {
            // That of a package, which others can install too. Elsewhere, it may say what someone does.
            "target.name" if self.trap.is_some() => Said::Whole,
            field => Said::of(field),
        };
        let text = match &value.value {
            Value::Absent => return None,
            Value::Integer(number) => match said {
                Said::Whole => return Some(number.to_string()),
                Said::User => return Some(kind_of_user(*number).to_owned()),
                _ => return None,
            },
            Value::Ip(ip) => return (said == Said::Address).then(|| kind_of(*ip).to_owned()),
            Value::Ipv6Network(_) => return None,
            Value::Text(text) => String::from_utf8_lossy(text.as_bytes()).into_owned(),
        };
        match said {
            Said::Whole => Some(text),
            Said::Program => Some(self.path(&text, true)),
            Said::File => Some(self.file(&text)),
            Said::Site if text == UNKNOWN_ADDRESS => Some(text),
            Said::Site => {
                let (_, rest) = text.split_once("://")?;
                rest.split('/').next().map(str::to_owned)
            }
            Said::Address => text.parse().ok().map(|ip| kind_of(ip).to_owned()),
            Said::User | Said::Nothing => None,
        }
    }

    /// A file. The name of a skill or of a package is one that others know, and so is what is in it.
    fn file(&self, path: &str) -> String {
        let Some(trap) = &self.trap else {
            return self.path(path, false);
        };
        match path.strip_prefix(trap.as_str()) {
            Some(inside) if !inside.is_empty() => format!("{LEFT_OUT}{inside}"),
            _ => self.path(path, true),
        }
    }

    /// A path, without the folders that someone made. The name at its end is kept if `is_named`.
    fn path(&self, path: &str, is_named: bool) -> String {
        let parts = parts(path);
        let separator = if path.contains('\\') { "\\" } else { "/" };
        let Some((name, folders)) = parts.split_last() else {
            return path.to_owned();
        };
        let (start, folders, kept) = if let Some((_, count)) = in_a_home(&parts) {
            let inside = folders.get(count..).unwrap_or_default();
            ("~".to_owned(), inside, kept_in_a_home(path, inside))
        } else if is_of_the_system(&parts) {
            return self.names(path);
        } else {
            let is_whole = path.starts_with('/') || parts[0].ends_with(':');
            let first = if is_whole && !folders.is_empty() {
                1
            } else {
                0
            };
            let start = if path.starts_with('/') { "/" } else { "" };
            let start = format!("{start}{}", folders[..first].join(separator));
            (start, &folders[first..], 0)
        };
        let mut shown = vec![start];
        for (at, folder) in folders.iter().enumerate() {
            let is_downloads = at == 0 && tw_os::downloads::is_in_the_folder(path);
            if is_downloads {
                shown.push("Downloads".to_owned());
            } else if at < kept || PACKAGES.contains(folder) {
                shown.push((*folder).to_owned());
            } else if shown.last().is_none_or(|last| last != LEFT_OUT) {
                shown.push(LEFT_OUT.to_owned());
            }
        }
        let is_usual = kept > 0 && folders.len() <= kept && is_usual(folders, name);
        shown.push(match name.rsplit_once('.') {
            _ if is_named || is_usual => (*name).to_owned(),
            Some((_, kind)) if kind.len() <= 8 => format!("{LEFT_OUT}.{kind}"),
            _ => LEFT_OUT.to_owned(),
        });
        shown.retain(|part| !part.is_empty());
        self.names(&shown.join(separator))
    }

    /// `text` without the names of people.
    fn names(&self, text: &str) -> String {
        let mut text = text.to_owned();
        for name in &self.people {
            text = text.replace(name.as_str(), "<user>");
        }
        text
    }
}

fn parts(path: &str) -> Vec<&str> {
    let is_of_linux = path.starts_with('/');
    path.split(|sign| sign == '/' || sign == '\\' && !is_of_linux)
        .filter(|part| !part.is_empty())
        .collect()
}

/// Whose home a path is in, and how many of its parts lead there.
fn in_a_home<'a>(parts: &[&'a str]) -> Option<(&'a str, usize)> {
    match parts {
        ["home", who, _, ..] => Some((who, 2)),
        ["var", "home", who, _, ..] => Some((who, 3)),
        [disk, users, who, _, ..] if disk.ends_with(':') && users.eq_ignore_ascii_case("users") => {
            Some((who, 3))
        }
        _ => None,
    }
}

/// How many of the folders of a home are the same for everyone: those of its settings, down to the name of an application.
fn kept_in_a_home(path: &str, folders: &[&str]) -> usize {
    match folders.first() {
        Some(&".local") => 3,
        Some(first) if first.eq_ignore_ascii_case("AppData") => 3,
        Some(first) if first.starts_with('.') => 2,
        // A file right in the home, such as `.npmrc`.
        None if parts(path).last().is_some_and(|name| name.starts_with('.')) => 1,
        _ => 0,
    }
}

/// Whether a file of the settings of a home is called the same for everyone.
fn is_usual(folders: &[&str], name: &str) -> bool {
    folders != [".ssh"] || OF_SSH.contains(&name)
}

fn is_of_the_system(parts: &[&str]) -> bool {
    match parts {
        ["run", "media", ..] | ["var", "www", ..] => false,
        [disk, folder, ..] if disk.ends_with(':') => {
            OF_WINDOWS.contains(&&*folder.to_ascii_lowercase())
        }
        [first, _, ..] => OF_LINUX.contains(first),
        _ => false,
    }
}

fn kind_of_user(uid: u64) -> &'static str {
    match uid {
        0 => "root",
        // The accounts of Windows, and those of services.
        18 => "SYSTEM",
        1..1000 => "a service",
        _ => "a person",
    }
}

fn kind_of(ip: IpAddr) -> &'static str {
    let (is_this, is_near) = match ip {
        IpAddr::V4(ip) => (ip.is_loopback(), ip.is_private() || ip.is_link_local()),
        IpAddr::V6(ip) => (
            ip.is_loopback(),
            ip.is_unique_local() || ip.is_unicast_link_local(),
        ),
    };
    match (ip.is_unspecified(), is_this, is_near) {
        (true, ..) => "every address of this machine",
        (_, true, _) => "this machine only",
        (.., true) => "the local network",
        _ => "the Internet",
    }
}

#[cfg(test)]
mod tests;
