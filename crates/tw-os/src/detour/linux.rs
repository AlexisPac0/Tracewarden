//! From the files of Linux.

use std::fs::{self, File};
use std::io::Read as _;
use std::path::{Path, PathBuf};

use sha2::{Digest as _, Sha256};
use tw_schema::Trace;

use super::{Found, proxy, servers as servers_of};

/// The file that says where sites are.
pub(super) const SITES: &str = "etc/hosts";

/// Where one puts a certificate for the whole machine to trust: Fedora, Debian, Arch, openSUSE.
const ANCHORS: &[&str] = &[
    "etc/pki/ca-trust/source/anchors",
    "usr/local/share/ca-certificates",
    "etc/ca-certificates/trust-source/anchors",
    "etc/pki/trust/anchors",
];

/// Most files looked at in one folder, and most bytes of each.
const MOST_FILES: usize = 256;
const MOST_BYTES: u64 = 64 * 1024;

/// What belongs to someone is in files that only they can be trusted for: none is looked at.
pub(super) fn people() -> Vec<(String, String)> {
    Vec::new()
}

pub(super) fn certificates(root: &Path, _people: &[(String, String)]) -> Vec<Found> {
    let mut found = Vec::new();
    for folder in ANCHORS {
        for path in files(&root.join(folder), 1) {
            let Some(bytes) = start(&path) else { continue };
            // `README`.
            let is_one =
                bytes.first() == Some(&0x30) || bytes.windows(10).any(|part| part == b"-----BEGIN");
            if !is_one {
                continue;
            }
            let hash = Sha256::digest(&bytes);
            let hash: String = hash
                .iter()
                .take(16)
                .map(|byte| format!("{byte:02x}"))
                .collect();
            let name = path.to_string_lossy().into_owned();
            found.push(Found {
                what: Trace::CertificateTrusted,
                id: format!("certificate {hash}"),
                detail: Some(name.clone()),
                name,
                user: None,
                is_suspicious: false,
            });
        }
    }
    found
}

pub(super) fn certificate(found: &Found, most: usize) -> Option<Vec<u8>> {
    let mut bytes = start(Path::new(&found.name))?;
    bytes.truncate(most);
    Some(bytes)
}

/// Those of the system are elsewhere.
pub(super) fn is_usual(_found: &Found) -> bool {
    false
}

/// The proxies that are for the whole machine. Those of a desktop are in a file that only it can read: `asked` sees who sets them.
pub(super) fn proxies(root: &Path, _people: &[(String, String)]) -> Vec<Found> {
    let Some(text) = text(&root.join("etc/environment")) else {
        return Vec::new();
    };
    let mut found: Vec<Found> = Vec::new();
    for line in text.lines() {
        let line = line.trim().trim_start_matches("export ");
        let Some((name, value)) = line.split_once('=') else {
            continue;
        };
        let name = name.to_ascii_lowercase();
        if !matches!(
            &*name,
            "http_proxy" | "https_proxy" | "all_proxy" | "ftp_proxy"
        ) {
            continue;
        }
        let one = proxy(value.trim_matches(['"', '\'']), None);
        found.extend(one.filter(|one| found.iter().all(|other| other.id != one.id)));
    }
    found
}

/// The servers of names written by hand: in the settings of the resolver, and in each connection of NetworkManager. Those that a network gives are its business.
pub(super) fn servers(root: &Path) -> Vec<Found> {
    let mut found = Vec::new();
    let mut settings = vec![root.join("etc/systemd/resolved.conf")];
    settings.extend(files(&root.join("etc/systemd/resolved.conf.d"), 0));
    for path in settings {
        for value in values(&path, &["DNS"]) {
            found.extend(servers_of(&value, "all"));
        }
    }
    for path in files(&root.join("etc/NetworkManager/system-connections"), 0) {
        let name = path.file_stem().unwrap_or_default().to_string_lossy();
        for value in values(&path, &["dns"]) {
            found.extend(servers_of(&value, &name));
        }
    }
    found
}

/// What a file of settings gives to these names.
fn values(path: &Path, names: &[&str]) -> Vec<String> {
    let text = text(path).unwrap_or_default();
    let lines = text.lines().filter_map(|line| line.trim().split_once('='));
    lines
        .filter(|(name, _)| names.contains(&name.trim()))
        .map(|(_, value)| value.trim().to_owned())
        .collect()
}

/// The files of a folder, and of those in it, `deep` levels down.
fn files(folder: &Path, deep: usize) -> Vec<PathBuf> {
    let mut found = Vec::new();
    for entry in fs::read_dir(folder).into_iter().flatten().flatten() {
        let path = entry.path();
        // A link counts for what it leads to: only root makes one here.
        let Ok(meta) = fs::metadata(&path) else {
            continue;
        };
        if meta.is_file() {
            found.push(path);
        } else if meta.is_dir() && deep > 0 {
            found.extend(files(&path, deep - 1));
        }
        if found.len() >= MOST_FILES {
            break;
        }
    }
    found.sort();
    found
}

fn start(path: &Path) -> Option<Vec<u8>> {
    let mut bytes = Vec::new();
    File::open(path)
        .ok()?
        .take(MOST_BYTES)
        .read_to_end(&mut bytes)
        .ok()?;
    Some(bytes)
}

fn text(path: &Path) -> Option<String> {
    Some(String::from_utf8_lossy(&start(path)?).into_owned())
}
