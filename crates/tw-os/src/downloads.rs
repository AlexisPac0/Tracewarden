//! Whether a file was downloaded, and from where (ADR 0064).
//!
//! A browser writes the address beside the file: in an attribute on Linux, and in a stream called `Zone.Identifier` on Windows. Whoever has the file can change it: it
//! says where an honest browser took it, and is no proof.

#[cfg(windows)]
use std::path::Path;

use tw_schema::MAX_ADDRESS;

/// The folder where browsers put what is downloaded, in the languages that desktops have.
const FOLDERS: &[&str] = &[
    "Downloads",
    "Téléchargements",
    "Descargas",
    "Baixades",
    "Transferências",
    "Scaricati",
    "Pobrane",
    "Preuzimanja",
    "Prenosi",
    "Stažené",
    "Stiahnuté",
    "Letöltések",
    "Descărcări",
    "Hämtningar",
    "Nedlastinger",
    "Hentede filer",
    "Lataukset",
    "Allalaadimised",
    "İndirilenler",
    "Λήψεις",
    "Загрузки",
    "Завантаження",
    "Изтегляния",
    "Преузимања",
    "التنزيلات",
    "הורדות",
    "ダウンロード",
    "다운로드",
    "下载",
    "下載",
];

/// How deep a program can be in it: an archive makes a folder or two.
const MAX_DEPTH: usize = 3;

/// Folders of whoever writes programs: what is in them was made there, not downloaded.
const OF_A_PROJECT: &[&str] = &[
    "node_modules",
    "target",
    "build",
    "dist",
    "venv",
    ".venv",
    ".git",
];

/// Whether `path` is a program in the folder of the downloads of someone, and not one that they made there.
#[must_use]
pub fn is_in_the_folder(path: &str) -> bool {
    let mut parts = path.split(['/', '\\']).filter(|part| !part.is_empty());
    let is_a_home = match parts.next() {
        Some("home" | "root") => true,
        Some(drive) if drive.ends_with(':') => parts
            .next()
            .is_some_and(|part| part.eq_ignore_ascii_case("users")),
        _ => false,
    };
    if !is_a_home {
        return false;
    }
    let rest: Vec<&str> = parts.collect();
    // The name of the person first, unless it is root.
    let Some(at) = rest.iter().take(2).position(|part| FOLDERS.contains(part)) else {
        return false;
    };
    let inside = &rest[at + 1..];
    let folders = inside.split_last().map_or(&[][..], |(_, folders)| folders);
    !inside.is_empty()
        && inside.len() <= MAX_DEPTH
        && !folders.iter().any(|part| OF_A_PROJECT.contains(part))
}

/// Whether `path` is where people put files, and not where the system or an installer that an administrator ran does.
#[must_use]
pub fn is_someones(path: &str) -> bool {
    if path.starts_with('/') {
        let of_people = [
            "/home/",
            "/root/",
            "/media/",
            "/mnt/",
            "/run/media/",
            "/tmp/",
            "/var/tmp/",
            "/dev/shm/",
            "/opt/",
            "/usr/local/",
        ];
        return of_people.iter().any(|folder| path.starts_with(folder));
    }
    let path = path.to_lowercase();
    let of_system = [
        r"c:\windows\",
        r"c:\program files\",
        r"c:\program files (x86)\",
    ];
    path.get(1..3) == Some(r":\") && !of_system.iter().any(|folder| path.starts_with(folder))
}

/// What to show of where a file comes from, from what its browser wrote: the page if it says one, as people know it better than the machine that had the file. Without what
/// comes after `?`, which can hold a key.
#[must_use]
pub fn address(page: Option<&[u8]>, file: Option<&[u8]>) -> Option<String> {
    let [page, file] = [page, file].map(|text| text.and_then(cleaned));
    page.or(file)
}

fn cleaned(text: &[u8]) -> Option<String> {
    let text = std::str::from_utf8(text)
        .ok()?
        .trim_matches(['\0', ' ', '\r', '\n']);
    let (scheme, rest) = text.split_once("://")?;
    let is_web = ["http", "https", "ftp"]
        .iter()
        .any(|known| scheme.eq_ignore_ascii_case(known));
    if !is_web {
        return None;
    }
    let rest = rest.split(['?', '#']).next().unwrap_or_default();
    let (host, path) = rest.split_once('/').unwrap_or((rest, ""));
    // A name and a password can be before it.
    let host = host.rsplit('@').next().unwrap_or(host);
    if host.is_empty() || host.contains(char::is_whitespace) {
        return None;
    }
    let mut address = format!("{}://{host}/{path}", scheme.to_lowercase());
    if address.len() > MAX_ADDRESS {
        let end = (0..=MAX_ADDRESS)
            .rev()
            .find(|end| address.is_char_boundary(*end))
            .unwrap_or_default();
        address.truncate(end);
    }
    Some(address)
}

/// What the stream `Zone.Identifier` of Windows says: `None` if the file does not come from the Internet, and the address if it is there.
#[must_use]
pub fn of_zone(text: &[u8]) -> Option<Option<String>> {
    const INTERNET: &str = "3";
    const UNTRUSTED: &str = "4";
    let text = String::from_utf8_lossy(text);
    let value = |wanted: &str| {
        text.lines().find_map(|line| {
            let (key, value) = line.split_once('=')?;
            key.trim()
                .eq_ignore_ascii_case(wanted)
                .then(|| value.trim())
        })
    };
    let is_far = matches!(value("ZoneId"), Some(INTERNET | UNTRUSTED));
    let [page, file] = ["ReferrerUrl", "HostUrl"].map(|key| value(key).map(str::as_bytes));
    is_far.then(|| address(page, file))
}

/// Whether Windows says that the file at `path` was downloaded, and from where.
#[cfg(windows)]
#[must_use]
pub fn origin(path: &Path) -> Option<Option<String>> {
    use std::io::Read as _;
    const MOST: u64 = 16 * 1024;
    let mut stream = path.as_os_str().to_owned();
    stream.push(":Zone.Identifier");
    let mut text = Vec::new();
    let file = std::fs::File::open(stream).ok()?;
    file.take(MOST).read_to_end(&mut text).ok()?;
    of_zone(&text)
}

/// Who signed the file at `path`, if Windows trusts them. It asks PowerShell, which takes a second or two.
///
/// # Errors
///
/// Fails if PowerShell does.
#[cfg(windows)]
pub fn signer(path: &Path) -> std::io::Result<Option<String>> {
    const ASK: &str = "\
$ErrorActionPreference = 'Stop'
[Console]::OutputEncoding = [Text.UTF8Encoding]::new($false)
Import-Module ($PSHOME + '\\Modules\\Microsoft.PowerShell.Security\\Microsoft.PowerShell.Security.psd1')
$found = Get-AuthenticodeSignature -LiteralPath $env:TW_PATH
if ([string]$found.Status -eq 'Valid') { $found.SignerCertificate.Subject -replace '[\\x00-\\x1f]+', ' ' }
";
    let said = crate::tools::run(crate::tools::powershell(ASK).env("TW_PATH", path))?;
    Ok(name_in(said.trim()))
}

/// The name of an organisation, or of a person, in the subject of a certificate: `CN=Example, O="Example, Inc.", C=US`.
#[must_use]
pub fn name_in(subject: &str) -> Option<String> {
    let value = |key: &str| {
        let at = if subject.starts_with(key) {
            key.len()
        } else {
            subject.find(&format!(", {key}"))? + 2 + key.len()
        };
        let rest = &subject[at..];
        let value = match rest.strip_prefix('"') {
            // A quote in it is written twice.
            Some(quoted) => quoted.split('"').next(),
            None => rest.split(',').next(),
        };
        value.map(str::trim).filter(|value| !value.is_empty())
    };
    let name = value("O=").or_else(|| value("CN="))?;
    let end = (0..=name.len().min(MAX_ADDRESS))
        .rev()
        .find(|end| name.is_char_boundary(*end))?;
    Some(name[..end].to_owned())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn a_program_in_the_folder_of_the_downloads_is_told_from_one_made_there() {
        for path in [
            "/home/al/Downloads/x.AppImage",
            "/home/al/Téléchargements/tool/tool",
            "/root/Downloads/x",
            r"C:\Users\al\Downloads\setup.exe",
        ] {
            assert!(is_in_the_folder(path), "{path}");
        }
        for path in [
            "/home/al/x",
            "/home/al/src/Downloads/x",
            "/home/al/Downloads",
            "/home/al/Downloads/app/target/debug/app",
            "/home/al/Downloads/app/node_modules/x",
            "/home/al/Downloads/a/b/c/d",
            "/usr/bin/Downloads/x",
            r"C:\Downloads\x.exe",
        ] {
            assert!(!is_in_the_folder(path), "{path}");
        }
    }

    #[test]
    fn what_the_system_has_is_not_looked_at() {
        assert!(is_someones("/home/al/x") && is_someones(r"D:\Games\x.exe"));
        assert!(!is_someones("/usr/bin/x") && !is_someones(r"C:\Program Files\x\x.exe"));
        assert!(!is_someones(r"\\server\x.exe") && !is_someones("unknown"));
    }

    #[test]
    fn an_address_has_no_key_and_no_password() {
        let of = |page: Option<&str>, file: Option<&str>| {
            address(page.map(str::as_bytes), file.map(str::as_bytes))
        };
        assert_eq!(
            of(
                Some("https://github.com/x/y/releases?q=1"),
                Some("https://cdn.example/z")
            )
            .unwrap(),
            "https://github.com/x/y/releases"
        );
        assert_eq!(
            of(
                None,
                Some("HTTPS://al:secret@cdn.example/a/b.exe?X-Sig=abc#d")
            )
            .unwrap(),
            "https://cdn.example/a/b.exe"
        );
        assert_eq!(
            of(Some("about:internet"), Some("https://a.example")).unwrap(),
            "https://a.example/"
        );
        assert_eq!(of(Some("blob:https://a.example/1"), None), None);
        assert_eq!(of(Some("https://"), None), None);
        let long = format!("https://a.example/{}", "é".repeat(600));
        assert!(of(Some(&long), None).unwrap().len() <= MAX_ADDRESS);
    }

    #[test]
    fn the_stream_of_windows_says_whether_it_comes_from_the_internet() {
        let text = b"[ZoneTransfer]\r\nZoneId=3\r\nReferrerUrl=https://github.com/x/y\r\nHostUrl=https://cdn.example/y.exe?a=b\r\n";
        assert_eq!(
            of_zone(text),
            Some(Some("https://github.com/x/y".to_owned()))
        );
        assert_eq!(of_zone(b"[ZoneTransfer]\nZoneId=3\n"), Some(None));
        assert_eq!(
            of_zone(b"[ZoneTransfer]\nZoneId=1\nHostUrl=https://a.example/\n"),
            None
        );
        assert_eq!(of_zone(b""), None);
    }

    #[test]
    fn who_signed_is_an_organisation_before_a_name() {
        let of = |subject| name_in(subject);
        assert_eq!(
            of("CN=Example, O=\"Example, Inc.\", C=US").unwrap(),
            "Example, Inc."
        );
        assert_eq!(of("CN=Al Bo, C=FR").unwrap(), "Al Bo");
        assert_eq!(of("O=Open, CN=x").unwrap(), "Open");
        assert_eq!(of(""), None);
    }

    #[cfg(windows)]
    #[test]
    fn windows_says_who_signed_one_of_its_programs() {
        let found = signer(Path::new(
            r"C:\Windows\System32\WindowsPowerShell\v1.0\powershell.exe",
        ));
        assert_eq!(found.unwrap().as_deref(), Some("Microsoft Corporation"));
        let folder = tempfile::tempdir().unwrap();
        let file = folder.path().join("x.exe");
        std::fs::write(&file, "x").unwrap();
        assert_eq!(origin(&file), None);
        assert_eq!(signer(&file).unwrap_or_default(), None);
        let mut stream = file.clone().into_os_string();
        stream.push(":Zone.Identifier");
        std::fs::write(
            stream,
            "[ZoneTransfer]\r\nZoneId=3\r\nHostUrl=https://a.example/x.exe\r\n",
        )
        .unwrap();
        assert_eq!(
            origin(&file),
            Some(Some("https://a.example/x.exe".to_owned()))
        );
    }
}
