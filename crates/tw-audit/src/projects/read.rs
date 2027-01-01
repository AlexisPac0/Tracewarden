//! Files that someone else may have made, read with care, and the JSON with comments that editors write.

use std::fs::{File, OpenOptions};
use std::io::{ErrorKind, Read as _};
use std::path::{Path, PathBuf};

use super::Why;

/// Largest file read. Settings have a few kilobytes.
pub(super) const MOST: u64 = 1024 * 1024;

/// Opens files, and none that is out of a folder.
#[derive(Debug)]
pub(super) struct Reader {
    /// Without any link in it.
    root: PathBuf,
}

impl Reader {
    pub(super) fn new(root: &Path) -> std::io::Result<Self> {
        let root = root.canonicalize()?;
        std::fs::read_dir(&root)?;
        Ok(Self { root })
    }

    pub(super) fn root(&self) -> &Path {
        &self.root
    }

    /// How `path` starts, up to `most` bytes; `None` if it cannot be read.
    pub(super) fn start(&self, path: &Path, most: usize) -> Option<Vec<u8>> {
        let real = path.canonicalize().ok()?;
        if !real.starts_with(&self.root) {
            return None;
        }
        let file = open(&real).ok()?;
        if !file.metadata().ok()?.is_file() {
            return None;
        }
        let mut bytes = Vec::new();
        file.take(most as u64).read_to_end(&mut bytes).ok()?;
        Some(bytes)
    }

    /// The text of `path`; `None` if there is nothing.
    pub(super) fn text(&self, path: &Path) -> Result<Option<String>, Why> {
        let real = match path.canonicalize() {
            Ok(real) => real,
            Err(error)
                if matches!(error.kind(), ErrorKind::NotFound | ErrorKind::NotADirectory) =>
            {
                return Ok(None);
            }
            Err(_) => return Err(Why::Refused),
        };
        // Git carries links, and `CLAUDE.md` often is one to `AGENTS.md`.
        if !real.starts_with(&self.root) {
            return Err(Why::LeadsOut);
        }
        let file = open(&real).map_err(|_| Why::Refused)?;
        let meta = file.metadata().map_err(|_| Why::Refused)?;
        if !meta.is_file() {
            return Err(Why::Refused);
        }
        let mut bytes = Vec::new();
        file.take(MOST + 1)
            .read_to_end(&mut bytes)
            .map_err(|_| Why::Refused)?;
        if bytes.len() as u64 > MOST {
            return Err(Why::TooLarge);
        }
        Ok(Some(decoded(&bytes)))
    }
}

/// Opens a file without waiting: it can be a pipe that nobody writes in.
#[cfg(unix)]
fn open(path: &Path) -> std::io::Result<File> {
    use std::os::unix::fs::OpenOptionsExt as _;

    use nix::fcntl::OFlag;

    let flags = OFlag::O_NONBLOCK | OFlag::O_NOCTTY | OFlag::O_NOFOLLOW;
    OpenOptions::new()
        .read(true)
        .custom_flags(flags.bits())
        .open(path)
}

#[cfg(not(unix))]
fn open(path: &Path) -> std::io::Result<File> {
    if !path.metadata()?.is_file() {
        return Err(ErrorKind::InvalidInput.into());
    }
    OpenOptions::new().read(true).open(path)
}

/// The text of a file, which editors also open when it is in UTF-16.
fn decoded(bytes: &[u8]) -> String {
    let wide = |from: fn([u8; 2]) -> u16| {
        let units: Vec<u16> = bytes[2..]
            .chunks_exact(2)
            .map(|pair| from([pair[0], pair[1]]))
            .collect();
        String::from_utf16_lossy(&units)
    };
    match bytes {
        [0xFF, 0xFE, ..] => wide(u16::from_le_bytes),
        [0xFE, 0xFF, ..] => wide(u16::from_be_bytes),
        [0xEF, 0xBB, 0xBF, rest @ ..] => String::from_utf8_lossy(rest).into_owned(),
        _ => String::from_utf8_lossy(bytes).into_owned(),
    }
}

/// `text` as JSON, with the comments and the commas at the end of a list that editors allow. An empty file is an empty object.
pub(super) fn json(text: &str) -> Result<serde_json::Value, Why> {
    let plain = without_comments(text);
    if plain.trim().is_empty() {
        return Ok(serde_json::Value::Object(serde_json::Map::new()));
    }
    serde_json::from_str(&plain).map_err(|_| Why::NotUnderstood)
}

fn without_comments(text: &str) -> String {
    let mut out = String::with_capacity(text.len());
    let mut chars = text.chars().peekable();
    // Where the last comma is in `out`, if only spaces and comments came after it.
    let mut comma = None;
    while let Some(c) = chars.next() {
        match c {
            '"' => {
                comma = None;
                out.push(c);
                while let Some(c) = chars.next() {
                    out.push(c);
                    match c {
                        '\\' => out.extend(chars.next()),
                        '"' => break,
                        _ => {}
                    }
                }
            }
            '/' if chars.peek() == Some(&'/') => while chars.next_if(|c| *c != '\n').is_some() {},
            '/' if chars.peek() == Some(&'*') => {
                chars.next();
                let mut before = ' ';
                for c in chars.by_ref() {
                    if before == '*' && c == '/' {
                        break;
                    }
                    before = c;
                }
            }
            ',' => {
                comma = Some(out.len());
                out.push(c);
            }
            '}' | ']' => {
                if let Some(at) = comma.take() {
                    out.replace_range(at..=at, " ");
                }
                out.push(c);
            }
            c => {
                if !c.is_whitespace() {
                    comma = None;
                }
                out.push(c);
            }
        }
    }
    out
}

#[cfg(test)]
mod tests {
    use serde_json::json;

    use super::*;

    #[test]
    fn what_editors_write_is_read() {
        for (text, expected) in [
            (r#"{"a": 1}"#, json!({"a": 1})),
            (
                "// tasks\n{\"a\": [1, 2, ], /* no */ }\n",
                json!({"a": [1, 2]}),
            ),
            (
                r#"{"a": "// no comment, }", "b": "\"/*"}"#,
                json!({"a": "// no comment, }", "b": "\"/*"}),
            ),
            ("{\"a\": 1 // one\n, \"b\": 2}", json!({"a": 1, "b": 2})),
            (" \n// nothing\n", json!({})),
        ] {
            assert_eq!(json(text).unwrap(), expected, "{text}");
        }
        for text in ["{", "{\"a\": }", "a: 1", "{\"a\": 1} {}"] {
            assert_eq!(json(text), Err(Why::NotUnderstood), "{text}");
        }
        assert_eq!(decoded(b"\xFF\xFE{\0}\0"), "{}");
        assert_eq!(decoded(b"\xEF\xBB\xBF{}"), "{}");
    }

    #[test]
    fn nothing_is_read_out_of_the_folder() {
        let dir = tempfile::tempdir().unwrap();
        let root = dir.path().join("p");
        std::fs::create_dir_all(root.join("a")).unwrap();
        std::fs::write(dir.path().join("secret"), "x").unwrap();
        std::fs::write(root.join("AGENTS.md"), "hello").unwrap();
        std::fs::write(root.join("large"), vec![b'a'; 1024 * 1024 + 1]).unwrap();
        let reader = Reader::new(&root).unwrap();
        assert_eq!(
            reader.text(&root.join("AGENTS.md")),
            Ok(Some("hello".to_owned()))
        );
        assert_eq!(reader.text(&root.join("none")), Ok(None));
        assert_eq!(reader.text(&root.join("AGENTS.md/none")), Ok(None));
        assert_eq!(reader.text(&root.join("large")), Err(Why::TooLarge));
        assert_eq!(reader.text(&root.join("a")), Err(Why::Refused));
        assert_eq!(
            reader.text(&root.join("a/../../secret")),
            Err(Why::LeadsOut)
        );
        #[cfg(unix)]
        {
            use std::os::unix::fs::symlink;

            symlink("AGENTS.md", root.join("CLAUDE.md")).unwrap();
            symlink("../secret", root.join("out")).unwrap();
            symlink("/dev/zero", root.join("zero")).unwrap();
            nix::unistd::mkfifo(&root.join("pipe"), nix::sys::stat::Mode::S_IRWXU).unwrap();
            assert_eq!(
                reader.text(&root.join("CLAUDE.md")),
                Ok(Some("hello".to_owned()))
            );
            assert_eq!(reader.text(&root.join("out")), Err(Why::LeadsOut));
            assert_eq!(reader.text(&root.join("zero")), Err(Why::LeadsOut));
            assert_eq!(reader.text(&root.join("pipe")), Err(Why::Refused));
        }
        assert!(Reader::new(&dir.path().join("secret")).is_err());
    }
}
