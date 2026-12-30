//! What the owner said is normal: the format `tw.approvals/2`, and the seals that go with it (ADR 0049).
//!
//! An approval is about one program, or about one script and the program that runs it, and gives one right. A file that others than an administrator can
//! change is approved with its SHA-256: once it is another one, the approval does not hold any more. A tool that controls the machine is approved by its name
//! (ADR 0052).

use serde::{Deserialize, Serialize};

use crate::alert::Sha256;
use crate::{EventId, FilePath, Timestamp, ToolName};

/// The format of the file.
const FORMAT: &str = "tw.approvals/2";

/// The one of 0.2.0, which is the same without [`Right::Wallets`], [`Right::Sessions`], [`Right::Decoys`] and [`Right::Mining`]. It is read, and never written.
const FORMAT_1: &str = "tw.approvals/1";

/// The SHA-256 of a file that an event names, for whoever knows what it was before. `tw-sensor` only takes it of the files that were approved.
#[derive(Debug, Clone, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Seal {
    /// The file, as the event names it.
    pub path: FilePath,
    /// Of all that was in it at the time of the event.
    pub sha256: Sha256,
}

impl Seal {
    /// Most seals in an event: it names two or three files.
    pub const MOST: usize = 4;
}

/// What an approval is for. Each is one of the lists `allow` of the configuration, but for a wallet, a session and a decoy, that `secrets` has there.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, PartialOrd, Ord, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum Right {
    /// To read passwords and private keys, and all that the four next ones give.
    Secrets,
    /// To read the tokens of a developer, and nothing else.
    Tokens,
    /// To read the wallets of cryptocurrency (ADR 0055).
    Wallets,
    /// To read what keeps someone logged in to an application.
    Sessions,
    /// To open the decoys, which hold nothing: a search or a backup goes through them (ADR 0056).
    Decoys,
    /// To turn files to noise.
    Encryption,
    /// To use the webcam and the microphone, and to record the screen.
    Capture,
    /// To listen to the keyboard, and to read all that is copied.
    Input,
    /// To start from an odd place, and to go to the Internet from there.
    Programs,
    /// To mine cryptocurrency, and to keep the processor busy for long (ADR 0058).
    Mining,
    /// To let someone elsewhere see and use this machine (ADR 0052).
    Control,
}

impl Right {
    /// Every right.
    pub const ALL: [Self; 11] = [
        Self::Secrets,
        Self::Tokens,
        Self::Wallets,
        Self::Sessions,
        Self::Decoys,
        Self::Encryption,
        Self::Capture,
        Self::Input,
        Self::Programs,
        Self::Mining,
        Self::Control,
    ];

    /// Whether who has this right has the `other` too.
    #[must_use]
    pub fn gives(self, other: Self) -> bool {
        self == other
            || self == Self::Secrets
                && matches!(
                    other,
                    Self::Tokens | Self::Wallets | Self::Sessions | Self::Decoys
                )
    }

    /// Its name, as in the configuration.
    #[must_use]
    pub fn as_str(self) -> &'static str {
        match self {
            Self::Secrets => "secrets",
            Self::Tokens => "tokens",
            Self::Wallets => "wallets",
            Self::Sessions => "sessions",
            Self::Decoys => "decoys",
            Self::Encryption => "encryption",
            Self::Capture => "capture",
            Self::Input => "input",
            Self::Programs => "programs",
            Self::Mining => "mining",
            Self::Control => "control",
        }
    }

    /// The right called `name`.
    #[must_use]
    pub fn from_name(name: &str) -> Option<Self> {
        Self::ALL.into_iter().find(|right| right.as_str() == name)
    }

    /// Whether a script can have it. What runs a script takes orders from more than the script: whoever runs as the user can borrow it. That is too
    /// little to protect what cannot be taken back.
    #[must_use]
    pub fn is_for_scripts(self) -> bool {
        !matches!(
            self,
            Self::Secrets | Self::Wallets | Self::Sessions | Self::Encryption | Self::Control
        )
    }
}

/// A file that was approved.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Approved {
    /// Where it is.
    pub path: FilePath,
    /// What was in it. `null` if only an administrator can change it: its updates are not told.
    pub sha256: Option<Sha256>,
}

/// One thing that the owner said is normal.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Approval {
    /// Its number, to take it back.
    pub id: EventId,
    /// What it is for.
    pub right: Right,
    /// The program.
    pub program: Approved,
    /// The script that it runs. The approval is then for this one, not for all that the program can run.
    pub script: Option<Approved>,
    /// The tool that may control this machine, wherever it is: `program` is then where it was seen, and does not count.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub tool: Option<ToolName>,
    /// When it was given.
    pub at: Timestamp,
}

impl Approval {
    /// Whether it ends when a file changes. Otherwise only an administrator can change them.
    #[must_use]
    pub fn is_sealed(&self) -> bool {
        let mut files = std::iter::once(&self.program).chain(&self.script);
        files.any(|file| file.sha256.is_some())
    }
}

/// All that the owner said is normal, the oldest first.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct Approvals(pub Vec<Approval>);

#[derive(Serialize)]
struct FileRef<'a> {
    format: &'static str,
    approvals: &'a [Approval],
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct File {
    format: String,
    approvals: Vec<Approval>,
}

impl Approvals {
    /// Most approvals in the file.
    pub const MOST: usize = 256;

    /// Largest file, in bytes: the most approvals, with the longest paths.
    pub const MAX_BYTES: usize = 8 * 1024 * 1024;

    /// Reads the file.
    ///
    /// # Errors
    ///
    /// Fails if it is not in this format, or has too many approvals.
    pub fn from_json(bytes: &[u8]) -> Result<Self, String> {
        if bytes.len() > Self::MAX_BYTES {
            return Err("it is larger than expected".to_owned());
        }
        let file: File = serde_json::from_slice(bytes).map_err(|error| error.to_string())?;
        let is_new = |one: &Approval| {
            matches!(
                one.right,
                Right::Wallets | Right::Sessions | Right::Decoys | Right::Mining
            )
        };
        match file.format.as_str() {
            FORMAT => {}
            FORMAT_1 if !file.approvals.iter().any(is_new) => {}
            _ => return Err(format!("it is not in the format {FORMAT}")),
        }
        if file.approvals.len() > Self::MOST {
            return Err(format!("it has more than {} approvals", Self::MOST));
        }
        Ok(Self(file.approvals))
    }

    /// Writes the file, in lines that someone can read.
    #[must_use]
    pub fn to_json(&self) -> String {
        let file = FileRef {
            format: FORMAT,
            approvals: &self.0,
        };
        // Nothing in it can fail to be written.
        let mut json = serde_json::to_string_pretty(&file).unwrap_or_default();
        json.push('\n');
        json
    }

    /// The files whose seal is needed: those that were approved with one.
    pub fn sealed(&self) -> impl Iterator<Item = &FilePath> {
        let files = self
            .0
            .iter()
            .flat_map(|one| std::iter::once(&one.program).chain(&one.script));
        files
            .filter(|file| file.sha256.is_some())
            .map(|file| &file.path)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn approvals() -> Approvals {
        Approvals(vec![Approval {
            id: "01JF7Q2X9M4K8T3V5B6N0P1R2S".parse().unwrap(),
            right: Right::Input,
            program: Approved {
                path: FilePath::new("/usr/bin/python3.14").unwrap(),
                sha256: None,
            },
            script: Some(Approved {
                path: FilePath::new("/home/alice/keys.py").unwrap(),
                sha256: Some(Sha256::from_bytes([7; 32])),
            }),
            tool: None,
            at: Timestamp::from_unix_nanos(1_798_444_800_000_000_000).unwrap(),
        }])
    }

    #[test]
    fn the_file_is_read_as_it_was_written() {
        let written = approvals().to_json();
        assert!(written.starts_with("{\n  \"format\": \"tw.approvals/2\",\n"));
        assert_eq!(
            Approvals::from_json(written.as_bytes()).unwrap(),
            approvals()
        );
        let approvals = approvals();
        let sealed: Vec<_> = approvals.sealed().map(FilePath::as_str).collect();
        assert_eq!(sealed, ["/home/alice/keys.py"]);
        assert!(approvals.0[0].is_sealed());
    }

    #[test]
    fn what_is_not_known_is_refused() {
        let written = approvals().to_json();
        for (from, to) in [
            ("tw.approvals/2", "tw.approvals/3"),
            ("\"input\"", "\"everything\""),
            ("\"right\"", "\"rights\""),
            ("0707", "07g7"),
        ] {
            let other = written.replacen(from, to, 1);
            assert_ne!(other, written);
            assert!(Approvals::from_json(other.as_bytes()).is_err(), "{to}");
        }
        let mut many = approvals();
        many.0 = vec![many.0[0].clone(); Approvals::MOST + 1];
        assert!(Approvals::from_json(many.to_json().as_bytes()).is_err());
    }

    #[test]
    fn what_was_written_by_0_2_0_is_read() {
        let old = |list: &Approvals| {
            let written = list.to_json();
            written.replacen("tw.approvals/2", "tw.approvals/1", 1)
        };
        let mut list = approvals();
        assert_eq!(Approvals::from_json(old(&list).as_bytes()).unwrap(), list);
        // It did not have this right.
        list.0[0].right = Right::Wallets;
        assert!(Approvals::from_json(old(&list).as_bytes()).is_err());
        assert!(Approvals::from_json(list.to_json().as_bytes()).is_ok());
    }

    #[test]
    fn who_may_read_passwords_may_read_the_rest() {
        for right in Right::ALL {
            assert!(right.gives(right));
            assert_eq!(right.gives(Right::Secrets), right == Right::Secrets);
        }
        assert!(Right::Secrets.gives(Right::Wallets) && !Right::Sessions.gives(Right::Wallets));
        assert!(Right::Secrets.gives(Right::Decoys) && !Right::Decoys.gives(Right::Secrets));
        assert!(!Right::Secrets.gives(Right::Input));
    }

    #[test]
    fn each_right_has_its_name() {
        for right in Right::ALL {
            assert_eq!(Right::from_name(right.as_str()), Some(right));
            let json = serde_json::to_string(&right).unwrap();
            assert_eq!(json, format!("\"{}\"", right.as_str()));
        }
        assert_eq!(Right::from_name("all"), None);
    }
}
