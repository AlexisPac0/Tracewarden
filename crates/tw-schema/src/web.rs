//! Web requests (`tw.event/2`): what a web server wrote in its access log about one (ADR 0018).
//!
//! `tw-core` builds them from the lines it reads, never `tw-sensor`. Nearly everything in one was
//! chosen by whoever sent the request. An access log does not say which process answered: such an
//! event has no actor.

use crate::raw::is_cut_of;
use crate::{FilePath, RawText, Remote, ValidationError, Verb};

/// A request that a web server answered.
#[derive(Debug, Clone, PartialEq, Eq, Hash)]
pub struct WebRequest {
    /// The access log it was read from.
    pub log: FilePath,
    /// Where it came from, as the server saw it: behind a proxy, the proxy.
    pub source: Remote,
    /// What was asked for, such as `GET`; `None` when what was sent is not a request, such as the
    /// start of a TLS connection on a port without it.
    pub verb: Option<Verb>,
    /// The path and the query as they were sent, or all that was sent when it is not a request.
    pub uri: RequestUri,
    /// The status of the answer, from 0 to [`WebRequest::MAX_STATUS`]. Some servers write one of
    /// their own when nothing was answered, such as 499.
    pub status: u16,
    /// How long the answer was, in bytes, as the server counts it.
    pub size: Option<u64>,
    /// What the client says it is.
    pub user_agent: Option<UserAgent>,
    /// What the request looks like, if it looks like an attack.
    pub sign: Option<Sign>,
    /// Whether the answer is probably the page the site gives for anything, by its length: what was
    /// asked for was not there, whatever the status says.
    pub is_fallback: bool,
}

impl WebRequest {
    /// The largest status: three digits.
    pub const MAX_STATUS: u16 = 999;
}

/// What a request was sent for, on the face of it. A sign is not a proof: it says what the text of a
/// request looks like, and nothing about whether it worked.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, serde::Serialize, serde::Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum Sign {
    /// To run commands through a page an intruder left (`/uploads/c99.php`).
    WebShell,
    /// To leave the folder of the site, in the path (`/cgi-bin/.%2e/.%2e/etc/passwd`).
    PathTraversal,
    /// To read a file that should not be served (`/.env`, `/.git/config`, `/backup.sql`).
    SecretFile,
    /// To have the server run code (`${jndi:ldap://…}`, `;wget …|sh`).
    CodeInjection,
    /// To have a page read another file, in the query (`?page=../../etc/passwd`).
    FileInclusion,
    /// To change a query to the database (`?id=1 union select …`).
    SqlInjection,
    /// To have the browser of someone else run a script (`?q=<script>…`).
    CrossSiteScripting,
    /// To log in, and it was refused.
    LoginRefused,
    /// To find flaws, with a tool that says its name.
    Scanner,
}

impl Sign {
    /// Every sign, the most telling first: a request with several has the first of them.
    pub const ALL: [Self; 9] = [
        Self::WebShell,
        Self::PathTraversal,
        Self::SecretFile,
        Self::CodeInjection,
        Self::FileInclusion,
        Self::SqlInjection,
        Self::CrossSiteScripting,
        Self::LoginRefused,
        Self::Scanner,
    ];

    /// Its name, as written in JSON.
    #[must_use]
    pub fn as_str(self) -> &'static str {
        match self {
            Self::WebShell => "web_shell",
            Self::PathTraversal => "path_traversal",
            Self::SecretFile => "secret_file",
            Self::CodeInjection => "code_injection",
            Self::FileInclusion => "file_inclusion",
            Self::SqlInjection => "sql_injection",
            Self::CrossSiteScripting => "cross_site_scripting",
            Self::LoginRefused => "login_refused",
            Self::Scanner => "scanner",
        }
    }
}

/// The path and the query of a request: at most 2 KiB kept.
pub type RequestUri = CutText<2048>;

/// The name a client gives itself: at most 512 bytes kept.
pub type UserAgent = CutText<512>;

/// Text someone else chose, of which at most `MAX` bytes are kept. A longer one is cut, not
/// refused, so nobody hides a request by making it long, and keeps its original length.
#[derive(Debug, Clone, PartialEq, Eq, Hash)]
pub struct CutText<const MAX: usize> {
    text: RawText,
    original_bytes: Option<u64>,
}

impl<const MAX: usize> CutText<MAX> {
    /// How many bytes are kept.
    pub const MAX_LEN: usize = MAX;

    /// Keeps at most [`Self::MAX_LEN`] bytes of `text`, cut on a character boundary when it is
    /// valid UTF-8 as a whole and on a byte otherwise.
    #[must_use]
    pub fn truncating(text: impl Into<Vec<u8>>) -> Self {
        let (text, original_bytes) = RawText::truncating_to(text, MAX);
        Self {
            text,
            original_bytes,
        }
    }

    /// Rebuilds a text from its JSON form: it must be what [`Self::truncating`] leaves.
    pub(crate) fn decoded(
        field: &'static str,
        text: RawText,
        original_bytes: Option<u64>,
    ) -> Result<Self, ValidationError> {
        if text.len() > MAX {
            return Err(ValidationError::TooLong {
                field,
                len: text.len(),
                max: MAX,
            });
        }
        if original_bytes.is_some_and(|original| !is_cut_of(&text, original, MAX)) {
            return Err(ValidationError::InconsistentTruncation {
                field,
                reason: "the text kept is not what a cut of the original length leaves",
            });
        }
        Ok(Self {
            text,
            original_bytes,
        })
    }

    /// The text, or what was kept of it.
    #[must_use]
    pub fn text(&self) -> &RawText {
        &self.text
    }

    /// The length of the text before it was cut, in bytes; `None` if it was not cut.
    #[must_use]
    pub fn original_bytes(&self) -> Option<u64> {
        self.original_bytes
    }
}
