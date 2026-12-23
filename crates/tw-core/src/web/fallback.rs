//! Telling a file that was served from the page a site gives for anything.
//!
//! Many sites answer any path with 200 and their home page, and let a script in it choose what to show.
//! `/.env` then seems to be served. The log does not say what was sent, only how long it was: an answer as
//! long as the home page, or as another secret file, is not a secret.

use std::collections::{HashMap, VecDeque};

use tw_schema::{FilePath, Sign};

use super::plain::Plain;

/// How far two lengths of the same page may be: Apache counts the headers, and some have a number that
/// changes.
const TOLERANCE: u64 = 8;

/// The shortest answer with headers in it. Below, nothing varies, and two short answers are easily close.
const WITH_HEADERS: u64 = 150;

/// Most lengths kept of one kind for a log: the home page is compressed or not, and changes at times.
const MAX_SIZES: usize = 8;

/// Most logs followed; far more than are read.
const MAX_LOGS: usize = 1024;

/// What was seen in each log.
#[derive(Debug, Default)]
pub(super) struct Fallbacks(HashMap<FilePath, Seen>);

#[derive(Debug, Default)]
struct Seen {
    /// The lengths of the home page, last seen last.
    home: VecDeque<u64>,
    /// The secrets that were served, by path, and their length.
    secrets: VecDeque<(Vec<u8>, u64)>,
}

impl Fallbacks {
    /// Whether the answer to `uri`, of `size` bytes and that was served, is the page given for anything.
    /// Every answer that was served goes through here: it is also how the page is known.
    pub(super) fn is_one(
        &mut self,
        log: &FilePath,
        uri: &Plain,
        sign: Option<Sign>,
        size: u64,
    ) -> bool {
        let is_home = is_home(uri);
        // Nothing to learn, nothing to tell: most requests.
        if !is_home && !sign.is_some_and(tells_something_is_there) {
            return false;
        }
        if !self.0.contains_key(log) {
            if self.0.len() >= MAX_LOGS {
                self.0.clear();
            }
            self.0.insert(log.clone(), Seen::default());
        }
        let Some(seen) = self.0.get_mut(log) else {
            return false;
        };
        if is_home {
            seen.home.retain(|home| *home != size);
            push(&mut seen.home, size);
            return false;
        }
        let near = |other: u64| {
            let tolerance = if other.min(size) < WITH_HEADERS {
                0
            } else {
                TOLERANCE
            };
            other.abs_diff(size) <= tolerance
        };
        let path = simplified(uri);
        let is_one = seen.home.iter().any(|home| near(*home))
            || seen
                .secrets
                .iter()
                .any(|(other, size)| near(*size) && *other != path);
        seen.secrets.retain(|(other, _)| *other != path);
        push(&mut seen.secrets, (path, size));
        is_one
    }
}

/// Signs for which an answer means that something was there. For the others, the page would have been
/// served all the same.
fn tells_something_is_there(sign: Sign) -> bool {
    matches!(
        sign,
        Sign::WebShell | Sign::PathTraversal | Sign::SecretFile
    )
}

fn is_home(uri: &Plain) -> bool {
    matches!(uri.path.as_slice(), b"/" | b"/index.html")
}

/// The path without what changes nothing in it, so that `//.env` is no proof about `/.env`.
fn simplified(uri: &Plain) -> Vec<u8> {
    let names: Vec<&[u8]> = uri.names().filter(|name| *name != b".").collect();
    names.join(&b'/')
}

fn push<T>(list: &mut VecDeque<T>, item: T) {
    if list.len() >= MAX_SIZES {
        list.pop_front();
    }
    list.push_back(item);
}

#[cfg(test)]
mod tests {
    use super::*;

    const SECRET: Option<Sign> = Some(Sign::SecretFile);

    struct Site(Fallbacks, FilePath);

    impl Site {
        fn new() -> Self {
            Self(Fallbacks::default(), FilePath::new("/a.log").unwrap())
        }

        fn answers(&mut self, uri: &str, sign: Option<Sign>, size: u64) -> bool {
            self.0
                .is_one(&self.1, &Plain::of(uri.as_bytes()), sign, size)
        }
    }

    #[test]
    fn a_secret_as_long_as_the_home_page_is_the_home_page() {
        let mut site = Site::new();
        assert!(!site.answers("/?utm=x", None, 1500));
        assert!(!site.answers("/index.html", None, 612));
        assert!(site.answers("/.env", SECRET, 1500));
        assert!(site.answers("/.git/config", SECRET, 1493));
        assert!(site.answers("/c99.php", Some(Sign::WebShell), 612));
        assert!(!site.answers("/.aws/credentials", SECRET, 700));
        // Another site.
        site.1 = FilePath::new("/b.log").unwrap();
        assert!(!site.answers("/.env", SECRET, 1500));
    }

    #[test]
    fn two_secrets_as_long_as_each_other_are_one_page() {
        let mut site = Site::new();
        assert!(!site.answers("/.env", SECRET, 900));
        assert!(site.answers("/.git/config", SECRET, 900));
        assert!(site.answers("/.env", SECRET, 900), "known by now");
    }

    #[test]
    fn short_answers_are_not_taken_for_each_other() {
        let mut site = Site::new();
        assert!(!site.answers("/", None, 60));
        assert!(!site.answers("/.env", SECRET, 5));
        assert!(!site.answers("/uploads/a.php", Some(Sign::WebShell), 2));
        assert!(!site.answers("/uploads/b.php", Some(Sign::WebShell), 54));
        assert!(site.answers("/.git/config", SECRET, 60));
    }

    #[test]
    fn one_secret_asked_in_many_ways_stays_one() {
        let mut site = Site::new();
        for uri in ["/.env", "//.env", "/./.env", "/%2eenv?a", "/.ENV", "/.env"] {
            assert!(!site.answers(uri, SECRET, 900), "{uri}");
        }
    }

    #[test]
    fn other_requests_prove_nothing() {
        let mut site = Site::new();
        for uri in ["/about", "/api/users", "/%2e"] {
            assert!(!site.answers(uri, None, 900));
        }
        assert!(!site.answers("/?id=1+union+select", Some(Sign::SqlInjection), 40));
        assert!(!site.answers("/a?q=<script", Some(Sign::CrossSiteScripting), 900));
        assert!(!site.answers("/.env", SECRET, 900));
    }

    #[test]
    fn only_so_much_is_remembered() {
        let mut site = Site::new();
        for size in 0..100 {
            site.answers("/", None, size * 100);
            site.answers(&format!("/{size}/.env"), SECRET, 1_000_000 + size * 100);
        }
        let seen = &site.0.0[&site.1];
        assert_eq!(
            (seen.home.len(), seen.secrets.len()),
            (MAX_SIZES, MAX_SIZES)
        );
        for n in 0..5000 {
            site.1 = FilePath::new(format!("/{n}")).unwrap();
            site.answers("/", None, 1);
        }
        assert!(site.0.0.len() <= MAX_LOGS);
    }
}
