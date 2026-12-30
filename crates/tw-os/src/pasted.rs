//! Commands that pages have people paste, and scripts that are fetched and run at once (TW-EXE-024, TW-EXE-025, ADR 0059).
//!
//! Many honest tools are installed with `curl https://… | sh`: what tells them from a trap is where it leads, and whether the command hides something. A command can
//! be written in ways that are not known here.

use std::net::IpAddr;

use tw_schema::Trace;

/// What a program does to what goes through it, on its way to an interpreter.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Part {
    /// It brings it from another machine.
    Fetches,
    /// It makes it readable, as `base64 -d` does.
    Decodes,
    /// It passes it on, changed or not.
    Passes,
}

/// Those that write all that they read, somehow.
const PASS: &[&str] = &[
    "awk", "bzcat", "bzip2", "cat", "gawk", "gpg", "grep", "gunzip", "gzip", "head", "iconv", "pv",
    "sed", "tail", "tee", "tr", "xz", "xzcat", "zcat", "zstd", "zstdcat",
];

/// What the program at `exe`, started with `args`, does for the one that reads its output. `None` if it does not write there, or nothing that matters.
#[must_use]
pub fn part(exe: &str, args: &[String]) -> Option<Part> {
    let name = exe.rsplit('/').next().unwrap_or(exe);
    let words: Vec<&str> = args.iter().skip(1).map(String::as_str).collect();
    part_of(name, &words)
}

fn part_of(name: &str, words: &[&str]) -> Option<Part> {
    let has = |wanted: &[&str]| words.iter().any(|word| wanted.contains(word));
    match name {
        "curl" => (!is_saved(words)).then_some(Part::Fetches),
        "wget" | "wget2" => is_shown(words).then_some(Part::Fetches),
        "lynx" | "w3m" => has(&["-source", "-dump", "-dump_source"]).then_some(Part::Fetches),
        "http" | "https" | "xh" | "nc" | "ncat" | "finger" => Some(Part::Fetches),
        "base64" | "base32" | "basenc" => {
            has(&["-d", "-D", "-di", "--decode"]).then_some(Part::Decodes)
        }
        "openssl" => has(&["-d"]).then_some(Part::Decodes),
        "xxd" => words
            .iter()
            .any(|word| word.starts_with("-r") || *word == "-revert")
            .then_some(Part::Decodes),
        // Nobody asks the names of machines for a program, or writes one backwards, for another reason than to hide it.
        "uudecode" | "rev" | "dig" | "nslookup" | "host" | "resolvectl" => Some(Part::Decodes),
        name => PASS.contains(&name).then_some(Part::Passes),
    }
}

/// Whether `curl` puts what it brings in a file.
fn is_saved(words: &[&str]) -> bool {
    let mut words = words.iter().peekable();
    while let Some(word) = words.next() {
        let is_named = |next: Option<&&&str>| next.is_some_and(|next| **next != "-");
        if *word == "--output" && is_named(words.peek()) || word.starts_with("--remote-name") {
            return true;
        }
        if let Some(file) = word.strip_prefix("--output=") {
            return file != "-";
        }
        let Some(letters) = word.strip_prefix('-').filter(|rest| !rest.starts_with('-')) else {
            continue;
        };
        for (at, letter) in letters.char_indices() {
            match letter {
                'O' => return true,
                'o' => match &letters[at + 1..] {
                    "" => return is_named(words.peek()),
                    file => return file != "-",
                },
                // These take what is left of the word.
                'H' | 'A' | 'd' | 'e' | 'u' | 'x' | 'X' | 'w' | 'm' | 'b' | 'c' | 'E' | 'F'
                | 'T' | 'r' | 'y' | 'Y' | 'z' | 'C' | 'K' | 'D' => break,
                _ => {}
            }
        }
    }
    false
}

/// Whether `wget` writes what it brings where another program reads it: it is a file otherwise.
fn is_shown(words: &[&str]) -> bool {
    words.windows(2).any(|pair| {
        let is_asked = pair[0] == "--output-document" || is_letters(pair[0], 'O');
        is_asked && matches!(pair[1], "-" | "/dev/stdout")
    }) || words.iter().any(|word| {
        *word == "--output-document=-"
            || word.ends_with("O-") && word.starts_with('-') && !word.starts_with("--")
    })
}

/// Whether `word` is letters that end with `last`, as `-qO`.
fn is_letters(word: &str, last: char) -> bool {
    word.starts_with('-') && !word.starts_with("--") && word.ends_with(last)
}

/// Where something was taken from.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Place {
    /// The machine, and whose project it is on a site that keeps those of everybody: `raw.githubusercontent.com/nvm-sh/nvm`. With `http://` before it when anyone
    /// on the way can change what it gives.
    pub name: String,
    /// Whether it has no name, only an address in digits: nobody gives those to people who want to come back.
    pub is_digits: bool,
    /// Whether it is this machine, or one of the same house.
    pub is_near: bool,
}

/// Sites that keep the files of everybody, and how many names say whose they are.
const OF_EVERYBODY: &[(&str, usize)] = &[
    ("raw.githubusercontent.com", 2),
    ("github.com", 2),
    ("gitlab.com", 2),
    ("codeberg.org", 2),
    ("bitbucket.org", 2),
    ("gist.githubusercontent.com", 1),
    ("gist.github.com", 1),
];

/// The first address of the Internet among `words`.
#[must_use]
pub fn place<'a>(words: impl IntoIterator<Item = &'a str>) -> Option<Place> {
    let mut without_scheme = None;
    for word in words {
        let word = word.trim_matches(|c: char| {
            matches!(
                c,
                '"' | '\'' | '`' | '(' | ')' | '{' | '}' | '<' | '>' | ';' | ',' | '|'
            )
        });
        let lower = word.to_ascii_lowercase();
        // `iex(irm 'https://…')` is one word, too.
        let web = ["https://", "http://", "ftp://"]
            .iter()
            .filter_map(|scheme| Some((lower.find(scheme)?, *scheme)))
            .min();
        if let Some((at, scheme)) = web {
            return place_of(&word[at + scheme.len()..], scheme != "https://");
        }
        if without_scheme.is_none() && !word.starts_with(['-', '/', '.', '$', '@']) {
            let host = lower.split(['/', ':', '?']).next().unwrap_or_default();
            // `sh.rustup.rs`, and not `install.sh` alone, which is a file.
            let is_host = host.contains('.')
                && host
                    .bytes()
                    .all(|c| c.is_ascii_alphanumeric() || matches!(c, b'.' | b'-'))
                && (host != lower || !FILES.iter().any(|kind| host.ends_with(kind)));
            if is_host {
                without_scheme = place_of(word, false);
            }
        }
    }
    without_scheme
}

/// How the names of files end that could be those of machines.
const FILES: &[&str] = &[
    ".7z", ".bat", ".cmd", ".conf", ".csv", ".dat", ".dll", ".exe", ".gz", ".hta", ".html", ".iso",
    ".js", ".json", ".log", ".msi", ".pl", ".ps1", ".py", ".sh", ".tmp", ".txt", ".vbs", ".xml",
    ".xz", ".zip",
];

fn place_of(address: &str, is_plain: bool) -> Option<Place> {
    let end = address
        .find(|c: char| {
            c.is_whitespace()
                || matches!(
                    c,
                    '"' | '\'' | '`' | ')' | '}' | ';' | '|' | '<' | '>' | '&' | '#' | '?'
                )
        })
        .unwrap_or(address.len());
    let mut names = address[..end].split('/');
    let machine = names.next()?;
    // What is before `@` passes for the machine, and is not.
    let machine = machine.rsplit('@').next()?.to_ascii_lowercase();
    let host = match machine.strip_prefix('[') {
        Some(ipv6) => ipv6.split(']').next()?.to_owned(),
        None => machine.split(':').next()?.trim_end_matches('.').to_owned(),
    };
    if host.is_empty() {
        return None;
    }
    let ip: Option<IpAddr> = host.parse().ok();
    // `http://3405803783` is an address too, and so is `0xcb007107`.
    let is_number = host.bytes().all(|c| c.is_ascii_digit() || c == b'.') || host.starts_with("0x");
    let is_near = match ip {
        Some(ip) => is_near(ip),
        None => {
            host == "localhost"
                || [
                    ".localhost",
                    ".local",
                    ".lan",
                    ".home",
                    ".internal",
                    ".home.arpa",
                    ".test",
                ]
                .iter()
                .any(|end| host.ends_with(end))
                || !host.contains('.') && !is_number
        }
    };
    let mut name = if is_plain {
        "http://".to_owned()
    } else {
        String::new()
    };
    name.push_str(&host);
    let of = OF_EVERYBODY.iter().find(|(site, _)| *site == host);
    for owner in names.take(of.map_or(0, |(_, many)| *many)) {
        name.push('/');
        name.push_str(&owner.to_ascii_lowercase());
    }
    Some(Place {
        name,
        is_digits: ip.is_some() || is_number,
        is_near,
    })
}

/// Whether `ip` is this machine, or one of the same house.
#[must_use]
pub fn is_near(ip: IpAddr) -> bool {
    match ip.to_canonical() {
        IpAddr::V4(ip) => {
            let [a, b, ..] = ip.octets();
            // The last is what providers share between their clients, and what Tailscale uses.
            ip.is_loopback()
                || ip.is_private()
                || ip.is_link_local()
                || ip.is_unspecified()
                || ip.is_multicast()
                || a == 100 && (64..128).contains(&b)
        }
        IpAddr::V6(ip) => {
            let first = ip.segments()[0];
            ip.is_loopback()
                || ip.is_unspecified()
                || ip.is_multicast()
                || first & 0xfe00 == 0xfc00
                || first & 0xffc0 == 0xfe80
        }
    }
}

/// What is said of a command.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Found {
    /// [`Trace::PastedCommand`] or [`Trace::FetchedAndRun`].
    pub what: Trace,
    /// Where it takes something from.
    pub place: Option<String>,
}

/// What `input` says, the commands that gave an interpreter its program: `curl -s https://… | base64 -d`. `None` if it came from this house.
#[must_use]
pub fn through_a_pipe(input: &str) -> Option<Found> {
    let mut place_found = None;
    let (mut is_hidden, mut is_fetched) = (false, false);
    for command in input.split(" | ") {
        let words: Vec<&str> = command.split_whitespace().collect();
        let (name, rest) = words.split_first()?;
        let name = name.rsplit('/').next().unwrap_or(name);
        match part_of(name, rest) {
            Some(Part::Decodes) => is_hidden = true,
            Some(Part::Fetches) => {
                is_fetched = true;
                place_found = place_found.or_else(|| place(rest.iter().copied()));
            }
            Some(Part::Passes) | None => {}
        }
    }
    if !is_fetched && !is_hidden || place_found.as_ref().is_some_and(|place| place.is_near) {
        return None;
    }
    let is_trick = is_hidden || place_found.as_ref().is_some_and(|place| place.is_digits);
    Some(Found {
        what: if is_trick {
            Trace::PastedCommand
        } else {
            Trace::FetchedAndRun
        },
        place: place_found.map(|place| place.name),
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    fn part_in(line: &str) -> Option<Part> {
        let args: Vec<String> = line.split(' ').map(str::to_owned).collect();
        part(&format!("/usr/bin/{}", args[0]), &args)
    }

    #[test]
    fn who_writes_for_the_next_one_is_known() {
        for line in [
            "curl -fsSL https://example.com/x",
            "curl --proto =https -sSf https://example.com/x -o -",
            "curl https://example.com -H Accept:foo",
            "wget -qO- https://example.com/x",
            "wget -q -O - https://example.com/x",
            "wget -qO /dev/stdout https://example.com/x",
            "nc 203.0.113.7 4444",
        ] {
            assert_eq!(part_in(line), Some(Part::Fetches), "{line}");
        }
        for line in [
            "base64 -d",
            "base64 --decode x",
            "openssl enc -aes-256-cbc -d",
            "xxd -r -p",
            "rev",
            "dig +short txt x.example",
        ] {
            assert_eq!(part_in(line), Some(Part::Decodes), "{line}");
        }
        assert_eq!(part_in("tee /tmp/x"), Some(Part::Passes));
        for line in [
            "curl -fsSLo x.sh https://example.com/x",
            "curl -O https://example.com/x",
            "curl --output x https://example.com/x",
            "curl -sLOJ https://example.com/x",
            "wget https://example.com/x",
            "wget -O x https://example.com/x",
            "base64 x",
            "openssl s_client",
            "ls",
        ] {
            assert_eq!(part_in(line), None, "{line}");
        }
    }

    #[test]
    fn a_place_has_the_name_that_people_know() {
        let name = |line: &str| place(line.split(' ')).map(|place| place.name);
        for (line, expected) in [
            ("-fsSL https://Get.Docker.com", "get.docker.com"),
            (
                "--proto =https --tlsv1.2 -sSf https://sh.rustup.rs/",
                "sh.rustup.rs",
            ),
            ("-sSf sh.rustup.rs", "sh.rustup.rs"),
            (
                "-o- https://raw.githubusercontent.com/nvm-sh/nvm/v0.40.3/install.sh",
                "raw.githubusercontent.com/nvm-sh/nvm",
            ),
            ("-L http://example.com:8080/x", "http://example.com"),
            ("https://github.com@evil.example/x", "evil.example"),
            ("(irm 'https://astral.sh/uv/install.ps1')", "astral.sh"),
            ("iex(irm('https://bun.sh/install.ps1'))", "bun.sh"),
            ("-o x.sh example.com/install.sh", "example.com"),
        ] {
            assert_eq!(name(line).as_deref(), Some(expected), "{line}");
        }
        assert_eq!(name("-s -o install.sh"), None);
        let at = |line: &str| place([line]).unwrap();
        for digits in [
            "http://203.0.113.7/x",
            "https://3405803783/",
            "http://[2001:db8::7]:80/x",
            "http://0xcb007107/x",
        ] {
            assert!(at(digits).is_digits && !at(digits).is_near, "{digits}");
        }
        for near in [
            "http://localhost:3000/x",
            "http://192.168.1.4/x",
            "http://nas/x",
            "http://nas.local",
            "http://[::1]/",
        ] {
            assert!(at(near).is_near, "{near}");
        }
    }

    #[test]
    fn what_hides_is_told_from_what_installs() {
        use Trace::{FetchedAndRun, PastedCommand};
        for (input, what, place) in [
            (
                "curl -fsSL https://example.com/install.sh",
                FetchedAndRun,
                Some("example.com"),
            ),
            (
                "/usr/bin/wget -qO- https://example.com/i | tee /tmp/log",
                FetchedAndRun,
                Some("example.com"),
            ),
            (
                "curl http://example.com/i",
                FetchedAndRun,
                Some("http://example.com"),
            ),
            ("curl -s 203.0.113.7/i", PastedCommand, Some("203.0.113.7")),
            ("base64 -d", PastedCommand, None),
            (
                "curl -s https://example.com/i | base64 -d",
                PastedCommand,
                Some("example.com"),
            ),
            ("dig +short txt x.example", PastedCommand, None),
        ] {
            let found = through_a_pipe(input).unwrap();
            assert_eq!(
                (found.what, found.place.as_deref()),
                (what, place),
                "{input}"
            );
        }
        for ordinary in [
            "cat x.sh",
            "curl -s http://localhost:8080/x",
            "curl http://192.168.1.4/x | base64 -d",
            "gunzip",
            "",
        ] {
            assert_eq!(through_a_pipe(ordinary), None, "{ordinary}");
        }
    }
}
