//! What is in a decoy, and how one is known.

use std::fmt::Write as _;
use std::io;

use sha2::{Digest as _, Sha256};

use crate::{Kind, Wording};

/// Nothing larger is a decoy. They have a few hundred bytes.
pub const MOST_BYTES: u64 = 4096;

/// How many characters the mark has. By chance, one word in four billion has the right ones.
const MARK: usize = 8;

/// The least that comes before it in its word.
const LEAST: usize = 12;

const LETTERS: &[u8] = b"ABCDEFGHJKLMNPQRSTUVWXYZabcdefghijkmnpqrstuvwxyz23456789";
const HEXADECIMAL: &[u8] = b"0123456789abcdef";
const BASE_64: &[u8] = b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/";
const BASE_32: &[u8] = b"ABCDEFGHIJKLMNOPQRSTUVWXYZ234567";

/// Whether this is what is in a decoy: the last word ends with the mark of what comes before it in the word.
///
/// Anyone can check it, and has to open the file for that. It proves nothing about who wrote it: someone who makes decoys of their own only adds places where they are told.
#[must_use]
pub fn is_decoy(content: &[u8]) -> bool {
    let is_between = |byte: &u8| byte.is_ascii_whitespace() || *byte == b',';
    let content = content.trim_ascii_end();
    let start = content.iter().rposition(is_between).map_or(0, |at| at + 1);
    let word = &content[start..];
    let Some(at) = word.len().checked_sub(MARK).filter(|at| *at >= LEAST) else {
        return false;
    };
    let (body, end) = word.split_at(at);
    mark(body).as_bytes() == end
}

/// The mark of a word: the start of a SHA-256, in hexadecimal.
fn mark(body: &[u8]) -> String {
    let hash = Sha256::new()
        .chain_update(b"tracewarden decoy\0")
        .chain_update(body)
        .finalize();
    hash.iter().take(MARK / 2).fold(
        String::with_capacity(MARK),
        // Writing to a `String` cannot fail.
        |mut mark, byte| {
            let _ = write!(mark, "{byte:02x}");
            mark
        },
    )
}

/// What to write in a decoy. Each is another one, and opens nothing. No name of an account is in it: at random, it could be the one of somebody.
pub(crate) fn of(kind: Kind, wording: Wording) -> io::Result<String> {
    match kind {
        Kind::Passwords => {
            let accounts = match wording {
                Wording::English => [
                    "gmail", "amazon", "bank", "paypal", "netflix", "steam", "wifi",
                ],
                Wording::French => [
                    "gmail", "amazon", "banque", "paypal", "netflix", "steam", "wifi",
                ],
            };
            let mut text = String::new();
            for account in accounts {
                // All of them have the mark, so that the last one looks like the others.
                let password = marked(&drawn(LETTERS, LEAST)?);
                let _ = writeln!(text, "{account}: {password}");
            }
            Ok(text)
        }
        Kind::Wallet => {
            let title = match wording {
                Wording::English => "ETH wallet - private key - do not share",
                Wording::French => "wallet ETH - cle privee - ne pas partager",
            };
            let key = marked(&format!("0x{}", drawn(HEXADECIMAL, 64 - MARK)?));
            Ok(format!("{title}\n\n{key}\n"))
        }
        Kind::Cloud => {
            let id = drawn(BASE_32, 16)?;
            let key = marked(&drawn(BASE_64, 40 - MARK)?);
            Ok(format!("Access key ID,Secret access key\nAKIA{id},{key}\n"))
        }
    }
}

fn marked(body: &str) -> String {
    format!("{body}{}", mark(body.as_bytes()))
}

/// `length` characters among `alphabet`, at random.
fn drawn(alphabet: &[u8], length: usize) -> io::Result<String> {
    let mut chance = vec![0; length * 2];
    getrandom::fill(&mut chance)?;
    let one = |two: &[u8]| {
        let number = two
            .iter()
            .fold(0, |number, byte| number * 256 + usize::from(*byte));
        char::from(alphabet[number % alphabet.len()])
    };
    Ok(chance.chunks(2).map(one).collect())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn what_is_written_is_known_and_is_never_twice_the_same() {
        for kind in Kind::ALL {
            for wording in [Wording::English, Wording::French] {
                let one = of(kind, wording).unwrap();
                assert!(is_decoy(one.as_bytes()), "{one}");
                assert!(one.len() < 500 && one.is_ascii(), "{one}");
                assert_ne!(one, of(kind, wording).unwrap());
                // As an editor of Windows would save it.
                assert!(is_decoy(one.replace('\n', "\r\n").as_bytes()));
            }
        }
    }

    #[test]
    fn it_has_the_shape_of_what_it_claims_to_be() {
        let wallet = of(Kind::Wallet, Wording::English).unwrap();
        let key = wallet.lines().last().unwrap().strip_prefix("0x").unwrap();
        assert_eq!(key.len(), 64);
        assert!(key.bytes().all(|byte| byte.is_ascii_hexdigit()));
        let cloud = of(Kind::Cloud, Wording::English).unwrap();
        let (id, key) = cloud.lines().last().unwrap().split_once(',').unwrap();
        assert_eq!((id.len(), key.len()), (20, 40));
    }

    #[test]
    fn a_file_of_the_owner_is_none() {
        let decoy = of(Kind::Passwords, Wording::English).unwrap();
        let changed = decoy.trim_end().to_owned() + "x";
        for content in [
            "",
            "\n\n",
            "gmail: hunter2",
            "a password of twenty characters: abcdefghijklmnopqrst",
            "é,,, ,",
            &changed,
            &decoy.to_uppercase(),
            // The mark alone, without a word before it.
            &mark(b""),
        ] {
            assert!(!is_decoy(content.as_bytes()), "{content}");
        }
        assert!(!is_decoy(&[0xff; 64]));
    }

    #[test]
    fn the_mark_never_changes() {
        // Decoys stay for years: the ones of today must be known by the versions to come.
        assert_eq!(mark(b"abcdefghijkl"), "d4188cb5");
    }
}
