//! Whether a program mines cryptocurrency, from what it was asked and from its name (TW-EXE-013, ADR 0058).
//!
//! This only sees those that do not hide it. What they do with the processor and with memory says the rest, and `tw-sensor` looks at it.

use tw_schema::Work;

/// Most words of a command that are looked at.
const MOST_WORDS: usize = 256;

/// Known miners, by the name of their program, without what comes after a `-` or a digit.
const MINERS: &[&str] = &[
    "xmrig",
    "xmr-stak",
    "cpuminer",
    "minerd",
    "ccminer",
    "cgminer",
    "bfgminer",
    "sgminer",
    "ethminer",
    "ethdcrminer",
    "nheqminer",
    "lolminer",
    "nbminer",
    "phoenixminer",
    "teamredminer",
    "nanominer",
    "srbminer",
    "bzminer",
    "onezerominer",
    "wildrig",
    "nicehashminer",
    "minergate",
    "kryptexminer",
    // What thieves of processor call theirs, after `kdevtmpfs` of the kernel.
    "kdevtmpfsi",
];

/// How the address of a pool begins, whatever comes after.
const POOLS: &[&str] = &[
    "stratum+",
    "stratum1+",
    "stratum2+",
    "stratum://",
    "stratums://",
    "ethproxy+",
    "ethproxy://",
    "ethstratum",
    "daemon+http",
];

/// Options that only miners have.
const OPTIONS: &[&str] = &[
    "--donate-level",
    "--donate-over-proxy",
    "--nicehash",
    "--randomx-mode",
    "--randomx-1gb-pages",
    "--randomx-no-numa",
    "--cpu-max-threads-hint",
    "--rig-id",
];

/// What follows says how to mine.
const HOW: &[&str] = &["-a", "--algo", "--algorithm", "--coin"];

/// What follows says where.
const WHERE: &[&str] = &[
    "-o", "--url", "--pool", "-P", "-p", "--server", "--host", "-s",
];

/// What follows says for whom.
const WHO: &[&str] = &[
    "-u",
    "-O",
    "--user",
    "--userpass",
    "-w",
    "--wallet",
    "--address",
];

/// Ways to mine, or how their names begin.
const WAYS: &[&str] = &[
    "rx/",
    "randomx",
    "cn/",
    "cn-",
    "cryptonight",
    "argon2/",
    "ghostrider",
    "kawpow",
    "ethash",
    "etchash",
    "autolykos",
    "verus",
    "yescrypt",
    "yespower",
    "lyra2",
    "x11",
    "x16r",
    "x17",
    "equihash",
    "octopus",
    "progpow",
    "firopow",
    "kheavyhash",
    "karlsenhash",
    "sha256d",
    "scrypt",
    "monero",
    "xmr",
];

/// Programs that are given such words to read them, to look for them or to write them.
const READERS: &[&str] = &[
    "ack",
    "ag",
    "awk",
    "bat",
    "cat",
    "code",
    "curl",
    "echo",
    "ed",
    "egrep",
    "emacs",
    "fgrep",
    "findstr",
    "gawk",
    "gh",
    "git",
    "grep",
    "head",
    "jq",
    "journalctl",
    "kate",
    "less",
    "man",
    "micro",
    "more",
    "nano",
    "notepad",
    "nvim",
    "printf",
    "rg",
    "sed",
    "tail",
    "tee",
    "tracewarden",
    "ugrep",
    "vi",
    "vim",
    "wget",
];

/// What `exe`, started with `argv`, says of mining: `None` most of the time. `argv` begins with the name of the program.
#[must_use]
pub fn look<'a>(exe: &str, argv: impl IntoIterator<Item = &'a str>) -> Option<Work> {
    if is_miner(exe) {
        return Some(Work::MiningName);
    }
    let name = name(exe);
    if READERS.contains(&&*name) {
        return None;
    }
    let words: Vec<&str> = argv.into_iter().skip(1).take(MOST_WORDS).collect();
    asks_to_mine(&words).then_some(Work::MiningCommand)
}

/// Whether `text`, the name of a program or what its maker wrote in it, is one of a known miner.
#[must_use]
pub fn is_miner(text: &str) -> bool {
    let name = name(text);
    let is_it = |miner: &&&str| {
        let rest = name.strip_prefix(**miner);
        rest.is_some_and(|rest| {
            rest.chars().next().is_none_or(|c| !c.is_alphabetic()) || rest.ends_with("miner")
        })
    };
    MINERS.iter().any(|miner| is_it(&miner))
}

fn asks_to_mine(words: &[&str]) -> bool {
    // `--url=x` is `--url x`.
    let mut parts: Vec<&str> = Vec::with_capacity(words.len());
    for word in words {
        match word.split_once('=') {
            Some((option, value)) if option.starts_with('-') => parts.extend([option, value]),
            _ => parts.push(word),
        }
    }
    let begins = |word: &str, with: &[&str]| {
        let word = word.to_ascii_lowercase();
        with.iter().any(|start| word.starts_with(start))
    };
    if parts
        .iter()
        .any(|part| OPTIONS.contains(part) || begins(part, POOLS))
    {
        return true;
    }
    let after = |options: &[&str], is_one: &dyn Fn(&str) -> bool| {
        parts
            .windows(2)
            .any(|pair| options.contains(&pair[0]) && is_one(pair[1]))
    };
    after(WHO, &is_wallet) || after(HOW, &|way| begins(way, WAYS)) && after(WHERE, &is_place)
}

/// `pool.example:3333`.
fn is_place(word: &str) -> bool {
    word.rsplit_once(':').is_some_and(|(host, port)| {
        !host.is_empty() && !port.is_empty() && port.bytes().all(|c| c.is_ascii_digit())
    })
}

/// Whether `word` is an address of Monero, maybe with the name of a machine after it. A miner gives it as its user.
fn is_wallet(word: &str) -> bool {
    const LENGTHS: [usize; 2] = [95, 106];
    let address = word.split(['.', '+', '/', ':']).next().unwrap_or_default();
    LENGTHS.contains(&address.len())
        && address.starts_with(['4', '8'])
        && address
            .bytes()
            .all(|c| c.is_ascii_alphanumeric() && !matches!(c, b'0' | b'O' | b'I' | b'l'))
}

/// `xmrig` for `C:\x\XMRig.exe`.
fn name(path: &str) -> String {
    let name = path.rsplit(['/', '\\']).next().unwrap_or(path);
    let name = name.trim().to_ascii_lowercase();
    name.strip_suffix(".exe").unwrap_or(&name).to_owned()
}

#[cfg(test)]
mod tests {
    use super::*;

    fn seen(line: &str) -> Option<Work> {
        let words: Vec<&str> = line.split(' ').collect();
        look(words[0], words.iter().copied())
    }

    #[test]
    fn a_command_that_mines_says_so() {
        let wallet = format!("4{}", "A1b2C3d4".repeat(12).split_at(94).0);
        for line in [
            "/tmp/x -o stratum+tcp://pool.example:3333 -u me -p x",
            "/opt/a/t-rex -a kawpow -o STRATUM+SSL://pool.example:4444",
            "/usr/bin/python3 miner.py --url=stratum2+tcp://203.0.113.7:3333",
            "/home/al/.cache/x --donate-level=1 -c config.json",
            "/dev/shm/.x -a rx/0 --url pool.example:443 --tls",
            "/var/tmp/kworker -o 203.0.113.7:80 --coin monero",
            &format!("/tmp/.a/b -o pool.example:443 -u {wallet}.laptop"),
            r"C:\Users\al\AppData\Roaming\svc.exe --algo=etchash --pool pool.example:4444 --user 0x1",
        ] {
            assert_eq!(seen(line), Some(Work::MiningCommand), "{line}");
        }
    }

    #[test]
    fn a_known_miner_is_known_by_its_name() {
        for exe in [
            "/home/al/xmrig-6.24.0/xmrig",
            "/usr/bin/cpuminer-avx2",
            "/tmp/kdevtmpfsi",
            r"C:\mine\lolMiner.exe",
            r"C:\x\SRBMiner-MULTI.exe",
            "XMRig miner",
        ] {
            assert!(is_miner(exe), "{exe}");
        }
        for exe in [
            "/usr/bin/xmrigger",
            "/usr/bin/kdevtmpfs",
            "/usr/bin/gnome-mines",
            "/usr/bin/minerals",
            "/opt/data-miner/run",
            "/usr/bin/bash",
        ] {
            assert!(!is_miner(exe), "{exe}");
        }
    }

    #[test]
    fn what_only_looks_like_it_is_left_alone() {
        for line in [
            "/usr/bin/grep -r stratum+tcp://pool.example /etc",
            "/usr/bin/git commit -m stratum+tcp://pool.example",
            "/usr/bin/vim xmrig/config.json",
            "/usr/bin/openssl enc -a -s x",
            "/usr/bin/hashcat -a 3 -o out.txt hash",
            "/usr/bin/tar -a scrypt -o x",
            "/usr/bin/ssh -p 22 -o a:b -u me",
            "/usr/bin/psql -h db.example -p 5432 -U al",
            "/usr/bin/curl -u 4al -o x https://example.com",
            "/usr/bin/node server.js --port 3333",
            "/usr/bin/bash",
        ] {
            assert_eq!(seen(line), None, "{line}");
        }
    }
}
