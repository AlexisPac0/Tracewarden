//! With `nft`, the tool of `nftables`, always by its full path.

use std::io::{self, Write as _};
use std::process::{Command, Stdio};

use super::NO_FIREWALL;

const NFT: &str = "/usr/sbin/nft";

/// The name of our table. Those of the firewall are beside it, and a packet has to pass all of them.
const TABLE: &str = "inet tracewarden_cut";

/// It comes first, then the network is there or not: never something in between. What the machine says to itself goes on. An answer is given to its programs, so that
/// they close what they had open: what waits to be sent must not leave once the network is back.
const RULES: &str = "\
table inet tracewarden_cut
delete table inet tracewarden_cut
table inet tracewarden_cut {
    comment \"Tracewarden cut the network. `sudo tracewarden internet on` gives it back, and so does a restart.\"
    chain output {
        type filter hook output priority -450; policy drop;
        oifname \"lo\" accept
        meta l4proto tcp reject with tcp reset
        reject with icmpx admin-prohibited
    }
    chain input {
        type filter hook input priority -450; policy drop;
        iifname \"lo\" accept
    }
    chain forward {
        type filter hook forward priority -450; policy drop;
    }
}
";

/// Cuts all that goes to or comes from another machine, now.
///
/// # Errors
///
/// Fails without the right to, or with the kind `NotFound` if `nftables` is not installed.
pub fn cut() -> io::Result<()> {
    run(&["-f", "-"], RULES).map(|_| ())
}

/// Gives the network back. Nothing is wrong if it was not cut.
///
/// # Errors
///
/// Fails without the right to, or if `nftables` is not installed.
pub fn give_back() -> io::Result<()> {
    run(
        &["-f", "-"],
        &format!("table {TABLE}\ndelete table {TABLE}\n"),
    )
    .map(|_| ())
}

/// Whether we cut it.
///
/// # Errors
///
/// Fails without the right to look, or if `nftables` is not installed.
pub fn is_cut() -> io::Result<bool> {
    let tables = run(&["list", "tables", "inet"], "")?;
    Ok(tables.lines().any(|line| {
        line.trim()
            .strip_prefix("table ")
            .is_some_and(|name| name == TABLE)
    }))
}

/// Runs `nft`, with `input` on its standard input, and gives what it printed.
fn run(args: &[&str], input: &str) -> io::Result<String> {
    let child = Command::new(NFT)
        .args(args)
        .env_clear()
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn();
    let mut child = child.map_err(|error| match error.kind() {
        io::ErrorKind::NotFound => io::Error::new(io::ErrorKind::NotFound, NO_FIREWALL),
        _ => error,
    })?;
    // Dropped at the end of this line: it is the end of the file for `nft`. It may stop before it read all, and says why then.
    let written = child
        .stdin
        .take()
        .map_or(Ok(()), |mut stdin| stdin.write_all(input.as_bytes()));
    let done = child.wait_with_output()?;
    if !done.status.success() {
        let said = String::from_utf8_lossy(&done.stderr);
        let why = said.lines().next().unwrap_or("it did not say why");
        return Err(io::Error::other(format!("nft: {why}")));
    }
    written?;
    Ok(String::from_utf8_lossy(&done.stdout).into_owned())
}

#[cfg(test)]
mod tests {
    use std::io::ErrorKind;
    use std::net::{TcpListener, TcpStream, UdpSocket};
    use std::time::{Duration, Instant};

    use super::*;

    /// Runs the next test as root in a network of its own, with nobody in it: that of this machine is left alone.
    #[test]
    fn the_network_is_cut_and_given_back() {
        let me = std::env::current_exe().unwrap();
        let inside = "network::linux::tests::in_a_network_of_its_own";
        let done = Command::new("unshare")
            .args(["--net", "--"])
            .arg(me)
            .args(["--ignored", "--exact", inside, "--nocapture"])
            .output();
        match done {
            Ok(done) if done.status.success() => {}
            Ok(done) if done.stdout.is_empty() => {
                let why = String::from_utf8_lossy(&done.stderr);
                eprintln!("SKIPPED, it takes root: {}", why.trim());
            }
            Ok(done) => panic!("{}", String::from_utf8_lossy(&done.stdout)),
            Err(error) => eprintln!("SKIPPED, no unshare: {error}"),
        }
    }

    fn ip(args: &str) {
        let done = Command::new("ip").args(args.split(' ')).status();
        assert!(done.unwrap().success(), "ip {args}");
    }

    #[test]
    #[ignore = "run by the_network_is_cut_and_given_back, in a network of its own"]
    fn in_a_network_of_its_own() {
        ip("link set lo up");
        ip("link add d0 type veth peer name d1");
        ip("addr add 203.0.113.1/24 dev d0");
        ip("link set d0 up");
        ip("link set d1 up");
        match is_cut() {
            Ok(is_cut) => assert!(!is_cut, "a new network"),
            Err(error) if error.kind() == ErrorKind::NotFound => {
                eprintln!("SKIPPED: {error}");
                return;
            }
            Err(error) => panic!("{error}"),
        }
        let far = UdpSocket::bind("203.0.113.1:0").unwrap();
        far.connect("203.0.113.7:9").unwrap();
        far.send(b"x").unwrap();
        give_back().unwrap();
        cut().unwrap();
        // Twice is once.
        cut().unwrap();
        assert!(is_cut().unwrap());
        assert!(far.send(b"x").is_err() || far.send(b"x").is_err());
        let since = Instant::now();
        let to = "203.0.113.7:443".parse().unwrap();
        let error = TcpStream::connect_timeout(&to, Duration::from_secs(5)).unwrap_err();
        assert_eq!(error.kind(), ErrorKind::ConnectionRefused);
        assert!(since.elapsed() < Duration::from_secs(1), "told at once");
        let here = TcpListener::bind("127.0.0.1:0").unwrap();
        TcpStream::connect(here.local_addr().unwrap()).unwrap();
        give_back().unwrap();
        assert!(!is_cut().unwrap());
        // The first one says what became of the last one before.
        far.send(b"x").or_else(|_| far.send(b"x")).unwrap();
    }
}
