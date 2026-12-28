//! The firewall (TW-NET-028, TW-NET-029, ADR 0054): which ones are on, and what turns them off or opens them to everyone.

#[cfg_attr(unix, path = "firewall/linux.rs")]
#[cfg_attr(windows, path = "firewall/windows.rs")]
mod system;

use tw_schema::Trace;

pub use system::on;

/// The services of Linux that are a firewall.
pub const SERVICES: [&str; 5] = ["firewalld", "ufw", "nftables", "iptables", "ip6tables"];

/// Most words of a command that are looked at.
const MAX_WORDS: usize = 64;

/// What a command of Linux does to the firewall, and to which one. `argv` is the command, its program first.
///
/// Only the ways that the documentation of each one gives are known: it is one net, and [`on`] is the other.
#[must_use]
pub fn change(argv: &[&str]) -> Option<(Trace, &'static str)> {
    let argv = &argv[..argv.len().min(MAX_WORDS)];
    // `ufw` and `firewall-cmd` are scripts: their interpreter comes first, then its options.
    let at = argv
        .iter()
        .take(4)
        .position(|word| !is_interpreter(base(word)) && !word.starts_with('-'))?;
    let words = &argv[at + 1..];
    let has = |wanted: &str| words.contains(&wanted);
    // What is not an option.
    let mut plain = words.iter().filter(|word| !word.starts_with('-'));
    match base(argv[at]) {
        "systemctl" => {
            let is_end = plain
                .next()
                .is_some_and(|verb| matches!(*verb, "stop" | "disable" | "mask" | "kill"));
            let name = plain.find_map(|name| service(name)).filter(|_| is_end)?;
            Some((Trace::FirewallOff, name))
        }
        "service" => {
            let name = service(plain.next()?)?;
            (plain.next() == Some(&"stop")).then_some((Trace::FirewallOff, name))
        }
        "ufw" => match (plain.next().copied()?, plain.next().copied()) {
            ("disable" | "reset", _) => Some((Trace::FirewallOff, "ufw")),
            ("default", Some("allow")) if !has("outgoing") && !has("routed") => {
                Some((Trace::FirewallWeakened, "ufw"))
            }
            _ => None,
        },
        "firewall-cmd" | "firewall-offline-cmd" => {
            let is_open = has("--set-default-zone=trusted") || has("--set-target=ACCEPT");
            is_open.then_some((Trace::FirewallWeakened, "firewalld"))
        }
        "nft" => (words == ["flush", "ruleset"]).then_some((Trace::FirewallOff, "nftables")),
        name @ ("iptables" | "iptables-nft" | "iptables-legacy" | "ip6tables" | "ip6tables-nft"
        | "ip6tables-legacy") => {
            let name = if name.starts_with("ip6") {
                "ip6tables"
            } else {
                "iptables"
            };
            iptables(words).then_some((Trace::FirewallOff, name))
        }
        _ => None,
    }
}

/// Whether these words of `iptables` empty what says who may come in, or let everyone in when no rule says otherwise.
fn iptables(words: &[&str]) -> bool {
    let after = |names: &[&str]| {
        let at = words.iter().position(|word| names.contains(word))?;
        Some(&words[at + 1..])
    };
    // The others say how packets are changed, not who comes in.
    if after(&["-t", "--table"]).is_some_and(|rest| rest.first() != Some(&"filter")) {
        return false;
    }
    if let Some([chain, target, ..]) = after(&["-P", "--policy"]) {
        return *chain == "INPUT" && *target == "ACCEPT";
    }
    // Without a chain, all of them. One that is named belongs to a program that manages it, such as fail2ban.
    after(&["-F", "--flush"]).is_some_and(|rest| {
        rest.first()
            .is_none_or(|chain| *chain == "INPUT" || chain.starts_with('-'))
    })
}

fn service(name: &str) -> Option<&'static str> {
    let name = name.strip_suffix(".service").unwrap_or(name);
    SERVICES.into_iter().find(|known| *known == name)
}

fn base(path: &str) -> &str {
    path.rsplit('/').next().unwrap_or(path)
}

fn is_interpreter(name: &str) -> bool {
    matches!(name, "sh" | "bash" | "dash") || name.starts_with("python3")
}

#[cfg(test)]
mod tests;
