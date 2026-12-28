//! `tracewarden internet` (TW-RSP-008, ADR 0051): cuts the network of this machine, and gives it back.
//!
//! Cutting goes through `tw-core`, and needs no password: each second counts. Giving it back is done here, by an administrator, and needs nothing of ours to
//! run: a bug must not leave anyone offline.

use std::io;
use std::path::Path;

use tw_api::NetworkStatus;
use tw_os::network;

use crate::status::{self, escape, to_json};

/// How to give it back.
const BACK: &str = if cfg!(windows) {
    "`tracewarden internet on`, as an administrator, or restart this machine"
} else {
    "`sudo tracewarden internet on`, or restart this machine"
};

/// How the network is, as JSON, ending with a newline.
#[must_use]
pub fn render_json(network: &NetworkStatus) -> String {
    to_json(network)
}

/// The same for a person to read.
#[must_use]
pub fn render_text(network: &NetworkStatus) -> String {
    match network.state.as_str() {
        "cut" => {
            let since = network
                .since
                .map(|since| format!(" since {since}"))
                .unwrap_or_default();
            format!("THE NETWORK IS CUT{since}. To give it back: {BACK}.\n")
        }
        "open" => "Tracewarden does not cut the network. To cut it: `tracewarden internet off`.\n"
            .to_owned(),
        other => format!("{}\n", why(other)),
    }
}

/// One line for `tracewarden status`; `None` when there is nothing to say.
pub(crate) fn summary(network: &NetworkStatus) -> Option<String> {
    match network.state.as_str() {
        "cut" => Some(format!("CUT. To give it back: {BACK}")),
        // `pauses` says that `tw-act` is not there.
        "open" | "" | "unknown" => None,
        other => Some(why(other)),
    }
}

/// What is wrong when it is neither cut nor open.
fn why(state: &str) -> String {
    match state {
        "no_firewall" => format!("The network cannot be cut: {}.", network::NO_FIREWALL),
        "failed" => "The network cannot be cut: the system refused, or tw-act is not there. Its log says why.".to_owned(),
        "unknown" => "It is not known whether the network is cut: tw-act is not there.".to_owned(),
        "" => "This version of tw-core cannot cut the network.".to_owned(),
        other => escape(other),
    }
}

/// Cuts the network, through `tw-core` at `socket`. Gives what to print.
///
/// # Errors
///
/// Fails if it is not cut in the end, with why.
pub fn cut(socket: &Path) -> Result<String, String> {
    let state = status::cut_network(socket).map_err(|error| error.to_string())?;
    if state == "cut" {
        return Ok(format!(
            "The network is cut: nothing leaves this machine, and nothing comes in. To give it back: {BACK}.\n"
        ));
    }
    Err(why(&state))
}

/// Gives the network back.
///
/// # Errors
///
/// Fails without the rights of an administrator, or if the system refuses.
pub fn give_back() -> Result<String, String> {
    let failed = |error: io::Error| format!("cannot give the network back: {error}");
    if !tw_os::is_admin() {
        return Err(format!(
            "only an administrator gives the network back, so that no program does: {BACK}"
        ));
    }
    if !network::is_cut().map_err(failed)? {
        return Ok("Tracewarden did not cut the network: there is nothing to give back.\n".into());
    }
    network::give_back().map_err(failed)?;
    Ok("The network is back.\n".to_owned())
}

/// Whether whoever types this comes through the network, and would be cut off.
#[must_use]
pub fn is_from_afar() -> bool {
    let has = |name: &str| std::env::var_os(name).is_some();
    #[cfg(windows)]
    let by_other_ways =
        std::env::var("SESSIONNAME").is_ok_and(|name| name.to_ascii_uppercase().starts_with("RDP"));
    // `sudo` keeps neither of these variables.
    #[cfg(unix)]
    let by_other_ways = comes_from_sshd(std::process::id());
    has("SSH_CONNECTION") || has("SSH_CLIENT") || by_other_ways
}

/// Whether one of the programs that led to the process `pid` is the server of SSH.
#[cfg(unix)]
fn comes_from_sshd(mut pid: u32) -> bool {
    /// More than any real chain.
    const MOST: usize = 64;
    for _ in 0..MOST {
        let Ok(stat) = std::fs::read_to_string(format!("/proc/{pid}/stat")) else {
            return false;
        };
        // `42 (name) S parent …`: the name can hold anything.
        let Some((start, rest)) = stat.rsplit_once(") ") else {
            return false;
        };
        if start
            .split_once('(')
            .is_some_and(|(_, name)| name.starts_with("sshd"))
        {
            return true;
        }
        let parent = rest
            .split(' ')
            .nth(1)
            .and_then(|parent| parent.parse().ok());
        match parent {
            Some(parent) if parent > 1 => pid = parent,
            _ => return false,
        }
    }
    false
}

#[cfg(test)]
mod tests {
    use super::*;

    fn network(state: &str) -> NetworkStatus {
        NetworkStatus {
            state: state.to_owned(),
            ..NetworkStatus::default()
        }
    }

    #[test]
    fn each_state_is_said() {
        let text = |state: &str| render_text(&network(state));
        assert!(text("open").contains("internet off"));
        assert!(text("cut").starts_with("THE NETWORK IS CUT. To give it back: "));
        assert!(text("no_firewall").contains(network::NO_FIREWALL));
        assert!(text("").contains("cannot cut"));
        assert!(!text("\u{1b}[2J").contains('\u{1b}'));
        for quiet in ["open", "", "unknown"] {
            assert_eq!(summary(&network(quiet)), None);
        }
        assert!(summary(&network("cut")).unwrap().starts_with("CUT"));
    }

    #[cfg(unix)]
    #[test]
    fn a_name_that_is_not_the_one_of_sshd_is_not_one() {
        assert!(!comes_from_sshd(u32::MAX));
    }

    #[test]
    fn only_an_administrator_gives_it_back() {
        if !tw_os::is_admin() {
            assert!(give_back().unwrap_err().contains("administrator"));
        }
    }
}
