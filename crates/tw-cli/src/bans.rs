//! `tracewarden bans` (TW-RSP-004): whom `tw-core` would have banned, what that would have stopped, and
//! what it would have cost.
//!
//! It reads the status, with the same request and the same rights as `tracewarden status`.

use std::fmt::{self, Write as _};

use tw_api::{BanStatus, BansStatus};
use tw_schema::Timestamp;

use crate::status::{escape, plural, to_json};

/// The bans as JSON, ending with a newline.
#[must_use]
pub fn render_json(bans: &BansStatus) -> String {
    to_json(bans)
}

/// The bans for a person to read, at `now`, ending with a newline.
#[must_use]
pub fn render_text(bans: &BansStatus, now: Timestamp) -> String {
    let mut out = String::new();
    // Writing to a `String` cannot fail.
    let _ = write_text(&mut out, bans, now);
    out
}

/// One line for `tracewarden status`.
pub(crate) fn summary(bans: &BansStatus) -> String {
    match bans.mode.as_str() {
        "simulate" => format!(
            "simulated, nothing is blocked: {} now, {} since start, {} spared; see `tracewarden bans`",
            bans.active, bans.total, bans.spared
        ),
        "off" => "off".to_owned(),
        "" => "not in this version of tw-core".to_owned(),
        other => escape(other),
    }
}

fn write_text(out: &mut String, bans: &BansStatus, now: Timestamp) -> fmt::Result {
    match bans.mode.as_str() {
        "simulate" => writeln!(
            out,
            "SIMULATION: nothing is blocked. This is what bans would do."
        )?,
        "off" => {
            return writeln!(
                out,
                "Bans are off: see `mode` under [bans] in /etc/tracewarden/config.toml."
            );
        }
        _ => return writeln!(out, "{}", summary(bans)),
    }
    if bans.remembered == 0 && bans.spared == 0 {
        return writeln!(out, "\nNo rule has fired for an address yet.");
    }
    if bans.remembered > 0 {
        writeln!(
            out,
            "\n{} would be blocked now, {} in the last 30 days:",
            plural(bans.active, "address", "addresses"),
            bans.remembered
        )?;
        for ban in &bans.latest {
            write_ban(out, ban, now)?;
        }
        more(out, bans.remembered, bans.latest.len())?;
    }
    if !bans.latest_spared.is_empty() {
        writeln!(out, "\nNever banned, although a rule fired for them:")?;
        for spared in &bans.latest_spared {
            writeln!(
                out,
                "  {:<20} {}: {}",
                escape(&spared.address),
                escape(&spared.rule),
                escape(&spared.reason)
            )?;
        }
    }
    let logins: u64 = bans.latest.iter().map(|ban| ban.logins).sum();
    if logins > 0 {
        writeln!(
            out,
            "\nLOOK AT THE LOGINS ABOVE: if they are yours, add the address to `allow` under [bans], or a real\n\
             ban will lock you out. If they are not, someone got in."
        )?;
    }
    Ok(())
}

fn write_ban(out: &mut String, ban: &BanStatus, now: Timestamp) -> fmt::Result {
    let when = if ban.active {
        format!("{} left", span(seconds(now, ban.until)))
    } else {
        format!("over since {}", ban.until)
    };
    writeln!(
        out,
        "  {:<20} {}, {}: ban number {} of {}",
        escape(&ban.address),
        escape(&ban.rule),
        when,
        ban.times,
        span(seconds(ban.since, ban.until)),
    )?;
    if ban.events > 0 {
        let events = plural(ban.events, "event", "events");
        write!(out, "  {:<20} {events} would have been stopped", "")?;
        if ban.logins > 0 {
            let logins = plural(ban.logins, "LOGIN THAT WORKED", "LOGINS THAT WORKED");
            write!(out, ", {logins} among them")?;
        }
        writeln!(out)?;
    }
    Ok(())
}

fn more(out: &mut String, all: u64, shown: usize) -> fmt::Result {
    match all.saturating_sub(shown as u64) {
        0 => Ok(()),
        more => writeln!(out, "  and {more} more"),
    }
}

/// Whole seconds from `from` to `to`; none if it is earlier.
fn seconds(from: Timestamp, to: Timestamp) -> u64 {
    let nanos = to.as_unix_nanos().saturating_sub(from.as_unix_nanos());
    // To the nearest, so that a time just written does not lose a second.
    u64::try_from((nanos + 500_000_000) / 1_000_000_000).unwrap_or(0)
}

/// A duration in its two largest units: `1d 12h`, `9m 59s`, `10m`.
fn span(seconds: u64) -> String {
    let units = [
        (seconds / 86_400, "d"),
        (seconds / 3600 % 24, "h"),
        (seconds / 60 % 60, "m"),
        (seconds % 60, "s"),
    ];
    let first = units.iter().position(|(n, _)| *n > 0);
    let Some(first) = first else {
        return "0s".to_owned();
    };
    let parts = units[first..].iter().take(2).filter(|(n, _)| *n > 0);
    parts
        .map(|(n, unit)| format!("{n}{unit}"))
        .collect::<Vec<_>>()
        .join(" ")
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn a_span_has_its_two_largest_units() {
        for (seconds, expected) in [
            (0, "0s"),
            (59, "59s"),
            (600, "10m"),
            (599, "9m 59s"),
            (3600, "1h"),
            (3601, "1h"),
            (129_600, "1d 12h"),
            (604_800, "7d"),
        ] {
            assert_eq!(span(seconds), expected);
        }
    }
}
