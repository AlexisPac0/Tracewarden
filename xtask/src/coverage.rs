//! `cargo xtask coverage`: writes in `docs/COVERAGE.md` which techniques of ATT&CK our rules look for, and which they do not.

use std::collections::{BTreeMap, BTreeSet};
use std::fmt::Write as _;
use std::path::Path;

use tw_engine::{TreeKind, load_tree};

use crate::attack::{self, Technique};

/// The page.
pub const PAGE: &str = "docs/COVERAGE.md";

/// What comes before the tables. What is above it is written by hand.
const MARK: &str = "<!-- written by `cargo xtask coverage` -->\n";

/// What an attack goes through on a PC, in this order. What comes before it, such as buying a domain, is seen by nobody here.
const TACTICS: [(&str, &str); 13] = [
    ("initial-access", "Coming in"),
    ("execution", "Running a program"),
    ("persistence", "Staying after a restart"),
    ("privilege-escalation", "Getting more rights"),
    ("stealth", "Hiding"),
    ("defense-impairment", "Turning protections off"),
    ("credential-access", "Taking passwords and keys"),
    ("discovery", "Looking around"),
    ("lateral-movement", "Going to other machines"),
    ("collection", "Gathering what is worth taking"),
    ("command-and-control", "Talking to its owner"),
    ("exfiltration", "Taking data out"),
    ("impact", "Destroying, or asking for money"),
];

/// `page` with the tables of today, for the rules in `rules`.
///
/// # Errors
///
/// Rules that cannot be read, a number that is not in ATT&CK, or a page without the mark.
pub fn write(page: &str, rules: &Path) -> Result<String, String> {
    let rules = load_tree(rules, TreeKind::Rules).map_err(|refused| {
        let refused: Vec<String> = refused.iter().map(ToString::to_string).collect();
        refused.join("\n")
    })?;
    // Which rules, by technique. A rule for a part of a technique is one for the technique.
    let mut seen: BTreeMap<&str, BTreeSet<&str>> = BTreeMap::new();
    for loaded in &rules {
        for technique in loaded.rule.attack() {
            let number = technique.as_str();
            attack::technique(number).ok_or_else(|| format!("ATT&CK has no {number}"))?;
            let whole = number.split_once('.').map_or(number, |(whole, _)| whole);
            seen.entry(whole)
                .or_default()
                .insert(loaded.rule.id().as_str());
        }
    }
    let techniques: Vec<Technique> = attack::techniques()
        .filter(|one| one.is_for_a_pc && !one.number.contains('.'))
        .collect();
    let of = |tactic: &str| -> Vec<&Technique> {
        techniques
            .iter()
            .filter(|one| one.tactics.split(',').any(|one| one == tactic))
            .collect()
    };

    let (by_hand, _) = page
        .split_once(MARK)
        .ok_or_else(|| format!("{PAGE} has no line {MARK}"))?;
    let mut out = format!("{by_hand}{MARK}\n");
    let covered = |all: &[&Technique]| {
        all.iter()
            .filter(|one| seen.contains_key(one.number))
            .count()
    };
    let all: Vec<&Technique> = techniques.iter().collect();
    // Writing to a string cannot fail.
    let _ = write!(
        out,
        "{} rules, for {} of the {} techniques that exist on Linux or Windows in ATT&CK {}. One can be in several lines.\n\n\
         | | With a rule | In ATT&CK |\n| --- | ---: | ---: |\n",
        rules.len(),
        covered(&all),
        all.len(),
        attack::VERSION
    );
    for (tactic, title) in TACTICS {
        let all = of(tactic);
        let _ = writeln!(out, "| {title} | {} | {} |", covered(&all), all.len());
    }
    for (tactic, title) in TACTICS {
        let _ = write!(out, "\n### {title}\n\n");
        let (with, without): (Vec<&Technique>, Vec<&Technique>) = of(tactic)
            .into_iter()
            .partition(|one| seen.contains_key(one.number));
        if !with.is_empty() {
            out.push_str("| Technique | Rules |\n| --- | --- |\n");
        }
        for one in &with {
            let rules: Vec<&str> = seen[one.number].iter().copied().collect();
            let _ = writeln!(out, "| {} | {} |", link(one), rules.join(", "));
        }
        if !without.is_empty() {
            let names: Vec<String> = without.iter().map(|one| link(one)).collect();
            let blank = if with.is_empty() { "" } else { "\n" };
            let _ = writeln!(out, "{blank}No rule: {}.", names.join(", "));
        }
    }
    Ok(out)
}

fn link(one: &Technique) -> String {
    let Technique { number, name, .. } = one;
    format!("[{name}](https://attack.mitre.org/techniques/{number}/)")
}
