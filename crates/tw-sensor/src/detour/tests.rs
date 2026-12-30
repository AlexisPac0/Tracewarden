#![allow(clippy::unwrap_used, reason = "test fixtures, a panic fails the test")]

use super::*;

fn found(what: Trace, name: &str, user: Option<&str>) -> Found {
    Found {
        what,
        id: format!("{} {name} {user:?}", what.as_str()),
        name: name.to_owned(),
        user: user.map(str::to_owned),
        detail: Some(format!("detail of {name}")),
        is_suspicious: true,
    }
}

fn seen(found: &[Found], people: &[&str]) -> Seen {
    Seen {
        found: found.to_vec(),
        people: people.iter().map(|name| (*name).to_owned()).collect(),
    }
}

#[test]
fn what_is_there_at_first_is_known_and_what_comes_after_is_told_once() {
    let now = Instant::now();
    let (old, new) = (
        found(Trace::ProxySet, "a", None),
        found(Trace::ProxySet, "b", None),
    );
    let alone = seen(std::slice::from_ref(&old), &[]);
    let mut known = Known::new(None);
    assert_eq!(known.look(&alone, now), []);
    let both = seen(&[old, new.clone()], &[]);
    assert_eq!(known.look(&both, now), std::slice::from_ref(&new));
    assert_eq!(known.look(&both, now), []);
    // Gone for a moment, then for long.
    let soon = now + INTERVAL;
    assert_eq!(known.look(&alone, soon), []);
    assert_eq!(known.look(&both, soon + INTERVAL), []);
    assert_eq!(known.look(&alone, soon), []);
    assert_eq!(known.look(&alone, soon + GONE), []);
    assert_eq!(known.look(&both, soon + GONE + INTERVAL), [new]);
}

#[test]
fn what_someone_has_is_not_news_when_their_session_opens() {
    let now = Instant::now();
    let own = |name: &str| found(Trace::CertificateTrusted, name, Some("al"));
    let mut known = Known::new(None);
    assert_eq!(known.look(&seen(&[], &[]), now), []);
    // The first time.
    assert_eq!(known.look(&seen(&[own("a")], &["al"]), now), []);
    // They leave, and come back the next day.
    assert_eq!(known.look(&seen(&[], &[]), now + GONE), []);
    assert_eq!(known.look(&seen(&[], &[]), now + GONE * 3), []);
    let back = seen(&[own("a"), own("b")], &["al"]);
    assert_eq!(known.look(&back, now + GONE * 4), [own("b")]);
}

#[test]
fn what_is_known_is_kept_on_disk() {
    let dir = tempfile::tempdir().unwrap();
    let store = Store::open(&dir.path().join("state")).unwrap();
    assert!(load(&store).is_none());
    let one = seen(&[found(Trace::DnsSet, "a", None)], &["al"]);
    let mut known = Known::new(None);
    known.look(&one, Instant::now());
    save(&store, &known).unwrap();
    let mut again = Known::new(load(&store));
    assert!(!again.is_first && !again.has_changed);
    assert_eq!(again.look(&one, Instant::now()), []);
    store.replace(FILE, b"{}").unwrap();
    assert!(load(&store).is_none());
}

#[test]
fn what_comes_together_is_told_together() {
    let sites: Vec<Found> = (0..7)
        .map(|n| found(Trace::SiteDiverted, &format!("site{n}"), None))
        .collect();
    let mut all = sites.clone();
    all.push(found(Trace::CertificateTrusted, "/x", None));
    all.push(found(Trace::CertificateTrusted, "/y", None));
    let groups = groups(all);
    assert_eq!(groups.iter().map(Vec::len).collect::<Vec<_>>(), [7, 1, 1]);
    let told = change(&groups[0]).unwrap();
    let name = told.name.unwrap();
    assert_eq!(
        name.text().as_str(),
        Some("site0, site1, site2, site3, site4 (+2)")
    );
    assert_eq!(
        told.command.unwrap().text().as_str(),
        Some("detail of site0")
    );
    // A certificate that is gone already is still told.
    assert_eq!(change(&groups[1]).unwrap().command, None);
}
