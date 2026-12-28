#![allow(clippy::unwrap_used, reason = "test fixtures, a panic fails the test")]

use super::*;

fn known(names: &[&str]) -> Option<BTreeSet<String>> {
    Some(names.iter().map(|name| (*name).to_owned()).collect())
}

/// What is told at each of these seconds, with what is on then.
fn told(known: Option<BTreeSet<String>>, looks: &[(u64, &[&str])]) -> Vec<(u64, String)> {
    let start = Instant::now();
    let mut watched = Watched::new(known, start);
    let mut told = Vec::new();
    for (at, on) in looks {
        let on: BTreeSet<&str> = on.iter().copied().collect();
        let gone = watched.look(&on, start + Duration::from_secs(*at));
        told.extend(gone.into_iter().map(|name| (*at, name)));
    }
    told
}

#[test]
fn one_that_goes_off_is_told_once() {
    let looks: [(u64, &[&str]); 7] = [
        (100, &["firewalld"]),
        (110, &[]),
        (120, &[]),
        (130, &[]),
        (140, &[]),
        // On again, then off again.
        (150, &["firewalld"]),
        (160, &[]),
    ];
    assert_eq!(told(None, &looks), [(130, "firewalld".to_owned())]);
    let more = [looks.as_slice(), &[(170, &[]), (180, &[])]].concat();
    let twice = [(130, "firewalld".to_owned()), (180, "firewalld".to_owned())];
    assert_eq!(told(None, &more), twice);
}

#[test]
fn one_that_starts_again_is_not() {
    let looks: [(u64, &[&str]); 4] = [
        (100, &["firewalld"]),
        (110, &[]),
        (120, &["firewalld"]),
        (130, &[]),
    ];
    assert_eq!(told(None, &looks), []);
}

#[test]
fn a_machine_that_starts_is_left_the_time_to() {
    // It comes late.
    let late: [(u64, &[&str]); 3] = [(0, &[]), (60, &[]), (70, &["ufw"])];
    assert_eq!(told(known(&["ufw"]), &late), []);
    // It does not come: someone asked for that before the restart.
    let never: [(u64, &[&str]); 3] = [(0, &[]), (80, &[]), (100, &[])];
    assert_eq!(told(known(&["ufw"]), &never), [(100, "ufw".to_owned())]);
    // The first run knows nothing.
    assert_eq!(told(None, &never), []);
}

#[cfg(unix)]
#[test]
fn one_that_takes_the_place_of_another_is_no_news() {
    let looks: [(u64, &[&str]); 5] = [
        (100, &["firewalld"]),
        (110, &["nftables"]),
        (140, &["nftables"]),
        (150, &[]),
        (170, &[]),
    ];
    assert_eq!(told(None, &looks), [(170, "nftables".to_owned())]);
}

#[test]
fn what_was_on_is_kept() {
    let dir = tempfile::tempdir().unwrap();
    let store = Store::open(&dir.path().join("state")).unwrap();
    assert_eq!(load(&store), None);
    let on = known(&["private", "public"]).unwrap();
    save(&store, &on).unwrap();
    assert_eq!(load(&store), Some(on));
    store.replace(FILE, b"{").unwrap();
    assert_eq!(load(&store), None);
}
