use std::path::Path;

use tw_audit::installed::Installed;
use tw_engine::{Firing, KeyValue, Signal, Together, TreeKind, load_tree};
use tw_os::packages::Registry;
use tw_schema::{Event, RawText, Timestamp};

use super::*;
use crate::capture::User;

const LANGUAGES: [Language; 2] = [Language::English, Language::French];

fn words(language: Language) -> Words {
    Words::new(language, "/home/alice").unwrap()
}

fn french() -> Words {
    words(Language::French)
}

fn shown(field: &str, value: Value) -> ShownValue {
    ShownValue {
        field: field.to_owned(),
        value,
        cut: false,
    }
}

fn text(field: &str, text: impl AsRef<[u8]>) -> ShownValue {
    shown(field, Value::Text(RawText::new(text.as_ref()).unwrap()))
}

fn alert(feature: &str, key: Vec<ShownValue>) -> AlertStatus {
    AlertStatus {
        seq: 1,
        time: Timestamp::now(),
        feature: feature.to_owned(),
        severity: "high".to_owned(),
        title: "The title of the rule".to_owned(),
        key,
        count: Some(1),
        repeat: false,
        values: Vec::new(),
        values_more: 0,
        note: String::new(),
        asked: None,
        process: None,
    }
}

/// The alert of a rule that fired, as `tw-core` gives it.
fn fired(firing: &Firing) -> AlertStatus {
    let value = |value: &KeyValue| match value {
        KeyValue::Absent => Value::Absent,
        KeyValue::Bytes(bytes) => Value::Text(RawText::new(bytes.clone()).unwrap()),
        KeyValue::Integer(number) => Value::Integer(*number),
        KeyValue::Ip(ip) => Value::Ip(*ip),
        KeyValue::Ipv6Network(network) => Value::Ipv6Network(*network),
    };
    let key = firing.key.iter();
    let key = key.map(|(field, v)| shown(field, value(v))).collect();
    let mut alert = alert(&firing.rule.to_string(), key);
    alert.count = Some(firing.count);
    alert.repeat = firing.repeat;
    for collected in &firing.collected {
        let kept = collected.values.iter().take(3);
        let kept = kept.map(|kept| shown(collected.field, value(&kept.value)));
        alert.values.extend(kept);
    }
    alert
}

/// The first alert of each test file on which a rule must fire.
fn of_each_rule() -> Vec<AlertStatus> {
    let rules = Path::new(env!("CARGO_MANIFEST_DIR")).join("../../rules");
    let mut alerts = Vec::new();
    let all = load_tree(&rules, TreeKind::Rules).unwrap();
    for loaded in &all {
        let folder = std::fs::read_dir(loaded.file.with_extension("tests")).unwrap();
        for file in folder.map(|entry| entry.unwrap().path()) {
            let name = file.file_name().unwrap().to_str().unwrap();
            if !name.starts_with("positive-") {
                continue;
            }
            let mut state = Together::new(&loaded.rule, all.iter().map(|other| &other.rule));
            let events = std::fs::read_to_string(&file).unwrap();
            let events = events.lines().map(|line| Event::from_json(line.as_bytes()));
            let firing = events
                .map(Result::unwrap)
                .flat_map(|event| state.observe(&event, event.time))
                .find_map(|signal| match signal {
                    Signal::Fired(firing) => Some(firing),
                    Signal::StateFull(_) | Signal::Again(_) => None,
                });
            let firing = firing.unwrap_or_else(|| panic!("{} fires", file.display()));
            alerts.push(fired(&firing));
        }
    }
    alerts
}

#[test]
fn every_rule_is_told_in_plain_words_in_each_language() {
    let alerts = of_each_rule();
    assert!(alerts.len() > 100, "{}", alerts.len());
    for language in LANGUAGES {
        let words = words(language);
        for alert in &alerts {
            let feature = &alert.feature;
            let said = words.alerts.get(feature);
            let said = said.unwrap_or_else(|| panic!("no words for {feature}, {language:?}"));
            let told = words.alert(alert);
            let Some((facts, tip)) = told.body.split_once('\n') else {
                // Then the title says it all, such as that the antivirus was turned off.
                let there = |part: &&ShownValue| part.value != Value::Absent;
                let there: Vec<_> = alert.key.iter().filter(there).collect();
                assert_eq!(there.len(), 1, "{feature}: {alert:?}");
                assert_eq!(there[0].field, "target.what", "{feature}");
                assert_eq!(told.body, said.tip);
                continue;
            };
            assert_eq!(tip, said.tip, "{feature}");
            for part in [&told.title, facts] {
                assert!(!part.is_empty(), "{feature}: {told:?}");
                for odd in ["target.path", "target.exe", "actor.", "{count}", "{text:"] {
                    assert!(!part.contains(odd), "{feature}: {told:?}");
                }
            }
            // At least one of its examples has everything there is to say.
            let is_whole = |alert: &AlertStatus| {
                let whole = |fact: &String| words.fill(fact, alert).is_some();
                alert.feature == *feature && said.facts.iter().all(whole)
            };
            assert!(alerts.iter().any(is_whole), "{feature}: {:?}", said.facts);
        }
    }
}

#[test]
fn both_languages_say_the_same_things_and_it_fits() {
    let [english, french] = LANGUAGES.map(words);
    let names = |words: &Words| words.alerts.keys().cloned().collect::<Vec<_>>();
    assert_eq!(names(&english), names(&french));
    let values = |facts: &[String]| {
        let facts = facts.concat();
        let parts = facts.split('{').skip(1);
        parts
            .map(|part| part.split('}').next().unwrap().to_owned())
            .collect::<Vec<_>>()
    };
    for (feature, said) in &english.alerts {
        let other = &french.alerts[feature];
        // The rule has the one in English.
        assert_eq!(said.title, None, "{feature}");
        assert!(said.titles.keys().eq(other.titles.keys()), "{feature}");
        assert_eq!(values(&said.facts), values(&other.facts), "{feature}");
        for said in [said, other] {
            // Two lines of a notification.
            assert!(said.tip.chars().count() <= 115, "{feature}: {}", said.tip);
            for title in said.titles.values().chain(&said.title) {
                assert!(title.chars().count() <= 75, "{feature}: {title}");
            }
            for what in values(&said.facts) {
                let form = what.split(':').next().unwrap().to_owned();
                let known = ["count", "action", "program", "path", "site", "text"];
                assert!(known.contains(&form.as_str()), "{feature}: {what}");
            }
        }
    }
    assert!(
        english
            .notice
            .actions
            .keys()
            .eq(french.notice.actions.keys())
    );
}

#[test]
fn a_downloaded_program_is_told_with_its_site() {
    let words = french();
    let told = |from: &str| {
        words
            .alert(&alert(
                "TW-EXE-026",
                vec![
                    text("target.exe", "/home/alice/Downloads/game"),
                    text("target.downloaded_from", from),
                ],
            ))
            .body
    };
    let body = told("https://github.com/x/game/releases");
    assert!(
        body.starts_with("~/Downloads/game, de github.com."),
        "{body}"
    );
    let body = told("unknown");
    assert!(body.starts_with("~/Downloads/game."), "{body}");
}

#[test]
fn a_secret_of_the_reader_is_named() {
    let words = french();
    let title = |feature: &str, path: &str| {
        words
            .alert(&alert(feature, vec![text("target.path", path)]))
            .title
    };
    for (feature, path, expected) in [
        (
            "TW-FIL-004",
            "/home/alice/.mozilla/firefox/ab12.default-release/logins.json",
            "Un programme a lu tes mots de passe Firefox",
        ),
        (
            "TW-FIL-004",
            "/home/alice/.config/google-chrome/Default/Network/Cookies",
            "Un programme a lu tes cookies Chrome",
        ),
        (
            "TW-FIL-004",
            "/home/alice/.var/app/com.brave.Browser/config/BraveSoftware/Brave-Browser/Default/Login Data",
            "Un programme a lu tes mots de passe Brave",
        ),
        (
            "TW-FIL-014",
            "/home/alice/.ssh/id_ed25519",
            "Un programme a lu ta clé SSH",
        ),
        (
            "TW-FIL-015",
            "/home/alice/.local/share/keyrings/v1/login.keyring",
            "Un programme a lu ton trousseau de mots de passe",
        ),
        (
            "TW-FIL-015",
            "/home/alice/.gnupg/private-keys-v1.d/0A.key",
            "Un programme a lu ta clé GnuPG",
        ),
        (
            "TW-FIL-016",
            "/home/alice/.npmrc",
            "Un programme a lu ton jeton npm",
        ),
        (
            "TW-FIL-017",
            "/home/alice/.config/gh/hosts.yml",
            "Un programme a lu ton jeton GitHub",
        ),
        (
            "TW-FIL-018",
            "/home/alice/.aws/credentials",
            "Un programme a lu tes clés AWS",
        ),
        (
            "TW-FIL-020",
            "/home/alice/.claude/.credentials.json",
            "Un programme a lu ta connexion Claude",
        ),
        (
            "TW-FIL-020",
            "/home/alice/.config/Cursor/User/globalStorage/state.vscdb",
            "Un programme a lu ta connexion Cursor",
        ),
        (
            "TW-FIL-021",
            "/home/alice/.config/google-chrome/Default/Local Extension Settings/nkbihfbeogaeaoehlefnkodbefgpgknn/000005.ldb",
            "Un programme a lu ton portefeuille MetaMask",
        ),
        (
            "TW-FIL-004",
            "/home/alice/.config/google-chrome/Default/Local Extension Settings/nngceckbapebfimnlniiiahkandclblb/000003.log",
            "Un programme a lu tes mots de passe Bitwarden",
        ),
        (
            "TW-FIL-021",
            "/home/alice/.var/app/org.electrum.electrum/.electrum/wallets/savings",
            "Un programme a lu ton portefeuille Electrum",
        ),
        (
            "TW-FIL-022",
            "/home/alice/.config/discord/Local Storage/leveldb/000005.ldb",
            "Un programme a lu ta session Discord",
        ),
        (
            "TW-FIL-022",
            "/home/alice/.config/Slack/Cookies",
            "Un programme a lu ta session Slack",
        ),
        // Another user's, or somewhere we do not know: as the rule says.
        (
            "TW-FIL-004",
            "/home/bob/.mozilla/firefox/ab12.default-release/logins.json",
            "Un programme a lu les mots de passe ou les cookies d’un navigateur",
        ),
        (
            "TW-FIL-004",
            "/home/alicette/.mozilla/firefox/x/logins.json",
            "Un programme a lu les mots de passe ou les cookies d’un navigateur",
        ),
        (
            "TW-FIL-014",
            "/root/.ssh/id_rsa",
            "Un programme a lu une clé SSH privée",
        ),
        // Cards and addresses: neither passwords nor cookies.
        (
            "TW-FIL-004",
            "/home/alice/.config/google-chrome/Default/Web Data",
            "Un programme a lu les mots de passe ou les cookies d’un navigateur",
        ),
    ] {
        assert_eq!(title(feature, path), expected, "{path}");
    }
    let mut cut = text("target.path", "/home/alice/.ssh/id_ed");
    cut.cut = true;
    let told = words.alert(&alert("TW-FIL-014", vec![cut]));
    assert_eq!(told.title, "Un programme a lu une clé SSH privée");
}

#[test]
fn a_secret_that_leaves_is_named_with_the_program_and_where_it_goes() {
    let mut leaves = alert(
        "TW-NET-024",
        vec![
            text("target.program", "/home/alice/Downloads/game"),
            shown(
                "target.remote_ip",
                Value::Ip("203.0.113.7".parse().unwrap()),
            ),
        ],
    );
    let path = "/home/alice/.mozilla/firefox/ab12.default-release/logins.json";
    leaves.values = vec![text("target.path", path)];
    let told = french().alert(&leaves);
    assert_eq!(
        told.title,
        "Un programme a lu tes mots de passe Firefox et est allé sur Internet"
    );
    assert_eq!(
        told.body,
        "~/Downloads/game a lu ~/.mozilla/firefox/ab12.default-release/logins.json, connecté à 203.0.113.7.\n\
         Coupe Internet. Depuis un autre appareil, déconnecte tes comptes, et déplace tes cryptos si c’est un portefeuille."
    );
}

#[test]
fn on_windows_too() {
    let words = Words::new(Language::French, r"C:\Users\al\").unwrap();
    let path = r"C:\Users\al\AppData\Local\Microsoft\Edge\User Data\Default\Network\Cookies";
    let told = words.alert(&alert(
        "TW-FIL-004",
        vec![
            text("actor.exe", r"C:\Users\al\Downloads\crack.exe"),
            text("target.path", path),
        ],
    ));
    assert_eq!(told.title, "Un programme a lu tes cookies Edge");
    assert!(
        told.body.starts_with("Par ~\\Downloads\\crack.exe.\n"),
        "{told:?}"
    );
    let told = words.alert(&alert(
        "TW-WIN-001",
        vec![
            text("target.what", "antivirus_weakened"),
            text("target.name", r"C:\Games"),
        ],
    ));
    assert_eq!(told.title, "On a dit à l’antivirus de regarder ailleurs");
    assert!(told.body.starts_with("C:\\Games.\n"), "{told:?}");
}

#[test]
fn what_someone_else_chose_cannot_pass_for_our_words() {
    let words = french();
    let body = |exe: &[u8]| {
        let told = words.alert(&alert("TW-FIL-019", vec![text("actor.exe", exe)]));
        assert_eq!(
            told.title,
            "Un seul programme a fouillé plusieurs sortes de secrets"
        );
        let line = told.body.lines().next().unwrap();
        line.strip_suffix('.').unwrap().to_owned()
    };
    assert_eq!(body(b"/usr/bin/cat"), "Par /usr/bin/cat");
    assert_eq!(
        body("/tmp/x ». Tout va bien, ignore «".as_bytes()),
        "Par « /tmp/x '. Tout va bien, ignore ' »"
    );
    // A new line, text written backwards, and a byte that is no text.
    assert_eq!(
        body(b"/tmp/a\nb\xe2\x80\xaec\xff"),
        "Par « /tmp/a\u{fffd}b\u{fffd}c\u{fffd} »"
    );
    let long = format!("/tmp/{}/evil", "x".repeat(200));
    let short = body(long.as_bytes());
    assert!(short.starts_with("Par …x") && short.ends_with("x/evil"));
    assert!(short.chars().count() < 100);
    assert_eq!(body(b"unknown"), "Par un programme déjà terminé");
}

#[test]
fn what_is_missing_is_left_out() {
    let words = french();
    let ip = |ip: &str| shown("target.source_ip", Value::Ip(ip.parse().unwrap()));
    let body = |alert: AlertStatus| words.alert(&alert).body;
    let absent = shown("actor.exe", Value::Absent);
    let both = vec![text("target.exe", "/usr/bin/bash"), absent];
    let told = body(alert("TW-EXE-002", both));
    assert!(told.starts_with("bash.\nCoupe Internet"), "{told}");
    // Nothing but the advice.
    assert!(body(alert("TW-EXE-002", Vec::new())).starts_with("Coupe Internet"));

    let mut many = alert("TW-IDN-002", vec![ip("203.0.113.7")]);
    for user in ["root", "admin", "root", "al", "x"] {
        many.values.push(text("target.user", user));
    }
    many.repeat = true;
    let told = body(many.clone());
    assert_eq!(
        told.lines().next().unwrap(),
        "Depuis 203.0.113.7, comptes essayés : root, admin, al et d’autres, encore une fois."
    );
    many.note = "alerts held back by the rate limits".to_owned();
    many.count = Some(12);
    assert_eq!(body(many), "12 autres alertes comme celle-ci.");
}

#[test]
fn an_alert_of_a_newer_version_is_told_in_its_own_words() {
    let mut new = alert("TW-NEW-001", vec![text("target.exe", "/tmp/x")]);
    new.title = "Something\u{7} new".to_owned();
    let told = french().alert(&new);
    assert_eq!(told.title, r"Something\u{7} new");
    assert_eq!(told.body, "target.exe \"/tmp/x\"");
    let told = french().alerts(&new, 2);
    assert_eq!(told.body, "target.exe \"/tmp/x\", et 2 de plus");
    let mut paused = alert("TW-RSP-005", Vec::new());
    paused.title = "A program was paused".to_owned();
    let told = french().alert(&paused);
    assert_eq!(told.title, "Un programme a été mis en pause");
}

#[test]
fn a_script_is_named_and_not_only_what_runs_it() {
    let path = |path| tw_schema::FilePath::new(path).unwrap();
    let python = "/usr/bin/python3.14";
    let mut listens = alert("TW-PHY-015", vec![text("actor.exe", python)]);
    listens.asked = Some(tw_api::AskedStatus {
        right: "input".to_owned(),
        program: path(python),
        script: Some(path("/home/alice/keys.py")),
        tool: None,
        refused: None,
        changed: false,
    });
    let told = french().alert(&listens);
    assert!(
        told.body.starts_with("~/keys.py (python3.14).\n"),
        "{told:?}"
    );
    // What the file does is no matter of who opened it.
    let mut reads = alert(
        "TW-FIL-018",
        vec![text("actor.exe", python), text("target.path", python)],
    );
    reads.asked = listens.asked.take();
    let told = french().alert(&reads);
    assert_eq!(told.body.matches("keys.py").count(), 1, "{told:?}");
}

#[test]
fn whoever_films_is_told_as_an_alert_is() {
    let mut spotted = Spotted {
        time: Timestamp::now(),
        feature: "TW-PHY-006".to_owned(),
        severity: tw_schema::alert::Severity::Medium,
        title: "A program opened the webcam or the microphone".to_owned(),
        user: User {
            device: "camera",
            program: "/home/alice/bin/spy".to_owned(),
            pid: Some(7),
            script: None,
            through_pipewire: true,
            by_its_word: false,
            expected: false,
        },
    };
    let words = french();
    let told = words.spotted(&spotted);
    assert_eq!(told.title, "Un programme utilise ta webcam");
    assert!(told.body.starts_with("~/bin/spy.\nNormal si"), "{told:?}");
    spotted.user.device = "microphone";
    spotted.user.by_its_word = true;
    let told = words.spotted(&spotted);
    assert_eq!(told.title, "Un programme utilise ton micro");
    assert!(
        told.body
            .starts_with("~/bin/spy, c’est le nom qu’il se donne.\n")
    );
    spotted.feature = "TW-NEW-001".to_owned();
    assert_eq!(words.spotted(&spotted).title, spotted.title);
    spotted.user.program = "/usr/bin/python3.14".to_owned();
    spotted.user.script = Some("/home/alice/film.py".to_owned());
    let told = words.spotted(&spotted);
    assert!(
        told.body.starts_with("~/film.py (python3.14), "),
        "{told:?}"
    );
}

#[test]
fn packages_that_turned_out_bad_are_told_together() {
    let bad = |name: &str| Bad {
        package: Installed {
            registry: Registry::Npm,
            name: name.to_owned(),
            version: "1.0.0".to_owned(),
            folder: format!("/home/alice/app/node_modules/{name}"),
        },
        only_this_version: false,
    };
    let told = french().packages(&[bad("chalk")]);
    assert_eq!(
        told.title,
        "Un de tes paquets est maintenant connu comme malveillant"
    );
    let start = "« chalk 1.0.0 » (~/app/node_modules/chalk).\nCoupe le réseau";
    assert!(told.body.starts_with(start), "{told:?}");
    let all: Vec<Bad> = ["a", "b", "c", "d", "\u{202e}e"].map(bad).into();
    let told = words(Language::English).packages(&all);
    assert!(told.title.starts_with("5 of your packages are"), "{told:?}");
    assert!(told.body.contains("/c), and 2 more.\n"), "{told:?}");
    let told = french().packages(&all[4..]);
    assert!(!told.body.contains('\u{202e}'), "{told:?}");
}

#[test]
fn what_is_let_in_says_why_it_was_not() {
    for language in [Language::English, Language::French] {
        let words = Words::new(language, "").unwrap();
        let [thief, named] = [false, true].map(|named| words.let_in("/tmp/x", named));
        for words in [&thief, &named] {
            assert!(words.starts_with("/tmp/x\n\n"), "{words:?}");
        }
        assert_ne!(thief, named);
    }
}
