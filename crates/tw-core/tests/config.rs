//! tw-core's configuration: strict TOML, a missing file means defaults.

#![cfg(unix)]
// With paths of Linux: see `config_windows.rs`.

// Clippy exempts `#[test]` functions but not their helpers; a panic here is a failed test.
#![allow(clippy::unwrap_used, reason = "test fixtures, a panic fails the test")]

use std::fs;
use std::path::{Path, PathBuf};
use std::time::Duration;

use tw_core::bans::Mode;
use tw_core::config::{Allowed, ConfigError, CoreConfig};
use tw_core::pauses::PauseMode;
use tw_engine::profile::ProfileName;
use tw_schema::{
    Action, Body, Event, EventId, FilePath, FileTarget, Hostname, Process, Secret, Source, Target,
    Timestamp,
};

fn write(dir: &Path, text: &str) -> PathBuf {
    let path = dir.join("config.toml");
    fs::write(&path, text).unwrap();
    path
}

#[test]
fn a_missing_file_means_the_defaults() {
    let tmp = tempfile::tempdir().unwrap();
    let config = CoreConfig::load(&tmp.path().join("absent.toml")).unwrap();
    assert_eq!(config, CoreConfig::default());
    assert_eq!(
        config.sensor.socket,
        Path::new("/run/tracewarden/sensor.sock")
    );
    assert_eq!(config.sensor.allowed_uid, 0);
    assert_eq!(
        config.journal.dir,
        Path::new("/var/lib/tracewarden/journal")
    );
    assert_eq!(config.api.socket, Path::new("/run/tracewarden/api.sock"));
    assert_eq!(config.api.group, "tracewarden");
    assert_eq!(config.rules.dir, Path::new("/etc/tracewarden/rules"));
}

#[test]
fn every_key_is_read() {
    let tmp = tempfile::tempdir().unwrap();
    let path = write(
        tmp.path(),
        r#"
        [sensor]
        socket = "/tmp/tw/sensor.sock"
        allowed_uid = 1000

        [journal]
        dir = "/tmp/tw/journal"

        [api]
        socket = "/tmp/tw/api.sock"
        group = "wheel"

        [rules]
        dir = "/opt/tw/rules"
        "#,
    );
    let config = CoreConfig::load(&path).unwrap();
    assert_eq!(config.sensor.socket, Path::new("/tmp/tw/sensor.sock"));
    assert_eq!(config.sensor.allowed_uid, 1000);
    assert_eq!(config.journal.dir, Path::new("/tmp/tw/journal"));
    assert_eq!(config.api.socket, Path::new("/tmp/tw/api.sock"));
    assert_eq!(config.api.group, "wheel");
    assert_eq!(config.rules.dir, Path::new("/opt/tw/rules"));
}

#[test]
fn the_profile_is_a_pc_unless_told_otherwise() {
    let tmp = tempfile::tempdir().unwrap();
    let load = |text: &str| CoreConfig::load(&write(tmp.path(), text)).unwrap();
    assert_eq!(load("").profile, ProfileName::Pc);
    let chosen = load("profile = \"server\"\n\n[severity]\nTW-NET-019 = \"info\"\n");
    assert_eq!(chosen.profile, ProfileName::Server);
    let own: Vec<_> = chosen
        .severity
        .iter()
        .map(|(rule, severity)| (rule.as_str(), severity.as_str()))
        .collect();
    assert_eq!(own, [("TW-NET-019", "info")]);
}

#[test]
fn keys_left_out_keep_their_defaults() {
    let tmp = tempfile::tempdir().unwrap();
    let path = write(tmp.path(), "[sensor]\nallowed_uid = 42\n");
    let config = CoreConfig::load(&path).unwrap();
    assert_eq!(config.sensor.allowed_uid, 42);
    assert_eq!(config.sensor.socket, CoreConfig::default().sensor.socket);
    assert_eq!(config.journal, CoreConfig::default().journal);
}

#[test]
fn unknown_keys_and_sections_are_errors() {
    // A typo must not silently leave a setting at its default.
    let tmp = tempfile::tempdir().unwrap();
    for (text, name) in [
        ("[sensor]\nallowed_ui = 1\n", "allowed_ui"),
        ("[sensors]\nallowed_uid = 1\n", "sensors"),
        ("top_level = true\n", "top_level"),
        ("profile = \"phone\"\n", "phone"),
        ("profile = \"Server\"\n", "Server"),
        ("[severity]\nTW-NET-2 = \"low\"\n", "TW-NET-2"),
        ("[severity]\nTW-NET-002 = \"off\"\n", "off"),
        ("[api]\ngroups = \"x\"\n", "groups"),
        ("[rules]\ndirs = \"/x\"\n", "dirs"),
    ] {
        let path = write(tmp.path(), text);
        let error = CoreConfig::load(&path).unwrap_err();
        assert!(matches!(error, ConfigError::Parse { .. }), "{text}");
        assert!(error.to_string().contains(name), "{error}");
        assert!(error.to_string().contains("config.toml"), "{error}");
    }
}

#[test]
fn wrong_types_and_relative_paths_are_errors() {
    let tmp = tempfile::tempdir().unwrap();
    for text in [
        "[sensor]\nallowed_uid = -1\n",
        "[sensor]\nallowed_uid = \"root\"\n",
        "[sensor]\nsocket = \"sensor.sock\"\n",
        "[journal]\ndir = \"journal\"\n",
        "[api]\nsocket = \"api.sock\"\n",
        "[api]\ngroup = \"\"\n",
        "[api]\ngroup = \"trace\\nwarden\"\n",
        "[api]\ngroup = 1000\n",
        "[rules]\ndir = \"rules\"\n",
        "[api]\nsocket = \"/run/tracewarden/sensor.sock\"\n",
        "not toml at all",
    ] {
        let path = write(tmp.path(), text);
        assert!(
            matches!(CoreConfig::load(&path), Err(ConfigError::Parse { .. })),
            "{text}"
        );
    }
}

#[test]
fn an_unreadable_file_is_an_error_not_the_defaults() {
    // Only a missing file falls back to defaults: a directory in its place is a mistake.
    let tmp = tempfile::tempdir().unwrap();
    assert!(matches!(
        CoreConfig::load(tmp.path()),
        Err(ConfigError::Read { .. })
    ));
}

#[test]
fn a_config_built_in_code_puts_the_api_next_to_the_sensor_socket() {
    let config = CoreConfig::new(
        PathBuf::from("/tmp/tw/run/sensor.sock"),
        1000,
        PathBuf::from("/tmp/tw/journal"),
    );
    assert_eq!(config.api.socket, Path::new("/tmp/tw/run/api.sock"));
    assert_eq!(config.api.group, "tracewarden");
    assert_eq!(config.rules, CoreConfig::default().rules);
}

#[test]
fn the_bans_are_simulated_unless_told_otherwise() {
    let dir = tempfile::tempdir().unwrap();
    let load = |text: &str| {
        let path = dir.path().join("bans.toml");
        std::fs::write(&path, text).unwrap();
        CoreConfig::load(&path)
    };
    let default = load("").unwrap().bans;
    assert_eq!(default.mode, Mode::Simulate);
    assert_eq!(default.first, Duration::from_secs(600));
    assert_eq!(default.longest, Duration::from_secs(7 * 24 * 3600));
    assert!(!default.ban_private && default.allow.is_empty());
    assert_eq!(load("[bans]\n").unwrap().bans, default);
    let all = "[bans]\nmode = \"off\"\nallow = [\"203.0.113.7\", \"2001:db8::1\", \"198.51.100.0/24\"]\n\
               ban_private = true\nfirst = \"90s\"\nlongest = \"2h\"\nfile = \"/x/y\"\n";
    let bans = load(all).unwrap().bans;
    assert_eq!((bans.mode, bans.ban_private), (Mode::Off, true));
    let allow: Vec<String> = bans.allow.iter().map(ToString::to_string).collect();
    assert_eq!(
        allow,
        ["203.0.113.7/32", "2001:db8::1/128", "198.51.100.0/24"]
    );
    assert_eq!((bans.first.as_secs(), bans.longest.as_secs()), (90, 7200));

    for (text, expected) in [
        ("mode = \"enforce\"", "blocks nobody yet"),
        ("mode = \"on\"", "simulate"),
        ("allow = [\"example.org\"]", "allow"),
        ("allow = [\"203.0.113.7/24\"]", "host bits"),
        ("allow = [\"::ffff:203.0.113.7\"]", "IPv4-mapped"),
        ("first = \"10\"", "`first` is a time"),
        ("first = \"0m\"", "`first` is a time"),
        ("first = \"+5m\"", "`first` is a time"),
        ("first = \"m\"", "`first` is a time"),
        ("first = \"10é\"", "`first` is a time"),
        ("longest = \"366d\"", "`longest` is a time"),
        ("longest = \"99999999999999999999d\"", "`longest` is a time"),
        ("longest = \"5m\"", "shorter than `first`"),
        ("file = \"bans.json\"", "absolute"),
        ("firts = \"5m\"", "firts"),
    ] {
        let error = load(&format!("[bans]\n{text}\n")).unwrap_err().to_string();
        assert!(error.contains(expected), "{text}: {error}");
    }
}

#[test]
fn devices_are_looked_at_unless_told_otherwise() {
    let dir = tempfile::tempdir().unwrap();
    let load = |text: &str| CoreConfig::load(&write(dir.path(), text));
    let default = load("").unwrap().devices;
    assert!(default.usb);
    assert_eq!(default.file, Path::new("/var/lib/tracewarden/devices.json"));
    assert_eq!(default.sys, Path::new("/sys/bus/usb/devices"));
    assert_eq!(load("[devices]\n").unwrap().devices, default);
    let off = load("[devices]\nusb = false\nfile = \"/x/y\"\n").unwrap();
    assert_eq!(
        (off.devices.usb, off.devices.file.as_path()),
        (false, Path::new("/x/y"))
    );
    for (text, expected) in [
        ("file = \"devices.json\"", "absolute"),
        ("sys = \"/tmp\"", "sys"),
        ("interval = 5", "interval"),
    ] {
        let error = load(&format!("[devices]\n{text}\n")).unwrap_err();
        assert!(error.to_string().contains(expected), "{text}: {error}");
    }
}

#[test]
fn the_owner_says_who_else_may_open_secrets_and_who_may_film() {
    let dir = tempfile::tempdir().unwrap();
    let load = |text: &str| CoreConfig::load(&write(dir.path(), text));
    assert_eq!(load("").unwrap().allowed(), Allowed::default());
    let text = "[secrets]\nallow = [\"/home/a/firefox\", \"/opt/x/y\"]\n[capture]\nallow = [\"/opt/zoom\"]\n\
                [tokens]\nallow = [\"/home/a/.nvm\"]\n[input]\nallow = [\"/usr/local/bin/keyd\"]\n";
    let owner = load(text).unwrap().allowed();
    let event = |exe: &str, secret: Option<Secret>| {
        let body = Body::Act {
            actor: Process {
                pid: 1,
                ppid: None,
                uid: 1000,
                exe: FilePath::new(exe).unwrap(),
            },
            target: Target::File(FileTarget {
                path: FilePath::new("/home/a/.ssh/id_rsa").unwrap(),
                secret,
                scrambled: false,
                script: None,
                assistant: None,
            }),
        };
        Event {
            id: EventId::generate(),
            time: Timestamp::now(),
            host: Hostname::new("pc").unwrap(),
            source: Source::new("fanotify.secrets").unwrap(),
            action: Action::new("open").unwrap(),
            body,
            container: None,
            caused_by: None,
            seals: Vec::new(),
        }
    };
    let key = Some(Secret::SshKey);
    for (exe, secret, allowed) in [
        ("/home/a/firefox", key, true),
        ("/home/a/firefox/firefox", key, true),
        ("/opt/x/y", key, true),
        ("/home/a/firefox-evil", key, false),
        ("/opt/x", key, false),
        ("/proc/7/root/home/a/firefox", key, false),
        ("/home/a/firefox", None, false),
        // Two lists: who films has no reason to read keys, nor the other way round.
        ("/opt/zoom/zoom", Some(Secret::Camera), true),
        ("/opt/zoom/zoom", Some(Secret::Microphone), true),
        ("/opt/zoom/zoom", Some(Secret::Screen), true),
        ("/opt/zoom/zoom", key, false),
        // Nor has it one to read what is typed.
        ("/opt/zoom/zoom", Some(Secret::Keyboard), false),
        ("/opt/zoom/zoom", Some(Secret::Clipboard), false),
        ("/usr/local/bin/keyd", Some(Secret::Keyboard), true),
        ("/usr/local/bin/keyd", Some(Secret::Clipboard), true),
        ("/usr/local/bin/keyd", Some(Secret::Screen), false),
        // A tool that reads the token of npm has none to read passwords. A backup reads both.
        ("/home/a/.nvm/node", Some(Secret::PackageToken), true),
        ("/home/a/.nvm/node", Some(Secret::GitToken), true),
        ("/home/a/.nvm/node", Some(Secret::ServerKey), true),
        ("/home/a/.nvm/node", Some(Secret::Browser), false),
        ("/home/a/.nvm/node", key, false),
        ("/opt/x/y", Some(Secret::GitToken), true),
        ("/opt/zoom/zoom", Some(Secret::GitToken), false),
        ("/home/a/firefox", Some(Secret::Camera), false),
        ("/home/a/firefox", Some(Secret::Microphone), false),
    ] {
        assert_eq!(
            owner.allows(&event(exe, secret)),
            allowed,
            "{exe} {secret:?}"
        );
    }
    let owner = load("[encryption]\nallow = [\"/usr/bin/gpg\"]\n")
        .unwrap()
        .allowed();
    for (exe, allowed) in [
        ("/usr/bin/gpg", true),
        ("/usr/bin/openssl", false),
        ("unknown", false),
    ] {
        let mut event = event(exe, None);
        if let Body::Act {
            target: Target::File(file),
            ..
        } = &mut event.body
        {
            file.scrambled = true;
        }
        assert_eq!(owner.allows(&event), allowed, "{exe}");
    }
    assert!(
        !owner.allows(&event("/usr/bin/gpg", key)),
        "one right does not give another"
    );
    for bad in ["\"firefox\"", "\"/\"", "\"\""] {
        for section in ["secrets", "tokens", "encryption", "capture", "programs"] {
            let error = load(&format!("[{section}]\nallow = [{bad}]\n")).unwrap_err();
            assert!(error.to_string().contains("absolute"), "{bad}: {error}");
        }
    }
    assert!(load("[secrets]\nalow = []\n").is_err());
}

#[test]
fn ransomware_is_simulated_until_the_owner_says_otherwise() {
    let dir = tempfile::tempdir().unwrap();
    let load = |text: &str| CoreConfig::load(&write(dir.path(), text));
    let default = load("").unwrap().ransomware;
    assert_eq!(default.mode, None, "what the owner chose, or a simulation");
    assert_eq!(default.allowed_uid, 0);
    for (text, mode) in [("pause", PauseMode::Pause), ("off", PauseMode::Off)] {
        let read = load(&format!("[ransomware]\nmode = \"{text}\"\n")).unwrap();
        assert_eq!(read.ransomware.mode, Some(mode));
    }
    for bad in [
        "mode = \"kill\"",
        "mode = \"end\"",
        "mode = true",
        "socket = \"act.sock\"",
        "socket = \"/run/tracewarden/sensor.sock\"",
        "kill = true",
    ] {
        assert!(load(&format!("[ransomware]\n{bad}\n")).is_err(), "{bad}");
    }
}

#[test]
fn a_theft_is_simulated_until_the_owner_says_otherwise() {
    let dir = tempfile::tempdir().unwrap();
    let load = |text: &str| CoreConfig::load(&write(dir.path(), text));
    assert_eq!(load("").unwrap().theft.mode, None);
    let read = load("[theft]\nmode = \"pause\"\n").unwrap();
    assert_eq!(read.theft.mode, Some(PauseMode::Pause));
    assert_eq!(read.ransomware.mode, None, "each has its own");
    for bad in ["mode = \"end\"", "mode = \"cut\"", "socket = \"/x\""] {
        assert!(load(&format!("[theft]\n{bad}\n")).is_err(), "{bad}");
    }
}
