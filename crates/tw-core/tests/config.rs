//! tw-core's configuration: strict TOML, a missing file means defaults.

// Clippy exempts `#[test]` functions but not their helpers; a panic here is a failed test.
#![allow(clippy::unwrap_used, reason = "test fixtures, a panic fails the test")]

use std::fs;
use std::path::{Path, PathBuf};

use tw_core::config::{ConfigError, CoreConfig};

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
