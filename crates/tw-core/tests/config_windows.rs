//! The configuration on Windows: where things are, and what a path is.

#![cfg(windows)]
#![allow(clippy::unwrap_used, reason = "test fixtures, a panic fails the test")]

use std::path::Path;

use tw_core::config::CoreConfig;

fn read(text: &str) -> Result<CoreConfig, String> {
    let dir = tempfile::tempdir().unwrap();
    let path = dir.path().join("config.toml");
    std::fs::write(&path, text).unwrap();
    CoreConfig::load(&path).map_err(|error| error.to_string())
}

#[test]
fn without_a_file_everything_is_where_the_installation_puts_it() {
    let config = CoreConfig::load(Path::new(r"C:\nowhere\config.toml")).unwrap();
    let data = Path::new(r"C:\ProgramData\Tracewarden");
    for path in [
        &config.sensor.socket,
        &config.ransomware.socket,
        &config.api.socket,
        &config.journal.dir,
        &config.devices.file,
        &config.bans.file,
    ] {
        assert!(path.starts_with(data), "{path:?}");
    }
    // The access list of its folder says who may connect to a socket.
    let folders = [
        config.sensor.socket.parent(),
        config.ransomware.socket.parent(),
        config.api.socket.parent(),
    ];
    assert!(folders[0] != folders[1] && folders[1] != folders[2] && folders[0] != folders[2]);
    assert!(
        config
            .rules
            .dir
            .starts_with(r"C:\Program Files\Tracewarden")
    );
}

#[test]
fn a_path_has_a_letter() {
    let config =
        read("[journal]\ndir = 'D:\\journal'\n[programs]\nallow = ['C:\\Games\\x.exe']").unwrap();
    assert_eq!(config.journal.dir, Path::new(r"D:\journal"));
    assert_eq!(config.programs.allow, [Path::new(r"C:\Games\x.exe")]);
    for bad in [
        "[journal]\ndir = '/journal'",
        "[programs]\nallow = ['C:\\']",
    ] {
        assert!(read(bad).is_err(), "{bad}");
    }
}

#[test]
fn a_program_can_be_ended_and_not_paused() {
    let mode = |mode: &str| read(&format!("[ransomware]\nmode = \"{mode}\"\n"));
    let theft = read("[theft]\nmode = \"end\"\n").unwrap().theft;
    assert_eq!(theft.mode, tw_core::pauses::PauseMode::End);
    assert_eq!(
        mode("end").unwrap().ransomware.mode,
        tw_core::pauses::PauseMode::End
    );
    assert_eq!(
        read("").unwrap().ransomware.mode,
        tw_core::pauses::PauseMode::Simulate
    );
    let error = mode("pause").unwrap_err();
    assert!(error.contains("Windows cannot pause"), "{error}");
}
