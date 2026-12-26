//! `cargo xtask third-party`, on answers of `cargo` and `npm` that are cut down to a few libraries.

#![allow(clippy::unwrap_used, reason = "a panic fails the test")]

use std::fs;
use std::path::Path;

use serde_json::{Value, json};
use tempfile::TempDir;
use xtask::third_party::Components;

const LOCK: &str = r#"
[[package]]
name = "used"
version = "1.2.0"
checksum = "00ff"

[[package]]
name = "used"
version = "2.0.0+a"
checksum = "11ff"
"#;

/// `ours` needs `used` 2, which needs `used` 1, and builds with `builder`. `other` is not in the programs.
fn metadata(folder: &Path) -> Value {
    let package = |id: &str, name: &str, version: &str, license: Option<&str>| {
        json!({
            "id": id, "name": name, "version": version, "license": license,
            "repository": "https://example.com",
            "source": license.map(|_| "registry"),
            "manifest_path": folder.join(id).join("Cargo.toml"),
        })
    };
    let needs =
        |id: &str, kind: Option<&str>| json!({ "pkg": id, "dep_kinds": [{ "kind": kind }] });
    json!({
        "packages": [
            package("ours", "ours", "0.1.0", None),
            package("other", "other", "0.1.0", None),
            package("used1", "used", "1.2.0", Some("MIT/Apache-2.0")),
            package("used2", "used", "2.0.0+a", Some("MIT")),
            package("builder", "builder", "1.0.0", Some("MIT")),
        ],
        "resolve": { "nodes": [
            { "id": "ours", "deps": [needs("used2", None), needs("builder", Some("build"))] },
            { "id": "other", "deps": [needs("builder", None)] },
            { "id": "used1", "deps": [] },
            { "id": "used2", "deps": [needs("used1", None)] },
            { "id": "builder", "deps": [] },
        ] },
    })
}

const PAGE: &str = r#"{ "packages": {
    "": { "dependencies": { "@a/font": "1.0.0" }, "version": "0.1.0" },
    "node_modules/@a/font": { "version": "1.0.0", "license": "OFL-1.1" },
    "node_modules/tester": { "version": "3.0.0", "license": "MIT", "dev": true }
} }"#;

fn components(folder: &Path) -> Components {
    let mut components = Components::default();
    components
        .add_cargo(&metadata(folder).to_string(), LOCK, &["ours"])
        .unwrap();
    components.add_npm(PAGE, folder).unwrap();
    components
}

#[test]
fn only_what_is_in_the_programs_is_listed() {
    let list = components(Path::new("/x")).as_cyclonedx("0.1.0");
    let of = |address: &str| {
        let components = list["components"].as_array().unwrap();
        components.iter().find(|one| one["purl"] == address)
    };
    assert_eq!(list["components"].as_array().unwrap().len(), 3);
    let first = of("pkg:cargo/used@1.2.0").unwrap();
    assert_eq!(first["licenses"][0]["expression"], "MIT OR Apache-2.0");
    assert_eq!(first["hashes"][0]["content"], "00ff");
    assert!(of("pkg:npm/%40a/font@1.0.0").is_some());
    assert_eq!(list["metadata"]["component"]["version"], "0.1.0");

    let second = "pkg:cargo/used@2.0.0%2Ba";
    let needs = |address: &str| {
        let all = list["dependencies"].as_array().unwrap();
        let one = all.iter().find(|one| one["ref"] == address).unwrap();
        one["dependsOn"].clone()
    };
    assert_eq!(
        needs("tracewarden"),
        json!([second, "pkg:npm/%40a/font@1.0.0"])
    );
    assert_eq!(needs(second), json!(["pkg:cargo/used@1.2.0"]));
}

#[test]
fn the_same_list_has_the_same_number() {
    let number = |version: &str| {
        let list = components(Path::new("/x")).as_cyclonedx(version);
        list["serialNumber"].as_str().unwrap().to_owned()
    };
    let first = number("0.1.0");
    assert_eq!(first, number("0.1.0"));
    assert_ne!(first, number("0.2.0"));
    // urn:uuid:xxxxxxxx-xxxx-8xxx-[89ab]xxx-xxxxxxxxxxxx
    let parts: Vec<&str> = first
        .strip_prefix("urn:uuid:")
        .unwrap()
        .split('-')
        .collect();
    let lengths: Vec<usize> = parts.iter().map(|part| part.len()).collect();
    assert_eq!(lengths, [8, 4, 4, 4, 12]);
    assert!(parts[2].starts_with('8') && parts[3].starts_with(['8', '9', 'a', 'b']));
}

#[test]
fn each_license_is_there_once_with_those_it_is_for() {
    let dir = TempDir::new().unwrap();
    let write = |path: &str, text: &str| {
        let path = dir.path().join(path);
        fs::create_dir_all(path.parent().unwrap()).unwrap();
        fs::write(path, text).unwrap();
    };
    write("used1/LICENSE-MIT", "Copyright a\r\n\r\nPermission  \r\n");
    write("used2/license.txt", "Copyright a\n\nPermission\n\n");
    write("used2/README", "not a license");
    write("node_modules/@a/font/package.json", "{}");
    let text = components(dir.path()).licenses().unwrap();
    assert!(text.contains("used 1.2.0: MIT OR Apache-2.0, https://example.com\n"));
    assert_eq!(text.matches("Copyright a").count(), 1);
    assert!(text.contains("\nused 1.2.0, used 2.0.0+a\n"));
    assert!(!text.contains("not a license"));
    // Whoever reads it knows that it is not an oversight.
    assert!(text.contains("without the text of their license"));
    assert!(text.contains("below: @a/font 1.0.0."));
}

#[test]
fn what_is_missing_is_an_error() {
    let mut components = Components::default();
    let folder = Path::new("/x");
    let metadata = metadata(folder).to_string();
    let error = components
        .add_cargo(&metadata, LOCK, &["gone"])
        .unwrap_err();
    assert_eq!(error, "cargo knows no gone");

    let unknown = metadata.replace("\"MIT\"", "null");
    let error = components.add_cargo(&unknown, LOCK, &["ours"]).unwrap_err();
    assert_eq!(error, "used has no license");

    let unknown = PAGE.replace("\"license\": \"OFL-1.1\"", "\"x\": 1");
    let error = components.add_npm(&unknown, folder).unwrap_err();
    assert_eq!(error, "@a/font has no version or no license");
    // `npm ci` was not run.
    components.add_npm(PAGE, folder).unwrap();
    assert!(components.licenses().unwrap_err().contains("node_modules"));
}
