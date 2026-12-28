#![allow(clippy::unwrap_used, reason = "test fixtures, a panic fails the test")]

use serde_json::json;

use super::*;

const CHROME: &str = "/home/al/.config/google-chrome/Default/Preferences";
const FIREFOX: &str =
    r"C:\Users\al\AppData\Roaming\Mozilla\Firefox\Profiles\x1.default\extensions.json";

fn read(path: &str, text: &Value) -> Vec<Extension> {
    in_file(&FilePath::new(path).unwrap(), text.to_string().as_bytes()).unwrap()
}

/// The number, the origin and whether it sees every site.
fn brief(found: &[Extension]) -> Vec<(&str, Origin, bool)> {
    found
        .iter()
        .map(|one| (one.id.as_str(), one.origin, one.sees_all))
        .collect()
}

/// As Chrome 159 writes them.
#[test]
fn those_of_chrome_are_told_apart_by_where_they_come_from() {
    let store = "https://clients2.google.com/service/update2/crx";
    let found = read(
        CHROME,
        &json!({ "extensions": { "alerts": {}, "settings": {
            "aaaa": { // From the store, by a click.
                "from_webstore": true, "location": 1, "path": "aaaa/1.0_0", "was_installed_by_default": false,
                "active_permissions": { "explicit_host": ["<all_urls>"] },
                "manifest": { "name": "uBlock\u{a0}Origin Lite", "update_url": store },
            },
            "bbbb": { // In developer mode: there is no manifest.
                "from_webstore": false, "location": 4, "path": "/home/al/.cache/x", "creation_flags": 32806,
                "active_permissions": { "explicit_host": [], "scriptable_host": ["<all_urls>"] },
            },
            "cccc": { "from_webstore": true, "location": 7, "path": "cccc/1.0_0", "manifest": { "name": "Forced", "update_url": store } },
            "dddd": { "from_webstore": true, "location": 6, "path": "dddd/1.0_0", "manifest": { "name": "Dark Reader", "update_url": store } },
            "eeee": { "from_webstore": false, "location": 1, "path": "eeee/1.0_0", "manifest": { "name": "Dropped" } },
            "ffff": { // From the store of Edge.
                "from_webstore": false, "location": 1, "path": "ffff/1.0_0",
                "manifest": { "name": "Of Edge", "update_url": "https://edge.microsoft.com/extensionwebstorebase/v1/crx" },
            },
            // What comes with the browser, a theme, and what is only waited for.
            "gggg": { "from_webstore": false, "location": 5, "path": "/opt/google/chrome/resources/pdf", "manifest": { "name": "Chrome PDF Viewer" } },
            "hhhh": { "from_webstore": true, "location": 1, "was_installed_by_default": true, "manifest": { "name": "Google Docs Offline", "update_url": store } },
            "iiii": { "from_webstore": true, "location": 10, "manifest": { "name": "Chrome Web Store Payments" } },
            "jjjj": { "from_webstore": true, "location": 1, "manifest": { "name": "Blue", "theme": {} } },
            "kkkk": { "disable_reasons": [8192], "needs_sync": true },
        } } }),
    );
    assert_eq!(
        brief(&found),
        [
            ("aaaa", Origin::Store, true),
            ("bbbb", Origin::Folder, true),
            ("cccc", Origin::Policy, false),
            ("dddd", Origin::Program, false),
            ("eeee", Origin::File, false),
            ("ffff", Origin::Store, false),
        ]
    );
    assert_eq!(found[0].browser.as_str(), "Chrome");
    assert_eq!(
        found[0].name.as_ref().unwrap().as_bytes(),
        b"uBlock Origin Lite"
    );
    assert_eq!(found[0].path.as_str(), CHROME);
    assert_eq!(
        (found[1].name.as_ref(), found[1].path.as_str()),
        (None, "/home/al/.cache/x")
    );
}

#[test]
fn one_that_says_that_it_comes_with_the_browser_is_not_believed() {
    let found = read(
        CHROME,
        &json!({ "extensions": { "settings": {
            "aaaa": { "location": 4, "path": "/tmp/x", "was_installed_by_default": true, "from_webstore": true },
            "bbbb": { "location": 1, "was_installed_by_default": true },
            "cccc": { "location": 7, "was_installed_by_default": true, "from_webstore": true },
        } } }),
    );
    let origins: Vec<Origin> = found.iter().map(|one| one.origin).collect();
    assert_eq!(origins, [Origin::Folder, Origin::File, Origin::Policy]);
}

/// As Firefox 164 writes them.
#[test]
fn those_of_firefox_are_told_apart_too() {
    let addon = |id: &str, change: Value| {
        let mut addon = json!({
            "id": id, "type": "extension", "location": "app-profile", "foreignInstall": false, "hidden": false,
            "signedState": 2, "sourceURI": "https://addons.mozilla.org/firefox/downloads/file/1/x.xpi",
            "installTelemetryInfo": { "source": "amo", "method": "amWebAPI" }, "defaultLocale": { "name": "X" },
            "userPermissions": { "origins": ["https://*.example.com/*"] },
        });
        addon
            .as_object_mut()
            .unwrap()
            .extend(change.as_object().unwrap().clone());
        addon
    };
    let found = read(
        FIREFOX,
        &json!({ "schemaVersion": 37, "addons": [
            addon("uBlock0@raymondhill.net", json!({ "userPermissions": { "origins": ["<all_urls>", "file:///*"] } })),
            addon("side@x", json!({ "foreignInstall": true, "sourceURI": null, "installTelemetryInfo": { "source": "app-profile", "method": "sideload" } })),
            addon("forced@x", json!({ "installTelemetryInfo": { "source": "enterprise-policy" } })),
            addon("{12345678-1234-1234-1234-123456789abc}", json!({ "sourceURI": "https://example.com/x.xpi", "userPermissions": null })),
            addon("webcompat@mozilla.org", json!({ "location": "app-builtin-addons", "hidden": true })),
            addon("newtab@mozilla.org", json!({ "hidden": true, "signedState": 3 })),
            addon("dark@mozilla.org", json!({ "type": "theme" })),
        ] }),
    );
    assert_eq!(
        brief(&found),
        [
            ("uBlock0@raymondhill.net", Origin::Store, true),
            ("side@x", Origin::Program, false),
            ("forced@x", Origin::Policy, false),
            (
                "{12345678-1234-1234-1234-123456789abc}",
                Origin::File,
                false
            ),
        ]
    );
    assert_eq!(found[0].browser.as_str(), "Firefox");
}

#[test]
fn the_browser_is_known_by_the_folder() {
    let name = |path| browser_of(path).map(|browser| browser.name);
    for (path, expected) in [
        (CHROME, Some("Chrome")),
        (FIREFOX, Some("Firefox")),
        (
            r"C:\Users\al\AppData\Local\Microsoft\Edge\User Data\Profile 1\Secure Preferences",
            Some("Edge"),
        ),
        (
            "/home/al/.var/app/org.mozilla.firefox/config/mozilla/firefox/a.default/extensions.json",
            Some("Firefox"),
        ),
        (
            "/home/al/.config/BraveSoftware/Brave-Browser/Default/Preferences",
            Some("Brave"),
        ),
        // Not a file of a profile, or of another program.
        ("/home/al/.config/google-chrome/Preferences", None),
        ("/home/al/.config/google-chrome/Default/x/Preferences", None),
        ("/home/al/.config/google-chrome/Default/History", None),
        ("/home/al/.config/Slack/Default/Preferences", None),
    ] {
        assert_eq!(name(path), expected, "{path}");
    }
}

#[test]
fn what_no_browser_writes_gives_an_error_or_nothing() {
    let at = |path: &str, text: &[u8]| in_file(&FilePath::new(path).unwrap(), text);
    for text in ["", "{", "[1", "{\"extensions\":"] {
        assert!(at(CHROME, text.as_bytes()).is_err(), "{text}");
    }
    assert!(at("/home/al/x", b"{}").is_err());
    assert!(at(FIREFOX, b"{}").is_err(), "it always has a list");
    // A profile that is new.
    assert_eq!(at(CHROME, b"{}").unwrap(), []);
    // Anything where something else is expected.
    for odd in [
        json!({ "extensions": 1 }),
        json!({ "extensions": { "settings": [1] } }),
        json!({ "extensions": { "settings": { "a": 1, "b": { "location": "4" }, "c d": { "location": 4 } } } }),
    ] {
        assert_eq!(read(CHROME, &odd), []);
    }
    let odd =
        json!({ "addons": [1, { "id": 2 }, { "type": "extension", "location": "app-profile" }] });
    assert_eq!(read(FIREFOX, &odd), []);
}
