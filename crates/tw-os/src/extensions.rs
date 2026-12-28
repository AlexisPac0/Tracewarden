//! The extensions of the browsers: where each browser writes which ones it has, and how that is read (ADR 0053).
//!
//! `tw-sensor` finds the files and sends them as they are. What is here to read them is for those that have no rights: `tw-core`, and `tracewarden hunt`.
//!
//! - Chrome and those made from it write them in `Secure Preferences` on Windows and in `Preferences` on Linux, under `extensions.settings`, by their numbers.
//! - Firefox and those made from it write them in `extensions.json`.

use std::io;

use serde_json::Value;
use tw_schema::{BrowserName, Extension, ExtensionId, FilePath, Origin, RawText};

/// The files of a browser: the folder of its profiles, and its name.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Browser {
    /// What people call it.
    pub name: &'static str,
    /// How its files are made.
    pub family: Family,
    /// The folder of its profiles, in a home. A `*` stands for each name there is.
    pub profiles: &'static str,
}

/// How a browser writes its extensions.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Family {
    /// Chrome, and those made from it.
    Chrome,
    /// Firefox, and those made from it.
    Firefox,
}

impl Family {
    /// The files of a profile where its extensions are written.
    #[must_use]
    pub fn files(self) -> &'static [&'static str] {
        match self {
            Self::Chrome => &["Secure Preferences", "Preferences"],
            Self::Firefox => &["extensions.json"],
        }
    }
}

const fn chrome(name: &'static str, profiles: &'static str) -> Browser {
    Browser {
        name,
        family: Family::Chrome,
        profiles,
    }
}

const fn firefox(name: &'static str, profiles: &'static str) -> Browser {
    Browser {
        name,
        family: Family::Firefox,
        profiles,
    }
}

/// The browsers of this system.
pub const BROWSERS: &[Browser] = if cfg!(windows) { OF_WINDOWS } else { OF_LINUX };

/// Where the browsers of Linux keep their profiles, those of Flatpak and Snap included.
pub const OF_LINUX: &[Browser] = &[
    chrome("Chrome", ".config/google-chrome"),
    chrome("Chrome", ".config/google-chrome-beta"),
    chrome("Chrome", ".config/google-chrome-unstable"),
    chrome("Chrome", ".var/app/com.google.Chrome/config/google-chrome"),
    chrome("Chromium", ".config/chromium"),
    chrome("Chromium", ".var/app/org.chromium.Chromium/config/chromium"),
    chrome("Chromium", "snap/chromium/common/chromium"),
    chrome("Brave", ".config/BraveSoftware/Brave-Browser"),
    chrome(
        "Brave",
        ".var/app/com.brave.Browser/config/BraveSoftware/Brave-Browser",
    ),
    chrome("Edge", ".config/microsoft-edge"),
    chrome("Edge", ".var/app/com.microsoft.Edge/config/microsoft-edge"),
    chrome("Vivaldi", ".config/vivaldi"),
    chrome("Opera", ".config/opera"),
    firefox("Firefox", ".mozilla/firefox"),
    firefox("Firefox", ".config/mozilla/firefox"),
    firefox("Firefox", ".var/app/org.mozilla.firefox/.mozilla/firefox"),
    firefox(
        "Firefox",
        ".var/app/org.mozilla.firefox/config/mozilla/firefox",
    ),
    firefox("Firefox", "snap/firefox/common/.mozilla/firefox"),
    firefox("LibreWolf", ".librewolf"),
    firefox("LibreWolf", ".config/librewolf/librewolf"),
    firefox(
        "LibreWolf",
        ".var/app/io.gitlab.librewolf-community/.librewolf",
    ),
    firefox("Waterfox", ".waterfox"),
    firefox("Zen", ".zen"),
    firefox("Zen", ".config/zen"),
    firefox("Zen", ".var/app/app.zen_browser.zen/.zen"),
];

/// Where those of Windows keep theirs.
pub const OF_WINDOWS: &[Browser] = &[
    chrome("Chrome", r"AppData\Local\Google\Chrome\User Data"),
    chrome("Chrome", r"AppData\Local\Google\Chrome Beta\User Data"),
    chrome("Chrome", r"AppData\Local\Google\Chrome SxS\User Data"),
    chrome("Chromium", r"AppData\Local\Chromium\User Data"),
    chrome(
        "Brave",
        r"AppData\Local\BraveSoftware\Brave-Browser\User Data",
    ),
    chrome("Edge", r"AppData\Local\Microsoft\Edge\User Data"),
    chrome("Vivaldi", r"AppData\Local\Vivaldi\User Data"),
    chrome("Opera", r"AppData\Roaming\Opera Software"),
    firefox("Firefox", r"AppData\Roaming\Mozilla\Firefox\Profiles"),
    firefox("LibreWolf", r"AppData\Roaming\librewolf\Profiles"),
    firefox("Waterfox", r"AppData\Roaming\Waterfox\Profiles"),
    firefox("Zen", r"AppData\Roaming\zen\Profiles"),
];

/// The browser whose profile the file at `path` belongs to, and how it is read; `None` if it is not one of these files.
#[must_use]
pub fn browser_of(path: &str) -> Option<Browser> {
    let slashes = |text: &str| text.replace('\\', "/");
    let path = slashes(path);
    // Both lists: what is asked of a file of another machine has the same answer.
    let mut all = OF_LINUX.iter().chain(OF_WINDOWS).copied();
    all.find(|browser| {
        let folder = format!("/{}/", slashes(browser.profiles));
        path.split_once(&folder).is_some_and(|(_, inside)| {
            inside
                .split_once('/')
                .is_some_and(|(_, file)| browser.family.files().contains(&file))
        })
    })
}

/// The extensions that the file at `path`, which holds `text`, says that its browser has. Those that come with the browser are left out, and so are themes.
///
/// # Errors
///
/// Fails if it is not one of these files, or if it cannot be read as its browser writes it.
pub fn in_file(path: &FilePath, text: &[u8]) -> io::Result<Vec<Extension>> {
    let odd = |why: &str| io::Error::new(io::ErrorKind::InvalidData, why.to_owned());
    let browser = browser_of(path.as_str()).ok_or_else(|| odd("no browser writes this file"))?;
    let name = BrowserName::new(browser.name).map_err(io::Error::other)?;
    let all: Value = serde_json::from_slice(text).map_err(io::Error::other)?;
    let found = match browser.family {
        Family::Chrome => of_chrome(&all),
        Family::Firefox => of_firefox(&all).ok_or_else(|| odd("it has no list of extensions"))?,
    };
    let known = found.into_iter().filter_map(|one| {
        Some(Extension {
            browser: name.clone(),
            id: ExtensionId::new(one.id).ok()?,
            name: one.name.map(|name| {
                // French has them, and an alert would show their numbers.
                let name = name.replace(['\u{a0}', '\u{202f}'], " ");
                RawText::truncating_to(name.into_bytes(), Extension::MAX_NAME).0
            }),
            origin: one.origin,
            sees_all: one.sees_all,
            path: one
                .folder
                .and_then(|folder| FilePath::new(folder).ok())
                .unwrap_or_else(|| path.clone()),
        })
    });
    Ok(known.collect())
}

/// What a browser says of one of its extensions.
struct Found<'a> {
    id: &'a str,
    name: Option<&'a str>,
    origin: Origin,
    sees_all: bool,
    /// Where it runs from, when it is not with the others.
    folder: Option<&'a str>,
}

/// The stores that an extension of Chrome is updated from.
const STORES: &[&str] = &[
    "https://clients2.google.com/service/update2/crx",
    "https://edge.microsoft.com/extensionwebstorebase/",
    "https://extension-updates.opera.com/",
];

/// `extensions.settings`: a number, and what is known of it. A file without any has none.
fn of_chrome(all: &Value) -> Vec<Found<'_>> {
    let settings = all
        .pointer("/extensions/settings")
        .and_then(Value::as_object);
    let found = settings.into_iter().flatten().filter_map(|(id, one)| {
        let manifest = &one["manifest"];
        let is_from_store = one["from_webstore"] == true
            || manifest["update_url"]
                .as_str()
                .is_some_and(|url| STORES.iter().any(|store| url.starts_with(store)));
        // The numbers of `extensions::mojom::ManifestLocation`.
        let origin = match one["location"].as_u64()? {
            1 if is_from_store => Origin::Store,
            1 => Origin::File,
            2 | 3 | 6 => Origin::Program,
            4 | 8 => Origin::Folder,
            7 | 9 => Origin::Policy,
            // A part of the browser, which only runs from its own folder.
            _ => return None,
        };
        // Those that the browser puts itself, such as Google Docs Offline. One that comes from elsewhere can say so too.
        let is_its_own = one["was_installed_by_default"] == true
            && is_from_store
            && matches!(origin, Origin::Store | Origin::Program);
        if is_its_own || manifest.get("theme").is_some() {
            return None;
        }
        let path = one["path"].as_str();
        Some(Found {
            id,
            name: manifest["name"].as_str(),
            origin,
            sees_all: ["active_permissions", "granted_permissions"]
                .iter()
                .flat_map(|given| ["explicit_host", "scriptable_host"].map(|key| &one[given][key]))
                .any(is_every_site),
            // Those of the store are in the profile, and their path starts from there.
            folder: path.filter(|_| origin == Origin::Folder),
        })
    });
    found.collect()
}

/// `addons`: a list, themes and languages included.
fn of_firefox(all: &Value) -> Option<Vec<Found<'_>>> {
    const STORE: &str = "https://addons.mozilla.org/";
    let found = all["addons"].as_array()?.iter().filter_map(|one| {
        let place = one["location"].as_str()?;
        let is_its_own = place.starts_with("app-builtin")
            || place.starts_with("app-system")
            // Signed by Mozilla for itself, and hidden: they come and go with its trials.
            || (one["hidden"] == true && one["signedState"] == 3);
        if one["type"] != "extension" || is_its_own {
            return None;
        }
        let how = one["installTelemetryInfo"]["source"].as_str();
        let from = one["sourceURI"].as_str();
        let origin = if how == Some("enterprise-policy") {
            Origin::Policy
        } else if one["foreignInstall"] == true {
            Origin::Program
        } else if place == "app-temporary" {
            Origin::Folder
        } else if from.is_some_and(|from| from.starts_with(STORE)) {
            Origin::Store
        } else {
            Origin::File
        };
        Some(Found {
            id: one["id"].as_str()?,
            name: one["defaultLocale"]["name"].as_str(),
            origin,
            sees_all: is_every_site(&one["userPermissions"]["origins"]),
            folder: None,
        })
    });
    Some(found.collect())
}

/// Whether a list of sites is about all of them.
fn is_every_site(sites: &Value) -> bool {
    const ALL: &[&str] = &["<all_urls>", "*://*/*", "http://*/*", "https://*/*"];
    let is_all = |site: &Value| site.as_str().is_some_and(|site| ALL.contains(&site));
    sites
        .as_array()
        .is_some_and(|sites| sites.iter().any(is_all))
}

#[cfg(test)]
mod tests;
