//! The extensions of the browsers that come from no store (TW-EXE-019, TW-EXE-020, ADR 0053): what `tw-core` tells when it is new, and what was there before.

use tw_os::extensions;
use tw_schema::alert::Severity;
use tw_schema::{Extension, FilePath, Origin};

use super::{Kind, Notes, shortened};

/// Largest file read, as the sensor does.
pub(super) const MOST: u64 = 8 * 1024 * 1024;

const FROM_A_FOLDER: Kind = Kind {
    feature: "TW-EXE-019",
    check: "extension_from_a_folder",
    title: "A browser runs an extension from a folder of this machine",
    severity: Severity::High,
    why: "This is how a thief adds one without the browser asking anything. It then reads the pages of the bank, and what is typed there.",
    honest: "You write extensions, or loaded one yourself in developer mode.",
    next: "Remove it in the page of extensions of the browser, then the folder. Change the passwords typed since, from another device.",
};

const PLACED: Kind = Kind {
    feature: "TW-EXE-020",
    check: "extension_placed",
    title: "An extension was put in a browser by a rule, or by another program",
    severity: Severity::Medium,
    why: "Programs that change searches and show advertising come this way. The browser does not let its user remove one that a rule put there.",
    honest: "The machine belongs to a company or a school, or an antivirus or a password manager added its own.",
    next: "If nobody here knows it, find the rule: `chrome://policy`, `edge://policy` or `about:policies` shows it, and `tracewarden learn browser-extensions` where it is.",
};

/// Notes the extensions that the file at `path`, which holds `text`, says that its browser has, but for those of a store.
pub(super) fn look(path: &str, text: &[u8], notes: &mut Notes) {
    let Ok(path) = FilePath::new(path) else {
        return;
    };
    let found = match extensions::in_file(&path, text) {
        Ok(found) => found,
        Err(error) => {
            notes.unknown(format!("{}: {error}", path.as_str()));
            return;
        }
    };
    for extension in found {
        let kind = match extension.origin {
            Origin::Folder => &FROM_A_FOLDER,
            Origin::Policy | Origin::Program => &PLACED,
            // Someone clicked on something for it, in the browser.
            Origin::Store | Origin::File => continue,
        };
        notes.sign(kind, shown(&extension));
    }
}

/// `Chrome: Dark Reader (eimadpbc…), in /home/al/…`
fn shown(extension: &Extension) -> String {
    let name = extension
        .name
        .as_ref()
        .map(|name| format!("{} ", String::from_utf8_lossy(name.as_bytes())));
    shortened(&format!(
        "{}: {}({}), in {}",
        extension.browser,
        name.unwrap_or_default(),
        extension.id.as_str(),
        extension.path.as_str()
    ))
}
