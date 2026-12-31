//! What files start: the planned tasks, the Startup folders and the settings of PowerShell.

use tw_os::xml;

use super::judge::{Begins, Role, expanded, home_of};
use super::registry::file_of_class;
use super::{At, Notes, Person, Place, link, text};

/// Where Windows keeps its planned tasks, one file each.
const TASKS: &str = r"C:\Windows\System32\Tasks";

/// Folders whose files are opened at each start, in the one of a person.
const OF_SOMEONE: &[&str] = &[
    r"AppData\Roaming\Microsoft\Windows\Start Menu\Programs\Startup",
    r"AppData\Roaming\Microsoft\Word\STARTUP",
    r"AppData\Roaming\Microsoft\Excel\XLSTART",
];

/// The same for everyone.
const OF_ALL: &str = r"C:\ProgramData\Microsoft\Windows\Start Menu\Programs\StartUp";

/// What PowerShell runs each time it opens.
const PROFILES: &[&str] = &["profile.ps1", "Microsoft.PowerShell_profile.ps1"];

/// Where it looks for them, for everyone.
const OF_POWERSHELL: &[&str] = &[
    r"C:\Windows\System32\WindowsPowerShell\v1.0",
    r"C:\Program Files\PowerShell\7",
];

/// Deepest folder of tasks, and most tasks read.
const MAX_DEPTH: usize = 12;
const MAX_TASKS: usize = 5000;

pub(super) fn look(place: &Place<'_>, begins: &mut Vec<Begins>, notes: &mut Notes) {
    let mut tasks = Vec::new();
    list_tasks(place, TASKS, MAX_DEPTH, &mut tasks, notes);
    for path in tasks {
        if let Some(text) = place.text(&path, notes) {
            let shown = format!("task {}", path.trim_start_matches(TASKS));
            task(place, &shown, &text, begins, notes);
        }
    }
    folder(place, OF_ALL, None, begins, notes);
    for home in OF_POWERSHELL {
        profiles(place, home, None, begins, notes);
    }
    for person in &place.people {
        for inside in OF_SOMEONE {
            folder(
                place,
                &format!(r"{}\{inside}", person.home),
                Some(person),
                begins,
                notes,
            );
        }
        let documents = documents(place, person, notes);
        for inside in ["WindowsPowerShell", "PowerShell"] {
            profiles(
                place,
                &format!(r"{documents}\{inside}"),
                Some(person),
                begins,
                notes,
            );
        }
    }
}

fn list_tasks(
    place: &Place<'_>,
    folder: &str,
    depth: usize,
    tasks: &mut Vec<String>,
    notes: &mut Notes,
) {
    for item in place.list(folder, notes) {
        let path = format!(r"{folder}\{}", item.name);
        if !item.is_folder {
            if tasks.len() >= MAX_TASKS {
                return notes.unknown(format!("the tasks after the first {MAX_TASKS}"));
            }
            tasks.push(path);
        } else if depth > 0 {
            list_tasks(place, &path, depth - 1, tasks, notes);
        }
    }
}

/// What the task `text` runs: programs, or parts of Windows by their number.
fn task(place: &Place<'_>, shown: &str, text: &str, begins: &mut Vec<Begins>, notes: &mut Notes) {
    let settings = text.split_once("<Settings").map_or("", |(_, rest)| rest);
    let settings = settings.split("</Settings>").next().unwrap_or_default();
    if xml::inside(settings, "Enabled").as_deref() == Some("false") {
        return;
    }
    let person = xml::inside(text, "UserId").and_then(|user| place.person(&user));
    let mut begins = |command: String| {
        begins.push(Begins {
            place: shown.to_owned(),
            at: At::Task(shown.trim_start_matches("task ").to_owned()),
            command,
            home: home_of(person),
            role: Role::Plain,
        });
    };
    let actions = text.split_once("<Actions").map_or("", |(_, rest)| rest);
    for action in actions.split("<Exec").skip(1) {
        let action = action.split("</Exec>").next().unwrap_or_default();
        let Some(command) = xml::inside(action, "Command") else {
            continue;
        };
        // Its spaces are not ends: the arguments are apart.
        let command = format!("\"{}\"", command.trim_matches('"'));
        let arguments = xml::inside(action, "Arguments").unwrap_or_default();
        begins(format!("{command} {arguments}").trim_end().to_owned());
    }
    for action in actions.split("<ComHandler").skip(1) {
        let class = xml::inside(action, "ClassId");
        if let Some(file) = class.and_then(|class| file_of_class(place, &class, notes)) {
            begins(format!("\"{}\"", file.trim_matches('"')));
        }
    }
}

/// A folder whose files are all opened at login.
fn folder(
    place: &Place<'_>,
    folder: &str,
    person: Option<&Person>,
    begins: &mut Vec<Begins>,
    notes: &mut Notes,
) {
    for item in place.list(folder, notes) {
        // The name of the folder, in the language of the machine.
        if item.is_folder || item.name.eq_ignore_ascii_case("desktop.ini") {
            continue;
        }
        let path = format!(r"{folder}\{}", item.name);
        let is_link = item.name.to_lowercase().ends_with(".lnk");
        let command = if is_link {
            place
                .bytes(&path, notes)
                .and_then(|bytes| link::command(&bytes))
        } else {
            None
        };
        begins.push(Begins {
            command: command.unwrap_or_else(|| format!("\"{path}\"")),
            at: At::File(path.clone()),
            place: path,
            home: home_of(person),
            role: Role::Plain,
        });
    }
}

fn profiles(
    place: &Place<'_>,
    folder: &str,
    person: Option<&Person>,
    begins: &mut Vec<Begins>,
    notes: &mut Notes,
) {
    for item in place.list(folder, notes) {
        if PROFILES
            .iter()
            .any(|name| item.name.eq_ignore_ascii_case(name))
        {
            begins.push(Begins {
                place: "each PowerShell".to_owned(),
                at: At::Other(format!(r"{folder}\{}", item.name)),
                command: format!("\"{folder}\\{}\"", item.name),
                home: home_of(person),
                role: Role::Plain,
            });
        }
    }
}

/// Where the documents of someone are: OneDrive moves them.
fn documents(place: &Place<'_>, person: &Person, notes: &mut Notes) -> String {
    let folders = format!(
        r"{}\Software\Microsoft\Windows\CurrentVersion\Explorer\User Shell Folders",
        person.key
    );
    let values = place.values(&folders, notes);
    text(&values, "Personal").map_or_else(
        || format!(r"{}\Documents", person.home),
        |folder| expanded(folder, Some(&person.home)),
    )
}
