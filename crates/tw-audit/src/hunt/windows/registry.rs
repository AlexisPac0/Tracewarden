//! What the registry starts: the keys that everyone knows, then those that intruders like because nobody looks at them.

use tw_schema::alert::Severity;

use super::judge::{Begins, Role, expanded, home_of};
use super::{At, Kind, Notes, Place, Values, WINDOWS_NT, shortened, starts_with, text, texts};

const SESSION: Kind = Kind {
    feature: "TW-WIN-003",
    check: "session_program",
    title: "Another program than the one of Windows opens the sessions",
    severity: Severity::High,
    why: "It runs at each login, before anything is on the screen, and is in none of the lists that people open",
    honest: "a machine that shows one program only, in a shop or a school",
    next: "in `regedit`, open the key that is named: `Shell` is `explorer.exe`, and `Userinit` is `C:\\Windows\\system32\\userinit.exe,`",
};

const LOGIN_SCREEN: Kind = Kind {
    feature: "TW-IDN-009",
    check: "login_screen",
    title: "The login screen opens something else than its own tools",
    severity: Severity::Critical,
    why: "Five times Shift, or the button for accessibility, then gives all rights to whoever is in front of the machine or on Remote Desktop",
    honest: "nearly never; someone who had lost a password, and left it so",
    next: "remove the key that is named, or run `sfc /scannow` as an administrator for a file, then change your passwords",
};

const IN_PLACE: Kind = Kind {
    feature: "TW-WIN-003",
    check: "in_place_of_program",
    title: "A program starts in place of another, or when it ends",
    severity: Severity::Medium,
    why: "Windows has a way to put a debugger before any program: an intruder puts anything, or stops the antivirus from starting",
    honest: "Process Explorer in place of the Task Manager, or the tools of a developer",
    next: "if you did not set it, remove the value that is named",
};

const EVERYWHERE: Kind = Kind {
    feature: "TW-EXE-008",
    check: "loaded_everywhere",
    title: "A library is loaded into nearly every program",
    severity: Severity::High,
    why: "It sees all that they do, passwords included",
    honest: "an old driver of a keyboard or of a graphics card, or a tool of a company",
    next: "if you do not know the file, empty the value that is named and restart",
};

const HIDDEN_TASK: Kind = Kind {
    feature: "TW-WIN-003",
    check: "hidden_task",
    title: "A planned task hides from the list of tasks",
    severity: Severity::High,
    why: "Without the right to read it, which was taken away, no tool shows it, and it runs",
    honest: "nearly never",
    next: "unplug the network, then read `tracewarden learn windows-already-inside`",
};

/// The programs that the login screen can start, before anyone logs in.
pub(super) const OF_THE_LOGIN_SCREEN: &[&str] = &[
    "sethc.exe",
    "utilman.exe",
    "osk.exe",
    "magnify.exe",
    "narrator.exe",
    "displayswitch.exe",
    "atbroker.exe",
];

const CONTROL: &str = r"HKLM\SYSTEM\CurrentControlSet\Control";
const SERVICES: &str = r"HKLM\SYSTEM\CurrentControlSet\Services";
const CLASSES: &str = r"HKLM\SOFTWARE\Classes\CLSID";

/// Deepest folder of tasks.
const MAX_DEPTH: usize = 12;

pub(super) fn look(place: &Place<'_>, begins: &mut Vec<Begins>, notes: &mut Notes) {
    let mut found = Found {
        place,
        begins,
        notes,
    };
    found.of_the_machine();
    // Those of the system have their own too.
    for sid in place.keys(r"HKU\", found.notes) {
        if !sid.ends_with("_Classes") && sid != ".DEFAULT" {
            found.of_someone(&format!(r"HKU\{sid}"));
        }
    }
    found.passwords();
    found.services();
    found.hidden_tasks(
        &format!(r"{WINDOWS_NT}\Schedule\TaskCache\Tree"),
        "",
        MAX_DEPTH,
    );
}

/// The file that Windows loads for a part of itself, by its number.
pub(super) fn file_of_class(place: &Place<'_>, class: &str, notes: &mut Notes) -> Option<String> {
    ["InprocServer32", "LocalServer32"].iter().find_map(|kind| {
        let values = place.values(&format!(r"{CLASSES}\{class}\{kind}"), notes);
        let file = text(&values, "").map(str::to_owned);
        file.filter(|file| !file.is_empty())
    })
}

struct Found<'a, 'p> {
    place: &'a Place<'p>,
    begins: &'a mut Vec<Begins>,
    notes: &'a mut Notes,
}

impl Found<'_, '_> {
    fn values(&mut self, key: &str) -> Values {
        self.place.values(key, self.notes)
    }

    fn keys(&mut self, key: &str) -> Vec<String> {
        self.place.keys(key, self.notes)
    }

    /// How a key is shown: `HKCU\…` and a name are easier to find than `HKU\S-1-5-21-…`.
    fn shown(&self, key: &str, name: &str) -> String {
        let name = if name.is_empty() { "(default)" } else { name };
        for person in &self.place.people {
            let Some(rest) = key.strip_prefix(&person.key) else {
                continue;
            };
            let rest = rest.strip_prefix("_Classes").map_or_else(
                || rest.to_owned(),
                |classes| format!(r"\Software\Classes{classes}"),
            );
            return format!("HKCU{rest}: {name} (of {})", person.name());
        }
        format!("{key}: {name}")
    }

    fn begins(&mut self, key: &str, name: &str, command: &str, role: Role) {
        if command.trim().is_empty() {
            return;
        }
        let person = self
            .place
            .people
            .iter()
            .find(|person| starts_with(key, &person.key));
        self.begins.push(Begins {
            place: self.shown(key, name),
            at: At::Value {
                key: key.to_owned(),
                name: name.to_owned(),
            },
            command: command.to_owned(),
            home: home_of(person),
            role,
        });
    }

    /// One value of a key, if it is there.
    fn one(&mut self, key: &str, name: &str) {
        if let Some(command) = text(&self.values(key), name) {
            self.begins(key, name, command, Role::Plain);
        }
    }

    /// Every value of a key.
    fn each(&mut self, key: &str) {
        for (name, commands) in self.values(key) {
            for command in commands {
                self.begins(key, &name, &command, Role::Plain);
            }
        }
    }

    /// What starts for one person as for the whole machine, under `root`.
    fn at_login(&mut self, root: &str) {
        for software in [r"Software", r"Software\WOW6432Node"] {
            let version = format!(r"{root}\{software}\Microsoft\Windows\CurrentVersion");
            for run in ["Run", "RunOnce", r"Policies\Explorer\Run"] {
                self.each(&format!(r"{version}\{run}"));
            }
            let once = format!(r"{version}\RunOnceEx");
            for part in self.keys(&once) {
                self.each(&format!(r"{once}\{part}"));
            }
            self.one(
                &format!(r"{root}\{software}\Microsoft\Command Processor"),
                "AutoRun",
            );
        }
    }

    fn of_someone(&mut self, root: &str) {
        self.at_login(root);
        self.one(&format!(r"{root}\Environment"), "UserInitMprLogonScript");
        self.one(&format!(r"{root}\Control Panel\Desktop"), "SCRNSAVE.EXE");
        let session = format!(r"{root}\Software\Microsoft\Windows NT\CurrentVersion\Winlogon");
        self.shell(&session);
        self.classes(&format!(r"{root}_Classes\CLSID"));
    }

    fn of_the_machine(&mut self) {
        self.at_login("HKLM");
        let session = format!(r"{WINDOWS_NT}\Winlogon");
        self.shell(&session);
        let values = self.values(&session);
        for program in text(&values, "Userinit").unwrap_or_default().split(',') {
            let program = expanded(program.trim(), None);
            let is_usual = matches!(
                program.to_lowercase().as_str(),
                "" | "userinit" | "userinit.exe" | r"c:\windows\system32\userinit.exe"
            );
            if !is_usual {
                let shown = self.shown(&session, "Userinit");
                self.notes
                    .sign(&SESSION, format!("{shown}: {}", shortened(&program)));
            }
        }
        let installed = r"HKLM\SOFTWARE\Microsoft\Active Setup\Installed Components";
        for part in self.keys(installed) {
            let key = format!(r"{installed}\{part}");
            // `U` and the like are for Windows itself.
            if let Some(command) = text(&self.values(&key), "StubPath").filter(|c| c.contains('.'))
            {
                self.begins(&key, "StubPath", command, Role::Plain);
            }
        }
        self.debuggers();
        self.everywhere();
        let session = format!(r"{CONTROL}\Session Manager");
        for command in texts(&self.values(&session), "BootExecute") {
            // The disk is checked before anything starts.
            if !starts_with(command, "autocheck autochk ") {
                self.begins(&session, "BootExecute", command, Role::Plain);
            }
        }
    }

    fn shell(&mut self, key: &str) {
        let values = self.values(key);
        let Some(shell) = text(&values, "Shell") else {
            return;
        };
        let usual = ["explorer.exe", r"c:\windows\explorer.exe"];
        if !usual.contains(&expanded(shell, None).to_lowercase().as_str()) {
            let shown = self.shown(key, "Shell");
            self.notes
                .sign(&SESSION, format!("{shown}: {}", shortened(shell)));
        }
    }

    fn debuggers(&mut self) {
        let options = format!(r"{WINDOWS_NT}\Image File Execution Options");
        let ends = format!(r"{WINDOWS_NT}\SilentProcessExit");
        for (list, name) in [(options, "Debugger"), (ends, "MonitorProcess")] {
            for program in self.keys(&list) {
                let key = format!(r"{list}\{program}");
                let values = self.values(&key);
                let Some(command) = text(&values, name).filter(|command| !command.is_empty())
                else {
                    continue;
                };
                let of_login = OF_THE_LOGIN_SCREEN.contains(&program.to_lowercase().as_str());
                let kind = if of_login { &LOGIN_SCREEN } else { &IN_PLACE };
                let found = format!("{key}: {name}: {}", shortened(command));
                self.notes.sign(kind, found);
            }
        }
    }

    fn everywhere(&mut self) {
        for key in [
            format!(r"{WINDOWS_NT}\Windows"),
            r"HKLM\SOFTWARE\WOW6432Node\Microsoft\Windows NT\CurrentVersion\Windows".to_owned(),
        ] {
            let values = self.values(&key);
            let files = text(&values, "AppInit_DLLs").unwrap_or_default().trim();
            if !files.is_empty() && text(&values, "LoadAppInit_DLLs") != Some("0") {
                let found = format!("{key}: AppInit_DLLs: {}", shortened(files));
                self.notes.sign(&EVERYWHERE, found);
            }
        }
        let key = format!(r"{CONTROL}\Session Manager\AppCertDlls");
        for (name, files) in self.values(&key) {
            for file in files {
                self.notes
                    .sign(&EVERYWHERE, format!("{key}: {name}: {}", shortened(&file)));
            }
        }
    }

    /// What Windows gives the passwords to: what checks them, and what opens shared folders with them.
    fn passwords(&mut self) {
        let checks = format!(r"{CONTROL}\Lsa");
        for (key, name) in [
            (checks.clone(), "Authentication Packages"),
            (checks.clone(), "Notification Packages"),
            (checks.clone(), "Security Packages"),
            (format!(r"{checks}\OSConfig"), "Security Packages"),
            (format!(r"{CONTROL}\SecurityProviders"), "SecurityProviders"),
        ] {
            for file in texts(&self.values(&key), name)
                .iter()
                .flat_map(|files| files.split(','))
            {
                // An empty list holds two quotes.
                let file = file.trim().trim_matches('"');
                self.library(&key, name, file);
            }
        }
        let order = format!(r"{CONTROL}\NetworkProvider\Order");
        let values = self.values(&order);
        for name in text(&values, "ProviderOrder")
            .unwrap_or_default()
            .split(',')
        {
            let key = format!(r"{SERVICES}\{}\NetworkProvider", name.trim());
            if let Some(file) = text(&self.values(&key), "ProviderPath") {
                self.library(&key, "ProviderPath", file);
            }
        }
        for list in ["Credential Providers", "Credential Provider Filters"] {
            let list =
                format!(r"HKLM\SOFTWARE\Microsoft\Windows\CurrentVersion\Authentication\{list}");
            for class in self.keys(&list) {
                if let Some(file) = file_of_class(self.place, &class, self.notes) {
                    self.library(&list, &class, &file);
                }
            }
        }
    }

    fn library(&mut self, key: &str, name: &str, file: &str) {
        if file.is_empty() {
            return;
        }
        let end = if file.contains('.') { "" } else { ".dll" };
        self.begins(key, name, &format!("\"{file}{end}\""), Role::Passwords);
    }

    fn services(&mut self) {
        const OFF: &str = "4";
        /// A service of one session, copied from its model.
        const COPIED: u64 = 0x80;
        for name in self.keys(SERVICES) {
            let key = format!(r"{SERVICES}\{name}");
            let values = self.values(&key);
            let Some(kind) = text(&values, "Type").and_then(|kind| kind.parse::<u64>().ok()) else {
                continue;
            };
            if text(&values, "Start") == Some(OFF) || kind & COPIED != 0 {
                continue;
            }
            let shown = format!("service {name}");
            let mut begins = |place: String, command: &str| {
                if !command.trim().is_empty() {
                    self.begins.push(Begins {
                        place,
                        at: At::Service(name.clone()),
                        command: command.to_owned(),
                        home: None,
                        role: Role::Plain,
                    });
                }
            };
            if let Some(command) = text(&values, "ImagePath") {
                begins(shown.clone(), command);
            }
            if let Some(command) = text(&values, "FailureCommand") {
                begins(format!("{shown}, when it fails"), command);
            }
            // Those that share a process name a library.
            let is_shared = |command: &str| command.to_lowercase().contains("svchost");
            if text(&values, "ImagePath").is_some_and(is_shared) {
                let parameters = self.place.values(&format!(r"{key}\Parameters"), self.notes);
                let library =
                    text(&parameters, "ServiceDll").or_else(|| text(&values, "ServiceDll"));
                if let Some(library) = library {
                    begins(shown, &format!("\"{library}\""));
                }
            }
        }
    }

    /// Parts of Windows that someone replaced for themselves: no right is needed.
    fn classes(&mut self, list: &str) {
        for class in self.keys(list) {
            let key = format!(r"{list}\{class}\InprocServer32");
            let theirs = text(&self.values(&key), "").unwrap_or_default().to_owned();
            if theirs.is_empty() {
                continue;
            }
            let ours = file_of_class(self.place, &class, self.notes).unwrap_or_default();
            let ours = expanded(&ours, None);
            if starts_with(&ours, r"C:\Windows\")
                && !expanded(&theirs, None).eq_ignore_ascii_case(&ours)
            {
                self.begins(&key, "", &format!("\"{theirs}\""), Role::Component);
            }
        }
    }

    /// A task whose right to be read was removed is in no list. Only the registry still has it.
    fn hidden_tasks(&mut self, key: &str, path: &str, depth: usize) {
        for name in self.keys(key) {
            let key = format!(r"{key}\{name}");
            let path = format!(r"{path}\{name}");
            let values = self.values(&key);
            let has = |wanted: &str| values.iter().any(|(name, _)| name == wanted);
            if has("Id") && !has("SD") {
                self.notes.sign(&HIDDEN_TASK, path.clone());
            }
            if depth > 0 {
                self.hidden_tasks(&key, &path, depth - 1);
            }
        }
    }
}
