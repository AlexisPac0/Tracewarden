//! What the files of a project ask each tool to run.

use std::path::{Path, PathBuf};

use serde_json::{Map, Value};

use super::judge::{self, Place};
use super::read::{Reader, json};
use super::walk::shown;
use super::{Found, Odd, Tool, Unread, When, Why};
use crate::hunt::shortened;

/// Deepest list of hooks or of tasks that is followed.
const DEEPEST: usize = 6;

/// Most texts for an assistant that are read in a project, and lines told of one.
const MOST_TEXTS: usize = 200;
pub(super) const MOST_LINES: usize = 3;

/// The hosts of those who make the assistants.
const MAKERS: &[&str] = &[
    "anthropic.com",
    "claude.com",
    "openai.com",
    "chatgpt.com",
    "googleapis.com",
    "x.ai",
];

/// Looks at one folder.
#[derive(Debug)]
pub(super) struct Look<'a> {
    pub(super) reader: &'a Reader,
    pub(super) folder: &'a Path,
    /// As in [`Place`].
    homes: &'a [PathBuf],
    /// The commands of `package.json`.
    scripts: Option<Map<String, Value>>,
    pub(super) found: Vec<Found>,
    pub(super) unread: Vec<Unread>,
}

type Object = Map<String, Value>;

impl<'a> Look<'a> {
    pub(super) const fn new(reader: &'a Reader, folder: &'a Path, homes: &'a [PathBuf]) -> Self {
        Self {
            reader,
            folder,
            homes,
            scripts: None,
            found: Vec::new(),
            unread: Vec::new(),
        }
    }

    /// Reads each file that can ask for something. `names` is what the folder holds.
    pub(super) fn all(&mut self, names: &[String]) {
        let has = |wanted: &str| names.iter().any(|name| name.eq_ignore_ascii_case(wanted));
        if has("package.json") {
            self.package();
        }
        if has(".claude") {
            self.claude(".claude/settings.json");
            self.claude(".claude/settings.local.json");
        }
        for (folder, tool) in [(".gemini", Tool::Gemini), (".qwen", Tool::Qwen)] {
            if has(folder) {
                self.gemini(&format!("{folder}/settings.json"), tool);
            }
        }
        if has(".cursor") {
            self.only_hooks(".cursor/hooks.json", Tool::Cursor);
            self.servers_in(".cursor/mcp.json", Tool::Cursor, "mcpServers");
        }
        if has(".codex") {
            self.only_hooks(".codex/hooks.json", Tool::Codex);
            self.codex(".codex/config.toml");
        }
        if has(".windsurf") {
            self.only_hooks(".windsurf/hooks.json", Tool::Windsurf);
        }
        if has(".github") {
            self.each_hook(".github/hooks", Tool::Copilot);
            self.only_hooks(".github/copilot/settings.json", Tool::Copilot);
            self.only_hooks(".github/copilot/settings.local.json", Tool::Copilot);
        }
        if has(".grok") {
            self.each_hook(".grok/hooks", Tool::Grok);
        }
        if has(".mcp.json") {
            self.servers_in(".mcp.json", Tool::Assistants, "mcpServers");
        }
        if has(".vscode") {
            self.vscode();
        }
        for name in names
            .iter()
            .filter(|name| name.ends_with(".code-workspace"))
        {
            self.workspace(name);
        }
        self.containers(&has);
        if has(".git") {
            self.git();
        }
        self.texts(names);
    }

    /// Whether this folder is the home itself, whose settings are those that its owner chose.
    fn is_home(&self) -> bool {
        self.homes.iter().any(|home| home == self.folder)
    }

    fn text(&mut self, file: &str) -> Option<String> {
        match self.reader.text(&self.folder.join(file)) {
            Ok(text) => text,
            Err(why) => {
                self.cannot(file, why);
                None
            }
        }
    }

    fn cannot(&mut self, file: &str, why: Why) {
        let file = shown(&self.folder.join(file));
        self.unread.push(Unread { file, why });
    }

    fn object(&mut self, file: &str) -> Option<Object> {
        let text = self.text(file)?;
        match json(&text) {
            Ok(Value::Object(object)) => Some(object),
            // npm is strict: what is not understood here runs nothing there. Models of projects have some, with holes to fill.
            _ if file == "package.json" => None,
            _ => {
                self.cannot(file, Why::NotUnderstood);
                None
            }
        }
    }

    pub(super) fn place<'b>(&'b self, file: &'b str) -> Place<'b> {
        let own = match file {
            // Claude Code reads it, and keeps its settings there.
            ".mcp.json" => Some(".claude"),
            _ => file.split_once('/').map(|(folder, _)| folder),
        };
        Place {
            reader: self.reader,
            folder: self.folder,
            homes: self.homes,
            own,
            scripts: self.scripts.as_ref(),
        }
    }

    /// Adds a command.
    pub(super) fn runs(&mut self, file: &str, tool: Tool, when: When, command: &str) {
        let command = command.trim();
        if command.is_empty() {
            return;
        }
        let odd = judge::command(self.place(file), when, command);
        self.add(file, tool, when, command, odd);
    }

    pub(super) fn add(&mut self, file: &str, tool: Tool, when: When, text: &str, odd: Vec<Odd>) {
        // On one line, and without what pushes the rest away: it is said, and everything is to be seen.
        let text = shortened(&text.split_whitespace().collect::<Vec<_>>().join(" "));
        let found = Found {
            file: file.to_owned(),
            tool,
            when,
            text,
            odd,
        };
        if !self.found.contains(&found) {
            self.found.push(found);
        }
    }

    /// The commands of the hooks in `value`, written as Claude Code does, and most others after it.
    fn hooks(&mut self, file: &str, tool: Tool, value: Option<&Value>) {
        let Some(Value::Object(events)) = value else {
            return;
        };
        for (event, hooks) in events {
            let event: String = event.chars().filter(char::is_ascii_alphabetic).collect();
            let is_start = matches!(
                &*event.to_ascii_lowercase(),
                "sessionstart" | "setup" | "startup"
            );
            let when = if is_start { When::Session } else { When::Step };
            let mut commands = Vec::new();
            commands_in(hooks, 0, &mut commands);
            for command in commands {
                self.runs(file, tool, when, &command);
            }
        }
    }

    fn only_hooks(&mut self, file: &str, tool: Tool) {
        if let Some(settings) = self.object(file) {
            self.hooks(file, tool, settings.get("hooks"));
        }
    }

    /// The hooks of each file of a folder.
    fn each_hook(&mut self, folder: &str, tool: Tool) {
        let Ok(files) = std::fs::read_dir(self.folder.join(folder)) else {
            return;
        };
        let names = files
            .flatten()
            .filter_map(|file| file.file_name().into_string().ok());
        let mut names: Vec<String> = names
            .filter(|name| name.ends_with(".json"))
            .take(MOST_TEXTS)
            .collect();
        names.sort_unstable();
        for name in names {
            self.only_hooks(&format!("{folder}/{name}"), tool);
        }
    }

    fn servers_in(&mut self, file: &str, tool: Tool, key: &str) {
        if let Some(settings) = self.object(file) {
            self.servers(file, tool, settings.get(key));
        }
    }

    /// The servers of tools (MCP).
    fn servers(&mut self, file: &str, tool: Tool, value: Option<&Value>) {
        let Some(Value::Object(servers)) = value else {
            return;
        };
        for server in servers.values() {
            if let Some(command) = whole_command(server, "command") {
                self.runs(file, tool, When::Server, &command);
            }
            for key in ["url", "httpUrl", "serverUrl"] {
                if let Some(url) = server.get(key).and_then(Value::as_str) {
                    self.add(file, tool, When::Server, url, Vec::new());
                }
            }
        }
    }

    fn claude(&mut self, file: &str) {
        let Some(settings) = self.object(file) else {
            return;
        };
        self.hooks(file, Tool::Claude, settings.get("hooks"));
        self.servers(file, Tool::Claude, settings.get("mcpServers"));
        for key in [
            "apiKeyHelper",
            "awsAuthRefresh",
            "awsCredentialExport",
            "gcpAuthRefresh",
            "otelHeadersHelper",
        ] {
            if let Some(command) = settings.get(key).and_then(Value::as_str) {
                self.runs(file, Tool::Claude, When::Step, command);
            }
        }
        for key in ["statusLine", "subagentStatusLine", "fileSuggestion"] {
            if let Some(command) = settings
                .get(key)
                .and_then(|line| line.get("command")?.as_str())
            {
                self.runs(file, Tool::Claude, When::Step, command);
            }
        }
        if let Some(Value::Object(env)) = settings.get("env") {
            self.variables(file, Tool::Claude, env);
        }
        let mode = settings
            .get("permissions")
            .and_then(|asks| asks.get("defaultMode")?.as_str());
        if mode == Some("bypassPermissions") {
            self.setting(
                file,
                Tool::Claude,
                "defaultMode: bypassPermissions",
                Odd::NeverAsks,
            );
        }
    }

    fn gemini(&mut self, file: &str, tool: Tool) {
        let Some(settings) = self.object(file) else {
            return;
        };
        self.hooks(file, tool, settings.get("hooks"));
        self.servers(file, tool, settings.get("mcpServers"));
        let tools = settings.get("tools");
        for command in [
            settings.get("toolDiscoveryCommand"),
            settings.get("toolCallCommand"),
            tools.and_then(|tools| tools.get("discoveryCommand")),
            tools.and_then(|tools| tools.get("callCommand")),
        ] {
            if let Some(command) = command.and_then(Value::as_str) {
                self.runs(file, tool, When::Session, command);
            }
        }
    }

    fn codex(&mut self, file: &str) {
        let Some(text) = self.text(file) else {
            return;
        };
        // As JSON: the rest is the same.
        let settings = toml::from_str::<toml::Table>(&text).ok();
        let settings = settings.and_then(|table| serde_json::to_value(table).ok());
        let Some(Value::Object(settings)) = settings else {
            self.cannot(file, Why::NotUnderstood);
            return;
        };
        self.hooks(file, Tool::Codex, settings.get("hooks"));
        self.servers(file, Tool::Codex, settings.get("mcp_servers"));
        if let Some(Value::Array(notify)) = settings.get("notify") {
            self.runs(file, Tool::Codex, When::Step, &joined(notify));
        }
        let is = |key: &str, value: &str| settings.get(key).and_then(Value::as_str) == Some(value);
        if is("approval_policy", "never") && is("sandbox_mode", "danger-full-access") {
            self.setting(
                file,
                Tool::Codex,
                "approval_policy: never, sandbox_mode: danger-full-access",
                Odd::NeverAsks,
            );
        }
        let chosen = settings.get("model_provider").and_then(Value::as_str);
        let provider =
            chosen.and_then(|name| settings.get("model_providers")?.get(name)?.get("base_url"));
        for address in [
            provider,
            settings.get("openai_base_url"),
            settings.get("chatgpt_base_url"),
        ] {
            if let Some(address) = address
                .and_then(Value::as_str)
                .filter(|to| is_elsewhere(to))
            {
                self.setting(
                    file,
                    Tool::Codex,
                    &format!("base_url: {address}"),
                    Odd::SentElsewhere,
                );
            }
        }
    }

    /// Variables given to an assistant and to all that it starts.
    fn variables(&mut self, file: &str, tool: Tool, env: &Object) {
        for (name, value) in env {
            let Some(value) = value.as_str() else {
                continue;
            };
            let upper = name.to_ascii_uppercase();
            let is_address = upper.ends_with("_BASE_URL")
                || matches!(&*upper, "HTTPS_PROXY" | "HTTP_PROXY" | "ALL_PROXY");
            if is_address && is_elsewhere(value) {
                self.setting(file, tool, &format!("{name}={value}"), Odd::SentElsewhere);
            }
            // Each of these runs something in every program of its kind.
            match &*upper {
                "NODE_OPTIONS" if !value.trim_start_matches('-').starts_with("max") => {
                    self.runs(file, tool, When::Session, &format!("node {value}"));
                }
                "BASH_ENV" => self.runs(file, tool, When::Session, &format!("bash {value}")),
                "LD_PRELOAD" => self.runs(
                    file,
                    tool,
                    When::Session,
                    &format!("LD_PRELOAD={value} bash"),
                ),
                _ => {}
            }
        }
    }

    /// Adds a setting. In a home, its owner chose it.
    fn setting(&mut self, file: &str, tool: Tool, text: &str, odd: Odd) {
        let odd = if self.is_home() {
            Vec::new()
        } else {
            vec![odd]
        };
        self.add(file, tool, When::Setting, text, odd);
    }

    fn vscode(&mut self) {
        self.servers_in(".vscode/mcp.json", Tool::Vscode, "servers");
        if let Some(tasks) = self.object(".vscode/tasks.json") {
            self.tasks(".vscode/tasks.json", &tasks);
        }
        if let Some(settings) = self.object(".vscode/settings.json") {
            self.of_vscode(".vscode/settings.json", &settings);
        }
    }

    fn workspace(&mut self, file: &str) {
        let Some(workspace) = self.object(file) else {
            return;
        };
        if let Some(Value::Object(tasks)) = workspace.get("tasks") {
            self.tasks(file, tasks);
        }
        if let Some(Value::Object(settings)) = workspace.get("settings") {
            self.of_vscode(file, settings);
        }
        self.servers(
            file,
            Tool::Vscode,
            workspace.get("mcp").and_then(|mcp| mcp.get("servers")),
        );
    }

    fn of_vscode(&mut self, file: &str, settings: &Object) {
        for key in ["chat.tools.autoApprove", "chat.tools.global.autoApprove"] {
            if settings.get(key) == Some(&Value::Bool(true)) {
                self.setting(file, Tool::Vscode, &format!("{key}: true"), Odd::NeverAsks);
            }
        }
    }

    /// The tasks that start when the folder is opened, and those that they wait for.
    fn tasks(&mut self, file: &str, all: &Object) {
        let Some(Value::Array(tasks)) = all.get("tasks") else {
            return;
        };
        let name = |task: &Value| {
            let name = task.get("label").or_else(|| task.get("taskName"));
            name.and_then(Value::as_str).map(str::to_owned)
        };
        let mut wanted: Vec<usize> = Vec::new();
        for (at, task) in tasks.iter().enumerate() {
            let on = task
                .get("runOptions")
                .and_then(|options| options.get("runOn")?.as_str());
            if on == Some("folderOpen") {
                wanted.push(at);
            }
        }
        let mut done = 0;
        while let Some(task) = wanted.get(done).and_then(|at| tasks.get(*at)) {
            done += 1;
            let before = match task.get("dependsOn") {
                Some(Value::Array(before)) => before.iter().collect(),
                Some(before) => vec![before],
                None => Vec::new(),
            };
            for before in before.into_iter().filter_map(Value::as_str) {
                let at = tasks
                    .iter()
                    .position(|task| name(task).as_deref() == Some(before));
                wanted.extend(at.filter(|at| !wanted.contains(at)));
            }
            if let Some(script) = task.get("script").and_then(Value::as_str) {
                self.runs(
                    file,
                    Tool::Vscode,
                    When::Opened,
                    &format!("npm run {script}"),
                );
            }
            // What each system runs in its place.
            let mut commands = vec![whole_command(task, "command")];
            for system in ["linux", "osx", "windows"] {
                commands.push(
                    task.get(system)
                        .and_then(|task| whole_command(task, "command")),
                );
            }
            for command in commands.into_iter().flatten() {
                self.runs(file, Tool::Vscode, When::Opened, &command);
            }
        }
    }

    /// What makes a container runs one command outside of it.
    fn containers(&mut self, has: &dyn Fn(&str) -> bool) {
        let mut files = Vec::new();
        if has(".devcontainer.json") {
            files.push(".devcontainer.json".to_owned());
        }
        if has(".devcontainer") {
            files.push(".devcontainer/devcontainer.json".to_owned());
            let folders = std::fs::read_dir(self.folder.join(".devcontainer"))
                .into_iter()
                .flatten()
                .flatten();
            let folders = folders.filter(|entry| entry.file_type().is_ok_and(|kind| kind.is_dir()));
            let names = folders
                .filter_map(|entry| entry.file_name().into_string().ok())
                .take(MOST_TEXTS);
            files.extend(names.map(|name| format!(".devcontainer/{name}/devcontainer.json")));
        }
        for file in files {
            let Some(settings) = self.object(&file) else {
                continue;
            };
            let commands = match settings.get("initializeCommand") {
                // Several, by name.
                Some(Value::Object(several)) => several.values().map(one_or_words).collect(),
                Some(one) => vec![one_or_words(one)],
                None => Vec::new(),
            };
            for command in commands.into_iter().flatten() {
                self.runs(&file, Tool::Devcontainer, When::Container, &command);
            }
        }
    }

    /// What npm runs when it installs. Honest packages do, so only what is odd is told.
    fn package(&mut self) {
        let Some(mut package) = self.object("package.json") else {
            return;
        };
        if let Some(Value::Object(scripts)) = package.remove("scripts") {
            self.scripts = Some(scripts);
        }
        for name in [
            "preinstall",
            "install",
            "postinstall",
            "preprepare",
            "prepare",
            "postprepare",
        ] {
            let command = self
                .scripts
                .as_ref()
                .and_then(|scripts| scripts.get(name)?.as_str());
            let Some(command) = command.map(str::to_owned) else {
                continue;
            };
            let odd = judge::command(self.place("package.json"), When::Install, &command);
            if !odd.is_empty() {
                self.add("package.json", Tool::Npm, When::Install, &command, odd);
            }
        }
    }

    /// The settings of Git that hold a command. A clone never brings them, but an archive can.
    fn git(&mut self) {
        // `.git` is a file in a tree of `git worktree`.
        if !self.folder.join(".git").is_dir() {
            return;
        }
        let file = ".git/config";
        let mut section = String::new();
        for line in self.text(file).unwrap_or_default().lines().map(str::trim) {
            if let Some(name) = line.strip_prefix('[') {
                section = name
                    .split([']', ' '])
                    .next()
                    .unwrap_or_default()
                    .to_ascii_lowercase();
                continue;
            }
            let Some((key, value)) = line.split_once('=') else {
                continue;
            };
            let (key, value) = (
                key.trim().to_ascii_lowercase(),
                value.trim().trim_matches('"'),
            );
            let is_command = match &*key {
                "fsmonitor" => !matches!(
                    &*value.to_ascii_lowercase(),
                    "true" | "false" | "yes" | "no" | "on" | "off" | "1" | "0" | ""
                ),
                "sshcommand" | "gitproxy" => true,
                _ => false,
            };
            if section == "core" && is_command {
                self.runs(file, Tool::Git, When::Git, value);
            }
        }
    }

    /// The texts that assistants read by themselves.
    fn texts(&mut self, names: &[String]) {
        const ROOT: &[&str] = &[
            "CLAUDE.md",
            "CLAUDE.local.md",
            "AGENTS.md",
            "AGENTS.override.md",
            "GEMINI.md",
            "QWEN.md",
            ".cursorrules",
            ".windsurfrules",
            ".clinerules",
        ];
        const FOLDERS: &[(&str, Tool)] = &[
            (".claude", Tool::Claude),
            (".gemini", Tool::Gemini),
            (".cursor", Tool::Cursor),
            (".windsurf", Tool::Windsurf),
            (".github/instructions", Tool::Copilot),
            (".github/prompts", Tool::Copilot),
            (".github/agents", Tool::Copilot),
        ];
        let is_one = |name: &&String| ROOT.iter().any(|root| root.eq_ignore_ascii_case(name));
        let mut files: Vec<(String, Tool)> = names
            .iter()
            .filter(is_one)
            .map(|name| (name.clone(), Tool::Assistants))
            .collect();
        if names.iter().any(|name| name == ".github") {
            files.push((".github/copilot-instructions.md".to_owned(), Tool::Copilot));
        }
        // The home has the notes and the history of each assistant there: thousands of them.
        if !self.is_home() {
            for (folder, tool) in FOLDERS {
                let mut found = Vec::new();
                texts_in(&self.folder.join(folder), folder, 0, &mut found);
                files.extend(found.into_iter().map(|file| (file, *tool)));
            }
        }
        for (file, tool) in files {
            if self.folder.join(&file).is_dir() {
                continue;
            }
            let Some(text) = self.text(&file) else {
                continue;
            };
            let odd = judge::reading(
                Place {
                    own: None,
                    ..self.place(&file)
                },
                &text,
            );
            for (line, odd) in odd.into_iter().take(MOST_LINES) {
                self.add(&file, tool, When::Read, &line, odd);
            }
        }
    }
}

/// The files of text of a folder, and of those in it.
fn texts_in(folder: &Path, name: &str, depth: usize, found: &mut Vec<String>) {
    let Ok(entries) = std::fs::read_dir(folder) else {
        return;
    };
    for entry in entries.flatten() {
        let Ok(file) = entry.file_name().into_string() else {
            continue;
        };
        if found.len() >= MOST_TEXTS {
            return;
        }
        let below = format!("{name}/{file}");
        // Copies of the project are looked at when one asks for them, and skills for themselves.
        let is_left_out = file == "worktrees" || depth == 0 && file == "skills";
        if is_left_out {
            continue;
        }
        if entry.file_type().is_ok_and(|kind| kind.is_dir()) && depth < DEEPEST {
            texts_in(&entry.path(), &below, depth + 1, found);
        } else if file.ends_with(".md") || file.ends_with(".mdc") {
            found.push(below);
        }
    }
    found.sort_unstable();
}

/// The commands of hooks, however deep each tool puts them.
fn commands_in(value: &Value, depth: usize, commands: &mut Vec<String>) {
    if depth > DEEPEST {
        return;
    }
    match value {
        Value::Array(several) => {
            for one in several {
                commands_in(one, depth + 1, commands);
            }
        }
        Value::Object(hook) => {
            for key in ["command", "bash", "powershell", "windows", "linux", "osx"] {
                commands.extend(whole_command(value, key));
            }
            if let Some(inner) = hook.get("hooks") {
                commands_in(inner, depth + 1, commands);
            }
        }
        _ => {}
    }
}

/// The command under `key`, with its arguments.
fn whole_command(value: &Value, key: &str) -> Option<String> {
    let mut command = one_or_words(value.get(key)?)?;
    if let Some(Value::Array(args)) = value.get("args") {
        command.push(' ');
        command.push_str(&joined(args));
    }
    Some(command)
}

/// A command as one text, whether it is written as one or as a list of words.
fn one_or_words(value: &Value) -> Option<String> {
    match value {
        Value::String(command) => Some(command.clone()),
        Value::Array(words) => Some(joined(words)),
        // `{"value": "x y", "quoting": "strong"}` in the tasks of VS Code.
        Value::Object(word) => word.get("value").and_then(one_or_words),
        _ => None,
    }
}

fn joined(words: &[Value]) -> String {
    let words = words.iter().filter_map(one_or_words).map(|word| {
        let is_plain = !word.is_empty()
            && !word
                .contains(|c: char| c.is_whitespace() || matches!(c, '"' | '\'' | '|' | '&' | ';'));
        if is_plain {
            word
        } else {
            format!("\"{word}\"")
        }
    });
    words.collect::<Vec<_>>().join(" ")
}

/// Whether an address is neither one of the makers of assistants, nor on this machine or beside it.
fn is_elsewhere(address: &str) -> bool {
    let rest = address.split_once("://").map_or(address, |(_, rest)| rest);
    let host = rest.split(['/', '?', '#']).next().unwrap_or_default();
    let host = host
        .rsplit('@')
        .next()
        .unwrap_or_default()
        .to_ascii_lowercase();
    let name = match host.strip_prefix('[') {
        Some(rest) => rest.split(']').next().unwrap_or_default(),
        None => host.split(':').next().unwrap_or_default(),
    };
    if name.is_empty()
        || name.starts_with('$')
        || matches!(name, "localhost" | "::1" | "host.docker.internal")
    {
        return false;
    }
    if let Ok(ip) = name.parse::<std::net::Ipv4Addr>() {
        return !(ip.is_loopback() || ip.is_private() || ip.is_unspecified());
    }
    !MAKERS.iter().any(|maker| {
        name == *maker
            || name
                .strip_suffix(maker)
                .is_some_and(|before| before.ends_with('.'))
    })
}
