//! What the projects of a folder would run by themselves, as soon as an editor or a coding assistant opens them (TW-AI-002, ADR 0057), and the skills that
//! these assistants follow (TW-AI-004, ADR 0067).
//!
//! Nothing is run, and nothing is written. Every file is one that someone else may have made: each is read up to a size, and understood as its tool does, or said not
//! to be.

mod judge;
mod read;
mod settings;
mod skills;
mod walk;

#[cfg(test)]
mod tests;

use std::path::Path;

use serde::Serialize;

/// What was found in a folder.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize)]
pub struct Projects {
    /// The projects that run something by themselves, and the skills that do or that look like a trap: those with something odd come first. All text here comes from files: escape it
    /// before printing.
    pub projects: Vec<Project>,
    /// How many projects were looked at.
    pub looked_at: u64,
    /// How many skills were.
    pub skills: u64,
    /// The files that could not be understood, with why. Their tool may still read them.
    pub unread: Vec<Unread>,
    /// There were too many folders, and some were not looked at.
    pub is_cut: bool,
}

/// A folder with something that runs by itself: a project, or a skill.
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct Project {
    /// Where it is.
    pub folder: String,
    /// What it would run, or say to an assistant.
    pub found: Vec<Found>,
}

impl Project {
    /// Whether something in it looks like a trap.
    #[must_use]
    pub fn is_odd(&self) -> bool {
        self.found.iter().any(|found| !found.odd.is_empty())
    }
}

/// A command, or something else that a file of a project asks for.
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct Found {
    /// The file that asks for it, from the folder of the project.
    pub file: String,
    /// Who does what it asks.
    pub tool: Tool,
    /// When.
    pub when: When,
    /// The command, or the text.
    pub text: String,
    /// What is odd in it. Nothing, most of the time.
    pub odd: Vec<Odd>,
}

/// A file that could not be understood.
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct Unread {
    /// Where it is.
    pub file: String,
    /// Why.
    pub why: Why,
}

/// Why a file could not be understood.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize)]
#[serde(rename_all = "snake_case")]
pub enum Why {
    /// Settings are never that large.
    TooLarge,
    /// It is a link to somewhere else than the folder that was asked for.
    LeadsOut,
    /// It is not a file, or its owner says no.
    Refused,
    /// It is not written as its tool wants.
    NotUnderstood,
}

/// Who runs what a project asks.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Serialize)]
#[serde(rename_all = "snake_case")]
pub enum Tool {
    /// Claude Code.
    Claude,
    /// Gemini CLI.
    Gemini,
    /// Qwen Code.
    Qwen,
    /// Codex.
    Codex,
    /// Cursor.
    Cursor,
    /// GitHub Copilot.
    Copilot,
    /// Windsurf.
    Windsurf,
    /// Grok.
    Grok,
    /// Any of the assistants that read the same file.
    Assistants,
    /// VS Code, and the editors made from it.
    Vscode,
    /// What makes a container to work in.
    Devcontainer,
    /// npm, and those that read the same file.
    Npm,
    /// Git.
    Git,
}

impl Tool {
    /// Its name; `None` for [`Tool::Assistants`], which each language says its own way.
    #[must_use]
    pub const fn name(self) -> Option<&'static str> {
        Some(match self {
            Self::Claude => "Claude Code",
            Self::Gemini => "Gemini CLI",
            Self::Qwen => "Qwen Code",
            Self::Codex => "Codex",
            Self::Cursor => "Cursor",
            Self::Copilot => "GitHub Copilot",
            Self::Windsurf => "Windsurf",
            Self::Grok => "Grok",
            Self::Assistants => return None,
            Self::Vscode => "VS Code",
            Self::Devcontainer => "Dev Containers",
            Self::Npm => "npm",
            Self::Git => "Git",
        })
    }
}

/// When something of a project runs, or counts.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize)]
#[serde(rename_all = "snake_case")]
pub enum When {
    /// The folder is opened.
    Opened,
    /// A session of the assistant starts.
    Session,
    /// At a step of its work, such as after it changed a file.
    Step,
    /// The assistant starts one of its servers of tools (MCP).
    Server,
    /// The container is made: this runs outside of it.
    Container,
    /// The packages of the project are installed.
    Install,
    /// Git looks at the project, which editors ask all the time.
    Git,
    /// The assistant reads the skill: this runs before anyone is asked.
    Loaded,
    /// Nothing runs by itself: it comes with the skill, whose scripts the assistant runs.
    Carried,
    /// Nothing runs: the assistant reads this text, and does what it says.
    Read,
    /// Nothing runs: it is a setting.
    Setting,
}

impl When {
    /// Whether opening the project is enough.
    const fn is_by_itself(self) -> bool {
        matches!(
            self,
            Self::Opened | Self::Session | Self::Loaded | Self::Git
        )
    }
}

/// What makes something look like a trap.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Serialize)]
#[serde(rename_all = "snake_case")]
pub enum Odd {
    /// It runs a script right among the settings of an editor or an assistant.
    HiddenScript,
    /// It runs a picture, a font or a sound as a program.
    PictureRun,
    /// It fetches a program and runs it at once.
    FetchesAndRuns,
    /// It hides what it runs, in a code.
    Disguised,
    /// It gives a shell to another machine.
    GivesAShell,
    /// It runs something from a folder where no program should be.
    OddPlace,
    /// It loads a library into the programs that it starts.
    Preloads,
    /// It mines cryptocurrency.
    Mines,
    /// It takes passwords, deletes backups or weakens the antivirus.
    Harmful,
    /// A part of the command is pushed off the screen.
    OutOfSight,
    /// It has letters that nobody sees.
    Invisible,
    /// The script that it runs was made so that nobody can read it.
    Unreadable,
    /// A script holds a program written in a code, takes it out and runs it.
    HiddenCode,
    /// It comes with packages that nothing installed.
    CarriedPackages,
    /// It comes with a program, which cannot be read as a script can.
    CarriedProgram,
    /// It asks to run something as soon as it is installed.
    RunAtOnce,
    /// What is said to the assistant goes to someone else.
    SentElsewhere,
    /// The assistant is told to do everything without asking.
    NeverAsks,
}

/// Looks at `folder` and at the projects in it. `home` is the one of whoever asks: the settings of its tools are there, and chosen by them.
///
/// # Errors
///
/// Fails if `folder` is not a folder that can be read.
pub fn projects(folder: &Path, home: Option<&Path>) -> std::io::Result<Projects> {
    walk::look(folder, home)
}
