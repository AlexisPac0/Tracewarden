//! `tracewarden`: the command-line interface.
//!
//! Every subcommand already exists so the interface can be reviewed early; those not built yet
//! say which roadmap phase brings them to life.
//!
//! Exit codes: 0 on success, 1 when the command fails, 2 for a usage error.

use std::io::{self, IsTerminal as _, Write as _};
use std::path::{Path, PathBuf};
use std::process::ExitCode;

use clap::{Parser, Subcommand};
use tw_audit::Machine;
use tw_cli::capture::{self, Now};
use tw_cli::learn::Language;
use tw_cli::{
    approve, audit, bans, clean, decoys, devices, internet, learn, packages, pauses, ports,
    profile, projects, report, session, status, stop, stopping, story,
};
use tw_engine::approve::Asked;
use tw_engine::profile::ProfileName;
use tw_os::control;
use tw_schema::alert::Severity;
use tw_schema::approval::Right;
use tw_schema::stopping::Threat;
use tw_schema::{EventId, FilePath, Timestamp, ToolName};

/// What only one system has.
#[cfg_attr(unix, path = "main/linux.rs")]
#[cfg_attr(windows, path = "main/windows.rs")]
mod system;

/// See every access, trace every attack.
#[derive(Debug, Parser)]
#[command(name = "tracewarden", version = tw_os::VERSION)]
struct Cli {
    #[command(subcommand)]
    command: Command,
}

#[derive(Debug, Subcommand)]
enum Command {
    /// Show the state of the Tracewarden daemon, tw-core.
    Status {
        /// Print the status as JSON.
        #[arg(long)]
        json: bool,
        /// The socket of tw-core's local API.
        #[arg(long, value_name = "PATH", default_value = tw_api::DEFAULT_SOCKET)]
        socket: PathBuf,
    },
    /// Show each alert as it is raised, until stopped with Ctrl-C.
    Watch {
        /// Also show each one as a desktop notification. Keeps waiting if tw-core does not run
        /// yet.
        #[arg(long)]
        notify: bool,
        /// Only alerts at least this serious.
        #[arg(long, value_name = "SEVERITY", default_value = "info", value_parser = severity)]
        min_severity: Severity,
        /// The socket of tw-core's local API.
        #[arg(long, value_name = "PATH", default_value = tw_api::DEFAULT_SOCKET)]
        socket: PathBuf,
    },
    /// Show whom bans would block, what that would have stopped, and whom it would have locked out.
    /// Nothing is blocked in this version.
    Bans {
        /// Print the bans as JSON.
        #[arg(long)]
        json: bool,
        /// The socket of tw-core's local API.
        #[arg(long, value_name = "PATH", default_value = tw_api::DEFAULT_SOCKET)]
        socket: PathBuf,
    },
    /// Cut the network of this machine, or give it back: nothing leaves, and nothing comes in. Without a word, says how it is.
    Internet {
        /// `off` cuts it, now and without a password. `on` gives it back: run it as root, or as an administrator. So does a restart.
        #[arg(value_name = "off|on", conflicts_with = "json")]
        want: Option<Switch>,
        /// Cut it even if you are here through it, over SSH or a remote desktop.
        #[arg(long, requires = "want")]
        yes: bool,
        /// Ask for a confirmation, and say what went wrong, in a window. Windows only, for the application.
        #[arg(long, hide = true, conflicts_with_all = ["yes", "json"])]
        window: bool,
        /// Print how it is as JSON.
        #[arg(long)]
        json: bool,
        /// The socket of tw-core's local API.
        #[arg(long, value_name = "PATH", default_value = tw_api::DEFAULT_SOCKET)]
        socket: PathBuf,
    },
    /// Stop the program that an alert is about, with all that it started: paused on Linux, and ended on Windows. No password is asked for a program of
    /// yours; for another, run it as root.
    Stop {
        /// The number of the alert, as `tracewarden watch` shows it.
        #[arg(value_name = "NUMBER")]
        alert: u64,
        /// End it, and do not only pause it: what it had not saved is lost.
        #[cfg(unix)]
        #[arg(long)]
        end: bool,
        /// The socket of tw-core's local API.
        #[arg(long, value_name = "PATH", default_value = tw_api::DEFAULT_SOCKET)]
        socket: PathBuf,
    },
    /// Show what happened around an alert: where its program was opened from, what started it, and what each of them did.
    Story {
        /// The number of the alert, as `tracewarden watch` shows it.
        #[arg(value_name = "NUMBER")]
        alert: u64,
        /// Print it as JSON.
        #[arg(long)]
        json: bool,
        /// The socket of tw-core's local API.
        #[arg(long, value_name = "PATH", default_value = tw_api::DEFAULT_SOCKET)]
        socket: PathBuf,
    },
    /// Write what to say of a false alarm, without your name, your folders, your addresses or your commands. Nothing is sent: you paste it on GitHub.
    Report {
        /// The number of the alert, as `tracewarden watch` shows it.
        #[arg(value_name = "NUMBER")]
        alert: u64,
        /// The socket of tw-core's local API.
        #[arg(long, value_name = "PATH", default_value = tw_api::DEFAULT_SOCKET)]
        socket: PathBuf,
    },
    /// Show what would start the programs of an alert again, and set it aside. Nothing is deleted. Without a number, list what was set aside.
    Clean {
        /// The number of the alert, as `tracewarden watch` shows it.
        #[arg(value_name = "NUMBER")]
        alert: Option<u64>,
        /// Set aside what has these numbers.
        #[arg(long, value_name = "ID", num_args = 1.., requires = "alert", conflicts_with = "all")]
        set_aside: Vec<String>,
        /// Set aside all that starts by itself, as far as you may.
        #[arg(long, requires = "alert")]
        all: bool,
        /// Put back what was set aside under this number.
        #[arg(long, value_name = "ID", conflicts_with = "alert")]
        back: Option<String>,
        /// Print it as JSON.
        #[arg(long)]
        json: bool,
        /// Ask, and say what went wrong, in a window. For the application on Windows.
        #[arg(long, hide = true)]
        window: bool,
        /// The socket of tw-core's local API.
        #[arg(long, value_name = "PATH", default_value = tw_api::DEFAULT_SOCKET)]
        socket: PathBuf,
    },
    /// Let a program that was stopped go on. `tracewarden pauses` lists them.
    Resume {
        /// On Linux, the number of the process. On Windows, the path of the program that is kept out of the network.
        #[arg(value_name = "PROGRAM")]
        what: String,
        /// Ask for a confirmation, and say what went wrong, in a window. Windows only, for the application.
        #[arg(long, hide = true)]
        window: bool,
    },
    /// Show the programs stopped because they encrypted files, took passwords away or let someone control this machine, or because you asked for it, or that
    /// would have been, and how to resume or end them.
    Pauses {
        /// Print the list as JSON.
        #[arg(long)]
        json: bool,
        /// The socket of tw-core's local API.
        #[arg(long, value_name = "PATH", default_value = tw_api::DEFAULT_SOCKET)]
        socket: PathBuf,
    },
    /// Show whether programs that encrypt your files or take your passwords away are stopped for real or only told, how the simulation goes, and choose.
    Stopping {
        /// `on` stops them for real, `simulate` only says what would be stopped. Run it as root, or as an administrator.
        #[arg(value_enum, conflicts_with = "json")]
        want: Option<WantOfStopping>,
        /// Only for one of them.
        #[arg(value_enum, requires = "want")]
        threat: Option<WhichThreat>,
        /// Ask for a confirmation, and say what went wrong, in a window. Windows only, for the application.
        #[arg(long, hide = true, requires = "want")]
        window: bool,
        /// Print it as JSON.
        #[arg(long)]
        json: bool,
        /// Where the choice is, as tw-core reads it.
        #[arg(long, value_name = "PATH", default_value = tw_os::places::STOPPING)]
        file: PathBuf,
        /// The socket of tw-core's local API.
        #[arg(long, value_name = "PATH", default_value = tw_api::DEFAULT_SOCKET)]
        socket: PathBuf,
    },
    /// Say that what an alert is about is normal: it raises none any more, until its file changes. Without a number, lists what was said
    /// to be normal.
    Approve {
        /// The number of the alert, as `tracewarden watch` shows it. Run it as root, or as an administrator.
        #[arg(value_name = "NUMBER", conflicts_with_all = ["right", "tool", "remove", "json"])]
        alert: Option<u64>,
        /// Without an alert, what to allow: secrets, tokens, wallets, sessions, decoys, encryption, capture, input, programs or mining.
        #[arg(long, requires = "program", conflicts_with_all = ["remove", "json"], value_parser = right)]
        right: Option<Right>,
        /// A tool that may let someone elsewhere control this machine, such as AnyDesk.
        #[arg(long, value_name = "NAME", conflicts_with_all = ["right", "remove", "json"], value_parser = tool)]
        tool: Option<ToolName>,
        /// The program to allow it to.
        #[arg(long, value_name = "PATH", value_parser = file_path)]
        program: Option<FilePath>,
        /// The script that it runs, if it is Python, Node or the like: the others are not allowed then.
        #[arg(long, value_name = "PATH", requires = "program", value_parser = file_path)]
        script: Option<FilePath>,
        /// Take back the approval that has this ID in the list.
        #[arg(long, value_name = "ID", conflicts_with = "json")]
        remove: Option<EventId>,
        /// Do not ask for a confirmation.
        #[arg(long)]
        yes: bool,
        /// Ask it, and say what went wrong, in a window. Windows only, for the application.
        #[arg(long, hide = true, conflicts_with_all = ["yes", "json"])]
        window: bool,
        /// Print the list as JSON.
        #[arg(long)]
        json: bool,
        /// The list, as tw-core reads it.
        #[arg(long, value_name = "PATH", default_value = tw_os::places::APPROVALS)]
        file: PathBuf,
        /// The socket of tw-core's local API.
        #[arg(long, value_name = "PATH", default_value = tw_api::DEFAULT_SOCKET)]
        socket: PathBuf,
    },
    /// List what is plugged into USB, and what each device can do.
    Devices {
        /// Print the list as JSON.
        #[arg(long)]
        json: bool,
        /// The socket of tw-core's local API.
        #[arg(long, value_name = "PATH", default_value = tw_api::DEFAULT_SOCKET)]
        socket: PathBuf,
    },
    /// Show which programs use the webcam and the microphone now, and on Linux which record the screen, PipeWire included. Run it in
    /// your own session, without sudo.
    Capture {
        /// Print the list as JSON.
        #[arg(long)]
        json: bool,
    },
    /// False secrets in your home, that nobody has a reason to open: a program that does raises an alert. Without a word, lists them. Run it without sudo.
    Decoys {
        /// Put them, or take them away.
        #[arg(value_enum)]
        want: Option<WantOfDecoys>,
        /// Print the list as JSON.
        #[arg(long, conflicts_with = "want")]
        json: bool,
    },
    /// Check this machine and print a security score out of 100, with what to fix. Only reads
    /// files; run it as root to check everything.
    Audit {
        /// Print the report as JSON.
        #[arg(long)]
        json: bool,
        /// Also list what passed and what does not apply here.
        #[arg(long)]
        all: bool,
    },
    /// List the open ports of this machine and the programs behind them. Run it as root to see
    /// every program.
    Ports {
        /// Print the list as JSON.
        #[arg(long)]
        json: bool,
    },
    /// Compare the installed files with what their packages installed, to find those someone replaced. Reads
    /// them all, which takes a minute or more; run it as root.
    Verify {
        /// Print the result as JSON.
        #[arg(long)]
        json: bool,
        /// Also list the settings that changed, and leave nothing out.
        #[arg(long)]
        all: bool,
        /// The disk of another machine, such as `/mnt`, from a live USB key.
        #[arg(long, value_name = "PATH", default_value = "/")]
        root: PathBuf,
    },
    /// Look for signs that someone is already inside: what starts by itself, what hides, programs that were replaced. Only reads; run it
    /// as root, or as an administrator, to see everything.
    Hunt {
        /// Print what was found as JSON.
        #[arg(long)]
        json: bool,
        /// Leave nothing out of the lists.
        #[arg(long)]
        all: bool,
        /// The disk of another machine, such as `/mnt`, from a live USB key: nothing on it can lie then. Not on Windows.
        #[arg(long, value_name = "PATH", default_value = "/")]
        root: PathBuf,
    },
    /// Look at what projects would run by themselves, as soon as an editor or a coding assistant opens them. Runs nothing. Ends with 1 if something looks
    /// like a trap, or could not be read.
    Projects {
        /// One project, or a folder that has some. By default, your home.
        folder: Option<PathBuf>,
        /// Print what was found as JSON.
        #[arg(long)]
        json: bool,
        /// Also show what is not odd. It is by default if you give a folder.
        #[arg(long)]
        all: bool,
    },
    /// Compare the packages of npm and of Python that are installed with the public list of those that are malicious. Nothing about this machine is sent. Ends with 1 if one
    /// is on the list.
    Packages {
        /// A project, or a folder that has some. By default, your home, and where packages are put for everyone.
        folder: Option<PathBuf>,
        /// First download the list of today, about 2 MB, from the page of Tracewarden on GitHub.
        #[arg(long, conflicts_with = "list")]
        update: bool,
        /// Download it each day, and say if a package that you have is on it since then. `off` is how it is unless you ask.
        #[arg(long, value_enum, conflicts_with_all = ["update", "list", "folder", "json"])]
        daily: Option<Switch>,
        /// Compare with the list in this file.
        #[arg(long, value_name = "FILE")]
        list: Option<PathBuf>,
        /// Print what was found as JSON.
        #[arg(long)]
        json: bool,
    },
    /// Show what this machine is said to be, a PC, a server or a lab, and which rules are more or less serious there.
    Profile {
        /// `pc`, `server` or `lab`: say what this one changes.
        #[arg(value_name = "NAME", conflicts_with = "json")]
        name: Option<ProfileName>,
        /// Choose it. Run it as root, or as an administrator.
        #[arg(long, requires = "name")]
        set: bool,
        /// Print the profile of this machine as JSON.
        #[arg(long)]
        json: bool,
        /// The configuration of tw-core.
        #[arg(long, value_name = "PATH", default_value = tw_os::places::CONFIG)]
        config: PathBuf,
        /// The socket of tw-core's local API.
        #[arg(long, value_name = "PATH", default_value = tw_api::DEFAULT_SOCKET)]
        socket: PathBuf,
    },
    /// Explain an attack: what happened, how it works, how to defend. Lists the sheets if no
    /// topic is given.
    Learn {
        /// A topic such as `ssh-bruteforce`, or the ID an alert shows, such as `TW-IDN-002`.
        topic: Option<String>,
        /// The language: by default, the one of your session if the sheets have it.
        #[arg(long, value_enum)]
        lang: Option<Lang>,
    },
    /// Run safe attack simulations against allowed lab targets.
    #[command(hide = true)]
    Lab,
}

/// What is wanted of the network.
#[derive(Debug, Clone, Copy, PartialEq, Eq, clap::ValueEnum)]
enum Switch {
    /// Cut
    Off,
    /// Back
    On,
}

/// What is wanted of the decoys.
#[derive(Debug, Clone, Copy, PartialEq, Eq, clap::ValueEnum)]
enum WantOfDecoys {
    /// Write those that are missing
    Put,
    /// Delete them, and nothing else
    Remove,
}

/// What is wanted of what is stopped by itself.
#[derive(Debug, Clone, Copy, PartialEq, Eq, clap::ValueEnum)]
enum WantOfStopping {
    /// Stop them for real
    On,
    /// Only say what would be stopped
    Simulate,
}

/// What is stopped by itself.
#[derive(Debug, Clone, Copy, PartialEq, Eq, clap::ValueEnum)]
enum WhichThreat {
    /// Programs that encrypt your files
    Ransomware,
    /// Programs that read your passwords and take them away
    Theft,
}

/// The languages of the sheets.
#[derive(Debug, Clone, Copy, clap::ValueEnum)]
enum Lang {
    /// English
    En,
    /// Français
    Fr,
}

impl Command {
    /// Roadmap phase that implements the command.
    const fn phase(&self) -> &'static str {
        match self {
            Self::Status { .. } => "P0",
            Self::Audit { .. }
            | Self::Bans { .. }
            | Self::Pauses { .. }
            | Self::Stopping { .. }
            | Self::Internet { .. }
            | Self::Resume { .. }
            | Self::Stop { .. }
            | Self::Story { .. }
            | Self::Report { .. }
            | Self::Clean { .. }
            | Self::Approve { .. }
            | Self::Capture { .. }
            | Self::Devices { .. }
            | Self::Ports { .. }
            | Self::Profile { .. }
            | Self::Verify { .. }
            | Self::Learn { .. }
            | Self::Watch { .. } => "P1",
            Self::Decoys { .. }
            | Self::Hunt { .. }
            | Self::Projects { .. }
            | Self::Packages { .. } => "P2",
            Self::Lab => "P3",
        }
    }
}

fn main() -> ExitCode {
    let cli = Cli::parse();
    if let Command::Learn { topic, lang } = &cli.command {
        let language = match lang {
            Some(Lang::En) => Language::English,
            Some(Lang::Fr) => Language::French,
            None => Language::of_this_session(),
        };
        return match topic.as_deref().map(learn::find).transpose() {
            Ok(None) => print(&learn::list(language)),
            Ok(Some(sheet)) => {
                let bold = io::stdout().is_terminal() && std::env::var_os("NO_COLOR").is_none();
                print(&learn::render(sheet, language, bold))
            }
            Err(error) => {
                eprintln!("tracewarden: {error}");
                ExitCode::FAILURE
            }
        };
    }
    if let Command::Audit { json, all } = &cli.command {
        let report = tw_audit::audit(&Machine::this());
        return print(&if *json {
            audit::render_json(&report)
        } else {
            audit::render_text(&report, *all)
        });
    }
    if let Command::Capture { json } = &cli.command {
        return capture_now(*json);
    }
    if let Command::Ports { json } = &cli.command {
        return match tw_audit::open_ports(&Machine::this()) {
            Ok(found) => print(&if *json {
                ports::render_json(&found)
            } else {
                ports::render_text(&found, tw_os::is_admin())
            }),
            Err(error) => {
                eprintln!("tracewarden: {error}");
                ExitCode::FAILURE
            }
        };
    }
    if let Command::Verify { json, all, root } = &cli.command {
        return system::verify(*json, *all, root);
    }
    if let Command::Hunt { json, all, root } = &cli.command {
        return system::hunt(*json, *all, root);
    }
    if let Command::Watch {
        notify,
        min_severity,
        socket,
    } = &cli.command
    {
        return watch(socket, *min_severity, *notify);
    }
    if let Command::Bans { json, socket } = &cli.command {
        return match status::fetch(socket) {
            Ok(found) => print(&if *json {
                bans::render_json(&found.bans)
            } else {
                bans::render_text(&found.bans, Timestamp::now())
            }),
            Err(error) => {
                eprintln!("tracewarden: {error}");
                ExitCode::FAILURE
            }
        };
    }
    if let Command::Pauses { json, socket } = &cli.command {
        return match status::fetch(socket) {
            Ok(found) => print(&if *json {
                pauses::render_json(&found.pauses)
            } else {
                pauses::render_text(&found.pauses, pauses::is_paused, &system::shut_out())
            }),
            Err(error) => {
                eprintln!("tracewarden: {error}");
                ExitCode::FAILURE
            }
        };
    }
    if let Command::Stopping { window, .. } = &cli.command {
        return conclude(stopping_or_how(&cli.command), *window);
    }
    if let Command::Approve { window, .. } = &cli.command {
        return conclude(approve_or_list(&cli.command), *window);
    }
    if let Command::Internet {
        want,
        yes,
        window,
        json,
        socket,
    } = &cli.command
    {
        let done = match want {
            None => status::fetch(socket)
                .map(|found| {
                    Some(if *json {
                        internet::render_json(&found.network)
                    } else {
                        internet::render_text(&found.network)
                    })
                })
                .map_err(|error| error.to_string()),
            Some(Switch::Off) if !yes && internet::is_from_afar() => Err(
                "you are here through the network, and would be cut off. Only a restart, or someone at the machine, would give it back. If this is what you want, add --yes"
                    .to_owned(),
            ),
            Some(Switch::Off) => internet::cut(socket).map(Some),
            Some(Switch::On) => after_a_yes(*window, system::asks_to_give_back, internet::give_back),
        };
        return conclude(done, *window);
    }
    if let Command::Stop { alert, socket, .. } = &cli.command {
        #[cfg(unix)]
        if matches!(cli.command, Command::Stop { end: true, .. }) {
            return conclude(stop::end(socket, *alert).map(Some), false);
        }
        return conclude(stop::stop(socket, *alert).map(Some), false);
    }
    if let Command::Story {
        alert,
        json,
        socket,
    } = &cli.command
    {
        return conclude(story::show(socket, *alert, *json).map(Some), false);
    }
    if let Command::Report { alert, socket } = &cli.command {
        return conclude(report::show(socket, *alert).map(Some), false);
    }
    if let Command::Clean { window, .. } = &cli.command {
        return conclude(clean_or_list(&cli.command), *window);
    }
    if let Command::Resume { what, window } = &cli.command {
        let done = after_a_yes(
            *window,
            || system::asks_to_let_in(what),
            || pauses::resume(what),
        );
        return conclude(done, *window);
    }
    if let Command::Decoys { want, json } = &cli.command {
        let done = decoys::home().and_then(|home| match want {
            None if *json => Ok(decoys::render_json(&tw_deception::list(&home))),
            None => Ok(decoys::render_text(&tw_deception::list(&home))),
            Some(WantOfDecoys::Put) => {
                decoys::put(&home, decoys::wording(Language::of_this_session()))
            }
            Some(WantOfDecoys::Remove) => decoys::remove(&home),
        });
        return conclude(done.map(Some), false);
    }
    if let Command::Projects { folder, json, all } = &cli.command {
        return match projects::look(folder.as_deref()) {
            Ok(found) => {
                let printed = print(&if *json {
                    projects::render_json(&found)
                } else {
                    projects::render_text(&found, *all || folder.is_some())
                });
                if !projects::is_clear(&found) {
                    ExitCode::FAILURE
                } else {
                    printed
                }
            }
            Err(error) => {
                eprintln!("tracewarden: {error}");
                ExitCode::from(2)
            }
        };
    }
    if let Command::Packages {
        folder,
        update,
        daily,
        list,
        json,
    } = &cli.command
    {
        let update = match daily.map(choose_daily).transpose() {
            Ok(Some(None)) => return ExitCode::SUCCESS,
            Ok(asked) => asked.flatten().unwrap_or(*update),
            Err(why) => {
                eprintln!("tracewarden: {why}");
                return ExitCode::from(2);
            }
        };
        return check_packages(folder.as_deref(), update, list.as_deref(), *json);
    }
    if let Command::Devices { json, socket } = &cli.command {
        return match status::fetch(socket) {
            Ok(found) => print(&if *json {
                devices::render_json(&found.devices)
            } else {
                devices::render_text(&found.devices)
            }),
            Err(error) => {
                eprintln!("tracewarden: {error}");
                ExitCode::FAILURE
            }
        };
    }
    if let Command::Profile {
        name,
        set,
        json,
        config,
        socket,
    } = &cli.command
    {
        let said = match name {
            Some(name) if *set => profile::set(config, *name),
            Some(name) => profile::render_one(*name),
            None => status::fetch(socket)
                .map_err(|error| error.to_string())
                .and_then(|found| {
                    if *json {
                        Ok(profile::render_json(&found.profile))
                    } else {
                        profile::render_now(&found.profile, profile::is_server())
                    }
                }),
        };
        return match said {
            Ok(text) => print(&text),
            Err(error) => {
                eprintln!("tracewarden: {error}");
                ExitCode::FAILURE
            }
        };
    }
    if let Command::Status { json, socket } = &cli.command {
        return match status::fetch(socket) {
            Ok(found) => {
                if *json {
                    print(&status::render_json(&found))
                } else {
                    print(&status::render_text(&found))
                }
            }
            Err(error) => {
                eprintln!("tracewarden: {error}");
                ExitCode::FAILURE
            }
        };
    }
    eprintln!(
        "tracewarden {} (schema {}): `{:?}` is not implemented yet, planned for phase {}.",
        tw_os::VERSION,
        tw_schema::SCHEMA_VERSION,
        cli.command,
        cli.command.phase()
    );
    ExitCode::FAILURE
}

/// How a command with `--window` ends when the answer is no: as `pkexec` does.
const DECLINED: u8 = 126;

/// Does `what`, once `asks` had a yes if there is a window to ask in; `None` if the answer was no.
fn after_a_yes(
    window: bool,
    asks: impl FnOnce() -> Result<bool, String>,
    what: impl FnOnce() -> Result<String, String>,
) -> Result<Option<String>, String> {
    if window && !asks()? {
        return Ok(None);
    }
    what().map(Some)
}

/// Prints what was done, that nothing was, or why; in a window too, if whoever asked has no terminal.
fn conclude(done: Result<Option<String>, String>, window: bool) -> ExitCode {
    match done {
        Ok(Some(text)) => print(&text),
        Ok(None) => {
            let printed = print("Nothing was changed.\n");
            if window {
                ExitCode::from(DECLINED)
            } else {
                printed
            }
        }
        Err(error) => {
            if window {
                system::tell_in_a_window(&error);
            }
            eprintln!("tracewarden: {error}");
            ExitCode::FAILURE
        }
    }
}

/// Runs `tracewarden packages --daily`: whether to download the list now; `None` if there is nothing more to do.
fn choose_daily(to: Switch) -> Result<Option<bool>, String> {
    let on = to == Switch::On;
    packages::daily::choose(on)?;
    let _ = print(if on {
        "From now on, the list is downloaded each day while your session is open, about 2 MB, by what shows the notifications. Nothing about this machine is sent. `tracewarden packages --daily off` stops it.\n\n"
    } else {
        "The list is not downloaded by itself any more.\n"
    });
    Ok(on.then(packages::daily::is_due))
}

/// Runs `tracewarden packages`: 1 if one is on the list, 2 if nothing was compared.
fn check_packages(
    folder: Option<&Path>,
    update: bool,
    list: Option<&Path>,
    json: bool,
) -> ExitCode {
    let trouble = |why: &str| {
        eprintln!("tracewarden: {why}");
        ExitCode::from(2)
    };
    if update {
        match packages::update() {
            // The comparison comes next, and says how it went.
            Ok(said) if !json => {
                let _ = print(&said);
            }
            Ok(_) => {}
            Err(why) => return trouble(&why),
        }
    }
    match packages::check(folder, list) {
        Ok(checked) => {
            let printed = print(&if json {
                packages::render_json(&checked)
            } else {
                packages::render_text(&checked)
            });
            if checked.bad.is_empty() {
                printed
            } else {
                ExitCode::FAILURE
            }
        }
        Err(why) => trouble(&packages::render_trouble(&why)),
    }
}

/// Runs `tracewarden clean`, and gives what to print; `None` if the answer was no.
fn clean_or_list(command: &Command) -> Result<Option<String>, String> {
    let Command::Clean {
        alert,
        set_aside,
        all,
        back,
        json,
        window,
        socket,
    } = command
    else {
        return Ok(None);
    };
    if let Some(id) = back {
        let asks = || {
            let found = clean::list()?.into_iter().find(|aside| aside.id == *id);
            found.map_or(Ok(true), |aside| system::asks_to_put_back(&aside.place))
        };
        return after_a_yes(*window, asks, || {
            clean::put_back(id).map(|aside| format!("Back where it was: {}\n", aside.place))
        });
    }
    let Some(alert) = alert else {
        let all = clean::list()?;
        return Ok(Some(if *json {
            clean::to_json(&all)
        } else {
            clean::render_aside(&all)
        }));
    };
    let looked = clean::of_alert(socket, *alert)?;
    if !all && set_aside.is_empty() {
        return Ok(Some(if *json {
            clean::to_json(&looked)
        } else {
            clean::render_looked(&looked, tw_os::is_admin())
        }));
    }
    let asks = || {
        let places = looked.items.iter();
        let places = places.filter(|item| set_aside.contains(&item.id));
        system::asks_to_set_aside(&places.map(|item| &*item.place).collect::<Vec<_>>())
    };
    after_a_yes(*window, asks, || {
        let done = clean::render_done(&clean::set_aside(&looked, set_aside)?)?;
        let left = match all {
            true => clean::render_left(&looked, tw_os::is_admin()),
            false => String::new(),
        };
        Ok(done + &left)
    })
}

/// Runs `tracewarden stopping`, and gives what to print; `None` if the answer was no.
fn stopping_or_how(command: &Command) -> Result<Option<String>, String> {
    let Command::Stopping {
        want,
        threat,
        window,
        json,
        file,
        socket,
    } = command
    else {
        return Ok(None);
    };
    let ask = || status::fetch(socket).map(|found| found.pauses);
    let Some(want) = want else {
        let pauses = ask().map_err(|error| error.to_string())?;
        return Ok(Some(if *json {
            stopping::render_json(&pauses)
        } else {
            stopping::render_text(&pauses)
        }));
    };
    let threats = match threat {
        Some(WhichThreat::Ransomware) => vec![Threat::Ransomware],
        Some(WhichThreat::Theft) => vec![Threat::Theft],
        None => Threat::ALL.to_vec(),
    };
    let is_real = *want == WantOfStopping::On;
    let asks = || system::asks_to_choose(&threats, is_real);
    after_a_yes(*window, asks, || {
        let said = stopping::choose(file, &threats, is_real, ask().ok().as_ref())?;
        stopping::wait_for(&threats, is_real, || ask().ok());
        Ok(said)
    })
}

/// Runs `tracewarden approve`, and gives what to print; `None` if the answer was no.
fn approve_or_list(command: &Command) -> Result<Option<String>, String> {
    let Command::Approve {
        alert,
        right,
        tool,
        program,
        script,
        remove,
        yes,
        window,
        json,
        file,
        socket,
    } = command
    else {
        return Err("it is another command".to_owned());
    };
    if let Some(id) = remove {
        return approve::take_back(file, *id).map(Some);
    }
    let asked = match (alert, right, program) {
        (.., program) if tool.is_some() => {
            // Where it was seen: only to be shown.
            let named = tool.iter().find_map(|tool| file_path(tool.as_str()).ok());
            Asked {
                right: Right::Control,
                program: program.clone().or(named).ok_or("a tool has a name")?,
                script: None,
                tool: tool.clone(),
            }
        }
        (Some(seq), ..) => {
            let history = status::fetch_history(socket).map_err(|error| error.to_string())?;
            approve::of_alert(&history.alerts, *seq)?
        }
        (None, Some(right), Some(program)) => Asked {
            right: *right,
            program: program.clone(),
            script: script.clone(),
            tool: None,
        },
        (None, None, Some(_)) => {
            return Err("say what to allow it to, with --right".to_owned());
        }
        _ => {
            let approvals = approve::read(file);
            return Ok(Some(if *json {
                approve::render_json(&approvals)
            } else {
                approve::render_text(&approvals)
            }));
        }
    };
    let is_normal = if *window {
        system::confirms_in_a_window(&asked)?
    } else {
        *yes || confirms(&approve::describe(&asked)?)?
    };
    if !is_normal {
        return Ok(None);
    }
    let said = approve::give(file, &asked)?;
    // It was stopped until now.
    let more = match &asked.tool {
        Some(tool) => {
            // What it starts as soon as it goes on would be stopped too.
            approve::wait_for(tool, || Some(status::fetch(socket).ok()?.approvals));
            pauses::let_go(tool)?
        }
        None => String::new(),
    };
    Ok(Some(said + &more))
}

/// Shows `what`, and asks whether it is normal.
fn confirms(what: &str) -> Result<bool, String> {
    let failed = |error: io::Error| format!("cannot ask: {error}");
    if !io::stdin().is_terminal() {
        return Err("nobody is here to confirm: add --yes".to_owned());
    }
    write(&format!("{what}Is it normal? [y/N] ")).map_err(failed)?;
    let mut answer = String::new();
    io::stdin().read_line(&mut answer).map_err(failed)?;
    Ok(matches!(
        answer.trim().to_ascii_lowercase().as_str(),
        "y" | "yes" | "o" | "oui"
    ))
}

fn right(name: &str) -> Result<Right, String> {
    // A tool has it by its name: `--tool`.
    let mut all = Right::ALL
        .into_iter()
        .filter(|right| *right != Right::Control);
    all.clone()
        .find(|right| right.as_str() == name)
        .ok_or_else(|| {
            let names: Vec<_> = all.by_ref().map(Right::as_str).collect();
            format!("one of {}", names.join(", "))
        })
}

fn tool(name: &str) -> Result<ToolName, String> {
    let tool = ToolName::new(name).map_err(|error| error.to_string())?;
    if control::names().any(|known| control::is_a(&tool, known)) {
        return Ok(tool);
    }
    let names: Vec<_> = control::names().collect();
    Err(format!("one of {}", names.join(", ")))
}

fn file_path(path: &str) -> Result<FilePath, String> {
    FilePath::new(path).map_err(|error| error.to_string())
}

fn severity(name: &str) -> Result<Severity, String> {
    [
        Severity::Info,
        Severity::Low,
        Severity::Medium,
        Severity::High,
        Severity::Critical,
    ]
    .into_iter()
    .find(|severity| severity.as_str() == name)
    .ok_or_else(|| "one of info, low, medium, high, critical".to_owned())
}

/// Shows what is new until the reader leaves. Fails at once if `tw-core` does not answer at all,
/// unless it notifies: it then starts with the session, maybe before `tw-core`.
/// Says who uses the devices, as far as it can be known: what it cannot see is an error, after what it saw.
fn capture_now(json: bool) -> ExitCode {
    let Now { users, pipewire } = match capture::now() {
        Ok(now) => now,
        Err(error) => {
            eprintln!("tracewarden: {error}");
            return ExitCode::FAILURE;
        }
    };
    let printed = if json {
        print(&capture::render_json(&users))
    } else if users.is_empty() && pipewire.is_some() {
        // "Nothing" is more than what is known.
        ExitCode::SUCCESS
    } else {
        print(&capture::render_text(&users))
    };
    match pipewire {
        None => printed,
        Some(error) => {
            eprintln!("tracewarden: {error}. Programs that go through it are not known");
            ExitCode::FAILURE
        }
    }
}

fn watch(socket: &Path, least: Severity, notify: bool) -> ExitCode {
    session::run(socket, least, notify, write).unwrap_or_else(|error| failed_write(&error))
}

/// Prints `text`. A reader that leaves early, such as `less` or `head`, is not an error.
fn print(text: &str) -> ExitCode {
    match write(text) {
        Ok(()) => ExitCode::SUCCESS,
        Err(error) => failed_write(&error),
    }
}

fn write(text: &str) -> io::Result<()> {
    let mut out = io::stdout().lock();
    out.write_all(text.as_bytes())?;
    out.flush()
}

fn failed_write(error: &io::Error) -> ExitCode {
    if error.kind() == io::ErrorKind::BrokenPipe {
        return ExitCode::SUCCESS;
    }
    eprintln!("tracewarden: cannot write: {error}");
    ExitCode::FAILURE
}

#[cfg(test)]
mod tests {
    use clap::CommandFactory;

    use super::Cli;

    #[test]
    fn cli_definition_is_valid() {
        Cli::command().debug_assert();
    }
}
