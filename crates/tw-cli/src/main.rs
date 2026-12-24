//! `tracewarden`: the command-line interface.
//!
//! Every subcommand already exists so the interface can be reviewed early; those not built yet
//! say which roadmap phase brings them to life.
//!
//! Exit codes: 0 on success, 1 when the command fails, 2 for a usage error.

use std::io::{self, IsTerminal as _, Write as _};
use std::path::{Path, PathBuf};
use std::process::ExitCode;
use std::time::Instant;

use clap::{Parser, Subcommand};
use tw_audit::Machine;
use tw_cli::learn::Language;
use tw_cli::notify::Notifier;
use tw_cli::watch::{self, News, Watcher};
use tw_cli::{audit, bans, devices, learn, notify, pauses, ports, status};
use tw_schema::Timestamp;
use tw_schema::alert::Severity;

/// What only one system has.
#[cfg_attr(unix, path = "main/linux.rs")]
#[cfg_attr(windows, path = "main/windows.rs")]
mod system;

/// See every access, trace every attack.
#[derive(Debug, Parser)]
#[command(name = "tracewarden", version)]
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
    /// Show the programs paused because they were encrypting files, or that would have been, and how to resume or end them.
    Pauses {
        /// Print the list as JSON.
        #[arg(long)]
        json: bool,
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
    /// Show which programs use the webcam and the microphone now, PipeWire included. Run it in your own session,
    /// without sudo.
    Capture {
        /// Print the list as JSON.
        #[arg(long)]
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
    /// Hunt for signs of a past compromise: persistence, rootkits, modified binaries.
    Hunt,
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
    Lab,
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
            | Self::Capture { .. }
            | Self::Devices { .. }
            | Self::Ports { .. }
            | Self::Verify { .. }
            | Self::Learn { .. }
            | Self::Watch { .. } => "P1",
            Self::Hunt => "P2",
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
            None => Language::of_session(|name| std::env::var(name).ok()),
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
        return system::capture(*json);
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
                pauses::render_text(&found.pauses, pauses::is_paused)
            }),
            Err(error) => {
                eprintln!("tracewarden: {error}");
                ExitCode::FAILURE
            }
        };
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
        env!("CARGO_PKG_VERSION"),
        tw_schema::SCHEMA_VERSION,
        cli.command,
        cli.command.phase()
    );
    ExitCode::FAILURE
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
fn watch(socket: &Path, least: Severity, notify: bool) -> ExitCode {
    let mut notifier = match notify
        .then(|| Notifier::new(PathBuf::from(notify::PROGRAM)))
        .transpose()
    {
        Ok(notifier) => notifier,
        Err(error) => {
            eprintln!("tracewarden: {error}");
            return ExitCode::FAILURE;
        }
    };
    let mut watcher = Watcher::default();
    let mut answer = status::fetch(socket);
    if let (Err(error), None) = (&answer, &notifier) {
        eprintln!("tracewarden: {error}");
        return ExitCode::FAILURE;
    }
    let mut can_notify = true;
    let (session, mut early) = system::Session::start();
    loop {
        let mut news = watcher.look(&answer);
        news.append(&mut early);
        news.extend(session.heard().into_iter().map(News::from));
        news.retain(|news| news.is_at_least(least));
        for item in &news {
            // Not an alert: whoever reads those has no use for it.
            if matches!(item, News::Deaf(_)) {
                eprint!("tracewarden: {}", watch::render(item));
                continue;
            }
            if let Err(error) = write(&watch::render(item)) {
                return failed_write(&error);
            }
        }
        if let Some(notifier) = &mut notifier {
            let shown = notifier.show(&news, Instant::now());
            // Once per failure, not once per alert.
            if let (Err(error), true) = (&shown, can_notify) {
                eprintln!("tracewarden: {error}");
            }
            if !news.is_empty() {
                can_notify = shown.is_ok();
            }
        }
        std::thread::sleep(watch::INTERVAL);
        answer = status::fetch(socket);
    }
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
