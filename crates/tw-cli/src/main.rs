//! `tracewarden`: the command-line interface.
//!
//! Every subcommand already exists so the interface can be reviewed early; those not built yet
//! say which roadmap phase brings them to life.
//!
//! Exit codes: 0 on success, 1 when the command fails, 2 for a usage error.

use std::io::{self, IsTerminal as _, Write as _};
use std::path::PathBuf;
use std::process::ExitCode;

use clap::{Parser, Subcommand};
use tw_cli::{learn, status};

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
    /// Run an on-demand audit and print a security score out of 100.
    Audit,
    /// Hunt for signs of a past compromise: persistence, rootkits, modified binaries.
    Hunt,
    /// Explain an attack: what happened, how it works, how to defend. Lists the sheets if no
    /// topic is given.
    Learn {
        /// A topic such as `ssh-bruteforce`, or the ID an alert shows, such as `TW-IDN-002`.
        topic: Option<String>,
    },
    /// Run safe attack simulations against allowed lab targets.
    Lab,
}

impl Command {
    /// Roadmap phase that implements the command.
    const fn phase(&self) -> &'static str {
        match self {
            Self::Status { .. } => "P0",
            Self::Audit | Self::Learn { .. } => "P1",
            Self::Hunt => "P2",
            Self::Lab => "P3",
        }
    }
}

fn main() -> ExitCode {
    let cli = Cli::parse();
    if let Command::Learn { topic } = &cli.command {
        return match topic.as_deref().map(learn::find).transpose() {
            Ok(None) => print(&learn::list()),
            Ok(Some(sheet)) => {
                let bold = io::stdout().is_terminal() && std::env::var_os("NO_COLOR").is_none();
                print(&learn::render(sheet, bold))
            }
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

/// Prints `text`. A reader that leaves early, such as `less` or `head`, is not an error.
fn print(text: &str) -> ExitCode {
    let mut out = io::stdout().lock();
    match out.write_all(text.as_bytes()).and_then(|()| out.flush()) {
        Ok(()) => ExitCode::SUCCESS,
        Err(error) if error.kind() == io::ErrorKind::BrokenPipe => ExitCode::SUCCESS,
        Err(error) => {
            eprintln!("tracewarden: cannot write: {error}");
            ExitCode::FAILURE
        }
    }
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
