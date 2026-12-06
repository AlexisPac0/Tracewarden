//! `tracewarden`: the command-line interface.
//!
//! Every subcommand already exists so the interface can be reviewed early; those not built yet
//! say which roadmap phase brings them to life.
//!
//! Exit codes: 0 on success, 1 when the command fails, 2 for a usage error.

use std::path::PathBuf;
use std::process::ExitCode;

use clap::{Parser, Subcommand};
use tw_cli::status;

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
    /// Open the learning sheet of an attack technique.
    Learn {
        /// Topic to learn about, for example `ssh-bruteforce`.
        topic: String,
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
    if let Command::Status { json, socket } = &cli.command {
        return match status::fetch(socket) {
            Ok(found) => {
                if *json {
                    print!("{}", status::render_json(&found));
                } else {
                    print!("{}", status::render_text(&found));
                }
                ExitCode::SUCCESS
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

#[cfg(test)]
mod tests {
    use clap::CommandFactory;

    use super::Cli;

    #[test]
    fn cli_definition_is_valid() {
        Cli::command().debug_assert();
    }
}
