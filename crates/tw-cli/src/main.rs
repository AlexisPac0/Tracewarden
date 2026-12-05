//! `tracewarden`: the command-line interface.
//!
//! Every subcommand already exists so the interface can be reviewed early; each one says which
//! roadmap phase brings it to life.

use std::process::ExitCode;

use clap::{Parser, Subcommand};

/// See every access, trace every attack.
#[derive(Debug, Parser)]
#[command(name = "tracewarden", version)]
struct Cli {
    #[command(subcommand)]
    command: Command,
}

#[derive(Debug, Subcommand)]
enum Command {
    /// Show the state of the machine and of the Tracewarden daemon.
    Status,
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
            Self::Status => "P0",
            Self::Audit | Self::Learn { .. } => "P1",
            Self::Hunt => "P2",
            Self::Lab => "P3",
        }
    }
}

fn main() -> ExitCode {
    let cli = Cli::parse();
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
