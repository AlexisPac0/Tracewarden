//! `tw-act`: the privileged Tracewarden actuator (see the library documentation).
//!
//! `tw-act [SOCKET]`. It reads no file of configuration: `tw-core` says what is a simulation, and what is never done is in the code.

use std::path::PathBuf;
use std::process::ExitCode;

use signal_hook::consts::{SIGINT, SIGTERM};
use signal_hook::iterator::Signals;
use tw_act::{Actor, link};

const USAGE: &str = "\
Usage: tw-act [SOCKET]

Pauses a process when tw-core asks, after checks of its own (ADR 0030).

  SOCKET           socket of tw-core, an absolute path (default /run/tracewarden/act.sock)
  -h, --help       show this help
  -V, --version    show the version";

fn main() -> ExitCode {
    let mut args = std::env::args_os().skip(1);
    let socket = match (args.next(), args.next()) {
        (None, _) => PathBuf::from(link::DEFAULT_SOCKET),
        (Some(flag), None) if flag == "-h" || flag == "--help" => {
            println!("{USAGE}");
            return ExitCode::SUCCESS;
        }
        (Some(flag), None) if flag == "-V" || flag == "--version" => {
            println!("tw-act {}", env!("CARGO_PKG_VERSION"));
            return ExitCode::SUCCESS;
        }
        (Some(path), None) if PathBuf::from(&path).is_absolute() => PathBuf::from(path),
        _ => {
            eprintln!("{USAGE}");
            return ExitCode::from(2);
        }
    };
    tracing_subscriber::fmt()
        .with_ansi(false)
        .with_writer(std::io::stderr)
        .init();
    let mut signals = match Signals::new([SIGTERM, SIGINT]) {
        Ok(signals) => signals,
        Err(error) => {
            tracing::error!(%error, "tw-act cannot start");
            return ExitCode::FAILURE;
        }
    };
    // Nothing is left half done: a request is one signal.
    std::thread::spawn(move || {
        if signals.forever().next().is_some() {
            std::process::exit(0);
        }
    });
    tracing::info!(version = env!("CARGO_PKG_VERSION"), "tw-act started");
    link::run(&socket, &mut Actor::default())
}
