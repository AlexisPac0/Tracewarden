//! `tw-act`: the privileged Tracewarden actuator (see the library documentation).
//!
//! `tw-act [SOCKET]`. It reads no file of configuration: `tw-core` says what is a simulation, and what is never done is in the code.

use std::path::{Path, PathBuf};
use std::process::ExitCode;
use std::sync::Arc;
use std::thread;
use std::time::Duration;

use tw_act::{Actor, link};
use tw_os::places;
use tw_os::service::{self, Way};

const USAGE: &str = "\
Usage: tw-act [SOCKET]

Stops a process or cuts the network when tw-core asks, after checks of its own (ADR 0030, ADR 0035, ADR 0050, ADR 0051).

  SOCKET           socket of tw-core, an absolute path (default: where it is installed)
  -h, --help       show this help
  -V, --version    show the version";

/// How often it looks at whether to stop.
const TICK: Duration = Duration::from_millis(200);

fn main() -> ExitCode {
    let mut args = std::env::args_os().skip(1);
    let socket = match (args.next(), args.next()) {
        (None, _) => PathBuf::from(link::DEFAULT_SOCKET),
        (Some(flag), None) if flag == "-h" || flag == "--help" => {
            println!("{USAGE}");
            return ExitCode::SUCCESS;
        }
        (Some(flag), None) if flag == "-V" || flag == "--version" => {
            println!("tw-act {}", tw_os::VERSION);
            return ExitCode::SUCCESS;
        }
        (Some(path), None) if PathBuf::from(&path).is_absolute() => PathBuf::from(path),
        _ => {
            eprintln!("{USAGE}");
            return ExitCode::from(2);
        }
    };
    let ended = service::run(move |stop, way| {
        if let Err(error) = set_up_logs(way) {
            eprintln!("tw-act: cannot set up logging: {error}");
            return false;
        }
        tracing::info!(version = tw_os::VERSION, "tw-act started");
        #[cfg(windows)]
        if let Err(error) = tw_os::network::forget_old_cut() {
            tracing::error!(%error, "cannot see whether the network was cut before this machine started");
        }
        thread::spawn(move || link::run(&socket, &mut Actor::default()));
        // Nothing is left half done when it ends: a request is one act.
        while !stop.asked() {
            thread::sleep(TICK);
        }
        true
    });
    match ended {
        Ok(true) => ExitCode::SUCCESS,
        Ok(false) => ExitCode::FAILURE,
        Err(error) => {
            eprintln!("tw-act: cannot listen to requests to stop: {error}");
            ExitCode::FAILURE
        }
    }
}

fn set_up_logs(way: Way) -> std::io::Result<()> {
    let logs = tracing_subscriber::fmt().with_ansi(false);
    match way {
        Way::Console => logs.with_writer(std::io::stderr).init(),
        Way::Service => {
            let log = service::log_file(Path::new(places::ACT_LOG))?;
            logs.with_writer(Arc::new(log)).init();
        }
    }
    Ok(())
}
