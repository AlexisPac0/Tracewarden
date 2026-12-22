//! `tw-core`: the unprivileged Tracewarden daemon.
//!
//! Runs as the dedicated `tracewarden` user with no capabilities. It receives normalised events
//! from `tw-sensor`, evaluates rules, keeps the provenance graph and storage, serves the local
//! API, and sends signed action requests to `tw-act`. See `docs/ARCHITECTURE.md`.
//!
//! Status: events travel from the sensor socket through the bus to the journal (ADR 0009). On
//! SIGTERM or SIGINT it stops in order and syncs the journal a last time; if the journal becomes
//! unwritable it does the same and exits with an error.

use std::path::Path;
use std::process::ExitCode;
use std::time::Duration;

use signal_hook::consts::{SIGINT, SIGTERM};
use signal_hook::iterator::Signals;
use tw_core::cli::{self, Run, USAGE};
use tw_core::config::CoreConfig;
use tw_core::daemon::Daemon;

/// How often the main thread checks for signals and for a stopped storage thread.
const TICK: Duration = Duration::from_millis(200);

fn main() -> ExitCode {
    match cli::parse(std::env::args_os().skip(1)) {
        Ok(Run::Daemon { config }) => run(&config),
        Ok(Run::Help) => {
            println!("{USAGE}");
            ExitCode::SUCCESS
        }
        Ok(Run::Version) => {
            println!(
                "tw-core {} (schema {})",
                env!("CARGO_PKG_VERSION"),
                tw_engine::SUPPORTED_SCHEMA
            );
            ExitCode::SUCCESS
        }
        // `Run` may grow; an unknown request is a usage error.
        Ok(_) => ExitCode::from(2),
        Err(error) => {
            eprintln!("tw-core: {error}\n\n{USAGE}");
            ExitCode::from(2)
        }
    }
}

fn run(config_path: &Path) -> ExitCode {
    if let Err(error) = tw_core::logging::init() {
        eprintln!("tw-core: cannot set up logging: {error}");
        return ExitCode::FAILURE;
    }
    match serve(config_path) {
        Ok(true) => ExitCode::SUCCESS,
        Ok(false) => ExitCode::FAILURE,
        Err(error) => {
            tracing::error!(%error, "tw-core cannot start");
            ExitCode::FAILURE
        }
    }
}

/// Runs until a signal or a storage failure; returns whether everything ended well.
fn serve(config_path: &Path) -> Result<bool, Box<dyn std::error::Error>> {
    let config = CoreConfig::load(config_path)?;
    // Registered before anything starts, so a signal during start-up is not lost.
    let mut signals = Signals::new([SIGTERM, SIGINT])?;
    let daemon = Daemon::start(&config)?;
    tracing::info!(version = env!("CARGO_PKG_VERSION"), "tw-core started");

    let mut healthy = true;
    loop {
        if let Some(signal) = signals.pending().next() {
            tracing::info!(signal, "stopping");
            break;
        }
        if daemon.storage_stopped() {
            tracing::error!("the storage thread stopped; shutting down");
            healthy = false;
            break;
        }
        if daemon.engine_stopped() {
            tracing::error!("the engine thread stopped; shutting down");
            healthy = false;
            break;
        }
        std::thread::sleep(TICK);
    }

    let (counts, storage) = daemon.shutdown();
    tracing::info!(
        connections = counts.accepted,
        events = counts.events,
        faults = counts.faults(),
        refused = counts.refused_peer + counts.refused_busy,
        "sensor listener stopped"
    );
    match storage {
        Ok(report) => {
            tracing::info!(
                written = report.written,
                failed = report.failed,
                alerts = report.alerts_written,
                alerts_lost = report.alerts_lost,
                "journal closed"
            );
        }
        Err(error) => {
            tracing::error!(%error, "the journal could not be closed cleanly");
            healthy = false;
        }
    }
    Ok(healthy)
}
