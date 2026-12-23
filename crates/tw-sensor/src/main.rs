//! `tw-sensor`: the privileged Tracewarden collector (see the library documentation).
//!
//! Its sources are the system journal, for logins (ADR 0014), and a heartbeat (ADR 0009). It
//! connects to `tw-core`, keeps reconnecting, reports dropped events at most every 10 seconds,
//! and stops on SIGTERM or SIGINT. Logs go to stderr without colours; they carry only the
//! sensor's own values (paths from its flags, counters, system errors), never text received from
//! elsewhere. `journalctl` writes its own errors to the same stderr.

use std::process::ExitCode;
use std::time::{Duration, Instant};

use signal_hook::consts::{SIGINT, SIGTERM};
use signal_hook::iterator::Signals;
use tw_sensor::cli::{self, Options, Run, USAGE};
use tw_sensor::client::{Client, ClientConfig};
use tw_sensor::heartbeat::Heartbeat;
use tw_sensor::journald::{Journald, JournaldConfig};
use tw_sensor::store::Store;

/// How often the main thread checks for signals and dropped events.
const TICK: Duration = Duration::from_millis(200);

/// Least time between two warnings about dropped events.
const DROP_REPORT_INTERVAL: Duration = Duration::from_secs(10);

fn main() -> ExitCode {
    match cli::parse(std::env::args_os().skip(1)) {
        Ok(Run::Sensor(options)) => run(options),
        Ok(Run::Help) => {
            println!("{USAGE}");
            ExitCode::SUCCESS
        }
        Ok(Run::Version) => {
            println!("tw-sensor {}", env!("CARGO_PKG_VERSION"));
            ExitCode::SUCCESS
        }
        // `Run` may grow; an unknown request is a usage error.
        Ok(_) => ExitCode::from(2),
        Err(error) => {
            eprintln!("tw-sensor: {error}\n\n{USAGE}");
            ExitCode::from(2)
        }
    }
}

fn run(options: Options) -> ExitCode {
    tracing_subscriber::fmt()
        .with_ansi(false)
        .with_writer(std::io::stderr)
        .init();
    match serve(options) {
        Ok(()) => ExitCode::SUCCESS,
        Err(error) => {
            tracing::error!(%error, "tw-sensor failed");
            ExitCode::FAILURE
        }
    }
}

fn serve(options: Options) -> Result<(), Box<dyn std::error::Error>> {
    // Registered first, so a signal arriving during start-up is not lost.
    let mut signals = Signals::new([SIGTERM, SIGINT])?;
    // Refused before anything starts: a sensor that watches less than asked must not look fine.
    let store = options.state_dir.as_deref().map(Store::open).transpose()?;
    let client = Client::start(ClientConfig::new(options.socket))?;
    let heartbeat = Heartbeat::for_this_process()?.spawn(client.sender(), options.heartbeat)?;
    tracing::info!(
        version = env!("CARGO_PKG_VERSION"),
        heartbeat_secs = options.heartbeat.as_secs(),
        journald = store.is_some(),
        "tw-sensor started"
    );
    let journald = store
        .map(|store| Journald::start(JournaldConfig::default(), store, client.sender()))
        .transpose()?;

    let mut reported_drops = 0;
    let mut last_report = Instant::now();
    loop {
        if let Some(signal) = signals.pending().next() {
            tracing::info!(signal, "stopping");
            break;
        }
        let dropped = client.stats().dropped;
        if dropped > reported_drops && last_report.elapsed() >= DROP_REPORT_INTERVAL {
            tracing::warn!(
                dropped,
                since_last_report = dropped - reported_drops,
                "events dropped: tw-core is absent or too slow"
            );
            reported_drops = dropped;
            last_report = Instant::now();
        }
        std::thread::sleep(TICK);
    }

    heartbeat.stop();
    if let Some(journald) = journald {
        journald.stop();
    }
    let stats = client.stop();
    tracing::info!(
        sent = stats.sent,
        dropped = stats.dropped,
        lost = stats.lost,
        unsent = stats.queued(),
        "tw-sensor stopped"
    );
    Ok(())
}
