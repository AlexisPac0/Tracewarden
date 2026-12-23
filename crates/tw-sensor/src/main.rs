//! `tw-sensor`: the privileged Tracewarden collector (see the library documentation).
//!
//! Its sources are the system journal, for logins (ADR 0014), the files that matter (ADR 0017), who
//! opens secrets (ADR 0022), files turned to noise (ADR 0029), who opens the webcams (ADR 0023), which programs start (ADR 0027), who waits on a port
//! (ADR 0024), programs with more rights (ADR 0025), the access logs of web servers (ADR 0018) and a heartbeat (ADR 0009).
//! It connects to `tw-core`, keeps reconnecting, reports dropped events at most every 10 seconds,
//! and stops on SIGTERM or SIGINT. Logs go to stderr without colours; they carry only the
//! sensor's own values (paths from its flags, counters, system errors), never text received from
//! elsewhere. `journalctl` writes its own errors to the same stderr.

use std::process::ExitCode;
use std::time::{Duration, Instant};

use signal_hook::consts::{SIGINT, SIGTERM};
use signal_hook::iterator::Signals;
use tw_sensor::capture::{Capture, CaptureConfig, Lines};
use tw_sensor::cli::{self, Options, Run, USAGE};
use tw_sensor::client::{Client, ClientConfig};
use tw_sensor::exec::{Exec, Probes, Recent};
use tw_sensor::files::{Files, FilesConfig};
use tw_sensor::heartbeat::Heartbeat;
use tw_sensor::journald::{Journald, JournaldConfig};
use tw_sensor::ports::{Ports, PortsConfig};
use tw_sensor::privileged::{Privileged, PrivilegedConfig};
use tw_sensor::rights;
use tw_sensor::secrets::{Gate, Secrets, SecretsConfig};
use tw_sensor::store::Store;
use tw_sensor::watchdog::Watchdog;
use tw_sensor::web::{Web, WebConfig};
use tw_sensor::writes::{Closings, Writes, WritesConfig};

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
    // Before any thread starts: the calls that take nearly all of root, then the end of that right.
    let gate = options.secrets.then(Gate::open);
    let closings = options.writes.then(Closings::of_homes);
    let lines = options.capture.then(Lines::open);
    let probes = options.exec.then(Probes::load);
    rights::give_up_those_of_the_start()
        .map_err(|error| format!("cannot give up the rights of the start: {error}"))?;
    let gate = match gate.transpose() {
        Ok(gate) => gate,
        Err(error) => {
            tracing::error!(%error, "who opens passwords and private keys is NOT WATCHED");
            None
        }
    };
    let closings = match closings.transpose() {
        Ok(closings) => closings,
        Err(error) => {
            tracing::error!(%error, "files turned to noise are NOT WATCHED");
            None
        }
    };
    let lines = match lines.transpose() {
        Ok(lines) => lines,
        Err(error) => {
            tracing::error!(%error, "who opens the webcams and the microphones is NOT WATCHED");
            None
        }
    };
    let probes = match probes.transpose() {
        Ok(probes) => probes,
        Err(error) => {
            tracing::error!(%error, "which programs start is NOT WATCHED");
            None
        }
    };
    let mut watchdog = Watchdog::from_env()?;
    // Registered first, so a signal arriving during start-up is not lost.
    let mut signals = Signals::new([SIGTERM, SIGINT])?;
    // Refused before anything starts: a sensor that watches less than asked must not look fine.
    let store =
        (options.journald || options.files || options.ports || options.privileged || options.web)
            .then(|| Store::open(&options.state_dir))
            .transpose()?;
    let client = Client::start(ClientConfig::new(options.socket))?;
    let heartbeat = Heartbeat::for_this_process()?.spawn(client.sender(), options.heartbeat)?;
    tracing::info!(
        version = env!("CARGO_PKG_VERSION"),
        heartbeat_secs = options.heartbeat.as_secs(),
        journald = options.journald,
        files = options.files,
        secrets = gate.is_some(),
        writes = closings.is_some(),
        capture = lines.is_some(),
        exec = probes.is_some(),
        ports = options.ports,
        privileged = options.privileged,
        web = options.web,
        "tw-sensor started"
    );
    let files = store
        .clone()
        .filter(|_| options.files)
        .map(|store| Files::start(FilesConfig::default(), store, client.sender()))
        .transpose()?;
    let ports = store
        .clone()
        .filter(|_| options.ports)
        .map(|store| Ports::start(PortsConfig::default(), store, client.sender()))
        .transpose()?;
    let privileged = store
        .clone()
        .filter(|_| options.privileged)
        .map(|store| Privileged::start(PrivilegedConfig::default(), store, client.sender()))
        .transpose()?;
    let web = store
        .clone()
        .filter(|_| options.web)
        .map(|store| {
            let mut config = WebConfig::default();
            config.logs = options.web_logs;
            Web::start(config, store, client.sender())
        })
        .transpose()?;
    let secrets = gate
        .map(|gate| Secrets::start(SecretsConfig::default(), gate, client.sender()))
        .transpose()?;
    let capture = lines
        .map(|lines| Capture::start(CaptureConfig::default(), lines, client.sender()))
        .transpose()?;
    let recent = Recent::default();
    let exec = probes
        .map(|probes| Exec::start(probes, client.sender(), recent.clone()))
        .transpose()?;
    let writes = closings
        .map(|closings| Writes::start(WritesConfig::default(), closings, recent, client.sender()))
        .transpose()?;
    let journald = store
        .filter(|_| options.journald)
        .map(|store| Journald::start(JournaldConfig::default(), store, client.sender()))
        .transpose()?;

    let mut reported_drops = 0;
    let mut last_report = Instant::now();
    let mut stall_reported = false;
    loop {
        if let Some(signal) = signals.pending().next() {
            tracing::info!(signal, "stopping");
            break;
        }
        if secrets.as_ref().is_some_and(Secrets::is_stuck) {
            // Programs wait for an answer that does not come: only the end of this process frees them.
            tracing::error!("nobody answers about secrets any more: starting again");
            std::process::exit(1);
        }
        if let Some(watchdog) = &mut watchdog {
            watchdog.alive();
        }
        let stalled = files.as_ref().is_some_and(Files::is_stalled);
        if stalled && !stall_reported {
            tracing::error!("files are not watched any more: one of them does not answer");
        }
        stall_reported = stalled;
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
    if let Some(files) = files {
        files.stop();
    }
    if let Some(privileged) = privileged {
        privileged.stop();
    }
    if let Some(ports) = ports {
        ports.stop();
    }
    if let Some(capture) = capture {
        capture.stop();
    }
    if let Some(writes) = writes {
        writes.stop();
    }
    if let Some(exec) = exec {
        exec.stop();
    }
    if let Some(secrets) = secrets {
        secrets.stop();
    }
    if let Some(web) = web {
        web.stop();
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
