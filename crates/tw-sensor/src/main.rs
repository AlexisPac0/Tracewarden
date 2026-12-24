//! `tw-sensor`: the privileged Tracewarden collector (see the library documentation).
//!
//! On Linux, its sources are the system journal, for logins (ADR 0014), the files that matter (ADR 0017), who
//! opens secrets (ADR 0022), files turned to noise (ADR 0029), who opens the webcams (ADR 0023), which programs start (ADR 0027), who waits on a port
//! (ADR 0024), programs with more rights (ADR 0025), the access logs of web servers (ADR 0018) and a heartbeat (ADR 0009).
//! On Windows, they are its event log (ADR 0032) and the heartbeat.
//! It connects to `tw-core`, keeps reconnecting, reports dropped events at most every 10 seconds,
//! and stops on SIGTERM or SIGINT, or when the manager of services of Windows asks. Logs go to stderr without colours, or to a file when it is a service of
//! Windows; they carry only the
//! sensor's own values (paths from its flags, counters, system errors), never text received from
//! elsewhere. `journalctl` writes its own errors to the same stderr.

#[cfg_attr(unix, path = "main/linux.rs")]
#[cfg_attr(windows, path = "main/windows.rs")]
mod system;

use std::process::ExitCode;
use std::time::{Duration, Instant};

use tw_sensor::cli::{self, Run, USAGE};
use tw_sensor::client::Client;

/// How often the main thread checks whether to stop, and for dropped events.
const TICK: Duration = Duration::from_millis(200);

/// Least time between two warnings about dropped events.
const DROP_REPORT_INTERVAL: Duration = Duration::from_secs(10);

fn main() -> ExitCode {
    match cli::parse(std::env::args_os().skip(1)) {
        Ok(Run::Sensor(options)) => system::run(options),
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

/// Tells of dropped events, not more often than [`DROP_REPORT_INTERVAL`].
struct Drops {
    reported: u64,
    last_report: Instant,
}

impl Drops {
    fn new() -> Self {
        Self {
            reported: 0,
            last_report: Instant::now(),
        }
    }

    fn look(&mut self, client: &Client) {
        let dropped = client.stats().dropped;
        if dropped > self.reported && self.last_report.elapsed() >= DROP_REPORT_INTERVAL {
            tracing::warn!(
                dropped,
                since_last_report = dropped - self.reported,
                "events dropped: tw-core is absent or too slow"
            );
            self.reported = dropped;
            self.last_report = Instant::now();
        }
    }
}

/// Stops the client, and tells what became of the events.
fn stop(client: Client) {
    let stats = client.stop();
    tracing::info!(
        sent = stats.sent,
        dropped = stats.dropped,
        lost = stats.lost,
        unsent = stats.queued(),
        "tw-sensor stopped"
    );
}
