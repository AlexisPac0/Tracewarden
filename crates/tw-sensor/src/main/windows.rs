//! The sensor on Windows: a service, or a program in a terminal.

use std::path::PathBuf;
use std::process::ExitCode;
use std::sync::Arc;

use tw_os::places;
use tw_os::service::{self, Way};
use tw_os::stop::Stop;
use tw_sensor::arrivals::Arrivals;
use tw_sensor::cli::Options;
use tw_sensor::client::{Client, ClientConfig};
use tw_sensor::detour::Detours;
use tw_sensor::eventlog::{EventLog, Wanted};
use tw_sensor::extensions::Extensions;
use tw_sensor::firewall::Firewall;
use tw_sensor::heartbeat::Heartbeat;
use tw_sensor::homes::{self, Homes};
use tw_sensor::packages::Packages;
use tw_sensor::skills::Skills;
use tw_sensor::store::Store;
use tw_sensor::typed::Typed;

use super::{Drops, TICK};

/// The log of the service, in the directory of its state.
const LOG: &str = "tw-sensor.log";

pub(super) fn run(options: Options) -> ExitCode {
    match service::run(move |stop, way| serve(options, stop, way)) {
        Ok(true) => ExitCode::SUCCESS,
        Ok(false) => ExitCode::FAILURE,
        Err(error) => {
            eprintln!("tw-sensor: cannot listen to requests to stop: {error}");
            ExitCode::FAILURE
        }
    }
}

fn serve(options: Options, stop: &Stop, way: Way) -> bool {
    // Refused before anything starts, and before a log is written there.
    let store = Store::open(&options.state_dir);
    let logs = tracing_subscriber::fmt().with_ansi(false);
    match way {
        Way::Console => logs.with_writer(std::io::stderr).init(),
        Way::Service => {
            let log = match &store {
                Ok(_) => service::log_file(&options.state_dir.join(LOG)),
                Err(_) => return false,
            };
            match log {
                Ok(log) => logs.with_writer(Arc::new(log)).init(),
                Err(_) => return false,
            }
        }
    }
    let watched = store
        .map_err(Into::into)
        .and_then(|store| watch(options, store, stop));
    if let Err(error) = &watched {
        tracing::error!(%error, "tw-sensor failed");
    }
    watched.is_ok()
}

fn watch(options: Options, store: Store, stop: &Stop) -> Result<(), Box<dyn std::error::Error>> {
    let mut config = ClientConfig::new(options.socket);
    config.approvals = Some(PathBuf::from(places::APPROVALS));
    let client = Client::start(config)?;
    let heartbeat = Heartbeat::for_this_process()?.spawn(client.sender(), options.heartbeat)?;
    tracing::info!(
        version = tw_os::VERSION,
        heartbeat_secs = options.heartbeat.as_secs(),
        eventlog = options.eventlog,
        homes = options.homes,
        ports = options.ports,
        connections = options.connections,
        listeners = options.listeners,
        extensions = options.extensions,
        firewall = options.firewall,
        detour = options.detour,
        work = options.work,
        downloads = options.downloads,
        skills = options.skills,
        packages = options.packages,
        typed = options.typed,
        "tw-sensor started"
    );
    let skills = options
        .skills
        .then(|| Skills::start(homes::of_people(), client.sender()))
        .transpose()?;
    let packages = options
        .packages
        .then(|| Packages::start(homes::of_people(), client.sender()))
        .transpose()?;
    let homes = options
        .homes
        .then(|| {
            Homes::start(
                store.clone(),
                Arrivals {
                    skills: skills.as_ref().map(Skills::teller),
                    packages: packages.as_ref().map(Packages::teller),
                },
                client.sender(),
            )
        })
        .transpose()?;
    let firewall = options
        .firewall
        .then(|| Firewall::start(PathBuf::from(r"C:\"), store.clone(), client.sender()))
        .transpose()?;
    let detour = options
        .detour
        .then(|| Detours::start(PathBuf::from(r"C:\"), store.clone(), client.sender()))
        .transpose()?;
    let eventlog = options
        .eventlog
        .then(|| {
            let wanted = Wanted {
                homes: options.homes,
                ports: options.ports,
                connections: options.connections,
                listeners: options.listeners,
                control: true,
                work: options.work,
                downloads: options.downloads,
            };
            EventLog::start(store, wanted, client.sender())
        })
        .transpose()?;
    let extensions = options
        .extensions
        .then(|| Extensions::start(PathBuf::from(r"C:\"), client.sender()))
        .transpose()?;
    let typed = options
        .typed
        .then(|| Typed::start(PathBuf::from(r"C:\"), client.sender()))
        .transpose()?;
    let mut drops = Drops::new();
    while !stop.asked() {
        drops.look(&client);
        std::thread::sleep(TICK);
    }
    tracing::info!("stopping");
    heartbeat.stop();
    if let Some(homes) = homes {
        homes.stop();
    }
    if let Some(skills) = skills {
        skills.stop();
    }
    if let Some(packages) = packages {
        packages.stop();
    }
    if let Some(firewall) = firewall {
        firewall.stop();
    }
    if let Some(extensions) = extensions {
        extensions.stop();
    }
    if let Some(detour) = detour {
        detour.stop();
    }
    if let Some(typed) = typed {
        typed.stop();
    }
    if let Some(eventlog) = eventlog {
        eventlog.stop();
    }
    super::stop(client);
    Ok(())
}
