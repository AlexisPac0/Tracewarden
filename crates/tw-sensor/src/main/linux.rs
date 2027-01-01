//! The sensor on Linux: all its sources, and the end of the rights of the start.

use std::os::unix::fs::MetadataExt as _;
use std::path::{Path, PathBuf};
use std::process::ExitCode;
use std::sync::Arc;

use signal_hook::consts::{SIGINT, SIGTERM};
use signal_hook::iterator::Signals;
use tw_os::pairs::Pairs;
use tw_os::places;
use tw_program::homes_of;
use tw_sensor::arrivals::Arrivals;
use tw_sensor::capture::{Capture, CaptureConfig, Lines};
use tw_sensor::cli::Options;
use tw_sensor::client::{Before, Client, ClientConfig};
use tw_sensor::connect::Connections;
use tw_sensor::detour::Detours;
use tw_sensor::exec::{Exec, Probes, Recent, Tale};
use tw_sensor::extensions::Extensions;
use tw_sensor::files::{Files, FilesConfig};
use tw_sensor::firewall::Firewall;
use tw_sensor::heartbeat::Heartbeat;
use tw_sensor::journald::{Journald, JournaldConfig};
use tw_sensor::packages::Packages;
use tw_sensor::ports::{Ports, PortsConfig};
use tw_sensor::privileged::{Privileged, PrivilegedConfig};
use tw_sensor::rights;
use tw_sensor::secrets::{Gate, Secrets, SecretsConfig};
use tw_sensor::skills::Skills;
use tw_sensor::store::Store;
use tw_sensor::watchdog::Watchdog;
use tw_sensor::web::{Web, WebConfig};
use tw_sensor::work::Worked;
use tw_sensor::writes::{Closings, Writes, WritesConfig};

use super::{Drops, TICK};

pub(super) fn run(options: Options) -> ExitCode {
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

/// The home of each person of this machine, with the number of its owner.
fn homes_of_people() -> Vec<(PathBuf, u32)> {
    let homes = homes_of(Path::new("/")).into_iter().map(PathBuf::from);
    let owner = |home: PathBuf| {
        let uid = std::fs::metadata(&home).ok()?.uid();
        Some((home, uid))
    };
    homes.filter_map(owner).collect()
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
    let mut probes = match probes.transpose() {
        Ok(probes) => probes,
        Err(error) => {
            tracing::error!(%error, "which programs start is NOT WATCHED");
            None
        }
    };
    let line = probes
        .as_mut()
        .filter(|_| options.connections)
        .and_then(Probes::line);
    let mut watchdog = Watchdog::from_env()?;
    // Registered first, so a signal arriving during start-up is not lost.
    let mut signals = Signals::new([SIGTERM, SIGINT])?;
    // Refused before anything starts: a sensor that watches less than asked must not look fine.
    let store = (options.journald
        || options.files
        || options.ports
        || options.privileged
        || options.web
        || options.firewall
        || options.detour
        || probes.is_some())
    .then(|| Store::open(&options.state_dir))
    .transpose()?;
    let mut config = ClientConfig::new(options.socket);
    config.approvals = Some(PathBuf::from(places::APPROVALS));
    let client = Client::start(config)?;
    let heartbeat = Heartbeat::for_this_process()?.spawn(client.sender(), options.heartbeat)?;
    tracing::info!(
        version = tw_os::VERSION,
        heartbeat_secs = options.heartbeat.as_secs(),
        journald = options.journald,
        files = options.files,
        secrets = gate.is_some(),
        writes = closings.is_some(),
        capture = lines.is_some(),
        exec = probes.is_some(),
        connections = line.is_some(),
        ports = options.ports,
        privileged = options.privileged,
        extensions = options.extensions,
        firewall = options.firewall,
        detour = options.detour,
        work = options.work,
        downloads = options.downloads,
        skills = options.skills,
        packages = options.packages,
        web = options.web,
        "tw-sensor started"
    );
    let recent = Recent::default();
    // From here on, who did each thing is told before it.
    let tale: Option<Arc<dyn Before>> = match probes.is_some() {
        true => Some(Arc::new(Tale::new(recent.clone())?)),
        false => None,
    };
    let sender = || match &tale {
        Some(tale) => client.sender().after(Arc::clone(tale)),
        None => client.sender(),
    };
    let files = store
        .clone()
        .filter(|_| options.files)
        .map(|store| Files::start(FilesConfig::default(), store, sender()))
        .transpose()?;
    let ports = store
        .clone()
        .filter(|_| options.ports)
        .map(|store| Ports::start(PortsConfig::default(), store, sender()))
        .transpose()?;
    let privileged = store
        .clone()
        .filter(|_| options.privileged)
        .map(|store| Privileged::start(PrivilegedConfig::default(), store, sender()))
        .transpose()?;
    let extensions = options
        .extensions
        .then(|| Extensions::start(PathBuf::from("/"), sender()))
        .transpose()?;
    let firewall = store
        .clone()
        .filter(|_| options.firewall)
        .map(|store| Firewall::start(PathBuf::from("/"), store, sender()))
        .transpose()?;
    let detour = store
        .clone()
        .filter(|_| options.detour)
        .map(|store| Detours::start(PathBuf::from("/"), store, sender()))
        .transpose()?;
    let web = store
        .clone()
        .filter(|_| options.web)
        .map(|store| {
            let mut config = WebConfig::default();
            config.logs = options.web_logs;
            Web::start(config, store, sender())
        })
        .transpose()?;
    let work = options.work.then(|| Worked::start(sender())).transpose()?;
    // Who opens a secret and goes to the Internet.
    let pairs = Pairs::default();
    let secrets = gate
        .map(|gate| {
            let mut config = SecretsConfig::default();
            config.recent = recent.clone();
            Secrets::start(config, gate, sender(), pairs.clone())
        })
        .transpose()?;
    let capture = lines
        .map(|lines| {
            let mut config = CaptureConfig::default();
            config.recent = recent.clone();
            Capture::start(config, lines, sender())
        })
        .transpose()?;
    let skills = options
        .skills
        .then(|| Skills::start(homes_of_people(), sender()))
        .transpose()?;
    let packages = options
        .packages
        .then(|| Packages::start(homes_of_people(), sender()))
        .transpose()?;
    let exec = probes
        .map(|probes| {
            Exec::start(
                probes,
                store.clone(),
                options.downloads,
                skills.as_ref().map(Skills::teller),
                sender(),
                recent.clone(),
            )
        })
        .transpose()?;
    let connections = store
        .clone()
        .zip(line)
        .map(|(store, line)| Connections::start(line, recent.clone(), store, sender(), pairs))
        .transpose()?;
    let writes = closings
        .map(|closings| {
            Writes::start(
                WritesConfig::default(),
                closings,
                recent,
                Arrivals {
                    skills: skills.as_ref().map(Skills::teller),
                    packages: packages.as_ref().map(Packages::teller),
                },
                sender(),
            )
        })
        .transpose()?;
    let journald = store
        .filter(|_| options.journald)
        .map(|store| Journald::start(JournaldConfig::default(), store, sender()))
        .transpose()?;

    let mut drops = Drops::new();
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
        drops.look(&client);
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
    if let Some(connections) = connections {
        connections.stop();
    }
    if let Some(exec) = exec {
        exec.stop();
    }
    if let Some(skills) = skills {
        skills.stop();
    }
    if let Some(packages) = packages {
        packages.stop();
    }
    if let Some(secrets) = secrets {
        secrets.stop();
    }
    if let Some(extensions) = extensions {
        extensions.stop();
    }
    if let Some(firewall) = firewall {
        firewall.stop();
    }
    if let Some(web) = web {
        web.stop();
    }
    if let Some(work) = work {
        work.stop();
    }
    if let Some(detour) = detour {
        detour.stop();
    }
    super::stop(client);
    Ok(())
}
