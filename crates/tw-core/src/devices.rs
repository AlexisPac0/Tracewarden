//! What is plugged into USB (TW-PHY-001), read in `/sys`, which anyone can read (ADR 0020).
//!
//! A look each second. The kernel gives a device another number each time it is plugged, so one
//! unplugged and plugged again between two looks is seen. A device is told when two looks in a row found
//! the same thing, as drivers take a moment, and again if it can do more later.
//!
//! `usb` reads what the kernel shows. `known` remembers what was seen on this machine.

mod known;
mod usb;

use std::collections::BTreeMap;
use std::io;
use std::path::PathBuf;
use std::sync::mpsc::{self, RecvTimeoutError, Sender};
use std::thread::{self, JoinHandle};
use std::time::Duration;

use serde::Deserialize;
use tw_schema::{Action, Body, Device, Event, EventId, Hostname, Source, Timestamp};

use crate::EventBus;
use known::Known;

/// The source of the events this module builds.
pub const SOURCE: &str = "tw-core.usb";

/// Looks a device may take to settle before it is told as it is.
const MAX_UNSETTLED: u32 = 5;

/// Looks after which what a device can do is read again only one time in [`SLOW`].
const FAST: u32 = 10;

/// How rarely what a device can do is read, once it has been there for a while.
const SLOW: u32 = 10;

/// `[devices]`: what is plugged into this machine (ADR 0020).
#[derive(Debug, Clone, PartialEq, Eq, Deserialize)]
#[serde(default, deny_unknown_fields)]
#[non_exhaustive]
pub struct DevicesConfig {
    /// Whether to look at what is plugged into USB (default: yes).
    pub usb: bool,
    /// Where the devices seen are remembered (default `/var/lib/tracewarden/devices.json`).
    pub file: PathBuf,
    /// The folder where the kernel shows them. Not in the configuration file: Linux has one place.
    #[serde(skip)]
    pub sys: PathBuf,
    /// Time between two looks (1 s). Not in the configuration file either.
    #[serde(skip)]
    pub interval: Duration,
}

impl Default for DevicesConfig {
    fn default() -> Self {
        Self {
            usb: true,
            file: PathBuf::from("/var/lib/tracewarden/devices.json"),
            sys: PathBuf::from("/sys/bus/usb/devices"),
            interval: Duration::from_secs(1),
        }
    }
}

/// The running reader. Stop it with [`Devices::stop`]: it holds the bus.
#[derive(Debug)]
pub struct Devices {
    /// Dropped to stop the thread.
    stop: Sender<()>,
    thread: JoinHandle<()>,
}

impl Devices {
    /// Starts looking from a new thread, which publishes on `bus`; `None` if `config` says not to.
    ///
    /// # Errors
    ///
    /// Fails if the thread cannot be started.
    pub fn start(config: DevicesConfig, host: Hostname, bus: EventBus) -> io::Result<Option<Self>> {
        if !config.usb {
            return Ok(None);
        }
        let interval = config.interval;
        let mut watcher = Watcher::new(config, host)?;
        let (stop, stopped) = mpsc::channel::<()>();
        let thread = thread::Builder::new()
            .name("tw-core-devices".to_owned())
            .spawn(move || {
                loop {
                    for event in watcher.look() {
                        bus.publish(event);
                    }
                    // After the events: a crash in between tells a new device twice, never not at all.
                    watcher.save();
                    if stopped.recv_timeout(interval) != Err(RecvTimeoutError::Timeout) {
                        return;
                    }
                }
            })?;
        Ok(Some(Self { stop, thread }))
    }

    /// Stops looking, and lets go of the bus.
    pub fn stop(self) {
        drop(self.stop);
        if self.thread.join().is_err() {
            tracing::error!("the thread that looks at devices panicked");
        }
    }
}

/// What happened to a device: the `action` of its event.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum What {
    /// It was there when `tw-core` started.
    Found,
    Plugged,
    /// It can do more than it could.
    Changed,
    Unplugged,
}

impl What {
    fn as_str(self) -> &'static str {
        match self {
            Self::Found => "found",
            Self::Plugged => "plugged",
            Self::Changed => "changed",
            Self::Unplugged => "unplugged",
        }
    }
}

/// A device that is plugged in.
#[derive(Debug)]
struct Present {
    /// The number the kernel gave it.
    number: u32,
    /// What it was at the last look, or what was told of it.
    device: Device,
    is_told: bool,
    /// Whether it was there at the first look of this run.
    was_there: bool,
    /// How many times it was looked at.
    looks: u32,
}

struct Watcher {
    config: DevicesConfig,
    host: Hostname,
    source: Source,
    known: Known,
    /// Whether nothing was ever remembered: what is there at the first look was there before Tracewarden.
    first_run: bool,
    /// By port.
    present: BTreeMap<String, Present>,
    looked: bool,
    /// Whether the last look, or the last write, failed, so that a failure is reported once.
    look_failed: bool,
    save_failed: bool,
}

impl Watcher {
    fn new(config: DevicesConfig, host: Hostname) -> io::Result<Self> {
        let before = known::load(&config.file);
        Ok(Self {
            source: Source::new(SOURCE).map_err(io::Error::other)?,
            host,
            first_run: before.is_none(),
            known: before.unwrap_or_default(),
            config,
            present: BTreeMap::new(),
            looked: false,
            look_failed: false,
            save_failed: false,
        })
    }

    /// Looks at what is plugged in, and returns what happened since the last look.
    fn look(&mut self) -> Vec<Event> {
        let ports = match usb::ports(&self.config.sys) {
            Ok(ports) => ports,
            Err(error) => {
                if !self.look_failed {
                    tracing::error!(%error, "cannot see what is plugged into USB");
                }
                self.look_failed = true;
                return Vec::new();
            }
        };
        self.look_failed = false;
        let mut events = Vec::new();
        let gone: Vec<String> = self
            .present
            .iter()
            .filter(|(port, present)| ports.get(*port) != Some(&present.number))
            .map(|(port, _)| port.clone())
            .collect();
        for port in gone {
            let Some(mut present) = self.present.remove(&port) else {
                continue;
            };
            // Gone before it settled: it is told all the same.
            if !present.is_told {
                events.extend(self.tell(&mut present));
            }
            events.extend(self.event(What::Unplugged, present.device, false));
        }
        for (port, number) in ports {
            events.extend(self.look_at(port, number));
        }
        self.looked = true;
        events
    }

    /// Looks at the device on `port`, and says what is worth it.
    fn look_at(&mut self, port: String, number: u32) -> Option<Event> {
        let Some(mut present) = self.present.remove(&port) else {
            let device = usb::read(&self.config.sys, &port)?;
            self.present.insert(
                port,
                Present {
                    number,
                    device,
                    is_told: false,
                    was_there: !self.looked,
                    looks: 1,
                },
            );
            return None;
        };
        present.looks = present.looks.saturating_add(1);
        let is_due = present.looks <= FAST || present.looks % SLOW == 0;
        let now = is_due.then(|| usb::read(&self.config.sys, &port)).flatten();
        let event = match now {
            None => None,
            Some(now) if !present.is_told => {
                let is_settled = now == present.device || present.looks >= MAX_UNSETTLED;
                present.device = now;
                is_settled.then(|| self.tell(&mut present)).flatten()
            }
            Some(now) if present.device.kinds.covers(&now.kinds) => None,
            Some(now) => {
                present.device.kinds.extend(&now.kinds);
                let is_new = self.is_new(&present);
                self.event(What::Changed, present.device.clone(), is_new)
            }
        };
        self.present.insert(port, present);
        event
    }

    fn tell(&mut self, present: &mut Present) -> Option<Event> {
        present.is_told = true;
        let what = if present.was_there {
            What::Found
        } else {
            What::Plugged
        };
        let is_new = self.is_new(present);
        self.event(what, present.device.clone(), is_new)
    }

    /// Whether the device was never seen able to do this; it is known from now on.
    fn is_new(&mut self, present: &Present) -> bool {
        let is_new = self.known.learn(&present.device);
        is_new && !(self.first_run && present.was_there)
    }

    fn event(&self, what: What, device: Device, is_new: bool) -> Option<Event> {
        Some(Event {
            id: EventId::generate(),
            time: Timestamp::now(),
            host: self.host.clone(),
            source: self.source.clone(),
            // A constant: it always fits.
            action: Action::new(what.as_str()).ok()?,
            body: Body::Device(Device { is_new, ..device }),
            container: None,
            caused_by: None,
        })
    }

    /// Writes what is known, if it changed. A failure is reported once, and tried again at the next look.
    fn save(&mut self) {
        if !self.looked || !self.known.is_unsaved() {
            return;
        }
        match self.known.save(&self.config.file) {
            Ok(()) => self.save_failed = false,
            Err(error) => {
                if !self.save_failed {
                    tracing::error!(
                        path = %self.config.file.display(), %error,
                        "cannot write the devices seen"
                    );
                }
                self.save_failed = true;
            }
        }
    }
}

#[cfg(test)]
mod tests;
