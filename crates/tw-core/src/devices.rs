//! What is plugged into USB (TW-PHY-001), read in `/sys` (ADR 0020), or from the hubs on Windows (ADR 0036): anyone can.
//!
//! A look each second. The kernel gives a device another number each time it is plugged, so one
//! unplugged and plugged again between two looks is seen. A device is told when two looks in a row found
//! the same thing, as drivers take a moment, and again if it can do more later.
//!
//! `linux` and `windows` read what the system shows. `known` remembers what was seen on this machine.

mod known;
#[cfg(unix)]
mod linux;
#[cfg(windows)]
mod windows;

use std::collections::BTreeMap;
use std::io;
use std::path::PathBuf;
use std::sync::mpsc::{self, RecvTimeoutError, Sender};
use std::sync::{Arc, Mutex, PoisonError};
use std::thread::{self, JoinHandle};
use std::time::Duration;

use serde::Deserialize;
use tw_api::{DeviceStatus, DevicesStatus};
use tw_schema::{
    Action, Body, Device, DeviceKind, Event, EventId, Hostname, RawText, Source, Timestamp,
};

use crate::EventBus;
use known::Known;
#[cfg(unix)]
use linux::Usb;
#[cfg(windows)]
use windows::Usb;

/// The source of the events this module builds.
pub const SOURCE: &str = "tw-core.usb";

/// Looks a device may take to settle before it is told as it is.
const MAX_UNSETTLED: u32 = 5;

/// Looks after which what a device can do is read again only one time in [`SLOW`].
const FAST: u32 = 10;

/// How rarely what a device can do is read, once it has been there for a while.
const SLOW: u32 = 10;

/// Most bytes of a name shown in status.
const MAX_SHOWN_TEXT: usize = 64;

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
            file: PathBuf::from(tw_os::places::DEVICES),
            sys: PathBuf::from("/sys/bus/usb/devices"),
            interval: Duration::from_secs(1),
        }
    }
}

/// What is plugged in, as the reader last saw it, for status.
#[derive(Debug, Clone, Default)]
pub struct DevicesView(Arc<Mutex<DevicesStatus>>);

impl DevicesView {
    /// The latest state.
    #[must_use]
    pub fn read(&self) -> DevicesStatus {
        // Replaced as a whole, so valid even if a writer panicked while holding the lock.
        self.0
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .clone()
    }

    pub(crate) fn show(&self, devices: DevicesStatus) {
        *self.0.lock().unwrap_or_else(PoisonError::into_inner) = devices;
    }

    /// Says why there is nothing to show: `off` or `failed`.
    fn show_none(&self, mode: &str) {
        self.show(DevicesStatus {
            mode: mode.to_owned(),
            ..DevicesStatus::default()
        });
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
    /// Starts looking from a new thread, which publishes on `bus` and shows what is plugged in on `view`;
    /// `None` if `config` says not to.
    ///
    /// # Errors
    ///
    /// Fails if the thread cannot be started.
    pub fn start(
        config: DevicesConfig,
        host: Hostname,
        bus: EventBus,
        view: &DevicesView,
    ) -> io::Result<Option<Self>> {
        if !config.usb {
            view.show_none("off");
            return Ok(None);
        }
        // Until the thread has looked, and for good if it cannot start.
        view.show_none("failed");
        let view = view.clone();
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
                    view.show(watcher.status());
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

/// What an interface says it is for: its class, subclass and protocol, numbers that USB defines.
fn says(class: u8, subclass: u8, protocol: u8) -> Option<DeviceKind> {
    match (class, subclass, protocol) {
        (0x01, ..) => Some(DeviceKind::Audio),
        (0x03, 1, 1) => Some(DeviceKind::Keyboard),
        (0x03, 1, 2) => Some(DeviceKind::Pointer),
        (0x08, ..) => Some(DeviceKind::Storage),
        (0x0e, ..) => Some(DeviceKind::Video),
        // Ethernet over USB, in the ways of the standard and in that of Windows, which phones use.
        (0x02, 0x06 | 0x0c | 0x0d, _) | (0xe0, 1, 3) | (0xef, 4, _) => Some(DeviceKind::Network),
        _ => None,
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
    /// When it was seen first.
    since: Timestamp,
    /// Whether it was told as new.
    is_new: bool,
}

struct Watcher {
    usb: Usb,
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
            usb: Usb::new(config.sys.clone()),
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
        let ports = match self.usb.ports() {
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
            let device = self.usb.read(&port)?;
            self.present.insert(
                port,
                Present {
                    number,
                    device,
                    is_told: false,
                    was_there: !self.looked,
                    looks: 1,
                    since: Timestamp::now(),
                    is_new: false,
                },
            );
            return None;
        };
        present.looks = present.looks.saturating_add(1);
        let is_due = present.looks <= FAST || present.looks % SLOW == 0;
        let now = is_due.then(|| self.usb.read(&port)).flatten();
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
                let is_new = self.learn(&mut present);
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
        let is_new = self.learn(present);
        self.event(what, present.device.clone(), is_new)
    }

    /// Whether the device was never seen able to do this; it is known from now on.
    fn learn(&mut self, present: &mut Present) -> bool {
        let is_new = self.known.learn(&present.device);
        let is_new = is_new && !(self.first_run && present.was_there);
        present.is_new |= is_new;
        is_new
    }

    /// What status shows.
    fn status(&self) -> DevicesStatus {
        let cut = |text: &Option<RawText>| {
            text.as_ref()
                .map(|text| RawText::truncating_to(text.as_bytes(), MAX_SHOWN_TEXT).0)
        };
        let shown = |present: &Present| DeviceStatus {
            port: present.device.port.as_str().to_owned(),
            vendor_id: present.device.vendor_id.to_string(),
            product_id: present.device.product_id.to_string(),
            vendor: cut(&present.device.vendor),
            product: cut(&present.device.product),
            kinds: present
                .device
                .kinds
                .iter()
                .map(|kind| kind.as_str().to_owned())
                .collect(),
            new: present.is_new,
            since: (!present.was_there).then_some(present.since),
        };
        DevicesStatus {
            mode: if self.look_failed { "failed" } else { "on" }.to_owned(),
            known: self.known.len() as u64,
            present: self.present.values().map(shown).collect(),
            present_more: 0,
        }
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
            seals: Vec::new(),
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

#[cfg(unix)]
#[cfg(test)]
mod tests;
