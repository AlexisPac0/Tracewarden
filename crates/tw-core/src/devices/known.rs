//! The devices seen on this machine, and the file that keeps them from one run to the next.

use std::io;
use std::path::Path;

use serde::{Deserialize, Serialize};
use tw_schema::{Device, DeviceId, DeviceKinds, RawText};

use crate::keep;

/// Most devices remembered.
const MAX_DEVICES: usize = 1000;

/// What makes a device the same one, as far as it says, and what it was able to do.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
struct Seen {
    vendor_id: DeviceId,
    product_id: DeviceId,
    serial: Option<RawText>,
    is: DeviceKinds,
}

impl Seen {
    fn is_same(&self, device: &Device) -> bool {
        (self.vendor_id, self.product_id, &self.serial)
            == (device.vendor_id, device.product_id, &device.serial)
    }
}

/// The devices seen, the latest last.
#[derive(Debug, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub(super) struct Known {
    format: Format,
    devices: Vec<Seen>,
    /// Whether this is not what the file holds. True until the first write, so that a machine
    /// without any device has a file too: the next run is not the first one.
    #[serde(skip, default)]
    unsaved: bool,
}

#[derive(Debug, Default, Clone, Copy, Serialize, Deserialize)]
enum Format {
    #[default]
    #[serde(rename = "tw.devices/1")]
    V1,
}

impl Default for Known {
    fn default() -> Self {
        Self {
            format: Format::V1,
            devices: Vec::new(),
            unsaved: true,
        }
    }
}

impl Known {
    /// Remembers `device`, and returns whether it was never seen able to do all that it can.
    pub(super) fn learn(&mut self, device: &Device) -> bool {
        let is_known = |seen: &Seen| seen.is_same(device) && seen.is.covers(&device.kinds);
        if let Some(place) = self.devices.iter().position(is_known) {
            // Those seen last are forgotten last.
            self.devices[place..].rotate_left(1);
            return false;
        }
        self.devices
            .retain(|seen| !(seen.is_same(device) && device.kinds.covers(&seen.is)));
        if self.devices.len() >= MAX_DEVICES {
            self.devices.remove(0);
        }
        self.devices.push(Seen {
            vendor_id: device.vendor_id,
            product_id: device.product_id,
            serial: device.serial.clone(),
            is: device.kinds.clone(),
        });
        self.unsaved = true;
        true
    }

    /// How many devices are remembered.
    pub(super) fn len(&self) -> usize {
        self.devices.len()
    }

    pub(super) fn is_unsaved(&self) -> bool {
        self.unsaved
    }

    pub(super) fn save(&mut self, path: &Path) -> io::Result<()> {
        keep::save(path, self)?;
        self.unsaved = false;
        Ok(())
    }
}

/// What `path` holds; `None` on the first run. A damaged file is reported, and the run is then like the
/// first one.
pub(super) fn load(path: &Path) -> Option<Known> {
    keep::load(path).unwrap_or_else(|error| {
        tracing::error!(
            path = %path.display(), %error,
            "cannot read the devices seen before: those plugged in now are taken as known"
        );
        None
    })
}
