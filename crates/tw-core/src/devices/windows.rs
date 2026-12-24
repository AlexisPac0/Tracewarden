//! What Windows shows of USB devices (ADR 0036).
//!
//! `nusb` asks the hubs what is on each of their ports: anyone may. What a device says it is for comes from there. What Windows made of it is in the
//! registry, under `Enum`, where each thing it found has a key with its class: a keyboard is a child of the device, or of one of its functions.
//!
//! The device chose its name and its serial number. Nothing is read into them.

use std::collections::BTreeMap;
use std::io;
use std::path::PathBuf;

use nusb::{DeviceInfo, MaybeFuture as _};
use tw_os::registry::Hive;
use tw_schema::{Device, DeviceId, DeviceKind, Keyword, RawText};

use super::says;

/// Where Windows keeps what it ever found.
const ENUM: &str = r"SYSTEM\CurrentControlSet\Enum";

/// The classes of Windows that say what a device can do.
const CLASSES: [(&str, DeviceKind); 5] = [
    (
        "{4d36e96b-e325-11ce-bfc1-08002be10318}",
        DeviceKind::Keyboard,
    ),
    (
        "{4d36e96f-e325-11ce-bfc1-08002be10318}",
        DeviceKind::Pointer,
    ),
    (
        "{4d36e972-e325-11ce-bfc1-08002be10318}",
        DeviceKind::Network,
    ),
    ("{4d36e96c-e325-11ce-bfc1-08002be10318}", DeviceKind::Audio),
    ("{ca3e7ab9-b4c3-4ae6-8251-579ef933890f}", DeviceKind::Video),
];

/// Most keys looked at for one device. A receiver of a keyboard and a mouse has about ten.
const MAX_CHILDREN: usize = 256;

/// The device on a port.
#[derive(Debug, Clone)]
struct Plugged {
    /// Another one each time that something else is there.
    number: u32,
    /// Its key under `Enum`: `USB\VID_0951&PID_1666\60A44C413FAE`.
    instance: String,
    /// The number the hub gave it.
    address: u8,
    /// Whether the last look did not see it.
    missed: bool,
    info: DeviceInfo,
}

/// What is plugged in, as of the last look.
#[derive(Debug, Default)]
pub(super) struct Usb {
    plugged: BTreeMap<String, Plugged>,
    /// The controllers, in the order they were seen: `1-2` is on the first.
    buses: Vec<String>,
    last: u32,
}

impl Usb {
    pub(super) fn new(_: PathBuf) -> Self {
        Self::default()
    }

    /// The ports in use, each with a number that changes when something else is plugged there.
    pub(super) fn ports(&mut self) -> io::Result<BTreeMap<String, u32>> {
        let mut found: Vec<DeviceInfo> = nusb::list_devices()
            .wait()
            .map_err(io::Error::other)?
            .collect();
        found.sort_by(|a, b| (a.bus_id(), a.port_chain()).cmp(&(b.bus_id(), b.port_chain())));
        let mut now = BTreeMap::new();
        for info in found {
            let port = self.port(&info);
            let instance = info.instance_id().to_string_lossy().into_owned();
            let address = info.device_address();
            let same = self.plugged.get(&port);
            let same = same.filter(|same| same.instance == instance && same.address == address);
            let number = same.map_or_else(
                || {
                    self.last = self.last.wrapping_add(1);
                    self.last
                },
                |same| same.number,
            );
            let plugged = Plugged {
                number,
                instance,
                address,
                missed: false,
                info,
            };
            now.insert(port, plugged);
        }
        // A hub that is busy with a device says nothing of the others for a moment: one is gone when two looks in a row did not see it.
        for (port, mut gone) in std::mem::take(&mut self.plugged) {
            if !gone.missed && !now.contains_key(&port) {
                gone.missed = true;
                now.insert(port, gone);
            }
        }
        self.plugged = now;
        let numbers = self.plugged.iter();
        Ok(numbers
            .map(|(port, one)| (port.clone(), one.number))
            .collect())
    }

    /// `1-2.4`: the controller, then the port of each hub on the way.
    fn port(&mut self, info: &DeviceInfo) -> String {
        let bus = info.bus_id();
        let place = self.buses.iter().position(|known| known == bus);
        let place = place.unwrap_or_else(|| {
            self.buses.push(bus.to_owned());
            self.buses.len() - 1
        });
        let mut chain: Vec<String> = info.port_chain().iter().map(u8::to_string).collect();
        if chain.is_empty() {
            // Windows does not say where it is, as for a device that a program made up.
            chain.push(info.port_number().to_string());
        }
        format!("{}-{}", place + 1, chain.join("."))
    }

    /// The device on `port`, as of the last look; `None` if there was none.
    pub(super) fn read(&self, port: &str) -> Option<Device> {
        let Plugged { instance, info, .. } = self.plugged.get(port)?;
        let text = |text: &str| Some(RawText::truncating_to(text, Device::MAX_TEXT).0);
        let mut kinds: Vec<DeviceKind> = info
            .interfaces()
            .filter_map(|one| says(one.class(), one.subclass(), one.protocol()))
            .collect();
        kinds.extend(made_of(instance, &Registry));
        if kinds.is_empty() && info.class() == 0x09 {
            kinds.push(DeviceKind::Hub);
        }
        Some(Device {
            port: Keyword::new(port).ok()?,
            vendor_id: DeviceId::new(info.vendor_id()),
            product_id: DeviceId::new(info.product_id()),
            // Windows has not kept it, and to ask the device is to wait for it.
            vendor: None,
            product: info
                .product_string()
                .filter(|name| !name.is_empty())
                .and_then(text),
            serial: serial(instance).and_then(text),
            kinds: kinds.into_iter().collect(),
            is_new: false,
        })
    }
}

/// The serial number, which ends the name of the key. A device without one gets a name that Windows makes up, for the port: `5&2F9C4E51&0&3`.
fn serial(instance: &str) -> Option<&str> {
    let (_, end) = instance.rsplit_once('\\')?;
    (end.as_bytes().get(1) != Some(&b'&')).then_some(end)
}

/// The part of the registry that is asked, so that a test can answer.
trait Keys {
    fn names(&self, key: &str) -> Vec<String>;
    fn text(&self, key: &str, name: &str) -> Option<String>;
}

struct Registry;

impl Keys for Registry {
    fn names(&self, key: &str) -> Vec<String> {
        let names = Hive::Machine.keys(&format!(r"{ENUM}\{key}"));
        names.ok().flatten().unwrap_or_default()
    }

    fn text(&self, key: &str, name: &str) -> Option<String> {
        let text = Hive::Machine.text(&format!(r"{ENUM}\{key}"), name);
        text.ok().flatten()
    }
}

/// What Windows made of the device: its own class, those of its functions, and those of the keyboards and mice in them.
fn made_of(instance: &str, keys: &impl Keys) -> Vec<DeviceKind> {
    let Some(model) = instance.split('\\').nth(1) else {
        return Vec::new();
    };
    let class = |key: &str| {
        let class = keys.text(key, "ClassGUID")?;
        let is_it = |(id, _): &&(&str, DeviceKind)| class.eq_ignore_ascii_case(id);
        CLASSES.iter().find(is_it).map(|(_, kind)| *kind)
    };
    // The names of the children of a key all begin with this.
    let prefix = |key: &str| keys.text(key, "ParentIdPrefix").map(|start| start + "&");
    let mut kinds: Vec<DeviceKind> = class(instance).into_iter().collect();
    let mut parents: Vec<String> = prefix(instance).into_iter().collect();
    let mut left = MAX_CHILDREN;
    // A function is on the same bus, `USB\VID_046D&PID_C52B&MI_00`; what types is on this one, `HID\VID_046D&PID_C52B&MI_00&Col01`.
    for bus in ["USB", "HID"] {
        for name in keys.names(bus) {
            if !starts_with(&name, model) || (bus == "USB" && name.len() == model.len()) {
                continue;
            }
            for child in keys.names(&format!(r"{bus}\{name}")) {
                if !parents.iter().any(|parent| starts_with(&child, parent)) {
                    continue;
                }
                if left == 0 {
                    return kinds;
                }
                left -= 1;
                let key = format!(r"{bus}\{name}\{child}");
                kinds.extend(class(&key));
                parents.extend(prefix(&key));
            }
        }
    }
    kinds
}

/// Without looking at the case, as Windows does.
fn starts_with(text: &str, start: &str) -> bool {
    text.get(..start.len())
        .is_some_and(|found| found.eq_ignore_ascii_case(start))
}

#[cfg(test)]
mod tests {
    use super::*;

    /// Keys with their class and the start of the name of their children.
    struct Fake(&'static [(&'static str, &'static str, &'static str)]);

    impl Keys for Fake {
        fn names(&self, key: &str) -> Vec<String> {
            let inside = format!("{key}\\");
            let mut names: Vec<String> = self
                .0
                .iter()
                .filter_map(|(path, ..)| path.strip_prefix(&inside))
                .filter_map(|rest| rest.split('\\').next())
                .map(str::to_owned)
                .collect();
            names.dedup();
            names
        }

        fn text(&self, key: &str, name: &str) -> Option<String> {
            let (_, class, prefix) = self.0.iter().find(|(path, ..)| *path == key)?;
            let value = if name == "ClassGUID" { class } else { prefix };
            (!value.is_empty()).then(|| (*value).to_owned())
        }
    }

    const USB: &str = "{36fc9e60-c465-11cf-8056-444553540000}";
    const HID: &str = "{745a17a0-74d3-11d0-b6fe-00a0c90f57da}";
    const KEYBOARD: &str = "{4D36E96B-E325-11CE-BFC1-08002BE10318}";
    const MOUSE: &str = "{4d36e96f-e325-11ce-bfc1-08002be10318}";
    const NET: &str = "{4d36e972-e325-11ce-bfc1-08002be10318}";

    const KEYS: Fake = Fake(&[
        // A receiver, which has two functions.
        (r"USB\VID_046D&PID_C52B\5&1&0&2", USB, "6&aa&0"),
        (r"USB\VID_046D&PID_C52B&MI_00\6&aa&0&0000", HID, "7&bb&0"),
        (r"USB\VID_046D&PID_C52B&MI_01\6&aa&0&0001", HID, "7&cc&0"),
        (
            r"HID\VID_046D&PID_C52B&MI_00\7&bb&0&0000",
            KEYBOARD,
            "8&dd&0",
        ),
        (r"HID\VID_046D&PID_C52B&MI_01&Col01\7&cc&0&0000", MOUSE, ""),
        // The same model on another port, where Windows found nothing yet.
        (r"USB\VID_046D&PID_C52B\5&1&0&3", USB, "6&ee&0"),
        // A mouse with one function, and a network card.
        (r"USB\VID_1234&PID_0001\5&1&0&4", HID, "6&ff&0"),
        (r"HID\VID_1234&PID_0001\6&FF&0&0000", MOUSE, ""),
        (r"USB\VID_0B95&PID_1790\0000249B", NET, ""),
    ]);

    #[test]
    fn what_windows_made_of_a_device_is_found() {
        use DeviceKind::{Keyboard, Network, Pointer};
        for (instance, expected) in [
            (r"USB\VID_046D&PID_C52B\5&1&0&2", &[Keyboard, Pointer][..]),
            (r"USB\VID_046D&PID_C52B\5&1&0&3", &[]),
            (r"USB\VID_1234&PID_0001\5&1&0&4", &[Pointer]),
            (r"USB\VID_0B95&PID_1790\0000249B", &[Network]),
            (r"USB\VID_9999&PID_0001\1", &[]),
            ("", &[]),
        ] {
            assert_eq!(made_of(instance, &KEYS), expected, "{instance}");
        }
    }

    #[test]
    fn a_name_that_windows_made_up_is_not_a_serial_number() {
        assert_eq!(
            serial(r"USB\VID_0951&PID_1666\60A44C413FAE"),
            Some("60A44C413FAE")
        );
        assert_eq!(serial(r"USB\VID_046D&PID_C52B\5&2F9C4E51&0&3"), None);
        assert_eq!(serial("USB"), None);
    }

    #[test]
    fn the_real_ports_are_read() {
        let mut usb = Usb::new(PathBuf::new());
        let ports = usb.ports().unwrap();
        for port in ports.keys() {
            assert!(usb.read(port).is_some(), "{port}");
        }
        assert_eq!(usb.ports().unwrap(), ports, "nothing moved");
        assert_eq!(usb.read("9-9"), None);
    }
}
