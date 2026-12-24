//! The reader of USB devices on a `/sys` made by hand, laid out as the kernel's.

use std::fs;
use std::os::unix::fs::symlink;
use std::path::PathBuf;

use tw_schema::DeviceKind;

use super::*;

/// The keys of an ordinary keyboard, as the kernel writes them.
const KEYBOARD: &str = "1000000000007 ff9f207ac14057ff febeffdfffefffff fffffffffffffffe";

/// Those of the volume and media buttons of a mouse receiver. Escape and Enter are among them.
const MEDIA: &str = "3f00033fff 0 0 483ffff17aff32d bfd4444600000000 1 130ff38b17c000 677bfad941dfed 9ed68000004400 10000002";

struct Machine {
    dir: tempfile::TempDir,
    next: u32,
}

impl Machine {
    fn new() -> Self {
        let dir = tempfile::tempdir().unwrap();
        fs::create_dir_all(dir.path().join("bus/usb/devices")).unwrap();
        let machine = Self { dir, next: 2 };
        // The machine's own side of the bus.
        machine.write("devices/usb1", "devnum", "1");
        machine.write("devices/usb1", "idVendor", "1d6b");
        machine.write("devices/usb1", "idProduct", "0002");
        machine.link("devices/usb1", "usb1");
        machine
    }

    fn sys(&self) -> PathBuf {
        self.dir.path().join("bus/usb/devices")
    }

    fn write(&self, folder: &str, name: &str, value: &str) {
        self.write_bytes(folder, name, format!("{value}\n").as_bytes());
    }

    fn write_bytes(&self, folder: &str, name: &str, value: &[u8]) {
        let folder = self.dir.path().join(folder);
        fs::create_dir_all(&folder).unwrap();
        fs::write(folder.join(name), value).unwrap();
    }

    fn link(&self, folder: &str, name: &str) {
        symlink(self.dir.path().join(folder), self.sys().join(name)).unwrap();
    }

    /// Plugs a device into `port`, `1-2` or `1-2.1`, with one interface for each class given.
    fn plug(&mut self, port: &str, id: &str, serial: Option<&str>, interfaces: &[&str]) {
        let folder = folder(port);
        let (vendor, product) = id.split_once(':').unwrap();
        self.write(&folder, "devnum", &self.next.to_string());
        self.next += 1;
        self.write(&folder, "idVendor", vendor);
        self.write(&folder, "idProduct", product);
        self.write(&folder, "bDeviceClass", "00");
        self.write(&folder, "manufacturer", "ACME");
        if let Some(serial) = serial {
            self.write(&folder, "serial", serial);
        }
        for (n, interface) in interfaces.iter().enumerate() {
            let inside = format!("{folder}/{port}:1.{n}");
            for (name, value) in [
                "bInterfaceClass",
                "bInterfaceSubClass",
                "bInterfaceProtocol",
            ]
            .into_iter()
            .zip(interface.split(' '))
            {
                self.write(&inside, name, value);
            }
            self.link(&inside, &format!("{port}:1.{n}"));
        }
        self.link(&folder, port);
    }

    /// What the driver of a HID interface makes: an input device with these keys and moves.
    fn input(&self, port: &str, interface: u32, inside: &str, keys: &str, rel: &str) {
        let folder = format!(
            "{}/{port}:1.{interface}/{inside}input/input7/capabilities",
            folder(port)
        );
        self.write(&folder, "key", keys);
        self.write(&folder, "rel", rel);
    }

    fn unplug(&self, port: &str) {
        for entry in fs::read_dir(self.sys()).unwrap() {
            let name = entry.unwrap().file_name().into_string().unwrap();
            if name == port || name.starts_with(&format!("{port}:")) {
                fs::remove_file(self.sys().join(name)).unwrap();
            }
        }
        fs::remove_dir_all(self.dir.path().join(folder(port))).unwrap();
    }

    fn watcher(&self) -> Watcher {
        let config = DevicesConfig {
            file: self.file(),
            sys: self.sys(),
            ..DevicesConfig::default()
        };
        Watcher::new(config, Hostname::new("pc").unwrap()).unwrap()
    }

    fn file(&self) -> PathBuf {
        self.dir.path().join("devices.json")
    }

    fn kinds(&self, port: &str) -> Vec<DeviceKind> {
        let device = Usb::new(self.sys()).read(port).unwrap();
        DeviceKind::ALL
            .into_iter()
            .filter(|kind| device.kinds.contains(*kind))
            .collect()
    }
}

/// Where the kernel keeps the device: that of a hub holds the devices behind it.
fn folder(port: &str) -> String {
    let mut path = "devices/usb1".to_owned();
    for (at, _) in port.match_indices('.') {
        path = format!("{path}/{}", &port[..at]);
    }
    format!("{path}/{port}")
}

/// What `looks` looks tell: the action, the port and whether the device is new, for each event.
fn told(watcher: &mut Watcher, looks: usize) -> Vec<(String, String, bool)> {
    let mut told = Vec::new();
    for _ in 0..looks {
        for event in watcher.look() {
            assert_eq!(event.source.as_str(), SOURCE);
            let Body::Device(device) = event.body else {
                panic!("{event:?}");
            };
            told.push((
                event.action.as_str().to_owned(),
                device.port.as_str().to_owned(),
                device.is_new,
            ));
        }
        watcher.save();
    }
    told
}

fn events(expected: &[(&str, &str, bool)]) -> Vec<(String, String, bool)> {
    let owned =
        |(what, port, new): &(&str, &str, bool)| ((*what).to_owned(), (*port).to_owned(), *new);
    expected.iter().map(owned).collect()
}

const STICK: &str = "08 06 50";
const HID: &str = "03 00 00";

#[test]
fn what_a_device_can_do_is_what_the_kernel_made_of_it() {
    use DeviceKind::{Audio, Hub, Keyboard, Network, Pointer, Storage, Video};
    let mut machine = Machine::new();
    // Says it is a HID device of no particular kind, and types.
    machine.plug("1-1", "1b1c:0001", None, &[STICK, HID]);
    assert_eq!(machine.kinds("1-1"), [Storage]);
    machine.input("1-1", 1, "0003:1B1C:0001.0001/", KEYBOARD, "0");
    assert_eq!(machine.kinds("1-1"), [Keyboard, Storage]);
    // Enter and the volume do not write a command.
    machine.plug("1-2", "046d:0002", None, &[HID]);
    machine.input("1-2", 0, "0003:046D:0002.0002/", MEDIA, "0");
    assert_eq!(machine.kinds("1-2"), []);
    machine.input("1-2", 0, "0003:046D:0002.0003/", "ff0000 0 0 0 0", "1943");
    assert_eq!(machine.kinds("1-2"), [Pointer]);
    // A wheel alone moves no pointer.
    machine.plug("1-3", "046d:0003", None, &[HID]);
    machine.input("1-3", 0, "0003:046D:0003.0004/", "0", "100");
    assert_eq!(machine.kinds("1-3"), []);
    // The keyboard behind a receiver, one level deeper.
    let deep = "0003:046D:C52B.0005/0003:046D:4024.0006/";
    machine.input("1-3", 0, deep, KEYBOARD, "0");
    assert_eq!(machine.kinds("1-3"), [Keyboard]);
    // By what they say, before any driver.
    for (n, (interface, kind)) in [
        ("03 01 01", Keyboard),
        ("03 01 02", Pointer),
        ("01 01 00", Audio),
        ("0e 01 00", Video),
        ("02 06 00", Network),
        ("e0 01 03", Network),
    ]
    .into_iter()
    .enumerate()
    {
        let port = format!("1-4.{n}");
        machine.plug(&port, "1234:5678", None, &[interface]);
        assert_eq!(machine.kinds(&port), [kind], "{interface}");
    }
    // A Wi-Fi stick says nothing, and gets a network card.
    machine.plug("1-5", "0bda:8179", None, &["ff ff ff"]);
    machine.write(
        "devices/usb1/1-5/1-5:1.0/net/wlan0",
        "address",
        "02:00:00:00:00:01",
    );
    assert_eq!(machine.kinds("1-5"), [Network]);
    // A hub is one only if it is nothing else: a device could say so to look dull.
    machine.plug("1-6", "05e3:0610", None, &["09 00 00"]);
    machine.write("devices/usb1/1-6", "bDeviceClass", "09");
    assert_eq!(machine.kinds("1-6"), [Hub]);
    machine.plug("1-6.1", "1b1c:0001", None, &["03 01 01"]);
    machine.input("1-6.1", 0, "", KEYBOARD, "0");
    assert_eq!(machine.kinds("1-6"), [Hub], "what is behind it is not it");
    assert_eq!(machine.kinds("1-6.1"), [Keyboard]);
    machine.plug("1-7", "05e3:0610", None, &["03 01 01"]);
    machine.write("devices/usb1/1-7", "bDeviceClass", "09");
    assert_eq!(machine.kinds("1-7"), [Keyboard]);
    // The kernel links an interface to its driver, and that one back to all it drives.
    machine.plug("1-8", "1234:5678", None, &[HID]);
    let folder = machine.dir.path().join("devices/usb1");
    symlink(folder.join("1-1"), folder.join("1-8/1-8:1.0/driver")).unwrap();
    assert_eq!(machine.kinds("1-8"), []);
}

#[test]
fn a_letter_is_found_in_either_size_of_word() {
    let mut machine = Machine::new();
    machine.plug("1-1", "1234:5678", None, &[HID]);
    // Each letter alone, then the keys around them.
    for key in (16..=25).chain(30..=38).chain(44..=50) {
        machine.input("1-1", 0, "", &format!("{:x}", 1_u64 << key), "0");
        assert_eq!(machine.kinds("1-1"), [DeviceKind::Keyboard], "{key}");
    }
    for key in [0, 15, 26, 29, 39, 43, 51, 63] {
        machine.input("1-1", 0, "", &format!("{:x}", 1_u64 << key), "0");
        assert_eq!(machine.kinds("1-1"), [], "{key}");
    }
    // A letter's number in a higher word is another key.
    machine.input("1-1", 0, "", "10000 0", "0");
    assert_eq!(machine.kinds("1-1"), []);
}

#[test]
fn what_it_says_is_kept_as_it_is_and_cut() {
    let mut machine = Machine::new();
    machine.plug("1-1", "046d:c31c", Some(""), &[HID]);
    let folder = "devices/usb1/1-1";
    machine.write_bytes(folder, "manufacturer", b"Evil\n\x1b[31m \xff\n");
    machine.write(folder, "product", &"é".repeat(400));
    let device = Usb::new(machine.sys()).read("1-1").unwrap();
    assert_eq!(device.vendor_id.to_string(), "046d");
    assert_eq!(device.vendor.unwrap().as_bytes(), b"Evil\n\x1b[31m \xff");
    assert_eq!(device.product.unwrap().as_bytes().len(), Device::MAX_TEXT);
    assert_eq!(device.serial, None, "an empty one is none");
}

#[test]
fn the_first_run_takes_what_is_there_as_known_and_the_next_ones_do_not() {
    let mut machine = Machine::new();
    machine.plug("1-1", "046d:c31c", None, &["03 01 01"]);
    let mut watcher = machine.watcher();
    assert_eq!(told(&mut watcher, 1), [], "it has not settled yet");
    assert_eq!(
        told(&mut watcher, 3),
        events(&[("found", "1-1", false)]),
        "told once"
    );
    // Plugged after the first look: new, even on the first run.
    machine.plug("1-2", "0951:1666", Some("A1"), &[STICK]);
    assert_eq!(told(&mut watcher, 3), events(&[("plugged", "1-2", true)]));
    drop(watcher);
    // While it was stopped, another one came.
    machine.plug("1-3", "0951:1666", Some("B2"), &[STICK]);
    assert_eq!(
        told(&mut machine.watcher(), 2),
        events(&[
            ("found", "1-1", false),
            ("found", "1-2", false),
            ("found", "1-3", true)
        ])
    );
}

#[test]
fn a_machine_without_devices_has_had_its_first_run() {
    let mut machine = Machine::new();
    assert_eq!(told(&mut machine.watcher(), 1), []);
    machine.plug("1-1", "0951:1666", None, &[STICK]);
    assert_eq!(
        told(&mut machine.watcher(), 2),
        events(&[("found", "1-1", true)])
    );
}

#[test]
fn a_known_stick_that_comes_back_as_a_keyboard_is_new() {
    let mut machine = Machine::new();
    let mut watcher = machine.watcher();
    told(&mut watcher, 1);
    let mut plug = |machine: &mut Machine, interfaces: &[&str]| {
        machine.plug("1-1", "0951:1666", Some("A1"), interfaces);
        let events = told(&mut watcher, 2);
        machine.unplug("1-1");
        assert_eq!(told(&mut watcher, 1).len(), 1);
        events.first().unwrap().2
    };
    assert!(plug(&mut machine, &[STICK]));
    assert!(!plug(&mut machine, &[STICK]));
    assert!(plug(&mut machine, &[STICK, "03 01 01"]));
    assert!(!plug(&mut machine, &[STICK, "03 01 01"]));
    assert!(!plug(&mut machine, &[STICK]), "it can do less than before");
}

#[test]
fn a_swap_between_two_looks_is_seen() {
    let mut machine = Machine::new();
    let mut watcher = machine.watcher();
    told(&mut watcher, 1);
    machine.plug("1-1", "0951:1666", None, &[STICK]);
    told(&mut watcher, 2);
    machine.unplug("1-1");
    machine.plug("1-1", "0951:1666", None, &[STICK]);
    assert_eq!(
        told(&mut watcher, 2),
        events(&[("unplugged", "1-1", false), ("plugged", "1-1", false)])
    );
    // Seen by one look only: it is told all the same.
    machine.unplug("1-1");
    machine.plug("1-1", "dead:beef", None, &["03 01 01"]);
    assert_eq!(
        told(&mut watcher, 1),
        events(&[("unplugged", "1-1", false)])
    );
    machine.unplug("1-1");
    assert_eq!(
        told(&mut watcher, 1),
        events(&[("plugged", "1-1", true), ("unplugged", "1-1", false)])
    );
}

#[test]
fn a_device_that_can_do_more_later_is_told_again() {
    let mut machine = Machine::new();
    let mut watcher = machine.watcher();
    told(&mut watcher, 1);
    machine.plug("1-1", "1b1c:0001", None, &[STICK, HID]);
    assert_eq!(told(&mut watcher, 2), events(&[("plugged", "1-1", true)]));
    machine.input("1-1", 1, "", KEYBOARD, "0");
    assert_eq!(told(&mut watcher, 1), events(&[("changed", "1-1", true)]));
    assert_eq!(told(&mut watcher, 30), []);
    // Much later too, but not at once.
    machine.input("1-1", 1, "", KEYBOARD, "3");
    assert_eq!(told(&mut watcher, 10), events(&[("changed", "1-1", true)]));
}

#[test]
fn a_device_is_told_once_its_drivers_are_there() {
    let mut machine = Machine::new();
    let mut watcher = machine.watcher();
    told(&mut watcher, 1);
    machine.plug("1-1", "1b1c:0001", None, &[HID]);
    assert_eq!(told(&mut watcher, 1), []);
    machine.input("1-1", 0, "", KEYBOARD, "0");
    assert_eq!(told(&mut watcher, 1), [], "it is not as it was");
    assert_eq!(told(&mut watcher, 1), events(&[("plugged", "1-1", true)]));
}

#[test]
fn a_device_that_never_settles_is_told_after_a_while() {
    let mut machine = Machine::new();
    let mut watcher = machine.watcher();
    told(&mut watcher, 1);
    machine.plug("1-1", "1b1c:0001", None, &[STICK]);
    let mut all = Vec::new();
    for n in 0..8 {
        machine.write("devices/usb1/1-1", "product", &format!("name {n}"));
        all.extend(told(&mut watcher, 1));
    }
    assert_eq!(all, events(&[("plugged", "1-1", true)]));
}

#[test]
fn a_machine_without_usb_and_a_damaged_file_stop_nothing() {
    let mut machine = Machine::new();
    fs::write(machine.file(), "{ \"format\": \"tw.devices/1\"").unwrap();
    machine.plug("1-1", "046d:c31c", None, &["03 01 01"]);
    assert_eq!(
        told(&mut machine.watcher(), 2),
        events(&[("found", "1-1", false)])
    );
    assert!(known::load(&machine.file()).is_some(), "written again");
    assert_eq!(
        Usb::new("/nonexistent".into()).ports().unwrap(),
        BTreeMap::new()
    );
}

#[test]
fn a_thousand_devices_are_remembered_and_those_in_use_last() {
    let mut machine = Machine::new();
    machine.plug("1-1", "046d:c31c", None, &["03 01 01"]);
    let mine = Usb::new(machine.sys()).read("1-1").unwrap();
    let mut known = Known::default();
    assert!(known.learn(&mine));
    let other = |n: u32| Device {
        serial: Some(tw_schema::RawText::new(n.to_string()).unwrap()),
        ..mine.clone()
    };
    for n in 0..999 {
        assert!(known.learn(&other(n)));
    }
    assert!(!known.learn(&mine), "still there, and now the latest");
    for n in 999..1998 {
        assert!(known.learn(&other(n)));
    }
    assert!(!known.learn(&mine));
    assert!(known.learn(&other(0)), "forgotten");
}

#[test]
fn status_shows_what_is_plugged_in() {
    let mut machine = Machine::new();
    machine.plug("1-1", "046d:c31c", None, &["03 01 01"]);
    machine.write("devices/usb1/1-1", "product", &"é".repeat(100));
    let mut watcher = machine.watcher();
    told(&mut watcher, 2);
    machine.plug("1-2", "0951:1666", None, &[STICK]);
    told(&mut watcher, 2);
    let status = watcher.status();
    assert_eq!((status.mode.as_str(), status.known), ("on", 2));
    let [mine, stick] = &status.present[..] else {
        panic!("{status:?}");
    };
    assert_eq!((mine.new, mine.since), (false, None));
    assert_eq!(mine.kinds, ["keyboard"]);
    assert_eq!(mine.product.as_ref().unwrap().as_bytes().len(), 64);
    assert!(stick.new && stick.since.is_some());
    assert_eq!(
        (stick.vendor_id.as_str(), stick.product_id.as_str()),
        ("0951", "1666")
    );
    machine.unplug("1-1");
    machine.unplug("1-2");
    // Not a folder any more: nothing can be seen.
    fs::remove_dir_all(machine.sys()).unwrap();
    fs::write(machine.sys(), "").unwrap();
    assert_eq!(told(&mut watcher, 1), []);
    assert_eq!(watcher.status().mode, "failed");
}
