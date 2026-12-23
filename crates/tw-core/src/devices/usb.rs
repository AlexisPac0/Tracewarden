//! What the kernel shows of USB devices in `/sys/bus/usb/devices`.
//!
//! A device is a folder named after its port, `1-2`, or `1-2.4` behind a hub. It holds one folder for each
//! of its interfaces, `1-2:1.0`, where drivers put what they made of it: input devices, network cards.
//!
//! The kernel writes these files, except the three names, which are the device's own words. Nothing is
//! read into them.

use std::collections::BTreeMap;
use std::fs::{self, File};
use std::io::{self, Read as _};
use std::path::{Path, PathBuf};

use tw_schema::{Device, DeviceId, DeviceKind, DeviceKinds, Keyword, RawText};

/// Most bytes read from one file. The kernel never gives more than a page.
const MAX_BYTES: u64 = 4096;

/// How deep drivers put what they made of an interface. A receiver of wireless keyboards is the deepest:
/// `<interface>/<receiver>/<keyboard>/input/input7`.
const MAX_DEPTH: u32 = 5;

/// Most folders looked at in one interface.
const MAX_FOLDERS: u32 = 256;

/// The letters of a keyboard, among the numbers Linux gives to keys: Q to P, A to L, Z to M.
const LETTERS: [std::ops::RangeInclusive<u32>; 3] = [16..=25, 30..=38, 44..=50];

/// The horizontal move, among the numbers of the moves a pointer makes.
const REL_X: u32 = 0;

/// The ports in use, each with the number the kernel gave to the device on it, another at each plug.
/// Empty on a machine without USB.
pub(super) fn ports(root: &Path) -> io::Result<BTreeMap<String, u32>> {
    let entries = match fs::read_dir(root) {
        Ok(entries) => entries,
        Err(error) if error.kind() == io::ErrorKind::NotFound => return Ok(BTreeMap::new()),
        Err(error) => return Err(error),
    };
    let mut ports = BTreeMap::new();
    for entry in entries {
        let Ok(name) = entry?.file_name().into_string() else {
            continue;
        };
        // `usb1` is the machine's own side of a bus, and `1-2:1.0` an interface.
        if name.starts_with("usb") || name.contains(':') {
            continue;
        }
        // Unplugged in the meantime, if there is no number.
        if let Some(number) = text(&root.join(&name).join("devnum")).and_then(|n| n.parse().ok()) {
            ports.insert(name, number);
        }
    }
    Ok(ports)
}

/// The device on `port`; `None` if it is not there any more.
pub(super) fn read(root: &Path, port: &str) -> Option<Device> {
    let folder = root.join(port);
    let id = |name: &str| DeviceId::from_hex(&text(&folder.join(name))?);
    let said = |name: &str| {
        let bytes = bytes(&folder.join(name)).filter(|bytes| !bytes.is_empty())?;
        Some(RawText::truncating_to(bytes, Device::MAX_TEXT).0)
    };
    Some(Device {
        port: Keyword::new(port).ok()?,
        vendor_id: id("idVendor")?,
        product_id: id("idProduct")?,
        vendor: said("manufacturer"),
        product: said("product"),
        serial: said("serial"),
        kinds: kinds(&folder, port),
        is_new: false,
    })
}

/// What the device can do.
fn kinds(folder: &Path, port: &str) -> DeviceKinds {
    let mut kinds = Vec::new();
    let of_port = format!("{port}:");
    for (name, interface) in folders(folder) {
        // Behind a hub, the folder of the hub holds the devices too.
        if name.starts_with(&of_port) {
            kinds.extend(says(&interface));
            let mut left = MAX_FOLDERS;
            made_of(&interface, MAX_DEPTH, &mut left, &mut kinds);
        }
    }
    if kinds.is_empty() && number(&folder.join("bDeviceClass")) == Some(0x09) {
        kinds.push(DeviceKind::Hub);
    }
    kinds.into_iter().collect()
}

/// What an interface says it is for: its class, subclass and protocol, numbers that USB defines.
fn says(interface: &Path) -> Option<DeviceKind> {
    let part = |name: &str| number(&interface.join(name));
    let class = part("bInterfaceClass")?;
    let (subclass, protocol) = (part("bInterfaceSubClass")?, part("bInterfaceProtocol")?);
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

/// Adds what drivers made of an interface, whatever it says it is.
fn made_of(folder: &Path, depth: u32, left: &mut u32, kinds: &mut Vec<DeviceKind>) {
    for (name, inside) in folders(folder) {
        if *left == 0 {
            return;
        }
        *left -= 1;
        if name == "net" {
            kinds.push(DeviceKind::Network);
        } else if name == "capabilities" {
            let can = |what: &str| text(&inside.join(what)).map_or(0, |bits| lowest_bits(&bits));
            let keys = can("key");
            if LETTERS
                .into_iter()
                .flatten()
                .any(|key| keys >> key & 1 == 1)
            {
                kinds.push(DeviceKind::Keyboard);
            }
            if can("rel") >> REL_X & 1 == 1 {
                kinds.push(DeviceKind::Pointer);
            }
        } else if depth > 0 {
            made_of(&inside, depth - 1, left, kinds);
        }
    }
}

/// The 64 lowest bits of a set as the kernel writes one: words in hexadecimal, the highest first, without
/// their leading zeros.
fn lowest_bits(set: &str) -> u64 {
    let words = set.split_ascii_whitespace().rev();
    let shifts = (0..u64::BITS).step_by(usize::BITS as usize);
    words
        .zip(shifts)
        .filter_map(|(word, shift)| Some(u64::from_str_radix(word, 16).ok()? << shift))
        .sum()
}

/// The folders in `folder`. Links are left out: the kernel has some that lead back up.
fn folders(folder: &Path) -> Vec<(String, PathBuf)> {
    let Ok(entries) = fs::read_dir(folder) else {
        return Vec::new();
    };
    entries
        .filter_map(Result::ok)
        .filter(|entry| entry.file_type().is_ok_and(|kind| kind.is_dir()))
        .filter_map(|entry| Some((entry.file_name().into_string().ok()?, entry.path())))
        .collect()
}

/// A number written in two hexadecimal digits.
fn number(path: &Path) -> Option<u8> {
    u8::from_str_radix(&text(path)?, 16).ok()
}

/// What the kernel wrote in a file, without the end of the line.
fn text(path: &Path) -> Option<String> {
    let text = String::from_utf8(bytes(path)?).ok()?;
    Some(text.trim_ascii().to_owned())
}

/// The bytes of a file, without the end of the line that the kernel adds.
fn bytes(path: &Path) -> Option<Vec<u8>> {
    let mut bytes = Vec::new();
    File::open(path)
        .ok()?
        .take(MAX_BYTES)
        .read_to_end(&mut bytes)
        .ok()?;
    if bytes.last() == Some(&b'\n') {
        bytes.pop();
    }
    Some(bytes)
}
