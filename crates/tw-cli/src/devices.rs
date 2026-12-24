//! `tracewarden devices` (TW-PHY-001): what is plugged into USB, and what each device can do.
//!
//! It reads the status, with the same request and the same rights as `tracewarden status`.

use std::fmt::{self, Write as _};

use tw_api::{DeviceStatus, DevicesStatus};
use tw_os::places::{CONFIG, CORE_LOG};
use tw_schema::escape::escaped;

use crate::status::{escape, plural, to_json};

/// The devices as JSON, ending with a newline.
#[must_use]
pub fn render_json(devices: &DevicesStatus) -> String {
    to_json(devices)
}

/// The devices for a person to read, ending with a newline.
#[must_use]
pub fn render_text(devices: &DevicesStatus) -> String {
    let mut out = String::new();
    // Writing to a `String` cannot fail.
    let _ = write_text(&mut out, devices);
    out
}

/// One line for `tracewarden status`.
pub(crate) fn summary(devices: &DevicesStatus) -> String {
    match devices.mode.as_str() {
        "on" => format!(
            "{} plugged into USB, {} known; see `tracewarden devices`",
            count(devices),
            devices.known
        ),
        "off" => "off".to_owned(),
        "failed" if cfg!(windows) => format!("NOT WATCHED: see {CORE_LOG}"),
        "failed" => "NOT WATCHED: see `journalctl -u tw-core`".to_owned(),
        "" => "not in this version of tw-core".to_owned(),
        other => escape(other),
    }
}

fn count(devices: &DevicesStatus) -> u64 {
    devices.present.len() as u64 + devices.present_more
}

fn write_text(out: &mut String, devices: &DevicesStatus) -> fmt::Result {
    match devices.mode.as_str() {
        "on" => {}
        "off" => {
            return writeln!(
                out,
                "USB is not watched: see `usb` under [devices] in {CONFIG}."
            );
        }
        _ => return writeln!(out, "{}", summary(devices)),
    }
    writeln!(
        out,
        "{} plugged into USB, {} known on this machine",
        plural(count(devices), "device", "devices"),
        devices.known
    )?;
    if !devices.present.is_empty() {
        writeln!(out)?;
    }
    for device in &devices.present {
        write_device(out, device)?;
    }
    if devices.present_more > 0 {
        writeln!(out, "  and {} more", devices.present_more)?;
    }
    if devices.present.iter().any(|device| device.new) {
        writeln!(
            out,
            "\nNEW: never seen on this machine before it was plugged in, or never able to do this."
        )?;
    }
    Ok(())
}

fn write_device(out: &mut String, device: &DeviceStatus) -> fmt::Result {
    // Both are the device's own words: escaped, and the numbers come first.
    let said: Vec<String> = [&device.vendor, &device.product]
        .into_iter()
        .flatten()
        .map(|text| escaped(text.as_bytes()).to_string())
        .collect();
    let name = if said.is_empty() {
        "(gives no name)".to_owned()
    } else {
        said.join(" ")
    };
    let kinds = if device.kinds.is_empty() {
        "other".to_owned()
    } else {
        escape(&device.kinds.join(", "))
    };
    writeln!(
        out,
        "  {:<8} {}:{}  {name}",
        escape(&device.port),
        escape(&device.vendor_id),
        escape(&device.product_id),
    )?;
    write!(out, "  {:<8} {kinds}", "")?;
    if let Some(since) = device.since {
        // To the second: nobody plugs faster.
        let since = since.to_string();
        let second = since.split(['.', 'Z']).next().unwrap_or_default();
        write!(out, ", since {second}Z")?;
    }
    if device.new {
        write!(out, ", NEW")?;
    }
    writeln!(out)
}
