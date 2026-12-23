# 0020. Seeing what is plugged into USB

- Status: Accepted
- Date: 2026-12-23

## Context

A machine trusts what is plugged into it. A key that looks like a USB stick can say it is a keyboard, and type
commands faster than anyone can read. TW-PHY-001 says what is plugged in, and TW-PHY-013 when something new can type.
On a laptop this matters more than anything a server is probed for.

It lands in steps: the events, the reading, then the rules. Nothing is blocked: approving a device before it works
(TW-PHY-002) needs a privilege, and a record of its own.

## Decision

### `tw-core` reads `/sys`, not `tw-sensor`

The kernel shows the USB devices in `/sys/bus/usb/devices`, and **anyone can read it**. What needs no privilege is not
done by the process that has some ([ADR 0002](0002-three-process-privilege-separation.md)): the names a device gives
itself are an attacker's text, and root has no reason to touch them.

A look each second, as cheap as listing a folder and reading a number for each device. The kernel gives each device
another number each time it is plugged, so one unplugged and plugged between two looks is seen. One that is there for
less than a second is not.

### What it can do is what the kernel says, not the device

A device says what it is with a class, and with words such as `USB Flash Drive`. Both are what its maker wants. A
keyboard may say that it is a HID device of no particular kind.

So a `device` event holds what the kernel made of it (`target.is`):

| Kind | When |
| --- | --- |
| `keyboard` | an input device made for it **has letter keys**, or it says it is a keyboard |
| `pointer` | an input device made for it moves the pointer, or it says it is a mouse |
| `storage`, `audio`, `video` | the class of one of its interfaces: without it, Linux has no driver for that use |
| `network` | a network card was made for it, or the class of one of its interfaces |
| `hub` | the class of the device, if it is nothing else |

One device can be several, and that is the point: a USB stick has no reason to type. Volume keys on a headset are not
a keyboard, as they cannot write a command.

The drivers take a moment. A device is told when two looks in a row found the same thing, and again (`action = "changed"`) if
it can do more later.

### New means never seen able to do this

`target.new` is set when this vendor, model and serial number were never seen on this machine, **or never seen able to
do this**. The stick you know that comes back as a keyboard is new. `tw-core` keeps the list, 1000 devices at most, in
`/var/lib/tracewarden/devices.json`.

- At its first start, everything plugged in is taken as known: it was there before Tracewarden. It is written in the
  journal all the same.
- At each start, what is plugged in is told (`action = "found"`), so a device plugged while the machine was off or
  `tw-core` was stopped is not missed.

### No actor

A port does not know whose hand it was. Like `file_change`, the category has no actor.

## Consequences

- **All of an identity can be copied.** A key made to look like your own keyboard, serial number included, is not
  new. Many keyboards have no serial number, so knowing the model is enough. What is typed and how fast is
  TW-PHY-003.
- An alert is not a lock: a key that types does so within a second. Its owner knows at once, and what to look for.
- A device with a random serial number is new each time.
- Bluetooth keyboards, PCI and Thunderbolt cards are not USB devices, and not seen. A keyboard behind a Thunderbolt dock
  is.
- In a container, `/sys` may show the devices of the host, or none.

## Alternatives considered

- **Netlink messages of the kernel (`uevent`)**: no wait, but a network socket in the sandbox of `tw-core`, messages
  that are lost under load, and the folder must be read all the same at start.
- **`libudev`**: a C library, for what a few files say.
- **USBGuard**: it blocks, and does it well. It asks its user to write a policy first. The two can run together.
