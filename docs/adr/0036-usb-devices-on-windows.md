# 0036. USB devices on Windows

- Status: Accepted
- Date: 2026-12-24

## Context

On Linux, `tw-core` reads in `/sys` what is plugged into USB and what the kernel made of it ([ADR 0020](0020-usb-devices.md)). Windows has no such folder. Its event log only
tells about a device the first time, and not what it can do. The calls that list devices take unsafe code, which we do not write ([ADR 0031](0031-windows.md)).

## Decision

### `tw-core` still looks, each second

Windows lets anyone ask its hubs, so this stays without privileges, as on Linux. The events, the list of known devices, the rules and `tracewarden devices` are the same.

### `nusb` asks the hubs

It is written in Rust, brings nothing else on Windows that we did not have, and gives what is on each port: numbers, name, serial number, and what each part of the device says it is for. We do not ask the device anything: a
hostile one could make us wait. So the name of the vendor, which Windows does not keep, is not given.

It is a dependency of `tw-core` only. Nothing with privileges reads what a device says.

### What Windows made of it is in the registry

A keyboard can say that it is a HID device of no particular kind. Windows then finds the keyboard in it, and writes it under `HKLM\SYSTEM\CurrentControlSet\Enum`, as a child of the device or of one of its parts, with
the class of its driver: keyboard, mouse, network card, sound, camera. This is what `/sys` tells on Linux.

### What makes it the same device

The key of the device ends with its serial number. When it has none, Windows makes a name up, with an `&` in second place: it is then known by its model, as on Linux.

A device is gone when two looks in a row did not see it: a hub that is busy with another says nothing for a moment.

## What was tried

A Windows Server 2022 in a virtual machine of the CI, where devices were plugged while it ran: a stick, the same again, a mouse, a second keyboard, a hub, a network card, a sound card. Then a stick made for this, "Nice Flash Drive",
that came back with a keyboard that does not say it is one: TW-PHY-014 within two seconds. `tw-core` took 0.1 % of one core in one run and 1.8 % in another, on slower settings, in a build that is not optimised.

The machines of the CI have no USB: there, only the reading of names and of the registry is tested each time.

## What it does not see

- All that ADR 0020 lists: a device that copies the numbers of yours, or that is there for less than a second.
- **A network card for which Windows took another driver**: it is told as a new device, of kind `other`.
- **What a device could do before**: the registry keeps it, so one that was a keyboard is still shown as one.

## Not chosen

- **`Get-PnpDevice`, or WMI, each second**: a program to start each time, or one more PowerShell that stays.
- **The record 6416 of the event log**: it says that a device came, once asked for. It is one more thing to ask of Windows, and says less.
- **`rusb`, `hidapi`**: libraries in C.
- **Refusing the device**: a policy of Windows can, and it can also refuse the only keyboard. That is TW-PHY-002.
