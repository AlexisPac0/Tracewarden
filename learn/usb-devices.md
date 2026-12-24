# Devices plugged into USB

For the alerts TW-PHY-001, TW-PHY-013 and TW-PHY-014.

## What happened

Something this machine had never seen was plugged in, or something it knew can now do more.

| Alert | What | What to think |
| --- | --- | --- |
| TW-PHY-001 | Any new device | Low: you probably just plugged it |
| TW-PHY-013 | A new device that can type | A new keyboard, the receiver of one, a security key such as a YubiKey. Anything else has no reason to |
| TW-PHY-014 | A new device that holds files **and** types | High: attack tools look like this, and very few honest devices do |

**If you did not plug a keyboard, unplug what you just plugged.** Then look at what it did while it was there:

```sh
tracewarden watch                       # what else happened at that time
lsusb                                   # what is plugged in now
journalctl -k --since "10 minutes ago" | grep -i usb
crontab -l; ls -la ~/.config/autostart ~/.config/systemd/user
```

On Windows, the last one shows what was typed in the window of `Windows + R`, where these devices like to write:

```powershell
tracewarden devices
Get-PnpDevice -PresentOnly -InstanceId 'USB*'
Get-ItemProperty HKCU:\Software\Microsoft\Windows\CurrentVersion\Explorer\RunMRU
```

If a window opened by itself, or text was typed, take the machine off the network and treat it as broken into: change
your passwords from another one.

## How the attack works

A machine trusts keyboards: there is no password to be one. So a small computer in the shape of a USB stick says that it
is a keyboard, opens a terminal and types a command, faster than anyone can read
([T1674](https://attack.mitre.org/techniques/T1674/)). The USB Rubber Ducky made it famous. Some are hidden in a
charging cable.

It needs a person to plug it: a stick left in a car park, sent by post, lent by a stranger. The group
FIN7 posted some to American companies, with a fake gift card.

Others say they are a **network card**, and answer in place of the network ([T1200](https://attack.mitre.org/techniques/T1200/)).
And an ordinary stick can hold a file that does harm once it is opened
([T1091](https://attack.mitre.org/techniques/T1091/)).

## How to defend

- **Do not plug what you found or were sent.** No software replaces this.
- **Lock the session when you leave**: a keyboard then types into the lock screen.
- Charge a phone, and use a cable you do not know, on a wall socket rather than on the computer.
- To accept only the devices you approved, there is [USBGuard](https://usbguard.github.io/): `sudo dnf install usbguard`.
  Allow your own keyboard first, or you are locked out. Windows Pro has the same in its group policies, under Device Installation Restrictions.

**What Tracewarden does:** it looks at USB each second. What a device can do is read from the drivers the kernel gave it, not
from its name; on Windows, from the class of those drivers. Each is told once: it is known from then on. What was plugged in when Tracewarden first started is taken as
known.

**What it does not see:** a device that copies the numbers of your own keyboard. Many keyboards have no serial number, so the same
model is enough. It blocks nothing: the alert comes about two seconds after the plug, and a fast one has typed already.
Bluetooth keyboards are not USB devices.

## Try it in a lab

On your own machine:

1. Plug a USB stick that was never there: TW-PHY-001 within a few seconds in `tracewarden watch`.
2. Unplug it and plug it again: nothing, as it is known.
3. Plug another keyboard, or the receiver of a wireless one: TW-PHY-013.

To start again as if nothing had ever been plugged in: stop `tw-core`, remove `/var/lib/tracewarden/devices.json`, and
start it. On Windows, the service is `TracewardenCore` and the file `C:\ProgramData\Tracewarden\state\devices.json`.

The rules are in `rules/devices/`, with the events they are tested on.

## Go further

- MITRE ATT&CK: [Hardware Additions](https://attack.mitre.org/techniques/T1200/), [Input Injection](https://attack.mitre.org/techniques/T1674/)
- [FBI: devices mailed to companies by FIN7](https://www.bleepingcomputer.com/news/security/fbi-hackers-target-us-defense-firms-with-malicious-usb-packages/)
- [USBGuard](https://usbguard.github.io/), to accept only what you approved
- `docs/adr/0020-usb-devices.md`: how Tracewarden reads USB, and what it cannot tell; `docs/adr/0036-usb-devices-on-windows.md` for Windows
