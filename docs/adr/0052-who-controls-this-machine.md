# 0052. Who controls this machine

- Status: Accepted
- Date: 2026-12-28

## Context

Someone calls, says that they are Microsoft or the bank, and has their victim install AnyDesk. From then on they sit at the PC. In 2025, false technical supports cost [2.1 billion dollars](https://cyberscoop.com/fbi-internet-crime-complaint-center-annual-cybercrime-report/) in
the complaints that the FBI received. Companies get the same tools by mail, under the name of an invoice.

These tools are honest and signed. What they do is what they are for, so nothing in their behaviour tells a scam from a son who helps his father. Tracewarden saw none of it.

## Decision

### Known by a list of names

`tw-os` has a list of more than 50 tools, taken from [LOLRMM](https://lolrmm.io), the public list, and from the files themselves. A tool is known by:

- **the name of its file**, whatever follows it: `anydesk (1).exe`, `rustdesk-1.4.6-x86_64.AppImage`;
- **on Windows, what its maker wrote in it** (`OriginalFilename`, `ProductName`): `facture.exe` is still AnyDesk. The sensor reads it for each program that starts, once for each file.

Left out: installers, since the tool that they install is told when it runs; viewers, which control other machines and not this one; what is a part of the system, such as Remote Desktop and SSH, that `tracewarden audit` already names.

Each client of ScreenConnect is a tool of its own, by the number of the server that it obeys: to allow that of one's company is not to allow that of a thief.

### Told by the sensor, in events of their own

The category `control` has three actions: `run`, the first process of a tool in ten minutes; `more`, its other processes; `found`, a tool that was there when Tracewarden first looked.

**What was there before is told once, and never stopped** (TW-NET-027, medium). It may be how someone works, or how the family helps: an update of Tracewarden must not cut it. The first look goes through the usual folders and the processes, and is written in `control.json`.
A tool that the list gains later is looked for the same way at the next start.

Everything else is new: TW-NET-026, high.

### Stopped from the first day

This is **the one thing that Tracewarden stops without having been asked to**. The others are simulated until their owner says otherwise, for two reasons that do not hold here:

- a simulation shows the mistakes to come. A tool known by its name leaves nothing to learn: it is AnyDesk, or it is not;
- the owner has time to read the alerts. Whoever is on the phone with a thief has minutes, and will never write in a configuration.

A mistake costs one click and a password. Not stopping costs what is in the bank.

```toml
[control]
mode = "pause"             # "end" on Windows; or "simulate", or "off"
allow = ["RustDesk"]
```

TW-RSP-009 says that it was done, once for each tool in ten minutes. Each process is stopped, each time.

- **On Linux**, paused, and its TCP connections closed, as for a thief ([ADR 0050](0050-stopping-a-thief-of-passwords.md)).
- **On Windows**, ended, and its program kept out of the network by a rule of the firewall, which bears the name of the tool. **A service is only kept out**, and so is what it runs as the system in the session of
  a person: it would be started again within a minute, for ever.

An installed tool starts with the machine, sometimes before `tw-act`, and a tool may start more processes than the 16 that `tw-act` stops in a minute. What could not be stopped is asked for again: as soon as `tw-act` is there, or in the next minute.

### Allowed by its name, with the password of an administrator

These tools copy themselves, change folder and update: the seal of a file would end at the first update. So the approval of [ADR 0049](0049-saying-that-something-is-normal.md) has a new right, `control`, given to a name: `tracewarden approve --tool AnyDesk`, or a button of the application.
What was paused goes on, and the rules of the firewall go away.

The question does not say what a program may do, as the others: it says that **whoever asks for a yes on the phone is a thief**, and that one has to hang up. The button that stands out is the one that says no.

### Whom `tw-act` may stop

Installed, these tools are services of the system, that [ADR 0030](0030-pausing-ransomware.md) and [ADR 0035](0035-ending-ransomware-on-windows.md) spare. A new role, `controller`, does not spare them. **`tw-act` knows the tool by itself**, from its own copy of the list, looking at the process that it holds:
`tw-core` cannot name anything else of the system. What a session lives by, and Tracewarden itself, stay spared.

## Consequences

- `tw-core`, taken over, can stop the remote access of a machine. It can already do so for any program of the users.
- Someone who installs AnyDesk for themselves finds it stopped, and has to say yes once. The README and the installer say so.
- A server administered through such a tool, installed after Tracewarden, loses it: `[control] allow` before, or `mode = "simulate"`. SSH is never concerned.
- The list has to follow the tools. It changes with the versions of Tracewarden, which fetches nothing.

## Measured

With the real tools, in throwaway machines with Fedora 45, Windows 11 and Windows Server 2025:

- AnyDesk, RustDesk (its package, and its AppImage under another name) and TeamViewer on Linux; AnyDesk, the same as `facture.exe`, TeamViewer QuickSupport as `help.exe`, Supremo, Splashtop SOS, HopToDesk, DWService and the service of TeamViewer on Windows: **all were known**.
- On Linux, paused before their window is drawn, and before they reach their server. On Windows, **ended 1.1 to 2.5 seconds after they start**: the event log is read twice a second, and PowerShell takes most of the rest.
- Allowed from the application, paused ones went on where they were, and reached their server.
- After a restart of the machine, the services that nobody had allowed were stopped again. Those that were there before Tracewarden were left alone.
- Firefox, Edge, Chrome, Remmina, Remote Desktop, Git and Python: nothing was said.

## Not seen

- A tool that is not in the list, or that was changed so as not to be known.
- One that its owner already uses, and whose code they read out.
- What a browser shares: the screen, not the mouse.
- On Windows, the first second or two, before the program is ended.
- Tunnels made for developers, and shells of code editors: many honest uses, and no window that a caller has someone click in.

## Alternatives considered

- **Watching what the tool does**: it records the screen and types. So do a game, a video call and a script of shortcuts. TW-PHY-016 tells of the first, whatever the name.
- **Refusing its installation**: most need none, and Windows gives us nothing to refuse with short of a driver.
- **Its signature** rather than its name: surer, but a maker signs all of its products with the same one, and Linux has none.
- **The addresses it connects to**: they are those of clouds, and change.
- **An approval for an hour**: what one wants to help someone. It may come: today, one takes it back by hand.
