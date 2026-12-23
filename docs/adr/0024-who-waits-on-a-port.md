# 0024. Knowing which program waits on a port

- Status: Accepted
- Date: 2026-12-23

## Context

A program that waits on a port lets others come to it. It is how a site or a printer works, and how a backdoor waits for its owner.
On a server a firewall is often in front. On a PC, often not: Fedora Workstation lets everything above port 1024 in, so whatever
starts to listen is open to the whole café.

`tracewarden ports` lists the ports when asked. TW-NET-002 says when a new one opens, and whose it is.

It lands in steps: the events, the source, then the rules.

## Decision

### `tw-sensor` looks, every 2 seconds

Anyone can read the list of ports, `/proc/net/tcp` and its like. **Which program holds one takes root**, so it is a source of
`tw-sensor`. It reads what the kernel writes, numbers only, and nothing an attacker does.

The list costs a fraction of a millisecond. Looking for the program means going through every process: it is done only when there is
a port that was not there at the last look. The sensor has a network of its own, which is empty, so it reads the list of process 1.

### A `port` event has an actor

It holds the program, and where it waits: `protocol`, `address`, `port_number`. `port` alone is where a USB device is plugged in.

The program is known as for secrets ([ADR 0022](0022-who-reads-secrets.md)): the file it runs, compared with the one at the path it
says. When several processes share the port, it is the first.

**A port that nobody holds** is told too, with `unknown` as the program and 0 as its number. It is the kernel itself, for a WireGuard
VPN or a shared folder, or a program that hides. It is said at the second look, as a program can end between two.

### New means never seen there

`target.new` is set when this program was never seen waiting on this port, with this protocol, as open as this: only for this machine,
or for others. `tw-sensor` keeps the list, 2000 at most, once `tw-core` has the event.

- At the first look of the first run, everything is known. It is written in the journal all the same (`action = "found"`).
- **So each is one alert, once**, and there is no list of allowed programs to keep.
- Ports that the system picks (32768 to 60999, unless set otherwise) count as one: a program that takes another each time is not new
  each time.
- An update puts a Flatpak or a snap in another folder: what changes in its path does not count.

### UDP, less

Nothing tells a program that waits for messages from one that sent a question and waits for the answer. So on UDP, ports that the
system picks are left out, and the others are in the journal without an alert, unless the program is one that has no reason to.

## Consequences

- A port open for less than 2 seconds can be missed.
- **A program that is known and changes its mind is not seen**: `node` that waited on port 3000 once can do so again for anyone. What
  replaces a program is TW-FIL-002.
- **A backdoor that calls its owner does not listen**, and most do that, as no firewall stops it. It is TW-NET-004, with P2.
- One that waits without a port, reading every packet (BPFDoor), is not seen either.
- What a container opens inside itself is not seen. What it publishes is.
- An AppImage runs from another folder each time, and is new each time.
- A root who hides a port from `/proc` with a module of the kernel hides it from this.

## Alternatives considered

- **eBPF on `listen`**: nothing missed, and the program is known at once. P2 brings it, with the same event.
- **Netlink (`sock_diag`)**: what `ss` uses. The same list as `/proc`, in binary, and a kind of socket that the sandbox refuses.
- **The list in `tw-core`**: it would have to write each event again with the answer. Comparing with what was there is what `tw-sensor`
  already does for files ([ADR 0017](0017-watching-files.md)).
- **A list of ports or programs known to be fine**: long, never complete, and an attacker reads it.
