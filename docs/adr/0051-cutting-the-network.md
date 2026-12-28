# 0051. A button that cuts the network

- Status: Accepted
- Date: 2026-12-28

## Context

Someone sees a critical alert, or a mouse that moves by itself. The advice has always been to pull out the cable. A laptop has none, and few people know by heart where to turn off the Wi-Fi, which a program can turn on again.

The local API only reads ([ADR 0010](0010-local-status-api.md)), and says that a request that changes something needs a decision of its own.

## Decision

### Everything but this machine

One click cuts **all of it, both ways**: the Internet, the local network, what virtual machines and containers send through this one. Only what programs of this machine say to each other goes on. A thief can be on the local network, and a list of
exceptions would be one to get wrong.

What was open is closed, not held: what was waiting to be sent must not leave when the network comes back.

- **On Linux**, a table of `nftables` that refuses everything. It is beside those of the firewall, which are not touched.
- **On Windows**, two rules of the firewall that block. They win over all those that allow.

### Anyone can cut, only an administrator gives it back

- **Cutting asks for no password.** Each second counts, and whoever does it by mistake loses a minute. The application, or `tracewarden internet off`, asks `tw-core`, which asks `tw-act`.
- **Giving it back asks for the password of an administrator**, as « It is normal » does ([ADR 0049](0049-saying-that-something-is-normal.md)): otherwise, the program that was cut would do it. `tracewarden internet on` takes the table or the rules away
  by itself. **It needs none of our services**: a bug of ours must not leave someone offline.
- **A restart gives it back too.** Rules of `nftables` do not survive one. Those of Windows do, so `tw-act` takes away the ones that were made before the machine started.

Over SSH, `tracewarden internet off` refuses without `--yes`: it would cut off whoever types it.

### Who knows

`tw-act` says whether the network is cut when it connects, and `tw-core` asks again every few seconds as long as it is: someone can give it back in another way. Each change is a record in the journal, TW-RSP-008: `medium` when it is cut, `info`
when it is back.

## Consequences

- **The API is not read-only any more.** Whoever may read the status, or a program that runs as them, can cut the network. It can already turn off the Wi-Fi.
- A program that runs as an administrator can take the rules away. It could do anything else.
- `tw-core`, taken over, can cut the network, and cannot give it back.
- Turning the firewall of Windows off gives the network back. If it is off already, or if another antivirus took its place, the button says that it cannot.

On Fedora 45 the command takes 0.1 second, and on Windows 0.4 to 1.1. What was open is closed at once.

## Not cut

- A virtual machine that is plugged into the network card without going through this one (a bridge), and a network card that was given to a container.
- What root sends without the usual ways of the system.
- What is not a network: a phone that films the screen, a USB stick.

## Alternatives considered

- **Turning the network off** (`nmcli networking off`, disabling the cards): any program of the session can undo the first, and both last after a restart.
- **Leaving the local network**: the printer would work. So would the thief who is on the Wi-Fi.
- **For ten minutes, then back by itself**: a thief knows how to wait.
- **By itself, when a critical alert comes**: a mistake would cut someone in the middle of a call. TW-RSP-007 stops the program, and that is more precise.
