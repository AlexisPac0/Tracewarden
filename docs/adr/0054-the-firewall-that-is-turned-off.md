# 0054. The firewall that is turned off

- Status: Accepted
- Date: 2026-12-28

## Context

Malware turns the firewall off to be reached, or adds a rule that lets anyone in, which is quieter ([T1686](https://attack.mitre.org/techniques/T1686/)). `tracewarden audit` says whether there is one (TW-NET-003), when it is asked. Nothing said when it goes off.

What each system says was looked at on real machines:

- **Windows** writes in a log of its own (`Windows Firewall With Advanced Security/Firewall`) each setting that changes, with the program that did it: 2082 and 2097 on Windows 11 and Windows Server 2025, 2003 and 2004 before. It writes nothing when the registry is changed behind its back, which counts from the next start of the machine.
- **Linux** has no log of it. The rules are in the kernel, and reading them takes `CAP_NET_ADMIN`, with which one can also change them.

## Decision

Two alerts: TW-NET-028, high, when a firewall that was on is not any more; TW-NET-029, medium, when it lets anyone in.

### Whether it is on

`tw-sensor` looks every ten seconds, without any right that it does not have:

- on Linux, which of the services of firewalld, ufw, nftables and iptables run, from the links that systemd keeps in `/run/systemd/units`, and the setting of ufw, whose service runs even when it is off;
- on Windows, the settings of the three kinds of networks in the registry, those of a company first, and whether the service may start.

What was on is kept on disk, so a firewall that does not come back after a restart is told. One is told after twenty seconds without it, since an update starts it again, and ninety after a start. On Linux, one that takes the place of another is no news.

### Who did it

- On Windows, its log says it. Of the hundreds of rules that programs add for themselves, the sensor only forwards those that are for no program and no service. `tw-core` tells those that let anyone in, on every port or on one that commands the machine: shared folders, the remote desktop, PowerShell from afar. Windows makes rules that look the same for the
  applications of its store: those that its own service made, and that belong to a group, are left out.
- On Linux, `tw-core` already hears of each program that starts. It knows the commands that turn off each firewall, or let everyone in, when root runs them. Someone else is asked for a password by the system: the command is then kept, and told with what the sensor sees.

The same thing is told by several of them: only the first counts for two minutes.

What systemd itself runs is left out, since it stops the firewall each time that the machine stops, and so is what a container does, which has a firewall of its own.

## Consequences

- Turning the firewall off for a game gives an alert. This is wanted: it is often forgotten, and the alert says how to turn it on again.
- The first run takes what it sees as it is: a PC without a firewall is for `tracewarden audit`.

## Not seen

- On Linux, rules emptied by a program that talks to the kernel itself, while the service still runs.
- A rule for one port, or for one program. There are hundreds.
- A firewall that comes with another antivirus.

## Alternatives considered

- **Reading the rules in the kernel**, on Linux: it would see everything, and give the sensor the right to change the network. `tw-act` has it, and is only there to act on signed requests.
- **Turning it on again ourselves**: a firewall that comes back in the middle of a game makes people remove Tracewarden. A button may come later.
- **Telling each new rule**: noise.
