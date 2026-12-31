# 0066. From saying to stopping

- Status: Accepted
- Date: 2026-12-31

## Context

Tracewarden can stop ransomware ([ADR 0030](0030-pausing-ransomware.md), [ADR 0035](0035-ending-ransomware-on-windows.md)) and thieves of passwords ([ADR 0050](0050-stopping-a-thief-of-passwords.md)). It does not, until its owner writes `mode = "pause"` in a file, as root, then
restarts a service. Nothing says that this has to be done, nor when. The application did not even say that it was a simulation. So on most machines, the best that Tracewarden can do against ransomware is an alert, once five files are lost.

The simulation has a reason: a mistake stops a program that someone needs, and on Windows ends it. It was to last two weeks without a mistake. Nobody counts them.

## Decision

### Tracewarden counts the days, and the owner decides

`tw-core` keeps, for ransomware and for thieves apart, how many **quiet days** there were: days on which this machine was on, the sensor spoke, `tw-act` was there, and nothing would have been stopped. When something would have been, the count starts again, and the program is named: either it
is a thief, or it is yours and **It is normal** says so.

At fourteen, the application proposes it on its first page. Before, it can be chosen too: the machine belongs to its owner, who is told how many days there were.

**It is never turned on by itself**, whatever the count: the day when it stops something by mistake, its owner has to know that it can. Nor is it proposed as an alert.

### One click, with the password of an administrator

`tracewarden stopping on`, or **Stop them for real** in the application. `tracewarden stopping simulate` goes back. The desktop asks for the password, as for what is normal ([ADR 0049](0049-saying-that-something-is-normal.md)); on Windows, UAC does, then a window of ours that says that what a program had not saved is
lost.

It is in a file of its own, `/etc/tracewarden/stopping.json` or `C:\ProgramData\Tracewarden\stopping.json`, that only an administrator writes. `tw-core` reads it again within a second when it changes: nothing to restart. What was already asked for in the simulation is asked for again, so that turning it on during an attack
stops that attack.

- **What `config.toml` says comes first.** Whoever wrote `mode` there keeps it, and the command refuses to say otherwise.
- **A file that cannot be read stops nothing**, and `tracewarden stopping`, the status and the application say so.
- **TW-SELF-013** tells each change on Linux: an intruder with root could go back to the simulation.

`tw-act` does not change. It still checks each request by itself, and spares the system and the desktop.

### What stays simulated

The bans of addresses ([ADR 0019](0019-bans-simulated-first.md)): nothing makes them real yet. Tools that let someone control the machine are stopped from the first day ([ADR 0052](0052-who-controls-this-machine.md)).

## Consequences

- Most people get the real stop, two weeks after they install Tracewarden, by one click that they are asked for once.
- Someone who uses their PC once a week waits for fourteen of those days. They can choose before.
- **A thief that is already there can make the count start again**, by reading a password each day. It would be named each time, which is what an alert is for.
- Whoever updates starts at zero, even after months: what was simulated before was not counted.

## Alternatives considered

- **On from the start**: what an antivirus does. It takes a list of what everyone uses, and thousands of machines to try it on. We have neither.
- **On by itself after two weeks**: no click, but nobody would know why a program closed.
- **Writing `mode` in `config.toml`**: this file belongs to its owner, with their comments, and a program that rewrites it breaks one some day.
