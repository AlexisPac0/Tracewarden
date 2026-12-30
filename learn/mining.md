# Miners of cryptocurrency

For the alerts TW-EXE-013 and TW-EXE-023.

## What happened

A program makes your processor work to earn cryptocurrency, for whoever put it there. The coins go to them; the slow PC, the fan that never stops and the electricity are yours.

| Alert | What happened | What to think |
| --- | --- | --- |
| TW-EXE-013 | A program mines: its command, its name or its memory says so | High: if you do not mine, someone else does |
| TW-EXE-023 | A program in a cache, settings or a temporary folder took a quarter of the processor for ten minutes, while connected to the Internet | Medium: a miner that hides does this, and so does a large installer |

**Do you mine yourself?** Click on **It is normal** under the alert, in the application, or run `sudo tracewarden approve 1234`, with its number. For all the miners of a folder of yours, in the configuration:

```toml
[mining]
allow = ["/home/alice/miners"]
```

**If you do not:**

1. **Stop it**: **Stop this program** under the alert, or `tracewarden stop` with its number. On Linux it is only paused, so nothing starts it again while you look for the rest: `tracewarden learn stopped-programs`.
2. **See what starts it again.** A miner always comes with something that does: `sudo tracewarden hunt` shows what starts by itself and what is odd in it. Remove that first, then the file.
3. **Look at the alerts just before.** Miners rarely come alone: the same people leave a thief of passwords beside them. If an alert says that one was read, `tracewarden learn stolen-secrets` says what to do.
4. **Find how it came in.** On a PC: a cracked game, a false update, a command copied from a page. On a server: a service that is open to all, a weak password of SSH, a hole that an update closes.

## How the attack works

- [T1496](https://attack.mitre.org/techniques/T1496/): one PC earns a few cents a day. Ten thousand of them, that others pay for, are a salary.
- They mine **Monero**, most of the time: it can be done without a graphics card, and nobody can follow where the coins go.
- [T1036.005](https://attack.mitre.org/techniques/T1036/005/): the program takes the name of a part of the system, as `kworker` or `svchost.exe`, and lives where nobody looks.
- The careful ones take only a part of the processor, or stop as soon as you open the task manager.

**In real life:** in July 2026, Palo Alto described a campaign that gave individuals and small companies two programs at once: Vidar, a thief of passwords, and XMRig, a miner. The first is done in a minute; the second stays.

**Why its memory gives it away.** Monero was made so that ordinary PCs mine as well as special machines: each step reads somewhere in a table of 2080 MiB. Without this table in memory, mining is up to eight times slower, and earns nothing. A miner can hide its name and its settings, but not that.

## How to defend

- **Update**, on a server above all: most miners there come through a hole that was closed weeks before.
- **Install from your distribution, the Microsoft Store or the site of the maker.** A game that is free where it should not be is paid for in another way.
- **Do not turn the antivirus off** because a page asks for it: Windows Defender knows most miners.
- A fan that never stops when nothing is open is worth a look, even without an alert.

**What Tracewarden does:** it looks at the command and the name of each program that starts and, every minute, at who takes the processor. On Linux it also looks at the shape of the memory of those that take a lot, never at what is in it. On Windows it knows a miner whose file was renamed by what its maker wrote in it. Nothing is stopped
until you ask for it.

**What it does not see:** a miner in a page of your browser, one that only uses the graphics card and says nothing of it, and one that takes less than a quarter of the processor from an ordinary place, on Windows.

## Try it in a lab

On your own machine. This mines nothing:

`python3 -c pass --donate-level=1`, and TW-EXE-013 comes at once in `tracewarden watch`. Only miners have this option. On Windows, the same with `python`.

## Go further

- [The campaign with a thief and a miner, by Unit 42](https://unit42.paloaltonetworks.com/vidar-stealer-xmrig-miner-campaign-analysis/)
- [What a miner does when it gets in, step by step](https://isc.sans.edu/diary/28520), by a handler of the SANS Institute
- [Why Monero needs all this memory](https://github.com/tevador/RandomX/blob/master/doc/design.md), by those who made it so
- `docs/adr/0058-mining.md`: how each miner is known, and what was left out
