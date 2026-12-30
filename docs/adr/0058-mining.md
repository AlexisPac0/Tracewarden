# 0058. Miners of cryptocurrency

- Status: Accepted
- Date: 2026-12-30

## Context

Someone who gets in a machine and finds nothing to steal can still use its processor. A miner earns a little on each machine, for as long as nobody sees it ([T1496](https://attack.mitre.org/techniques/T1496/)). It is often left with a thief of passwords, and stays after it. For its owner: a fan that never stops, a slow PC, a battery that empties, a bill of electricity.

`tracewarden hunt` finds one by its command, when it is asked. Nothing told it as it starts, and a miner that reads its settings from a file has no command that says anything.

## Decision

### Four ways to know

`target.work` of a `process` event says what a program uses the processor for. It is one of:

| | How it is known | |
| --- | --- | --- |
| `mining_command` | It was started with the address of a pool, a wallet of Monero, or an option that only miners have | Linux, Windows |
| `mining_name` | It is a known miner by the name of its program or, on Windows, by what its maker wrote in it | Linux, Windows |
| `mining_memory` | It mines Monero, whatever it says: see below | Linux |
| `busy` | It took about a quarter of the whole processor for ten minutes, and is connected to another machine | Linux, Windows |

The first two are known when it starts. For the others, `tw-sensor` looks every minute at how long each process had the processor, which the kernel counts anyway.

### What Monero does to memory

Nearly all miners that thieves leave on PCs mine Monero, as it can be mined without a graphics card. Its way to mine, RandomX, was made so that it is not worth building machines for it: each step reads somewhere in a table of 2080 MiB, that it needs whole and in memory. So a miner has **one piece of memory of at least 2080 MiB, and code that it wrote itself**, and it cannot do without. It can change its name and hide its settings, and still have both.

The sensor looks at the memory of a process, its shape and not what is in it, once it had a whole processor for three minutes. It must also be connected to another machine, and use no graphics card: this leaves out games and emulators, which can look like it.

### Two rules

- **TW-EXE-013**, `high`: a miner, by its command, its name or its memory.
- **TW-EXE-023**, `medium`: a program that is `busy`, from a place where no program should be: temporary files, caches, settings. This is for the miners that the first does not know. Elsewhere it is only in the journal: a game, a compiler and a model that learns do the same.

### Some people mine

`tracewarden approve` and **It is normal** give a right of its own, `mining`, and so does `[mining] allow`. A folder whose programs may start from anywhere (`[programs] allow`) says nothing of mining: that is where a miner would go.

## Consequences

- A minute between two looks: a miner that stops when someone moves the mouse, or that takes little, stays under the limits. This is said in the sheet.
- One event for each process that is busy for ten minutes, in the journal.
- The size of the table is part of Monero. If it changes, so must we.

## Not seen

- A miner on the graphics card with its settings in a file.
- Monero in its `light` mode, without the table: up to eight times slower, so nobody earns anything with it.
- A miner in a page of a browser: it is the browser that is busy.
- On Windows, the shape of memory: reading it takes calls that we do not make from Rust without `unsafe`.
- Who takes less than a quarter of the processor.

## Alternatives considered

- **Lists of the addresses of pools**: they need the network, are old by the time they are published, and miners go through relays.
- **Ports of pools**, 3333 and the like: most also answer on 443.
- **Stopping it at once**, as a ransomware: nothing is lost by waiting for a person, and one who mines would lose work. It may come with a button.
- **Alerts for any busy program**: those who play or compile would turn them off.
