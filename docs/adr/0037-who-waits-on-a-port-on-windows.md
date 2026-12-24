# 0037. Knowing which program waits on a port on Windows

- Status: Accepted
- Date: 2026-12-24

## Context

[ADR 0024](0024-who-waits-on-a-port.md) tells, on Linux, when a program starts to wait for others. It matters on Windows too: a backdoor waits there as anywhere, and many tools for developers and games listen to the
whole network. The firewall of Windows asks before it lets others in, but only once, and people say yes.

The call that lists the ports with their programs takes unsafe code ([ADR 0031](0031-windows.md)).

## Decision

### The script that reads the event log looks at the ports

A PowerShell already stays for the event log ([ADR 0032](0032-event-log-of-windows.md)). Every 2 seconds, it asks .NET for the ports in use, which starts no program and costs 3 ms. Only when there is one that was not there
before does it ask Windows who holds it (`MSFT_NetTCPConnection`, then `Win32_Process`), which takes 0.1 s.

It writes one line for each new port. `tw-sensor` makes the event, and remembers which programs were seen where, with the same code as on Linux. So the events, the rules and what counts as new are the same.

### What differs

- **The ports that Windows picks** are 49152 to 65535.
- **A version in a folder** does not make a program new: `app-1.0.9210` of Discord, or the folder of a program of the Store.
- **`System`** is Windows itself, for shared folders. It also waits in place of the programs that ask it to, such as web servers with `http.sys`.
- **A program that Windows protects** has a name and no path: `services.exe`.

### What looks like a backdoor

TW-NET-017 has the places of Windows where any program can put another (`Temp`, `Public`), and those that run a script: PowerShell, `mshta`, `rundll32`… None has a reason to wait for other machines.

## What it costs

Less than 0.2 % of one core.

## What it does not see

- What ADR 0024 lists: a port open for less than 2 seconds, a program that is known and changes its mind, one that calls out instead of waiting.
- **Which program asked `http.sys`**: the alert says `System`, and the port. `netsh http show servicestate`, as an administrator, tells the rest.
- **Another program that takes a port as soon as the first one leaves it**, between two looks. On Linux, the number of the socket tells them apart.
- **What the firewall lets in**: the port may be closed to others.

An alert can come from Windows itself, when it opens a port that it had not opened before, such as 7680 to share its updates. It is told once, and not left out: a tunnel made with `netsh interface portproxy` waits in
the same program, `svchost.exe`.

## Not chosen

- **`netstat` every 2 seconds**: each would be a program that starts, written in the log that we read.
- **The records 5154 and 5158 of the event log**: they come with one record for each connection, which would fill it.
- **A library that lists the ports**: unsafe code of others, in the process that has all the rights. For USB, it is in the one that has none.
