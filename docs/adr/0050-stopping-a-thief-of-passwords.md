# 0050. Stopping a thief of passwords

- Status: Accepted
- Date: 2026-12-28

## Context

TW-NET-024 says that a program read the passwords of a browser and went to the Internet ([ADR 0047](0047-secrets-that-leave.md)). By the time someone reads the alert, the passwords are gone. What steals them takes a few
seconds: it reads, packs, connects, and sends.

Something can be done in between. On Linux, the kernel tells of a connection when it is asked for, before the other end answers ([ADR 0039](0039-who-goes-to-the-internet.md)). An answer from another country takes a tenth of a second, and
nothing is sent before it.

`tw-act` already pauses ransomware ([ADR 0030](0030-pausing-ransomware.md)), or ends it on Windows ([ADR 0035](0035-ending-ransomware-on-windows.md)).

## Decision

### On Linux: paused when it goes out, and its connections closed

When TW-NET-024 fires, `tw-core` asks `tw-act` for two processes at most:

- **the one that went out**;
- **the one that read the secret**, if it is another: the first was started by it.

Each gets `SIGSTOP`, as a ransomware does. **That is not enough**: what a paused program already gave to the kernel is still sent. So `tw-act` also closes its TCP connections to other machines (`SOCK_DESTROY`), and the kernel throws away what
was waiting.

Reading alone is not a reason: a backup does it, and `grep` in one's home.

### On Windows: ended as soon as it reads, and shut out

There, the firewall writes who goes out every 13 seconds or so ([ADR 0040](0040-who-goes-to-the-internet-on-windows.md)): too late. The opening of a file is known within a second. So TW-FIL-004, **a program that is not a browser reads
the passwords of a browser**, is enough. TW-NET-024 asks too, for what was missed.

Windows cannot pause. The process is ended, then its program is shut out of the network by a rule of the firewall, which also cuts what it still had open. Started again, it can send nothing. The rule stays until the owner takes it away:
`tracewarden resume`, or a button of the application.

### Simulated until the owner says otherwise

```toml
[theft]
mode = "simulate"          # or "pause" ("end" on Windows), or "off"
```

It is a setting of its own: a mistake about passwords does not cost the same as one about files. As for ransomware, a simulation does all of it but the last step, and says what it would have done.

### Whom

`tw-act` has the same checks as before, whatever `tw-core` says: never a service of the system, never what a session lives by, never a process that started later, 16 a minute at most. Two roles come with this:

- a **sender** went out itself. Being a part of the desktop is no excuse;
- a **reader** opened the secret, and what it started went out. The desktop is spared, and so is the explorer of Windows.

What the owner allows in `[secrets] allow`, or said to be normal ([ADR 0049](0049-saying-that-something-is-normal.md)), is never asked for: the rules do not see it.

### Every time, and not only the first

A program that does the same thing again is told once an hour. That is about how much is said, and a thief can be started twice. So a rule with `[after]` also tells the engine what it keeps quiet, and the pauses are asked for all the same.

For the same reason, the sensor follows a program that opens the passwords of a browser, a keyring or a key of GnuPG 60 times an hour, and no longer 6: seven quick starts would have hidden the eighth.

A process is asked for once. If its owner resumes it, it is left alone.

### More rights for `tw-act`

- `CAP_NET_ADMIN`, `AF_NETLINK`, and the network of the machine instead of one of its own. It still opens no connection: `AF_INET` stays refused to it.
- `CAP_DAC_READ_SEARCH`, to list the files that a process of someone else has open, which is where its connections are. Without it the list is empty, and nothing says why: in 0.1.0, `tw-act` never saw which program holds the screen, that
  [ADR 0030](0030-pausing-ransomware.md) wants it to spare. With `CAP_SYS_PTRACE` it could already read the memory of any program: this gives little more.

## Consequences

- **`tw-core`, taken over, can also close the connections of programs of the users**, 16 processes a minute. On Windows, it can shut out programs of the users.
- A program that is resumed finds its connections closed, as after a cable that was pulled out. Most connect again.
- On Windows, a tool that copies a whole profile is ended while it copies, once the simulation is over. This is what the simulation is for.
- On Windows, a script is shut out with its interpreter: no script of Python goes out until the rule is taken away.

## Measured

On Linux, a program that opens the cookies and sends zeros as fast as it can, to a machine of our own that counts them. 3.2 MB would have left:

| | 10 ms or more away | On the same network |
| --- | --- | --- |
| It connects once it has read | **0** | 0.1 to 2.3 MB |
| So does what it started | **0** | 0.4 MB |
| It was connected before it read | 13 KB at most: what the kernel sends before the first answer | 0.5 MB |

A server on the Internet is 10 ms away or more, but for a few in the same town. Twelve thefts in a row, 5 seconds apart, on Fedora 45: all were paused.

On Windows 11 and Windows Server 2025, a program that reads, then asks for a connection five times a second and sends nothing: **it was ended 0.9 to 1.8 seconds after it read**, and went out 4 to 8 times before. Started again, it was refused every time.

## Not stopped

- **A program that is already connected when it reads**: its first 13 KB leave.
- **A copy that is sent later by another program**, which the first did not start.
- **What goes out without TCP**, in questions to the DNS for example, is paused but not closed.
- **On Windows, a thief that is done within a second or two.** Started again, it cannot go out.
- **On Linux, a thief on the same local network**: a part leaves, sometimes most of it.
- A program that hides inside a browser, or drives it from outside.
- What ADR 0047 does not see.

## Alternatives considered

- **Refusing the opening of the file** until someone decides: `fanotify` can. A browser would wait for us at each start, and one that waits for ever is worse than a theft that is told. It may come, for programs that nobody knows (TW-RSP-012).
- **Refusing the connection** in the kernel: our program there would have to know who may read what, which is in the rules.
- **Pausing at the reading on Linux too**: a backup would freeze every night.
- **Only shutting out on Windows**, without ending: a mistake would cost less, but a script would go on with `curl`, which is another program.
- **Pausing for TW-NET-025** (keys and tokens): more honest programs do that. Later, if the simulations are quiet.
