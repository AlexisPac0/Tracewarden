# 0017. Watching the files that matter

- Status: Accepted
- Date: 2026-12-23

## Context

After a break-in, an attacker changes a few files to stay: a key in `authorized_keys`, a second root in
`/etc/passwd`, a line in a cron table, `/etc/ld.so.preload`. TW-FIL-001 watches these files. Some are for
root only, some are in users' folders, and what they hold can be a secret or chosen by an attacker.

It lands in three changes: the events, the source in `tw-sensor`, then the rules.

## Decision

### The sensor compares, and does not read

`tw-sensor` looks at each watched file and compares it with what it was: kind, size, owner, group, mode
and a SHA-256 of the content. **It does not look for a meaning in the content, and does not send it.**
Hashing is the same work whatever an attacker wrote, and `/etc/shadow` stays where it is.

What was found is kept in the sensor's own folder, so **a change made while Tracewarden was stopped is
seen when it starts**. The first run records what is there and says nothing.

### It looks every 10 seconds

- A few hundred `stat` calls cost nothing. A file is read again only when its size, times, inode, owner
  or mode moved. The change time (`ctime`) cannot be set by a program, short of moving the clock.
- A file changed and put back between two looks has the same content and another change time. It is
  told as a `rewrite`, kept in the journal. Folders have none: their times move with what is in them.
- Being told by the kernel (`inotify`) would be faster, but it forgets what happened while nobody
  listened, loses events in a flood, and still does not say who. eBPF will (P2).

### Not seeing is not absence

A folder that cannot be read, a home that is not mounted and the home of an account that left say
nothing of their files: these are not told as deleted, and are compared again when they are back. What
could not be looked at from the start is recorded in silence the first time it can be.

### Homes are hostile ground

`tw-sensor` runs as root, and users own what is in their homes. There, `openat2` opens each path: it
follows no link, and leaves neither the home nor its file system. So a `~/.ssh` that is a link is told,
but what it leads to is not watched, and the log of `tw-sensor` says so.

Reading `/etc/shadow` and closed homes takes `CAP_DAC_READ_SEARCH`: the right to read any file, and not
to write one. It is the only one the service has.

### Nobody is named

What a comparison shows is that a file changed, not who changed it. The category `file_change` has no
actor, by type, like `log`:

```json
"category": "file_change", "action": "modify",
"target": {
  "path": "/etc/passwd",
  "before": { "kind": "file", "sha256": "9f86…", "size": 2210, "mode": "0644", "uid": 0, "gid": 0 },
  "after": { "kind": "file", "sha256": "60303…", "size": 2264, "mode": "0644", "uid": 0, "gid": 0 }
}
```

| `action` | What happened |
| --- | --- |
| `create`, `delete` | `before` or `after` is absent |
| `modify` | another content, or another kind of file |
| `attributes` | the same content, another owner, group or mode |
| `rewrite` | written again, the same |

The category `file` stays for what a process does to a file, seen as it happens (P2).

### An alert names the file

A rule on single events had nothing to say but its title. It may now name fields with `about`, which the
alert shows, and which tell apart what the rate limits hold back
([ADR 0012](0012-rule-format.md)):

```toml
category = "file_change"
about = ["target.path", "action"]
```

## Consequences

- An alert comes within 10 seconds, not one: slower than logins, and enough for something made to last.
- Two changes to one file between two looks are one.
- Updates of the system change some of these files too. The rules say so, and choose severities for it.
- The hash of a file is in the journal. For a file with little in it, a hash can be guessed: only files on
  a fixed list are hashed.
- In a name that is not UTF-8, the odd bytes are written `\xff`
  ([#14](https://github.com/AlexisPac0/Tracewarden/issues/14)).
- The keys of someone whose `~/.ssh` is a link, as some keep it with their settings, are not watched.

## Alternatives considered

- **`fanotify`**: tells which process, but needs `CAP_SYS_ADMIN`, nearly all of root.
- **The audit subsystem**: has one reader, often `auditd`.
- **Sending the content to `tw-core`**, to show what changed: it would put secrets in the journal. What
  changed in `/etc/passwd` and `/etc/group`, which everyone may read, can be told by `tw-core` later.
- **AIDE or Tripwire**: compare a whole disk once a day. Good company, another purpose.
