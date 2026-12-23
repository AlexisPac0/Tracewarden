# 0018. Reading the access logs of web servers

- Status: Accepted
- Date: 2026-12-23

## Context

A web server on the internet is probed all day: `/.env`, `/wp-login.php`, `union select`. TW-SVC-001 and
TW-SVC-002 look for this in the access logs of nginx and Apache. These logs are not like journald:

- **They are large.** A busy site writes hundreds of lines a second, nearly all of them of no interest.
  Tracewarden must stay light.
- **They are text files**, renamed every night, and any program that can write one can lie in it.
- **Nearly all of a line was chosen by whoever sent the request.**

It lands in steps: the events, the reading in `tw-core`, the source in `tw-sensor`, then the rules.

## Decision

### `tw-sensor` forwards lines by the block, unread

It follows the files and sends what is added to them, up to 48 KiB of whole lines in one log event, with
the path of the file (`target.log`). It only looks for the ends of lines. As with journald, nothing is
dropped when the queue is full: it waits, and **remembers how far it read**, so what was written while it
was stopped is read when it starts. The first run starts at the end of each file.

- The files: names with `access` in `/var/log/nginx`, `/var/log/apache2` and `/var/log/httpd`, those that
  appear later included, and those given with `--web-log`.
- **Rotation.** A file is known by its inode. When its name goes to a new one, the old one is read to
  its end first, even if that happened while the sensor was stopped, unless it was compressed since.
- `/var/log/nginx` belonged to the web server on some systems. A link is never followed, and only an
  ordinary file is read: root must not send `/etc/shadow` because someone named it `access.log`.

### `tw-core` keeps what matters, and counts the rest

It reads each line, and builds a `web_request` event only when the request **looks like an attack** (it has a
`sign`) or **was refused** (400, 401, 403, 404, 405, 429 or 5xx). The rest is counted.

**The block of lines itself goes to no one**, and is not in the journal: the web server already keeps it, and
writing it twice would double the disk used. The event holds what the line said, and the file it is in. That
is the one exception to [ADR 0011](0011-event-schema-v2.md), where the raw record is kept.

An attacker chooses how many such requests there are, so there is a budget for each minute of the log: 120
for one address and one sign, and 1200 for one sign. A rule counts to 100 at most, so what is over the
budget would change nothing for it. It is counted, and `tracewarden status` shows it. Each sign has its own
budget: a flood of 404 does not hide an injection. So has each kind of answer: what was served is never
held back by what was refused.

### Who sent it, read where the client cannot write

```text
203.0.113.7 - alice [23/Dec/2026:09:55:01 +0100] "GET /.env HTTP/1.1" 404 153 "-" "curl/8.5"
```

The name of the user, the request, the referrer and the user agent are the client's. The servers write a quote in
them as `\x22` or `\"`, so the first bare quote starts the request, whatever the client sent. The address is the
first word, and the time is what is between brackets just before that quote.

A line whose first word is not an address may start with the name of the site, as in Debian's
`other_vhosts_access.log`: the second word is then the address. A line that is neither is counted as unreadable.

### Signs, not patterns in the rules

`tw-core` says what a request looks like: `path_traversal`, `sql_injection`, `secret_file`… A rule then tests
`target.sign` and `target.status`.

- **Attackers spell things in many ways**: `%2e%2e%2f`, `%252e`, `UNION/**/SELECT`. The text is decoded once, in
  one place, before it is compared. A rule with a pattern of its own would miss them.
- It is done for each line, so it must be fast: lists of plain words, no regular expression.
- A sign says what a request looks like. **It does not say that it worked**: the status says a little more.

One request has one sign, the most telling. Words are chosen to be rare in honest requests, not to catch every
attack: a person who knows how will write one that has none.

### A page for anything is not a file

Many sites answer any path with 200 and their home page, and let a script in it choose what to show. `/.env` would
seem to be served there, at each probe. The log says how long an answer was: one as long as the home page of the same
log, or as another secret, is marked `fallback`, and rules leave it out. The first probe after a start can still raise an
alert, if nobody asked for the home page before.

### No actor

An access log does not say which process answered. Like `file_change`, the category has no actor.

## Consequences

- What succeeded is hard to tell. A page that ignores `?id=1 union select` answers 200. Only signs in the path,
  where 200 means that something was there, can say more.
- **The body of a request is not in the log.** An attack sent with `POST` shows only its path.
- Behind a proxy, every request comes from the proxy, unless the server is told whom to believe (`real_ip` in
  nginx, `mod_remoteip` in Apache).
- The web server, once broken into, can write what it likes in its own log. It can make up alerts. What it wrote
  before is already read.
- A log format changed by hand, or in JSON, is not read, and counted as unreadable.

## Alternatives considered

- **Every line in the journal**: 40 GB a day for a site with 1000 requests a second.
- **Parsing in `tw-sensor`**, to send less: an attacker's text read as root.
- **`inotify`**: faster than a look each second, and one more thing to get wrong when files are renamed.
- **The rules of ModSecurity (CRS)**: they read whole requests, before they are answered, and need regular
  expressions. A firewall for the web is another feature (TW-SVC-007).
