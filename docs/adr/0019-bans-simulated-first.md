# 0019. Bans, simulated first

- Status: Accepted
- Date: 2026-12-23

## Context

TW-RSP-001 blocks the address of an attacker. It is the first thing Tracewarden does rather than says, and a
mistake locks its owner out of their own server. README.md promises that every rule starts in dry-run mode
(TW-RSP-004) and that some addresses are never banned (TW-RSP-002).

So the decision comes first, with nothing that blocks: `tw-core` says whom it would have banned. After two weeks
on a real machine, its owner knows whether to trust it. `tw-act` and the firewall come next, in their own
record.

## Decision

### Who is banned

**Every rule that fires for one address asks for a ban**: the rules with `target.source_ip` in what the alert is
about. A rule that fires for a user, such as TW-IDN-013, does not: it names no address. A new rule is thus
simulated from its first day.

- An IPv6 address stands for its /64: whoever has one address has them all.
- A firing that the rate limits hold back (ADR 0013) asks for a ban all the same. They limit what is said, and a
  flood of decoys must not protect the one behind it.
- An address already banned is not banned again before its end.

### For how long

10 minutes the first time, then 1 hour, 6 hours, 36 hours, and 7 days at most: each ban is six times longer than the
one before (`first` and `longest` in the configuration). Most attackers leave after the first. A mistake costs little.
An address that did nothing for 30 days after its last ban starts again at 10 minutes.

### Who is never banned

In this order, before anything else:

1. **Addresses that mean this machine, its link or nobody**: loopback, link-local, multicast, reserved. No setting
   changes that.
2. **Private addresses** (RFC 1918, `100.64.0.0/10`, `fc00::/7`): a machine at home, a VPN such as Tailscale, and above
   all **a proxy**: behind one, every visitor has its address, and banning it closes the site. `ban_private = true` lifts this.
3. **`allow`**, the addresses and blocks in the configuration.
4. **An address from which a key opened a session** over SSH in the last 7 days. Nobody guesses a key: it is the owner, who
   then mistypes a password. A password does not count, since that is what is guessed.

Who was spared is shown, with the reason: it says what a wrong setting would have cost.

The public addresses of this machine and of its gateway are not in this list: `tw-core` cannot see the network from
its sandbox. `tw-act` will check them, just before it acts.

### What a simulation shows

For each address it would have banned, `tw-core` counts, until the end of the ban:

- **the events a real ban would have stopped**: what it is good for;
- **the logins that worked**: what it would have cost. One is either its owner locked out, or an attacker who got in.
  Both are worth a look before the simulation ends.

Each ban is a record in the journal, an alert `ban` for TW-RSP-001 at severity `info`: `tracewarden watch` shows it, and no
notification disturbs anyone. It is written once for each ban, so an attacker who wants many needs as many addresses.

### What is remembered

The bans of the last 30 days and the addresses with a key, in `/var/lib/tracewarden/bans.json`, written at most every
10 seconds, and when `tw-core` stops. A laptop that restarts each day must not forget who came yesterday. At most 8192
addresses are kept; past that, those whose ban ended first are forgotten.

### Settings

```toml
[bans]
mode = "simulate"          # or "off"
allow = ["203.0.113.10", "198.51.100.0/24"]
ban_private = false
first = "10m"
longest = "7d"
```

`mode = "enforce"` is refused with a message, not ignored: nobody must believe they are protected. When it comes, it
will name the rules that may block, one by one.

## Consequences

- Whoever can write a line in a log can have an address banned. `sshd` sees the real one, since a TCP connection cannot be
  opened from a forged address. **A web server told to believe `X-Forwarded-For` from anyone writes what the client
  says**: an attacker could then have anybody banned. The learning sheet says so.
- A company or a mobile operator puts many people behind one address. Short first bans are for them.
- Someone with many addresses is not stopped. Bans quiet the noise, they do not replace a good password.
- Bans say nothing of what is already open: a session outlives them, unless `tw-act` cuts it.

## Alternatives considered

- **Blocking from the first day**, as fail2ban does: works well once its settings are right, and its forums are full of
  people locked out.
- **A list of rules that ban, in the configuration**: one more thing to know before anything shows. It is for blocking,
  where a mistake costs something.
- **A key `ban = true` in each rule**: ADR 0012 keeps responses out of rules, so that a rule can be shared.
- **Deciding in `tw-act`**: more code as root, reading what attackers cause.
- **Banning for good**: addresses change hands, and the list only grows.
