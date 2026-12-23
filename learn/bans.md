# Banning an address

For the alert TW-RSP-001, and for `tracewarden bans`.

## What happened

A rule fired for an address, and Tracewarden **would have** banned it. **Nothing was blocked**: this version only says what
it would do, so that you can judge it on your own machine before you let it act.

`tracewarden bans` shows the addresses, with two numbers for each:

| Number | What it says |
| --- | --- |
| events that would have been stopped | What a ban is good for: noise, or an attack cut short |
| logins that worked | What it would have cost. **It is you, and a real ban would have locked you out. Or it is someone who got in** |

After two weeks, ask yourself:

1. Is an address of mine in the list? Add it to `allow` (see *How to defend*).
2. Did a login work from a banned address, and was it not mine? See `tracewarden learn ssh-bruteforce`.
3. Is an address there that should not be, such as a visitor of my site? Look at the rule that fired.

## How the attack works

Programs try every machine of the internet, day and night: passwords over SSH, `/.env` on web servers. Each comes back
many times from the same address, so an address that insists can be shut out. That is what a ban is: the firewall drops
what comes from it, for a while.

It is not a wall:

- **Someone with many addresses** changes to another one. Networks of infected machines have thousands.
- **An address is not a person.** A company, a school or a mobile operator puts many people behind one. That is why the first
  ban is short.
- **A ban can be turned against you.** If an attacker can make a log say that *you* attack, you are the one shut out. Over SSH they
  cannot: the address is the one that really answered. On a web server **told to believe `X-Forwarded-For` from anyone**, they
  can: they write any address they like.

## How to defend

- **Settings**, in `/etc/tracewarden/config.toml`, then `sudo systemctl restart tw-core`:

  ```toml
  [bans]
  allow = ["203.0.113.10", "198.51.100.0/24"]    # never banned: your home, your office
  first = "10m"                                  # then six times longer each time
  longest = "7d"
  ```

- **Keep a second way in** before you turn on real bans: the console of your host, or a VPN.
- **Log in with a key.** Guessing then leads nowhere, ban or not. The address you use a key from is spared for a week.
- **Behind a proxy**, tell the web server to believe that proxy and nobody else: `set_real_ip_from 10.0.0.2;` in nginx, never
  `0.0.0.0/0`.

**What Tracewarden does:** it never bans this machine, private addresses (your network, containers, a VPN such as Tailscale),
nor what is in `allow`. `tracewarden bans` lists those it spared, and why. A first ban lasts 10 minutes, then 1 hour, 6 hours,
36 hours, and 7 days at most. An address that stays quiet for 30 days starts again.

**What it does not do yet:** block. It says so on the first line of `tracewarden bans`.

## Try it in a lab

On your own machine, with a web server:

1. `for i in 1 2 3 4 5; do curl -s -o /dev/null "http://localhost/?id=1+union+select+$i"; done`
2. `tracewarden bans` lists `127.0.0.1` among those never banned: it is this machine.

With a second machine of yours on the same network, which would be spared too:

1. Add `ban_private = true` under `[bans]`, and restart `tw-core`.
2. From the second machine, type five wrong passwords: `ssh -o PubkeyAuthentication=no nobody@YOUR-MACHINE`, twice.
3. `tracewarden bans` shows its address, for 10 minutes. Type a right password: it is counted as a login that worked.
4. Remove `ban_private`, and restart `tw-core`.

## Go further

- [fail2ban](https://github.com/fail2ban/fail2ban), which has done this for twenty years
- [CrowdSec](https://www.crowdsec.net/), where machines share the addresses that attack them
- [ADR 0019](https://github.com/AlexisPac0/Tracewarden/blob/main/docs/adr/0019-bans-simulated-first.md), why Tracewarden begins
  this way
