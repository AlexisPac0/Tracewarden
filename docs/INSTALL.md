# Install

Tracewarden is young: try it on a machine you can afford to break. It only watches and warns, it blocks
nothing.

It needs Linux with systemd and journald (Fedora, Debian, Ubuntu, Arch...). Packages will come; for now
it is built from source, with [rustup](https://rustup.rs).

## Install or update

```sh
cargo build --release
sudo packaging/install.sh
```

This starts two services, now and with the machine:

| Service | Runs as | Does |
| --- | --- | --- |
| `tw-core` | `tracewarden`, without any right | detects, keeps the journal, answers `tracewarden` |
| `tw-sensor` | root, with the rights to read files and to see which program a process runs | reads the logins in journald and the logs of web servers, watches the files that matter, who opens your passwords or your webcam, and who waits on a port |

Then, for your own user:

```sh
sudo usermod -aG tracewarden "$USER"                    # log out and in again
tracewarden status
systemctl --user enable --now tracewarden-notify         # desktop notifications
```

Notifications need `notify-send`: `libnotify` on Fedora, `libnotify-bin` on Debian and Ubuntu.

**Membership of the group is a right**: its members see the alerts, with the names and addresses in them.

## Try it

`tracewarden learn ssh-bruteforce` and `tracewarden learn local-password-guessing` say how to set off
each alert on your own machine. The shortest: `sudo -k; sudo true` with three wrong passwords, three times.

Three commands need no service:

- `sudo tracewarden audit` checks how well the machine is set up;
- `sudo tracewarden ports` lists the open ports with their programs;
- `sudo tracewarden verify` finds the programs that are not what their packages installed. It takes a minute or more.

## Bans, simulated

`tracewarden bans` shows the addresses Tracewarden would have blocked, and the logins that would have been locked out.
**Nothing is blocked in this version.** Let it run for two weeks, and see `tracewarden learn bans`. To leave out an address of
yours, in `/etc/tracewarden/config.toml`:

```toml
[bans]
allow = ["203.0.113.10"]
```

## USB devices

`tracewarden devices` lists what is plugged into USB and what each device can do. What is there at the first start is taken as
known; anything new after that is an alert, once. If a USB stick shows as a keyboard, unplug it, then read
`tracewarden learn usb-devices`.

## Passwords and keys

An alert says when a program that is not your browser opens its passwords or cookies, or when something reads your SSH keys. For a
browser of your own, or a backup, in `/etc/tracewarden/config.toml`:

```toml
[secrets]
allow = ["/home/alice/firefox"]
```

Never put `python`, `node`, `bash` or `cat` there. See `tracewarden learn stolen-secrets`.

## Webcam and microphone

`tracewarden capture` shows which programs use them now. Run it in your own session, without sudo.

An alert says when a program that is not made for it opens one. Most programs go through PipeWire: for them, the alert comes from
the desktop notifications above and needs `pw-dump`, in `pipewire-utils` on Fedora and `pipewire-bin` on Debian and Ubuntu.

For a program of your own, there is a list as above, under `[capture]`: see `tracewarden learn webcam-microphone`.

## Open ports

An alert says when a program lets others connect to this machine for the first time. `sudo tracewarden ports` lists them all. Fedora
Workstation lets everything above port 1024 through its firewall: `tracewarden learn open-ports` says how to close it.

## Web servers

The access logs of nginx and Apache are read where Fedora, Debian and Ubuntu put them, in their usual format. For a
log elsewhere:

```sh
sudo systemctl edit tw-sensor
```

```ini
[Service]
ExecStart=
ExecStart=/usr/libexec/tracewarden/tw-sensor --web-log /srv/site/access.log
```

`tracewarden status` says how many requests were read, and how many lines were not of a known format.

**Behind a proxy**, every request seems to come from it. Tell the web server whom to believe, with `set_real_ip_from`
and `real_ip_header` in nginx, or `mod_remoteip` in Apache.

## Where things are

| Path | What |
| --- | --- |
| `/etc/tracewarden/rules/` | the detection rules; `tw-core` refuses those that others than root can write |
| `/etc/tracewarden/rules.old/` | rules you had changed, before an update replaced them |
| `/etc/tracewarden/config.toml` | the configuration, if you need one: the defaults work without it |
| `/var/lib/tracewarden/journal/` | the journal, where changes show |
| `/var/lib/tracewarden/bans.json` | the bans of the last 30 days |
| `/var/lib/tracewarden/history.json` | the last alerts and the activity of two days, for the application. The journal has everything |
| `/var/lib/tracewarden/devices.json` | the USB devices seen on this machine. Without it, those plugged in at the next start are taken as known |
| `/var/lib/tracewarden-sensor/` | how far the sensor read |

After a change to the rules or the configuration: `sudo systemctl restart tw-core`.

## If something is wrong

```sh
tracewarden status
systemctl status tw-core tw-sensor
journalctl -u tw-core -u tw-sensor -n 50
```

## Remove

```sh
sudo packaging/install.sh --remove
```

The configuration, the rules, the journal and the user `tracewarden` are kept, so nothing is lost by
mistake. To remove them too:

```sh
sudo rm -r /etc/tracewarden /var/lib/tracewarden /var/lib/tracewarden-sensor
sudo userdel tracewarden
```
