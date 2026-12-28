# The firewall

For the alerts TW-NET-028 and TW-NET-029.

## What happened

- **TW-NET-028, the firewall was turned off.** Anyone on the same network can now try to reach what waits on this machine: shared folders, a printer, a game, a server that you test.
- **TW-NET-029, it was told to let anyone in.** It is still on, but what no rule is about may come in, or a new rule lets anyone reach every program, or the remote desktop.

The alert shows the command if there was one, or the program that did it. On Windows, `WmiPrvSE.exe` stands for PowerShell.

**Did you do it?** You may have turned it off to make a game, a printer or a virtual machine work, or put another firewall in its place. Then turn it on again once it works, and allow only that program.

**If you did not**, whoever did it already had the rights of the administrator. Turn it on again:

```sh
sudo systemctl enable --now firewalld     # Fedora
sudo ufw enable                           # Ubuntu, Debian
sudo firewall-cmd --get-default-zone      # must not say "trusted"
```

On Windows, as an administrator:

```powershell
Set-NetFirewallProfile -All -Enabled True -DefaultInboundAction Block
Get-NetFirewallRule -Direction Inbound -Action Allow -Enabled True | Sort-Object DisplayName | Format-Table DisplayName, Profile
```

Then look at what came just before in Tracewarden, and run `sudo tracewarden hunt`.

## How the attack works

A firewall is a list of who may come in. Your box at home has one too, so the one of the PC counts most on the Wi-Fi of a hotel, a school or a train, and against another machine of your home that was taken over.

Malware turns it off for two reasons: to be reached from outside, and because the next step is easier when nothing is in the way ([T1686](https://attack.mitre.org/techniques/T1686/)). A quieter way is to leave it on, with one more rule.

**In real life:**

- [A miner](https://isc.sans.edu/diary/28520) that came in 2022 through a hole of WebLogic: `ufw disable` and `iptables -F` are among the first commands of its script.
- [Medusa](https://www.cisa.gov/news-events/cybersecurity-advisories/aa25-071a), a ransomware, adds a rule called `rdp`, which lets anyone reach the remote desktop.

## How to defend

- Leave it on, always. When something does not work, allow that program, not everything.
- On a network that is not yours, say so to the system: *public network* on Windows.
- Use an ordinary account every day: turning a firewall off takes the rights of an administrator.

**What Tracewarden does.** On Linux, it knows the commands that turn off firewalld, ufw, nftables and iptables, and every ten seconds it looks at which one is on. On Windows, it reads what the firewall writes in its log, and its settings in the registry. When a firewall
that was on is not any more, it says so, even if it was turned off before a restart.

`tracewarden audit` says if you have one at all.

**What it does not see:**

- On Linux, rules that a program empties without a command, while the service still runs.
- A rule that opens one port to a program: programs add them all day.
- The firewall of another antivirus, on Windows, and that of your box.

## Try it in a lab

On a virtual machine:

```sh
sudo systemctl stop firewalld      # TW-NET-028 comes at once
sudo systemctl start firewalld
```

On Windows, as an administrator:

```powershell
netsh advfirewall set allprofiles state off
netsh advfirewall set allprofiles state on
```

## Go further

- [MITRE ATT&CK T1686](https://attack.mitre.org/techniques/T1686/)
- [firewalld](https://firewalld.org/documentation/): zones and services
- `docs/adr/0054-the-firewall-that-is-turned-off.md`: what is looked at, and why
