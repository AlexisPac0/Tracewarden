# Open ports

For the alerts TW-NET-002 and TW-NET-017.

## What happened

A program started to wait for others to connect to this machine, on a port where it was never seen. The alert names the program and
the port.

| Alert | What | What to think |
| --- | --- | --- |
| TW-NET-002 | Any new program | Medium: often one you just started or installed |
| TW-NET-017 | A program in `/tmp` or a folder like it, or a tool such as `ncat`; on Windows, `Temp`, or PowerShell | High: a backdoor looks like this |

Do you know why? Honest reasons:

- you started a site you are working on, `python3 -m http.server`, or a container that publishes a port;
- you installed something that shares: KDE Connect, Steam, Syncthing, a printer, a game with your friends;
- you turned on SSH;
- an AppImage: it runs from `/tmp`, in another folder each time.

There is nothing to allow: the same program on the same port is told once.

**If you do not know**, look at who it is:

```sh
sudo tracewarden ports                       # every port, and the program behind it
sudo ss -tnp 'sport = :4444'                 # who is connected to it now
ps -o user,lstart,args -p PID                # who started it, when, and its command
```

On Windows, in a terminal of an administrator:

```powershell
tracewarden ports
Get-NetTCPConnection -LocalPort 4444 | Select-Object State, RemoteAddress, OwningProcess
Get-CimInstance Win32_Process -Filter 'ProcessId = PID' | Select-Object CommandLine, ParentProcessId
```

`System` is Windows itself, for shared folders (445) or for a web server that uses its own: `netsh http show servicestate`. `svchost.exe` runs its services: 7680 shares its updates. If you did not set up a tunnel,
`netsh interface portproxy show all` must say nothing.

If you do not want it, stop it, then find what started it, or it comes back: `systemctl status PID`, `crontab -l`,
`~/.config/autostart`, and `tracewarden learn persistence`.

If the program is `unknown`, no process holds the port. It is the kernel itself for a shared folder (NFS, on 2049) or a VPN. Otherwise a
program hides, and only root can do that: turn the machine off, and look at its disk from another one.

## How the attack works

To come back to a machine, an intruder can leave a program that waits. They connect to it, and it gives them a command line: a *bind
shell*. One line of `ncat` or `socat` is enough, and those are honest tools that many machines have.

- [T1571](https://attack.mitre.org/techniques/T1571/): the port is one that means nothing, such as 4444, or one that looks fine, such
  as 443, whatever goes through it.

More often, nobody attacks and the door is open all the same: a database, a debugger or a site under work that listens to everyone,
in a café or on the network of a school. Anyone there can find it in a few seconds.

## How to defend

- **Listen to this machine only** when nobody else needs to come: `127.0.0.1` rather than `0.0.0.0`.
  `python3 -m http.server --bind 127.0.0.1`, `docker run -p 127.0.0.1:5432:5432`, no `--host` for Vite.
- **Close the firewall of your PC.** Fedora Workstation lets everything above port 1024 in. To let in only what you choose:

  ```sh
  firewall-cmd --get-default-zone                   # FedoraWorkstation?
  sudo firewall-cmd --set-default-zone=public
  sudo firewall-cmd --add-service=kdeconnect --permanent && sudo firewall-cmd --reload     # one that you need
  ```

  Sharing files or a screen on your network stops working until you add it. `sudo firewall-cmd --set-default-zone=FedoraWorkstation`
  goes back.
- On Windows, the firewall asks the first time that a program waits. **Say no unless others need to come**, and say that your network is public when you are not at home. What you allowed is in Windows Security,
  Firewall & network protection, Allow an app through firewall.
- On Debian and Ubuntu: `sudo ufw allow ssh` if you use it, then `sudo ufw enable`. Docker goes around `ufw`: use `127.0.0.1`.

**What Tracewarden does:** it reads the list of ports of the system every 2 seconds. What waited when it first started is taken as known.
It does not know what your firewall lets in: a port it tells may be closed to others already.

**What it does not see:**

- a backdoor that calls its owner, a *reverse shell*. Most do, as no firewall stops it;
- one that has no port and reads every packet, such as BPFDoor;
- a program that is known already on that port, whatever it does there;
- a new port on UDP, unless it is one of the programs of TW-NET-017.

## Try it in a lab

On your own machine:

1. `tracewarden watch` in one terminal.
2. `python3 -m http.server 8765` in another: TW-NET-002 within 2 seconds, with `python3` and 8765. Stop it with Ctrl-C.
3. Start it again: nothing, as it is known.
4. `python3 -m http.server --bind 127.0.0.1 8766`: nothing, as nobody else can come.
5. `ncat -l 8767` (`sudo dnf install nmap-ncat`): TW-NET-017. It gives a command line to nobody: it only prints what it receives.
   Ctrl-C.

On Windows, `py` replaces `python3`, and this waits one minute in place of `ncat`:

```powershell
$door = [Net.Sockets.TcpListener]::new([Net.IPAddress]::Any, 8767); $door.Start(); Start-Sleep 60; $door.Stop()
```

## Go further

- [MITRE ATT&CK T1571](https://attack.mitre.org/techniques/T1571/)
- [Why Fedora Workstation leaves these ports open](https://lwn.net/Articles/626441)
- [BPFDoor, a backdoor without a port](https://www.elastic.co/security-labs/a-peek-behind-the-bpfdoor)
- `docs/adr/0024-who-waits-on-a-port.md`: how it is known, and what is not; `docs/adr/0037-who-waits-on-a-port-on-windows.md` for Windows
