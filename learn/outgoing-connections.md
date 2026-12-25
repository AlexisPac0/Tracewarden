# Programs that go to the Internet

For the alerts TW-NET-004, TW-NET-018, TW-NET-019, TW-NET-020, TW-NET-021 and TW-NET-022.

## What happened

A program of this machine connected to another one, outside your own network. Nearly all do; these are the few that have no reason to, or that nobody
vouches for.

| Alert | What | What to think |
| --- | --- | --- |
| TW-NET-004 | A shell or `awk` is connected itself | High: it never needs to, and it is how a machine is given away |
| TW-NET-021 | A program of Windows that never goes out, such as `RegAsm` or `cmd` | High: something else runs under its name |
| TW-NET-022 | PowerShell is connected, and not to a site | Medium: someone may be typing in it from elsewhere |
| TW-NET-018 | A program or a script in a cache, in the settings, in `/tmp` or in `Temp`, for the first time | Medium: thieves of passwords live there, and so do a few tools for developers |
| TW-NET-020 | `ncat`, `socat`, `telnet`, and on Windows `mshta`, `wscript` or `rundll32`, for the first time | Medium: do you know this tool? Then it is probably you |
| TW-NET-019 | A program that you installed in your home, for the first time | Low, without a notification: Steam, Discord, an editor, a tool of yours |

**Was it you?** Honest reasons:

- a tool that fetches others and runs them from a cache: `uvx`, `npx`, puppeteer, `go run`;
- an AppImage, which runs from `/tmp`, or an installer on Windows, which runs from `Temp`;
- a script of yours that uses `/dev/tcp` to see whether a site answers.

Each is told once, even after an update. For a tool that makes a new folder each time, in `/etc/tracewarden/config.toml`:

```toml
[programs]
allow = ["/home/alice/.cache/uv"]
```

On Windows, it is `C:\ProgramData\Tracewarden\config.toml`, and a path goes between simple quotes: `allow = ['C:\Users\alice\AppData\Local\Temp\my-tool']`.

**If it was not you**, look at it before you stop it. The alert gives the program, the address and the number of the process:

```sh
sudo ss -tnp | grep -v 127.0.0.1             # who is connected now
ps -o user,ppid,lstart,args -p PID           # who started it, when, and its command
ls -l --time-style=full-iso FILE             # when it came
tracewarden learn persistence                # what starts it, or it comes back
```

On Windows, in a PowerShell of an administrator:

```powershell
Get-NetTCPConnection -State Established | Select-Object RemoteAddress, RemotePort, OwningProcess   # who is connected now
Get-CimInstance Win32_Process -Filter "ProcessId=PID" | Select-Object ParentProcessId, CreationDate, CommandLine
Get-Item FILE | Select-Object CreationTime; Get-AuthenticodeSignature FILE   # when it came, and who signed it
```

The process has often ended by then. Send the file to nobody, and let Windows Security scan it.

For TW-NET-004, TW-NET-021, or if you do not know the file: take the machine off the network, then change your passwords **from another device**. What it could read is
in `tracewarden learn stolen-secrets`.

## How the attack works

A machine at home is behind a box, and nobody can come in from outside. So what an intruder leaves there calls them: it goes out, as any browser does, and
nothing stops it. Three kinds:

- a **reverse shell** ([T1059.004](https://attack.mitre.org/techniques/T1059/004/)): a shell takes its orders from the connection. One line is enough, and bash can open the
  connection by itself;
- a **thief** or an **agent** ([T1071](https://attack.mitre.org/techniques/T1071/)): a small script, often in Python or JavaScript, that comes with a package or with a fake
  update. It copies itself where nobody looks, `~/.config` or `~/.cache`, sends what it finds, and asks for orders from time to time.

- a **program that was emptied** ([T1055.012](https://attack.mitre.org/techniques/T1055/012/)), on Windows: the thief starts `RegAsm.exe`, which Microsoft signed, and replaces what is in its memory. A
  list of processes shows nothing odd. What it does is odd: this one never goes to the Internet.

The address says little: most use ordinary servers, and the same port as web sites.

## How to defend

- **Install from the packages of your system** rather than with a command found on a page. What you run from a page can do all that you can.
- With `npm`, `npm config set ignore-scripts true` keeps packages from running something as they are installed. A few need it: allow them one by one.
- An application in a [Flatpak](https://docs.flatpak.org/en/latest/sandbox-permissions.html) can be kept from your files, and from the network.
- To be asked before each program goes out, there is [OpenSnitch](https://github.com/evilsocket/opensnitch) on Linux. It asks a lot at first.
- On Windows, keep the firewall on. It is also what tells Tracewarden who goes out.

**What Tracewarden does:** the kernel tells it when a program asks for a connection, with the script if it is one. What is known is not told again, and what your
browser visits is not kept: the journal has one address an hour for each program, at most. Nothing leaves this machine.

On Windows, the firewall writes it instead, and the alert comes up to half a minute later. It writes each address, in a file of 1 MB at most that only administrators read and that goes away with Tracewarden.

**What it does not see:**

- a program that hides in another: a browser that is told where to go, or `curl` in a script;
- `python3 -c`, `python3 -m` and `node -e`, where there is no file: it is the interpreter that is told, and it is known;
- a script in a folder of yours that is in plain sight, such as a project: it is in the journal, without an alert;
- UDP, which DNS and some sites use;
- what goes to a machine of your own network;
- on Windows, what runs in WSL, a connection that nobody answered, and everything if the firewall is off, or replaced by another.

## Try it in a lab

On your own machine. Both only reach a site made for examples, and send it nothing of yours:

1. `tracewarden watch` in one terminal.
2. A shell that opens a connection and closes it: TW-NET-004.

   ```sh
   bash -c 'exec 3<>/dev/tcp/example.com/80'
   ```

3. An honest program where it should not be: TW-NET-018. The second time, nothing: it is known.

   ```sh
   cp /usr/bin/curl ~/.cache/lab-curl
   ~/.cache/lab-curl -sI https://example.com
   ~/.cache/lab-curl -sI https://example.com
   rm ~/.cache/lab-curl
   ```

On Windows, the same in PowerShell, then wait half a minute. The second one is TW-NET-022: 2082 is not a port that people browse.

```powershell
Copy-Item C:\Windows\System32\curl.exe $env:LOCALAPPDATA\Temp\lab-curl.exe
& $env:LOCALAPPDATA\Temp\lab-curl.exe -sI https://example.com
Remove-Item $env:LOCALAPPDATA\Temp\lab-curl.exe
powershell -Command "[Net.Sockets.TcpClient]::new('example.com', 2082).Connected"
```

## Go further

- MITRE ATT&CK: [Application Layer Protocol](https://attack.mitre.org/techniques/T1071/), [Non-Application Layer Protocol](https://attack.mitre.org/techniques/T1095/)
- [OpenSnitch](https://github.com/evilsocket/opensnitch), a firewall that asks for each program
- `docs/adr/0039-who-goes-to-the-internet.md`: how it is known, and what is not; `docs/adr/0040-who-goes-to-the-internet-on-windows.md` for Windows
