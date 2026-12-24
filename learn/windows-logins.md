# Guessing the password of Windows

For the alerts TW-WIN-005, TW-WIN-015 and TW-WIN-018.

## What happened

- **TW-WIN-005, from another machine.** At least 8 passwords were refused in two minutes, from the same address. It tried Remote Desktop or shared files.
- **TW-WIN-015, and then it worked.** A session opened from that address after the refusals. If it is not you, act now.
- **TW-WIN-018, at the keyboard.** At least 5 passwords were refused for the same account of this PC, on the login screen or to become an administrator.

**Is it one of yours?** A phone, a television or another PC that kept an old password tries again by itself. Look at the address: `192.168.…` and `10.…` are your own
network.

If TW-WIN-015 is not you: unplug the network, change the password, then look for what was done since in Tracewarden.

```powershell
quser                                                          # the open sessions
logoff NUMBER                                                  # close one of them
net user NAME *                                                # change a password
```

## How the attack works

Programs go through the whole Internet, looking for a Windows that answers on port 3389, and try the passwords that leaked elsewhere
([T1110](https://attack.mitre.org/techniques/T1110/)). They try `administrator` first. Once inside with Remote Desktop
([T1021.001](https://attack.mitre.org/techniques/T1021/001/)), they are in front of the screen, as you are.

**In real life:** the GoldBrute botnet, in 2019, had a list of 1.5 million machines whose Remote Desktop it was trying to open.

## How to defend

- **Turn Remote Desktop off** if you do not use it: Settings, System, Remote Desktop. It does not exist on Windows Home, which cannot be reached this way.
- Never open port 3389 on your router. From outside, go through a VPN such as WireGuard.
- Choose a long password. Windows closes an account for ten minutes after ten refusals on recent versions, which slows guessing down.

`tracewarden audit` says if Remote Desktop is on, and if it asks for the password before it opens a session.

**What Tracewarden does:** it reads each login, refused or not, in the event log of Windows. Nothing is blocked on Windows yet.

**What it does not see:** a slow attack, one password now and then, or one from many addresses.

## Try it in a lab

From another machine of yours, or from this one with its address on the network, give a wrong password eight times:

```powershell
1..8 | ForEach-Object { net use \\ADDRESS\ipc$ /user:nobody wrong$_ }
```

## Go further

- [Passwords](https://haveibeenpwned.com/Passwords): whether yours has leaked, without sending it
