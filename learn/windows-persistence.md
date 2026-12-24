# Coming back after a restart, on Windows

For the alerts TW-WIN-002 and TW-WIN-003.

## What happened

- **TW-WIN-003, something suspicious will start by itself.** A service, a scheduled task, or something that starts with your session was made, and what it runs is odd: a command line, a script, or a program in
  a folder where anyone writes, such as `C:\Users\Public` or the temporary files.
- **TW-WIN-002, an account was made, or became an administrator.** The alert gives its name and who did it. Windows only gives the number of an account that becomes an
  administrator: the first command below tells whose it is.

**Did you do it?** You may have added an account for someone, or a script of your own that runs every day. If you did, there is nothing to do.

If you did not, look at what it is before you remove it, and note its name and its path:

```powershell
Get-LocalUser | Select-Object Name, SID, Enabled
Get-ScheduledTask | Where-Object State -ne Disabled | Select-Object TaskPath, TaskName
Get-CimInstance Win32_Service | Select-Object Name, PathName, StartMode
Get-CimInstance Win32_StartupCommand | Select-Object Name, Command, Location
```

Then remove it, with its own name:

```powershell
Unregister-ScheduledTask -TaskName NAME
sc.exe delete NAME
Remove-LocalUser -Name NAME
```

## How the attack works

A program that was started once dies when the machine restarts. So the first care of an intruder is to be started again: a service, which runs with all the rights
([T1543.003](https://attack.mitre.org/techniques/T1543/003/)), or a task ([T1053.005](https://attack.mitre.org/techniques/T1053/005/)). Without those rights,
it takes what starts with the session ([T1547.001](https://attack.mitre.org/techniques/T1547/001/)). A new account does even better: it opens the front door, with a
password that they chose ([T1136.001](https://attack.mitre.org/techniques/T1136/001/)).

**In real life:** Stuxnet, found in 2010, installed two services that looked like drivers of a known brand to start with each machine.

## How to defend

- Use an ordinary account every day: making a service or an administrator then asks for a password.
- Look at what starts by itself with [Autoruns](https://learn.microsoft.com/sysinternals/downloads/autoruns), by Microsoft. Hide what is signed by Microsoft, and read the rest.

**What Tracewarden does:** it reads each new service, task and account in the event log of Windows, and what is added to the `Run` keys and to the Startup folder. Those of ordinary programs are kept in its journal, without an alert.

**What it does not see:** the rarer places where a program can wait, which Autoruns lists. A well chosen name in `C:\Program Files` does not look suspicious either.

## Try it in a lab

On your own machine, make a task that does nothing, then remove it. In a terminal of an administrator:

```powershell
schtasks /create /tn tw-test /tr "cmd /c exit" /sc once /st 23:59 /f
schtasks /delete /tn tw-test /f
```

## Go further

- [Persistence](https://attack.mitre.org/tactics/TA0003/), by MITRE: every known way to come back
