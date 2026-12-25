# The antivirus and the logs of Windows

For the alerts TW-WIN-001, TW-WIN-004 and TW-WIN-017.

## What happened

- **TW-WIN-001, the antivirus was turned off, or told to look away.** The alert shows the command if there was one, or what Defender
  no longer looks at. An exclusion tells it to never look in a folder, at a program or at a kind of file.
- **TW-WIN-004, a log was emptied.** Windows removes the oldest records by itself, so nobody has to.
- **TW-WIN-017, the antivirus found something.** Its name and its file are in the alert. Defender has usually put it aside already.

**Did you do it?** You may have added an exclusion for a game or a project, or emptied a log while looking for a fault. If you did, there is nothing to do.

If you did not, turn the antivirus on again and look for what came just before in Tracewarden: whoever did this already had the rights of the
administrator.

```powershell
Get-MpPreference | Select-Object -ExpandProperty ExclusionPath     # the folders that are not looked at
Set-MpPreference -DisableRealtimeMonitoring $false
Start-MpScan -ScanType FullScan
```

## How the attack works

An intruder wants to work in peace. With the rights of the administrator, they turn the antivirus off, or add an exclusion, which is quieter: everything still looks
green ([T1562.001](https://attack.mitre.org/techniques/T1562/001/)). At the end they empty the logs, so that nobody can tell how they came in
([T1070.001](https://attack.mitre.org/techniques/T1070/001/)).

**In real life:** NotPetya, in 2017, emptied four logs of each machine with `wevtutil` after it had encrypted it.

## How to defend

- Turn on **Tamper Protection**, in Windows Security: then no program can turn Defender off, even as an administrator. `tracewarden audit` says if it is on.
- Use an ordinary account every day, and an administrator only to install.
- Look at your exclusions from time to time, with the first command above.

**What Tracewarden does:** it reads what Defender and the log itself write in the event log of Windows, and keeps its own journal, each record of which is chained to the one before. Emptying
the log of Windows does not touch it.

**What it does not see:** an antivirus other than Defender, which has a log of its own.

## Try it in a lab

On your own machine, empty a log that holds little:

```powershell
wevtutil cl "Windows PowerShell"
```

## Go further

- [EICAR](https://www.eicar.org/download-anti-malware-testfile/): a harmless file that every antivirus reports, to test yours
- [Tamper Protection](https://learn.microsoft.com/defender-endpoint/prevent-changes-to-security-settings-with-tamper-protection), by Microsoft
