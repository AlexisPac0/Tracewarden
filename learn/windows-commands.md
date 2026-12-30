# Commands that intruders give to Windows

For the alerts TW-WIN-009, TW-WIN-011, TW-WIN-012, TW-WIN-016 and TW-WIN-019.

## What happened

A program of Windows was asked for something that honest programs rarely ask. The alert shows the whole command, who gave it, and which program
started it. **Read the command first**: it says nearly everything.

- **TW-WIN-012, the backups were deleted.** If it was not you, a ransomware is probably about to encrypt your files. Hold the power button until the
  machine is off, then unplug the backup disk.
- **TW-WIN-011, someone took the passwords.** Turn off the network. From another device, change the password of this PC, then those of the accounts
  you were logged in to.
- **TW-WIN-009, fetched and run at once.** Look at the address in the command. If you do not know it, turn off the network.
- **TW-WIN-016, a document opened a command line.** Close the document, do not open it again, and keep it: it is the proof.
- **TW-WIN-019, a hidden command.** The alert shows it decoded. If it speaks of a program you just installed, it is probably fine.

**Did you do it?** Installing tools for developers, or following a guide that says to paste a command, looks the same.

## How the attack works

The tools are already there: PowerShell, `mshta`, `certutil`, `vssadmin`. They are signed by Microsoft, so an antivirus lets them run
([T1218](https://attack.mitre.org/techniques/T1218/)). What they are asked is what makes the attack.

It often begins with a document ([T1204.002](https://attack.mitre.org/techniques/T1204/002/)), or a web page that says "press Windows and R, then paste
this" to prove that you are human. The command fetches a program and runs it from memory. The next one copies the memory of LSASS, which holds the
passwords of the session ([T1003.001](https://attack.mitre.org/techniques/T1003/001/)). The last one deletes the shadow copies, so that nothing can be brought
back ([T1490](https://attack.mitre.org/techniques/T1490/)), and the files are encrypted.

**In real life:** WannaCry, in 2017, ran `vssadmin delete shadows` and turned off the repair of Windows before it asked for money.

## How to defend

- Never paste a command that a web page gives you into the Run window or a terminal, unless you know what each word does.
- Leave the macros of documents that come by mail turned off, as they are.
- Keep a backup on a disk that is not plugged in.
- Turn on the protection of LSASS: in Windows Security, Device security, Core isolation. `tracewarden audit` says if it is on.

**What Tracewarden does:** Windows writes each program that starts in its event log, with its command, once the installation has asked for it. Tracewarden
reads the command, undoes the usual disguises, and decodes what PowerShell was given in base 64.

**What it does not see:** a command written in a way that is not known here. What a page has you paste, in Win+R or in PowerShell, has alerts of its own: `tracewarden learn pasted-commands`. Nothing is stopped: it only tells.

## Try it in a lab

On your own machine, these two are recognised and do nothing. The first asks to delete the backups of a disk that does not exist:

```powershell
cmd /c vssadmin delete shadows /for=Q: /quiet
powershell -EncodedCommand VwByAGkAdABlAC0ATwB1AHQAcAB1AHQAIABoAGkA
```

## Go further

- [LOLBAS](https://lolbas-project.github.io/): the programs of Windows that intruders use, and how
- [No More Ransom](https://www.nomoreransom.org/): free tools against some ransomware
