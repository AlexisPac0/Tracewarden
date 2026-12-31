# Downloaded programs

For the alert TW-EXE-026.

## What happened

A program that comes from the Internet ran for the first time. `target.downloaded_from` is the site that it comes from, if your browser wrote it. Tracewarden says it once for each program, and again when it changes.

This is not a sign of something bad: you may have just downloaded it. **It is the moment to ask one question: is it the site of whoever makes this program?**

- **Yes, and I looked for it myself.** All is well.
- **I found it in an advertisement, in a video, in a message, or on a page of GitHub that I did not know.** Look at the address again, letter by letter. The page of the real program is on its official site, or in Wikipedia.
- **It was sent to me**, by someone who offers a job, or wants me to try their game. It is the oldest trick of thieves, and it works well.
- **I downloaded nothing.** Something else did.

**In doubt, act now: a thief of passwords takes a few seconds.**

1. Click on **Stop this program**, under the alert.
2. Click on **Cut the network**, or run `tracewarden internet off`.
3. Click on **Look for what would start it again**, under the alert.
4. If it ran for more than a moment, change your passwords **from another device**, the one of your mail first, and close the open sessions of your accounts.

## How the attack works

- [T1204.002](https://attack.mitre.org/techniques/T1204/002/): someone runs the file themselves. No flaw is needed, and the browser did its work.
- [T1036.005](https://attack.mitre.org/techniques/T1036/005/): it has the name and the icon of a known program, and often installs the real one too, so that nothing looks wrong.
- [T1608.006](https://attack.mitre.org/techniques/T1608/006/): the false page comes first in the search results, because someone paid for it or filled it with the right words.

**In real life:** on 22 November 2026, 214 accounts of GitHub were made in 39 minutes. Two days later they had 215 pages of false programs for Windows, with false stars. They led to a thief of passwords. GitHub removed 213 of them in four days, and hundreds of others came after.

## How to defend

- **Go to the site, not to the search results.** Type the address, or take it from Wikipedia.
- **On Linux, take it from your system**: the packages of Fedora, or Flathub. Someone looked at them.
- On Windows, look at who signed it: right click, **Properties**, **Digital Signatures**. `winget install` takes the address from a list that is looked after.
- Stars of GitHub are sold by the thousand. Look at how old the account is, and at what else it has.
- A file that comes in an archive with a password, "to avoid false alarms", hides from antiviruses.

**What Tracewarden does:** on Windows, browsers write beside each file where it comes from. The first time that such a program, a script or an installer runs, Tracewarden asks Windows who signed it, and says nothing if Windows knows them.
On Linux, nothing tells an honest maker from another one, so each program that is new in the folder of your downloads is told. No large browser writes the address there. Firefox tells it to the desktop: the application and `tracewarden story` ask for it.

**What it does not see:**

- on Linux, a program that you moved out of the folder of your downloads before you ran it, or that a command fetched;
- on Windows, one that an old archiver took out of an archive without saying where it came from;
- whether the program is bad. Thieves also buy or steal signatures.

## Try it in a lab

On your own machine, with a program that does nothing. On Linux:

1. `cp /usr/bin/true ~/Downloads/tw-test && ~/Downloads/tw-test`, in the folder where your browser puts what you download.
2. TW-EXE-026 comes at once in `tracewarden watch`. Run it again: nothing more.
3. `rm ~/Downloads/tw-test`.

On Windows, download any small tool that nobody signed, and run it.

## Go further

- [How 214 accounts made 215 false programs, by BleepingComputer](https://www.bleepingcomputer.com/news/security/hackers-flood-github-with-fake-windows-apps-in-clickfix-attacks/)
- [292 false pages of GitHub, by Arctic Wolf](https://arcticwolf.com/resources/blog/fake-github-repositories-deliver-boryptgrab-lineage-infostealer/)
- [MITRE ATT&CK, Masquerading](https://attack.mitre.org/techniques/T1036/)
- `docs/adr/0064-downloaded-programs.md`: what is looked at, and what is not
