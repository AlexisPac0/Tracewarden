# 0060. What stands between this machine and the web

- Status: Accepted
- Date: 2026-12-30

## Context

A lock in the browser means that a certificate vouches for the site, and that this machine trusts who signed it. Four settings decide where the web really goes, and each is one command away for a program that runs as an administrator, and some for any program:

| | Who changes it for bad | Who does for good |
| --- | --- | --- |
| **A root certificate**, which can vouch for any site | Thieves of bank accounts, spies, some programs of advertising ([T1553.004](https://attack.mitre.org/techniques/T1553/004/)) | Antiviruses, filters of advertising, companies, tools for developers |
| **A proxy**, or a file that says which (PAC) | The same: with the certificate, they read all that is encrypted ([T1557](https://attack.mitre.org/techniques/T1557/)) | Companies, tools for privacy |
| **The server of names** (DNS) | It leads to a false site under the right name | Many people choose another one than that of their provider |
| **The file `hosts`** | The same, for one site; or it keeps an antivirus from its updates ([T1565.001](https://attack.mitre.org/techniques/T1565/001/)) | Blockers of advertising, people who make sites |

Nothing on either system tells the user that one of them changed.

## Decision

### Four alerts, when something new stands there

- **TW-NET-032**, `high`: a certificate that can vouch for others. One that only speaks for itself, as the one that .NET makes for `localhost`, is only in the journal, and so is one that Microsoft trusts on every Windows: its number is in the list that Windows keeps up to date. The alert gives the name that the certificate gives itself, which anyone can choose, and the command that added it.
- **TW-NET-033**, `high`: a proxy, or the address of a PAC file, that is on the Internet. One on this machine or in the house is only in the journal: antiviruses, VPNs and companies have one.
- **TW-NET-034**, `medium`: a server of names written by hand, on the Internet, that is not one of about fifty that people choose. What a network gives when one joins it is not looked at.
- **TW-NET-035**, `medium`: `hosts` sends a site to a machine of the Internet, or keeps this one from a site that protects it. The thousands of lines of a blocker of advertising are none of that.

### Look, then ask who

`tw-sensor` looks every ten seconds: at a few folders and files on Linux, at a few keys of the registry on Windows. What was there is kept on disk. The first look says nothing, and `tracewarden hunt` shows what was there before.

A look sees any way of doing it, and not who did. So `tw-core` remembers for two minutes the commands that change such things (`certutil -addstore`, `netsh`, `nmcli`, `cp … /etc/pki/ca-trust/…`), and puts the command in what the sensor saw. It is the same split as for the firewall ([ADR 0054](0054-the-firewall-that-is-turned-off.md)).

Two settings are in files that belong to a user, in formats of their own: the proxy of GNOME and KDE, and the certificates of the browsers on Linux. For them, the command is all there is.

On Windows, the settings of someone can only be read while their session is open. What someone has when they are first seen is known, not told.

### A certificate is read without rights

Anyone can write a certificate, and reading one is known for its flaws. The sensor sends its first 3 KB as they are, and `tw-core` reads the two things that matter: its name, and whether it may vouch for others. Nothing is verified.

## Consequences

- Installing an antivirus that looks inside the web, AdGuard, mkcert or Fiddler gives one high alert. It is true, and most people do not know that they do this.
- A look every ten seconds costs a few reads of folders. `hosts` is only read again when it changed: some have a hundred thousand lines.

## Not seen

- A proxy that a program sets for itself, as Firefox can, and an extension that does: extensions have alerts of their own ([ADR 0053](0053-extensions-of-the-browser.md)).
- A certificate put in the store of Firefox by writing in its file.
- A server of names that the box of the house was told to give: it is not on this machine.
- What is changed and put back within ten seconds.

## Alternatives considered

- **Checking each certificate against the lists of the browsers**: it needs the network, or a list of ours to keep up to date. What is new is what matters.
- **Removing it at once**: an antivirus or a company would stop working. The sheet says how to.
