# Extensions of the browser

For the alerts TW-EXE-019, TW-EXE-020 and TW-EXE-021.

## What happened

Your browser has an extension that it did not have, or one that now comes from elsewhere.

| Alert | What | What to think |
| --- | --- | --- |
| TW-EXE-019 | It runs from a folder of this machine | High: **if you do not write extensions yourself, a program put it there** |
| TW-EXE-020 | It does not come from the store: a file was opened, or a rule or another program put it there | Medium: a company, a school or an antivirus does it. So do programs that change your searches |
| TW-EXE-021 | It comes from the store | Low: you probably just clicked on it |

**If it is not you:**

1. Close the browser. Cut the network if you were on the site of your bank: `tracewarden internet off`.
2. Open the page of its extensions: `chrome://extensions`, `edge://extensions` or `about:addons`. Remove the one that the alert names. Turn off *Developer mode* there if it is on.
3. If it comes back or cannot be removed, a rule puts it there: `chrome://policy`, `edge://policy` or `about:policies` shows it.
4. For TW-EXE-019, delete the folder that the alert names, then run `sudo tracewarden hunt`: what added it may start by itself.
5. **From another device**, change the passwords that you typed since, and close the other sessions of your mail and of your bank.

Where the rules are:

```sh
ls /etc/opt/chrome/policies/managed /etc/opt/edge/policies/managed /etc/chromium/policies/managed /etc/firefox/policies
```

On Windows:

```powershell
Get-ChildItem HKLM:\Software\Policies\Google\Chrome, HKLM:\Software\Policies\Microsoft\Edge, HKLM:\Software\Policies\Mozilla, HKCU:\Software\Policies -Recurse -ErrorAction SilentlyContinue
```

## How the attack works

An extension that sees every page sees the password before it is sent, the code of the bank, the address where the money goes, and can change all of it on the screen. Closing the site or changing the password does not help: it is still there.

Stores look at what they publish, and the browser asks before it adds one. So a thief who already runs a program on the machine goes around both: it writes the extension in the file where the browser keeps its list, as if someone had loaded it in *developer mode*. On Windows, the browser signs that file, to see if someone else touched it: the thief finds the keys on the machine, and signs it again. [KREMLIN](https://www.bleepingcomputer.com/news/security/malware-bypasses-browser-checks-to-force-install-chrome-edge-extensions), found in 2026, does it to read what people do on the site of their bank, and [another one](https://www.mcafee.com/blogs/other-blogs/mcafee-labs/crypto-clipper-wallet-swapping-browser-extension-malware/) changed the addresses of those who sent cryptocurrency.

There is a quieter way: an honest extension is bought, and its next update is not honest any more. Nothing on this machine shows it.

[T1176.001](https://attack.mitre.org/techniques/T1176/001/) is its number in MITRE ATT&CK.

## How to defend

- **Have few of them.** Each one that sees every page is a program that sees your bank. Remove those that you do not use.
- Get them from the store only, from a name that you know.
- Do not leave *Developer mode* on.
- Use another browser, or another profile, for the bank: without any extension.

**What Tracewarden does.** It looks at the files where Chrome, Edge, Brave, Chromium, Vivaldi, Opera, Firefox, LibreWolf, Waterfox and Zen write their extensions, and tells what is new about fifteen seconds later. The page of the store is not needed for this: nothing leaves your machine.

It stops nothing here. `sudo tracewarden hunt` shows those that were there before.

**What it does not see:**

- **An extension that was honest and is not any more**, after an update.
- What it does in the pages.
- Who added it. A program that writes in the files of the browser can also write that the store gave it: the alert is then TW-EXE-021, which is low. **Look at each one that you did not add yourself.**
- One that is only there while the browser runs, started with `--load-extension`: the browser does not write it.
- A browser whose profile is somewhere else.
- On Linux, one that takes the exact place of another is told up to ten minutes later.

## Try it in a lab

On a virtual machine, with an extension that does nothing:

```sh
mkdir -p ~/nothing && echo '{"manifest_version":3,"name":"Nothing","version":"1"}' > ~/nothing/manifest.json
tracewarden watch
```

Open `chrome://extensions`, turn on *Developer mode*, click on *Load unpacked* and choose the folder: TW-EXE-019 comes about fifteen seconds later. Add one from the store: TW-EXE-021. Then remove both, and turn *Developer mode* off.

## Go further

- [MITRE ATT&CK T1176.001](https://attack.mitre.org/techniques/T1176/001/)
- [How a thief signs the list again](https://zerolabs.rubrik.com/blog/inside-ghostchrome-x-chrome-extension-integrity-bypass)
- [The rules for Chrome](https://chromeenterprise.google/policies/#ExtensionInstallForcelist), which companies use
- `docs/adr/0053-extensions-of-the-browser.md`: what is read, and by whom
