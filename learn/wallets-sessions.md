# Wallets and open sessions

For the alerts TW-FIL-021 and TW-FIL-022.

## What happened

A program that has no reason to opened a file that holds money, or that keeps you logged in. The alert names the program and the file.

| Alert | What was read | What it opens |
| --- | --- | --- |
| TW-FIL-021 | A wallet of cryptocurrency: a program such as Bitcoin Core, Electrum, Exodus or Monero, or an extension of the browser such as MetaMask or Phantom | Your coins, once its password is guessed, or at once if it has none. Nobody can give them back |
| TW-FIL-022 | What keeps you logged in to Discord, Telegram, Steam, Signal or Slack | Your account, without your password or your second factor. Your friends then get messages from you |

Do you know why? Honest reasons:

- you use the program itself, but from your home or from an archive, where Tracewarden does not know it;
- you use another program for the same account, or one that changes Discord;
- you ran a backup, or copied your home.

Then click on **It is normal** under the alert, in the application, or run `sudo tracewarden approve 1234`, with its number. This program may then do it, and nothing else, until its file changes. No script can be approved for this. For a whole folder, write it in `/etc/tracewarden/config.toml`, then `sudo systemctl restart tw-core`:

```toml
[secrets]
allow = ["/home/alice/Applications/monero-gui"]
```

On Windows, it is `C:\ProgramData\Tracewarden\config.toml`, and a path goes between simple quotes. **Never put `python`, `node`, `bash` or `powershell` there**: a thief uses them too.

**If you do not know, act now, from another device:**

1. Cut the network of this machine, with the button of the application or with `tracewarden internet off`: `tracewarden learn network-cut`.
2. **A wallet: move your coins first.** Make a new wallet on another device, with new secret words, and send everything there. A new password on the old wallet protects nothing: the thief has a copy that the old one
   opens.
3. **Discord, Slack**: change the password of Discord, which closes every session; in Slack, sign out of all other sessions.
4. **Telegram, Signal**: on your phone, in the settings, look at the devices, and remove all of them but the phone.
5. **Steam**: in your account on its site, sign out of all devices, then change the password.
6. Tell your friends that a message from you with a link or a favour to ask is not from you.
7. What did you install last? A game, a cheat, a tool found in a video, a program someone sent you to try.

## How the attack works

The same thieves that take the passwords of the browser take these on the way: the files are at the same place for everyone, and yours to read, so they are theirs too.

- [T1005](https://attack.mitre.org/techniques/T1005/) and [T1657](https://attack.mitre.org/techniques/T1657/): the wallet is copied whole. Its password is then guessed on a machine made for this, at leisure, and the coins leave.
- [T1528](https://attack.mitre.org/techniques/T1528/): a program that stays logged in keeps a token in a file. Copied elsewhere, it is taken for you. Your password was never asked for, so your second factor was not either.

**In real life:** a stolen Discord account sends a "game to try" to all of its friends, who trust it. That is how the next ones are caught.

## How to defend

- **Keep what matters in a wallet of its own device** (Ledger, Trezor): what signs never leaves it, and a file stolen from the PC opens nothing.
- **Never write the secret words of a wallet on the PC**: no text file, no picture, no note in a cloud. On paper.
- **A long password on the wallet**, used nowhere else: it is all that is left once the file is stolen.
- On Telegram, a local passcode locks the file with it (Settings, Privacy and Security).
- Look at the open sessions of these accounts now and then, and close those you do not know.

**What Tracewarden does:** the kernel holds the program for an instant when it opens one of these files, long enough to know who it is. It lets it go on: nothing is blocked. On Windows, it asks Windows to write who opens them in its event log, and reads it there. If
the program goes to the Internet too, that is another alert, a critical one: `tracewarden learn secrets-that-leave`. It is also what can stop it.

**What it does not see:** the wallets that are extensions of Firefox, whose folders have a different name on each machine. A wallet or a program in a folder that you chose. A bad extension, or a false wallet: it is what you type in it that is stolen.

## Try it in a lab

On your own machine, with a false wallet that holds nothing:

1. If you do not use Bitcoin Core: `mkdir -p ~/.bitcoin && echo test > ~/.bitcoin/wallet.dat`, and wait 30 seconds, the time for it to be found.
2. `cat ~/.bitcoin/wallet.dat > /dev/null`: TW-FIL-021 at once in `tracewarden watch`, with `/usr/bin/cat`.
3. Remove it: `rm ~/.bitcoin/wallet.dat && rmdir ~/.bitcoin`.

## Go further

- [Symantec on a thief that takes wallets, sessions and the keys of coding assistants](https://www.security.com/threat-intelligence/aoki-infostealer-ai-targeting)
- [Check Point on the same one](https://research.checkpoint.com/2026/infostealer-riding-the-ai-train/)
- `docs/adr/0055-what-thieves-take-today.md`: which files, and which programs are left out
