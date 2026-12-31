# Secrets that leave

For the alerts TW-NET-024, TW-NET-025 and TW-RSP-007.

## What happened

One program opened a file worth stealing, and went to the Internet. Each of the two is an alert or a line of the journal; together, they are what a theft looks like. The alert
names the program, the files it read, and the address.

| Alert | What was read | What to think |
| --- | --- | --- |
| TW-NET-024 | The passwords or the cookies of a browser, the keyring, a GnuPG key, a wallet of cryptocurrency, or what keeps you logged in to Discord, Telegram, Steam, Signal or Slack | Critical: act first, and look for the reason after |
| TW-NET-025 | An SSH key, a token of npm or GitHub, the keys of a cloud, the login of a coding assistant | High: a tool of yours may do it. Do you know this one? |

**It does not say what was sent**: Tracewarden does not look inside connections. It says that the program had both in hand.

Do you know why? Honest reasons:

- a backup that goes to a cloud, or a tool that copies your folders to another machine;
- a browser, a wallet or a chat that is in your home, or one that Tracewarden does not know;
- an editor, or a tool for a cloud, that uses your key for you.

Then click on **It is normal** under the alert about what it read, in the application, or run `sudo tracewarden approve 1234`, with its number: a program that is allowed to read is followed no more. No script can be approved for passwords. For a whole folder, write it in `/etc/tracewarden/config.toml`, then `sudo systemctl restart tw-core`:

```toml
[secrets]
allow = ["/usr/bin/restic"]

[tokens]
allow = ["/home/alice/.local/bin/flyctl"]
```

On Windows, it is `C:\ProgramData\Tracewarden\config.toml`, and a path goes between simple quotes. **Never put `python`, `node`, `bash` or `powershell` there**: a thief uses them too.

If TW-RSP-007 says that the program was paused, or ended on Windows, `tracewarden pauses` shows it, with how many of its connections were closed. If it is yours, `tracewarden resume` followed by what this list shows lets it go on. If not, some of it may still have
left before: do what follows.

**If you do not know, act now, from another device:**

1. Cut the network of this machine, with the button of the application or with `tracewarden internet off`, and leave it off: `tracewarden learn network-cut`.
2. In each account that matters, mail first: **sign out everywhere**, then change the password. A stolen cookie works until the session is closed.
3. For TW-NET-025, make new keys and remove the old ones where they were used: GitHub, npm, the cloud, `authorized_keys` on your servers.
4. The bank: call it if its password was in the browser.
5. What did you install last? A cracked game, a package, an extension of your editor, a command copied from a page.

## How the attack works

What steals passwords runs once, for a few seconds: it reads the files where they are, puts them together and sends them. It needs no flaw and no right of an administrator, since
these files are yours, and so is the program.

- [T1555](https://attack.mitre.org/techniques/T1555/) and [T1552](https://attack.mitre.org/techniques/T1552/): passwords, keys and tokens are read.
- [T1041](https://attack.mitre.org/techniques/T1041/): they leave by the connection that the program already has with its owner.
- [T1567](https://attack.mitre.org/techniques/T1567/): or to a site that everybody uses, such as a chat or a place to share files, so that nothing looks odd.

The address says little: it is often the one of an honest site. The program says more.

## How to defend

- **A second factor on your mail**, better a passkey or a security key. Then a password alone opens nothing.
- **Give your keys a passphrase**, and your tokens an end date and only the rights they need.
- Sign out of what matters when you are done: a cookie that no longer works is worth nothing.
- Try what you do not trust in a virtual machine, without your home in it.

**Have the program stopped.** At first, Tracewarden only says what it would have stopped. It counts the days without a mistake, and proposes to stop for real after fourteen: **Stop them for real** in the application, or

```sh
sudo tracewarden stopping on theft
```

`tracewarden stopping` says how the simulation goes, and `simulate` in place of `on` goes back to it.

On Linux, the program that read passwords is paused when it asks for a connection, and what it had open is closed. A server on the Internet takes longer to answer than Tracewarden: in our tests, a program that connects once it has read sent nothing at all. One that
was connected before it read sent 13 KB. To a machine of your own network, a part can leave. It loses nothing if it was a mistake.

**On Windows**, a program cannot be paused, and who goes out is known too late. So a program that reads the passwords of a browser, and is not one, is ended within a second or two, **with what it had not saved**. It is then kept out of the network, even if it is started
again. A backup of your whole home does this: let it read first, in `[secrets] allow`. The command is the same, in a terminal of an administrator, without `sudo`.

**What Tracewarden does:** it remembers for an hour which process opened a secret and which one went to the Internet, whichever came first, and what this process started. Programs that have a
reason to read are left out: the browser for its own passwords, `git` for its token. TW-NET-025 stops nothing: too many honest tools do that. On Windows, the firewall says who goes out up to half a minute later, and so does the alert.

**What it does not see:** a program that asks another one, already open, to send for it; what goes out otherwise than by TCP, or to your own network; and a browser that is itself turned against you by an extension.
Reading the file is an alert in each of these cases but the last.

## Try it in a lab

On your own machine, with a key made for this and used for nothing. Nothing of it is sent:

1. `ssh-keygen -t ed25519 -N '' -f ~/.ssh/id_tw_test`, and wait 30 seconds, the time for it to be found.
2. A program that reads it, then opens a page:

   ```sh
   python3 -c 'import pathlib, urllib.request as u; (pathlib.Path.home() / ".ssh/id_tw_test").read_bytes(); u.urlopen("https://example.com")'
   ```

3. In `tracewarden watch`: TW-FIL-014, then TW-NET-025, with the same program.
4. `rm ~/.ssh/id_tw_test*`.

## Go further

- [MITRE ATT&CK, how data is taken out](https://attack.mitre.org/tactics/TA0010/)
- `tracewarden learn stolen-secrets`, `tracewarden learn wallets-sessions` and `tracewarden learn developer-tokens`: each kind of secret, and what it opens
- `tracewarden learn outgoing-connections`: the other alerts about programs that go out
- `docs/adr/0047-secrets-that-leave.md`: how the two are put together, and what it costs
- `docs/adr/0050-stopping-a-thief-of-passwords.md`: who is stopped, who never is, and what was measured
