# SSH brute force

For the alerts TW-IDN-001, TW-IDN-002 and TW-IDN-013.

## What happened

| Alert | What Tracewarden saw | What to think |
| --- | --- | --- |
| TW-IDN-001 | 5 wrong passwords from one address in 2 minutes | On a server open to the internet, this is background noise. On a home machine, it comes from your own network: find out which device |
| TW-IDN-002 | A password accepted after 5 wrong ones from the same address in 10 minutes | Someone may have guessed it. **Critical** when the account that opened is one of those that failed |
| TW-IDN-013 | A password accepted for an account that failed 5 times in 10 minutes, from any address | Its owner logged in while it was under attack, or the attacker did. Look at the address |

If the login was not yours, assume the account is taken:

1. Cut the machine off the network if you can.
2. See who is connected with `who`, and end the session with `loginctl terminate-session ID`.
3. Change the password from another machine, and wherever else you use it.
4. Look for what was left behind: `~/.ssh/authorized_keys`, `crontab -l`, `systemctl --user
   list-unit-files`, new accounts in `/etc/passwd`.
5. If the account could use `sudo`, reinstall. You cannot prove that nothing is left.

## How the attack works

An SSH server that accepts passwords answers anyone who asks. A program connects, tries a name and
a password, and starts again.

- **Guessing** ([T1110.001](https://attack.mitre.org/techniques/T1110/001/)): many passwords on one
  account, often `root`, from a list of common ones.
- **Spraying** ([T1110.003](https://attack.mitre.org/techniques/T1110/003/)): one common password on
  many accounts, so that no account is locked. TW-IDN-001 counts by address, so it sees both.
- **Spreading**: the tries come from many machines, a few each. TW-IDN-001 and TW-IDN-002 do not see
  it. TW-IDN-013 counts by account, so it sees the one that works.

Once in, the attacker uses a [valid account](https://attack.mitre.org/techniques/T1078/): nothing
they do looks like an attack any more. That is why the login that follows the failures matters more
than the failures.

**For real:** FritzFrog, a botnet found by Guardicore in 2020, spreads by guessing SSH passwords
from a long list. Every machine it takes starts guessing in turn.

## How to defend

The one that ends the problem: **no passwords, keys only.** Nobody guesses a key. First copy your key
to the server (`ssh-copy-id`) and check that it works in a second terminal. Then create
`/etc/ssh/sshd_config.d/10-keys-only.conf`:

```text
PasswordAuthentication no
KbdInteractiveAuthentication no
PermitRootLogin prohibit-password
```

Check it with `sudo sshd -t`, reload (`sudo systemctl reload sshd`, or `ssh` on Debian and Ubuntu),
and keep your session open until a new one works. `sudo sshd -T | grep -i passwordauth` shows what is
really applied: the first value read wins, and another file may come before yours.

Then, in order of effect:

- **Do not expose it.** Reach the machine through a VPN such as WireGuard, or allow only your
  addresses in the firewall.
- **Name who may log in**: `AllowUsers alice`.
- **Slow the attacker down.** Since version 9.8, OpenSSH makes an address that keeps failing wait
  (`PerSourcePenalties`, on by default). `fail2ban` does it for older versions.
- Changing the port hides you from the laziest scanners, and nothing more.

**What Tracewarden does:** it warns you. It does not block anything yet.

**What it does not see:** a try every few minutes, which never makes 5 in 2 minutes; failures with a
key, left out because honest clients cause them; tries on another service.

## Try it in a lab

Only on a machine that is yours. This uses your own SSH server and a wrong password typed by hand:

1. Run `tracewarden status` and note the number of attempts on the `logins` line.
2. Run this twice, with a wrong password at each question:

   ```sh
   ssh -o PubkeyAuthentication=no -o PreferredAuthentications=password "$USER@localhost"
   ```

3. Run `tracewarden status` again: 6 more attempts, and TW-IDN-001 with `127.0.0.1` or `::1`.
4. Run it once more within 10 minutes, with the right password: TW-IDN-002, critical.

If the server refuses to answer at step 2 or 4, it is penalising your address: wait a minute.
If it never asks for a password, it only accepts keys, and there is nothing to guess.

## Go further

- [MITRE ATT&CK T1110, Brute Force](https://attack.mitre.org/techniques/T1110/)
- [sshd_config(5)](https://man.openbsd.org/sshd_config), every option of the server
- [OpenSSH 9.8 release notes](https://www.openssh.com/txt/release-9.8), where `PerSourcePenalties`
  arrives
- [FritzFrog, by Guardicore](https://www.akamai.com/blog/security/fritzfrog-a-new-generation-of-peer-to-peer-botnets)
- [ADR 0014](../docs/adr/0014-authentication-from-journald.md), how Tracewarden reads these logins
  and why it does not trust the text of a log
