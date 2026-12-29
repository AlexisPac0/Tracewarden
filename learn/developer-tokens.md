# Tokens of developers

For the alerts TW-FIL-016, TW-FIL-017, TW-FIL-018, TW-FIL-019 and TW-FIL-020.

## What happened

A program opened a file that your developer tools use to log in without asking you. The alert names the program and the file.

| Alert | What was read | What it opens |
| --- | --- | --- |
| TW-FIL-016 | The token of npm, PyPI or crates.io | Your packages: a thief publishes a new version in your name |
| TW-FIL-017 | The token of Git, GitHub or GitLab | Your code, private too, to read and to write |
| TW-FIL-018 | The keys of AWS, Google Cloud, Azure, Kubernetes or Docker | Your servers, and what they cost |
| TW-FIL-020 | The login of a coding assistant: Claude Code, Codex, Gemini, Copilot, Cursor, Windsurf, opencode | Your assistant, in your name and on your bill |
| TW-FIL-019 | Three kinds of secrets by one program in a minute, passwords and SSH keys included | All of it. **Take this one for a theft until you know better** |

Do you know why? Honest reasons:

- you just used `aws`, `gcloud` or another tool that runs in Python;
- your `node` comes from `nvm`, so it is in your home, where any program of yours can replace it: Tracewarden does not trust it by itself;
- a program you are writing talks to a cloud;
- a tool of yours looks at how much of your coding assistant is left, or starts it for you;
- you ran a backup, or searched your whole home with `grep`.

Then click on **It is normal** under the alert, in the application, or run `sudo tracewarden approve 1234`, with its number. This program or this script may then do it, and nothing else, until its file changes. For a whole folder, write it in `/etc/tracewarden/config.toml`, then `sudo systemctl restart tw-core`:

```toml
[tokens]
allow = ["/home/alice/.nvm"]
```

This list is for tokens only: such a program that opens your passwords is told all the same. For a backup, use `[secrets]`, which is for
both.

**If you do not know, the order matters.** Since the end of 2025, worms of npm watch the token they stole, and **erase your home when it stops
working**. So:

1. **Turn this machine off.** Do not revoke anything before.
2. From another device, revoke the tokens: npm first, so that it stops spreading, then GitHub, then each cloud, then the coding assistants. Close the
   sessions too, and look at what was done with them: packages published, repositories created, SSH keys added.
3. Copy your files from a live USB system, without starting this one.
4. Install it again. If you cannot, start it without a network and look for what starts by itself:

   ```sh
   systemctl --user list-units --type=service        # one you do not know, such as gh-token-monitor
   ls -la ~/.config/systemd/user ~/.config/autostart
   crontab -l
   ```

5. In your projects, look at the last packages added: `git log -p package-lock.json`.

## How the attack works

You install a package, or one of the hundred it depends on was taken over an hour ago. It runs a script, as you, on your machine:

- it reads what is in files ([T1552.001](https://attack.mitre.org/techniques/T1552/001/)): the places are the same for everyone;
- it sends all of it away, often in a public repository made with your own account;
- with your npm token, it adds itself to **your** packages ([T1195.002](https://attack.mitre.org/techniques/T1195/002/)), and those who
  install them are next.

**In real life:** in October 2026, Symantec and Check Point found a thief that looks for the files of Claude, Codex and Cursor by their name, beside passwords and wallets. Shai-Hulud, in September 2025, was the first worm to spread so on npm. It came back in November, with what erases the home,
then in 2026: on May 11, it published 84 versions of the TanStack packages in six minutes.

## How to defend

- **Let packages run nothing when they are installed.** npm 12 does so by itself: `npm --version`. Before, it takes
  `npm config set ignore-scripts true`.
- **Wait a few days before a new version**: most of these are found within hours. With npm 11.10 or later:
  `npm config set min-release-age 7`.
- **Leave no token in a file.** `gh auth status` says where the one of GitHub is: `keyring` is better than a file. For Git, use
  `git-credential-libsecret` rather than `store`. For AWS, `aws sso login` gives keys that last a few hours.
- **Tokens that can do little**, for a few days, each for one thing. For npm, never the option to go without a second factor.
- **Work in a container** (`toolbox`, a dev container) that does not have your home in it.

**What Tracewarden does:** the kernel holds the program for an instant when it opens one of these files, long enough to know who it is.
It lets it go on: nothing is blocked. The same program is told once in ten minutes for each file.
On Windows, it asks Windows to write who opens them in its event log, and reads it there.

**What it does not see:** a program that puts itself in the folder where Claude Code, Codex or Cursor installs its versions, in your home. `node` that reads the token of npm and nothing else, as `npm` does it at each command. What is in the variables of
your terminal, or in the `.env` of a project. Files that you moved elsewhere, such as with `KUBECONFIG`.

## Try it in a lab

On your own machine, with files that open nothing:

1. If you have no `~/.git-credentials`, make a false one: `echo test > ~/.git-credentials`, and wait 30 seconds, the time for it to be
   found.
2. `cat ~/.git-credentials > /dev/null`: TW-FIL-017 at once in `tracewarden watch`, with `/usr/bin/cat`.
3. For TW-FIL-019, three kinds in a minute. Make two more: `ssh-keygen -t ed25519 -N '' -f ~/.ssh/id_tw_test`, and if you have no
   `~/.pypirc`, `echo test > ~/.pypirc`. Wait 30 seconds, then:

   ```sh
   tail -c 1 ~/.git-credentials ~/.ssh/id_tw_test ~/.pypirc > /dev/null
   ```

4. Remove **only what you made**: `rm ~/.ssh/id_tw_test*`, then each false file.

## Go further

- [Don't revoke that token yet, by the SANS Internet Storm Center](https://isc.sans.edu/diary/Dont+Revoke+That+Token+Yet+Inside+the+keyvcacheable+npm+Worm/33218/)
- [GitLab on the worm that erases homes](https://about.gitlab.com/blog/gitlab-discovers-widespread-npm-supply-chain-attack/)
- [About the tokens of npm](https://docs.npmjs.com/about-access-tokens)
- [Symantec on the thief that looks for coding assistants](https://www.security.com/threat-intelligence/aoki-infostealer-ai-targeting)
- `docs/adr/0028-tokens-of-developers.md`: which files, and why `node` is a hard one
- `docs/adr/0055-what-thieves-take-today.md`: the same for the coding assistants
