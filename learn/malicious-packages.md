# Malicious packages

For `tracewarden packages`, TW-SUP-001.

## What happened

A package of npm or of Python that is installed on this machine is on the public list of those that were made to do harm. `tracewarden packages` says which one, in which version and in which folder.

**The harm is done when it is installed, not when it is used.** So removing it is not enough: what this machine could read at that moment is no secret any more.

1. **Cut the network** if it was installed today: **Cut the network** in the application, or `tracewarden internet off`.
2. **Do not run anything in that project**, and close the editor that has it open.
3. **From another device**, take back what it could read: the tokens of npm and of GitHub first, since worms use them to go on; then the keys of SSH and of clouds, and the passwords of the browser. `tracewarden learn developer-tokens` says where each one is.
4. Look for what stayed: **Look for what would start it again** under each alert of that moment, then `sudo tracewarden hunt`.
5. Remove the package: delete the whole `node_modules` or the whole environment, put an honest version in your project, and install again.
6. If you publish packages, look at what was published in your name.

**In this version only** means that the package is honest, and that someone else published this version of it. The others are fine.

**You do not know it?** It nearly always came with another one: `npm ls NAME` or `pip show NAME` says which.

## How the attack works

- [T1195.002](https://attack.mitre.org/techniques/T1195/002/): a thief takes the account of whoever makes a known package, and publishes a version with a script in it. Everyone who installs in the next hours runs it.
- [T1195.001](https://attack.mitre.org/techniques/T1195/001/): or publishes one whose name is nearly the right one, or that a coding assistant makes up.
- [T1059.007](https://attack.mitre.org/techniques/T1059/007/): `npm install` runs the scripts of each package, and so does `pip install` for some. Nobody has to open anything.

**In real life:** on 18 December 2026, one person put fourteen packages on PyPI in half an hour, with four accounts, for whoever writes wallets of cryptocurrency. They took tokens, keys and wallets as soon as they were used, and were gone two hours later. The same year, a worm that took the account of whoever makes `keyv` went into more than a
thousand packages of npm.

## How to defend

- **Wait a few days before you take a new version.** Most are found within hours: `npm config set min-release-age 7`, or `uv` with `exclude-newer`.
- Turn the scripts off, and allow them for those that need them: `npm config set ignore-scripts true`.
- Keep the file that says the exact versions (`package-lock.json`, `uv.lock`) and install with `npm ci`.
- Give tokens little: only to read, and for a few weeks.
- Install in a container what you only want to try.

**What Tracewarden does:** it reads the names and the versions of what is installed in your home, and compares them here with the list. The list has those that the [OpenSSF](https://github.com/ossf/malicious-packages) knows, about 250,000 names. It is made again each day, and downloaded only when you ask. **Nothing about this machine is sent**, not even the names of your packages.

At the moment of the attack, other alerts speak: a program that reads your tokens, one that then goes to the Internet, a script that hides. See `tracewarden learn developer-tokens`.

**What it does not see:**

- a package that nobody reported yet: it takes hours, sometimes days;
- one that was already removed;
- those of Rust, Go, Ruby, Java and the AUR, and extensions of editors.

## Try it in a lab

1. `tracewarden packages --update` downloads the list, then says how many packages were compared.
2. Make one that has the name of a package of the list, and does nothing:

   ```sh
   mkdir -p ~/tw-test/node_modules/x && cd ~/tw-test
   name=$(grep -m1 -A1 '^npm:' ~/.local/share/tracewarden/malicious-packages.txt | tail -1 | cut -d' ' -f1)
   echo "{\"name\":\"$name\",\"version\":\"1.0.0\"}" > node_modules/x/package.json
   tracewarden packages ~/tw-test
   ```

3. `rm -r ~/tw-test`.

## Go further

- [Fourteen packages, four accounts, by OX Security](https://www.ox.security/blog/one-actor-four-pypi-accounts-fourteen-wallet-themed-packages-steal-credentials-on-import/)
- [The worm that took keyv, by DevOps.com](https://devops.com/best-of-2026-fast-moving-shai-hulud-attack-infects-npm-packages-with-2-billion-monthly-downloads)
- [MITRE ATT&CK, Supply Chain Compromise](https://attack.mitre.org/techniques/T1195/)
- `docs/adr/0065-malicious-packages.md`: where the list comes from
