# Packaging

- [install.sh](install.sh) installs a release build, see [docs/INSTALL.md](../docs/INSTALL.md). With
  `DESTDIR`, it copies the files for a package.
- [windows/](windows/) installs it on Windows. `try.ps1` does what an intruder would on a machine of the CI, and looks for the alerts.
  [windows/setup/](windows/setup/) makes the installer, a file to open, which runs the same script.
- [desktop/](desktop/) holds the entry of the application in the menu of the desktop, and [polkit/](polkit/) what it says when it asks for a password.
- [rpm/](rpm/) makes the package of Fedora from a release build. `try.sh` installs it, sets off an alert, updates and removes it, on a machine of the CI.
- [systemd/](systemd/) holds the units of `tw-core`, `tw-sensor` and the notifications, and the user
  `tracewarden`. Each restriction in them was tried on a running systemd: a filter too strict
  kills the service at start.

- [version.sh](version.sh) says the version of what is built, and [release-notes.sh](release-notes.sh) writes the page of a version.

## Making a version

See [ADR 0046](../docs/adr/0046-versions.md) for why it goes this way.

1. A pull request where `CHANGELOG.md` says what is new, under the number that `Cargo.toml` already has, with its date.
2. Once it is merged and the CI is green: *Actions*, *Release*, *Run workflow*, on `main`. It leaves a draft in *Releases*, with the packages, their sums, their signatures and the list of their libraries.
3. Read the draft, install its files on a real machine, then *Publish*. That makes the tag.
4. A pull request that gives the next number to `Cargo.toml`, `app/src-tauri/Cargo.toml` and `app/package.json`: a test wants the same in the three.

## Planned

- **COPR**, for `dnf` to update the RPM by itself;
- **.deb** for Debian and Ubuntu;
- **a certificate** for the installer of Windows;
- **SELinux policy module** confining the agent on Fedora.
