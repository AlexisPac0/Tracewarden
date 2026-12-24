# Packaging

- [install.sh](install.sh) installs a release build, see [docs/INSTALL.md](../docs/INSTALL.md). With
  `DESTDIR`, it copies the files for a package.
- [windows/](windows/) installs it on Windows. `try.ps1` does what an intruder would on a machine of the CI, and looks for the alerts.
  [windows/setup/](windows/setup/) makes the installer, a file to open, which runs the same script.
- [desktop/](desktop/) holds the entry of the application in the menu of the desktop.
- [rpm/](rpm/) makes the package of Fedora from a release build. `try.sh` installs it, sets off an alert, updates and removes it, on a machine of the CI.
- [systemd/](systemd/) holds the units of `tw-core`, `tw-sensor` and the notifications, and the user
  `tracewarden`. Each restriction in them was tried on a running systemd: a filter too strict
  kills the service at start.

Planned packages:

- **COPR**, for `dnf` to update the RPM by itself (phase P1);
- **.deb** for Debian and Ubuntu;
- **SELinux policy module** confining the agent on Fedora.

Every release is signed with Sigstore and ships an SBOM and a provenance attestation.
