# Packaging

- [install.sh](install.sh) installs a release build, see [docs/INSTALL.md](../docs/INSTALL.md). With
  `DESTDIR`, it copies the files for a package.
- [desktop/](desktop/) holds the entry of the application in the menu of the desktop.
- [systemd/](systemd/) holds the units of `tw-core`, `tw-sensor` and the notifications, and the user
  `tracewarden`. Each restriction in them was tried on a running systemd: a filter too strict
  kills the service at start.

Planned packages:

- **RPM** for Fedora, published on COPR (phase P1);
- **.deb** for Debian and Ubuntu;
- the **systemd unit** of `tw-act`;
- **SELinux policy module** confining the agent on Fedora;
- **MSI** for Windows (phase PW).

Every release is signed with Sigstore and ships an SBOM and a provenance attestation.
