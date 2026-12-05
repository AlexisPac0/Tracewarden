# Packaging

Planned packages:

- **RPM** for Fedora, published on COPR (phase P1);
- **.deb** for Debian and Ubuntu;
- **systemd units** for `tw-sensor`, `tw-core` and `tw-act`, with sandboxing options;
- **SELinux policy module** confining the agent on Fedora;
- **MSI** for Windows (phase PW).

Every release is signed with Sigstore and ships an SBOM and a provenance attestation.
