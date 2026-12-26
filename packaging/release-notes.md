## Install

**Fedora 44 and later**, with the desktop application:

```sh
url=https://github.com/AlexisPac0/Tracewarden/releases/download/v@VERSION@
sudo dnf install $url/tracewarden-@VERSION@-1.fc44.x86_64.rpm $url/tracewarden-app-@VERSION@-1.fc44.x86_64.rpm
sudo usermod -aG tracewarden "$USER"                    # then log out and in again
systemctl --user enable --now tracewarden-notify         # desktop notifications
```

On a server, the first file alone is enough.

**Windows 10 and 11**: open `tracewarden-setup-@VERSION@.exe`. Windows says that it does not know this program, which is not signed with a paid certificate yet: *More info*, then *Run anyway*.

Elsewhere, and for the rest: [docs/INSTALL.md](https://github.com/AlexisPac0/Tracewarden/blob/v@VERSION@/docs/INSTALL.md).

## Check what you downloaded

Each file is signed by [Sigstore](https://www.sigstore.dev), as made by the public workflow of this repository from the commit of this version. With the [command line of GitHub](https://cli.github.com):

```sh
gh attestation verify tracewarden-setup-@VERSION@.exe --repo AlexisPac0/Tracewarden
```

`SHA256SUMS` has their sums, and the `.cdx.json` files list the libraries in them, for a scanner.
