# 0038. An installer for Windows

- Status: Accepted
- Date: 2026-12-24

## Context

On Windows, Tracewarden had to be compiled, with Rust, the C++ tools of Visual Studio and Node.js, then installed from a terminal ([ADR 0033](0033-services-of-windows.md)). Few would.

## Decision

### Inno Setup, around `install.ps1`

One file, `tracewarden-setup-VERSION.exe`, made with [Inno Setup](https://jrsoftware.org/isinfo.php): free, open source, and there since 1997. It asks for the rights, says in English or in French what will change, copies the files and
runs `install.ps1`. So an installation from the sources and this one are the same, and the script is tested by both.

The script stays in `C:\Program Files\Tracewarden\setup` with the uninstaller, as it also removes. Only administrators write there.

### The C library is inside

Rust on Windows uses a library of Microsoft that comes with Visual Studio, and that most PCs do not have. The programs of the installer have it inside, and the build refuses them otherwise.

### What it says first

That Windows will write more in its event log, that a command in it can hold a password, and that Tracewarden replaces neither an antivirus nor a backup. Whoever installs should know it before, and not find it in a guide.

## Consequences

- **It is not signed.** Windows warns about it: "Windows protected your PC". A certificate is paid for each year and asks for an identity; free ones exist for open source, once a project is known. Until then, the guide says where the file must come
  from.
- The window needs WebView2, which is in Windows 11 and in most Windows 10. Without it, the installer says where to take it; the rest works.
- Removing it keeps the configuration and the journal, as from the sources.

## Not chosen

- **An MSI**, that ADR 0033 announced: made for companies that install on many PCs. Services, access lists and the audit of Windows would be written a second time in its own language, or hidden in a script that it runs without
  being able to undo it. It can come if a company asks.
- **MSIX and the Store**: a service that runs as Windows itself needs a permission of Microsoft.
- **The installer of Tauri**: it knows the window, and not the services.
