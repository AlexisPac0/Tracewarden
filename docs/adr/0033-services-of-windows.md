# 0033. Services of Windows

- Status: Accepted
- Date: 2026-12-24

## Context

On Linux, systemd starts our programs, gives each its account, its folders and its limits ([units](../../packaging/systemd)). Windows has a manager of services, which
starts them and asks them to stop, and leaves the rest to the installation.

## Decision

### Three services

- `TracewardenCore` runs as `NT SERVICE\TracewardenCore`, an account that Windows makes for this service alone, without a password. It keeps one privilege, to go through
  folders, and has a right on its own folders only.
- `TracewardenSensor` runs as Windows itself: nobody else reads all of the event log. It only reads, and sends to one socket.
- `TracewardenAct` runs as Windows itself, to end a ransomware ([ADR 0035](0035-ending-ransomware-on-windows.md)).

### `windows-services` talks to the manager

It is made by Microsoft, does not make us write unsafe code, and has one dependency, that we had already. The same program also runs in a terminal, to try it.

A service that ends without being asked to ends with an error, and Windows starts it again.

### Notifications in the session

A service has no desktop. `tracewarden-notify`, the same as `tracewarden watch --notify` without a window, is a scheduled task of the chosen user, started at each login
with the rights of that user. It also asks who films and who listens, which Windows writes in the registry of each user.

### Folders

All in `C:\ProgramData\Tracewarden`, where nobody has a right but Windows, administrators, and:

| Folder | Who else |
| --- | --- |
| `state`, `sensor`, `act` | `TracewardenCore` |
| `api` | `TracewardenCore`, and the chosen user, who may write to the socket and nothing else |
| `sensor-state`, `act-state` | nobody: these two have all the rights, and must not be led elsewhere by `tw-core` |

The programs and the rules are in `C:\Program Files\Tracewarden`, written by administrators only. All of it belongs to the group of administrators: on Windows,
the owner of a file can always change who writes to it, and it would be the user who installed.

### Logs in files

A service has no stderr. `tw-core.log`, `tw-sensor.log` and `tw-act.log` are in the folder of the state of each, 4 MB at most with one older.

### What the installation changes in Windows, it gives back

What Windows wrote in its event log before is kept in `audit-before.csv`, and put back when Tracewarden is removed.

## Not chosen

- **An MSI**: what people expect, and what can be signed. An installer came later, of another kind ([ADR 0038](0038-installer-of-windows.md)).
- **Scheduled tasks**: no code to write, but a task that dies is not started again as a service is.
- **`windows-service`**, made by Mullvad: older and complete, but its macro puts unsafe code in our programs.
