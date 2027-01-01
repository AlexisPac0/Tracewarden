# Architecture decision records

Each structural decision is written down once, with its context and the alternatives that were
rejected. A decision is never edited after it is accepted: a new ADR supersedes it.

| ADR | Decision | Status |
| --- | --- | --- |
| [0001](0001-rust-and-aya.md) | Rust and Aya for the agent and the eBPF programs | Accepted |
| [0002](0002-three-process-privilege-separation.md) | Three processes split by privilege | Accepted |
| [0003](0003-event-schema.md) | One versioned event schema, `tw.event/1` | Accepted |
| [0004](0004-storage.md) | Journal, SQLite and DuckDB for storage | Accepted |
| [0005](0005-local-first.md) | Local first, connected features opt-in, no telemetry | Accepted |
| [0006](0006-licensing.md) | Apache-2.0 OR MIT, eBPF under GPL-2.0 OR MIT | Accepted |
| [0007](0007-event-schema-implementation-and-bus.md) | Event schema implementation and in-process event bus | Accepted |
| [0008](0008-hash-chained-event-journal.md) | Hash-chained event journal | Accepted |
| [0009](0009-sensor-socket.md) | Sensor socket between tw-sensor and tw-core | Accepted |
| [0010](0010-local-status-api.md) | Local status API between tw-core and its interfaces | Accepted |
| [0011](0011-event-schema-v2.md) | Event schema `tw.event/2`: log and authentication events | Accepted |
| [0012](0012-rule-format.md) | Rule format `tw.rule/1` | Accepted |
| [0013](0013-rules-loading-and-alerts.md) | Loading rules and raising alerts | Accepted |
| [0014](0014-authentication-from-journald.md) | Reading authentication attempts from journald | Accepted |
| [0015](0015-notifications-from-the-user-session.md) | Desktop notifications from the user's session | Accepted |
| [0016](0016-audit-and-score.md) | The audit and its score | Accepted |
| [0017](0017-watching-files.md) | Watching the files that matter | Accepted |
| [0018](0018-reading-web-server-logs.md) | Reading the access logs of web servers | Accepted |
| [0019](0019-bans-simulated-first.md) | Bans, simulated first | Accepted |
| [0020](0020-usb-devices.md) | Seeing what is plugged into USB | Accepted |
| [0021](0021-files-and-their-packages.md) | Comparing installed files with their packages | Accepted |
| [0022](0022-who-reads-secrets.md) | Knowing who reads secrets | Accepted |
| [0023](0023-webcams-and-microphones.md) | Knowing who uses the webcam and the microphone | Accepted |
| [0024](0024-who-waits-on-a-port.md) | Knowing which program waits on a port | Accepted |
| [0025](0025-programs-with-more-rights.md) | Finding programs that run with more rights | Accepted |
| [0026](0026-a-desktop-application.md) | A desktop application next to the command line | Accepted |
| [0027](0027-which-programs-start.md) | Seeing which programs start | Accepted |
| [0028](0028-tokens-of-developers.md) | The tokens of developers | Accepted |
| [0029](0029-files-turned-to-noise.md) | Seeing files turned to noise | Accepted |
| [0030](0030-pausing-ransomware.md) | Pausing ransomware, simulated first | Accepted |
| [0031](0031-windows.md) | Windows: the same core, its own eyes | Accepted |
| [0032](0032-event-log-of-windows.md) | The event log of Windows | Accepted |
| [0033](0033-services-of-windows.md) | Services of Windows | Accepted |
| [0034](0034-homes-of-windows.md) | Passwords and ransomware on Windows | Accepted |
| [0035](0035-ending-ransomware-on-windows.md) | Ending ransomware on Windows | Accepted |
| [0036](0036-usb-devices-on-windows.md) | USB devices on Windows | Accepted |
| [0037](0037-who-waits-on-a-port-on-windows.md) | Knowing which program waits on a port on Windows | Accepted |
| [0038](0038-installer-of-windows.md) | An installer for Windows | Accepted |
| [0039](0039-who-goes-to-the-internet.md) | Knowing which programs go to the Internet | Accepted |
| [0040](0040-who-goes-to-the-internet-on-windows.md) | Knowing which programs go to the Internet on Windows | Accepted |
| [0041](0041-hunting-for-an-intruder.md) | Hunting for an intruder | Accepted |
| [0042](0042-hunting-on-windows.md) | Hunting for an intruder on Windows | Accepted |
| [0043](0043-profiles.md) | Profiles | Accepted |
| [0044](0044-alerts-in-plain-words.md) | Alerts in plain words | Accepted |
| [0045](0045-opening-the-application-from-a-notification.md) | Opening the application from a notification | Accepted |
| [0046](0046-versions.md) | How a version is made | Accepted |
| [0047](0047-secrets-that-leave.md) | Secrets that leave | Accepted |
| [0048](0048-who-watches-you.md) | Who listens to the keyboard, records the screen and reads what is copied | Accepted |
| [0049](0049-saying-that-something-is-normal.md) | Saying that something is normal, with the password of an administrator | Accepted |
| [0050](0050-stopping-a-thief-of-passwords.md) | Stopping a thief of passwords | Accepted |
| [0051](0051-cutting-the-network.md) | A button that cuts the network | Accepted |
| [0052](0052-who-controls-this-machine.md) | Who controls this machine | Accepted |
| [0053](0053-extensions-of-the-browser.md) | Extensions of the browser | Accepted |
| [0054](0054-the-firewall-that-is-turned-off.md) | The firewall that is turned off | Accepted |
| [0055](0055-what-thieves-take-today.md) | What thieves take today | Accepted |
| [0056](0056-false-secrets.md) | False secrets that nobody has a reason to open | Accepted |
| [0057](0057-booby-trapped-projects.md) | Projects that run something when they are opened | Accepted |
| [0058](0058-mining.md) | Miners of cryptocurrency | Accepted |
| [0059](0059-pasted-commands.md) | Commands that pages have people paste | Accepted |
| [0060](0060-the-web-diverted.md) | What stands between this machine and the web | Accepted |
| [0061](0061-stopping-a-program-from-its-alert.md) | Stopping a program from its alert | Accepted |
| [0062](0062-the-story-of-an-alert.md) | The story of an alert | Accepted |
| [0063](0063-setting-aside.md) | Setting aside what starts a program again | Accepted |
| [0064](0064-downloaded-programs.md) | The first run of a downloaded program | Accepted |
| [0065](0065-malicious-packages.md) | Comparing packages with the list of those that are malicious | Accepted |
| [0066](0066-stopping-for-real.md) | From saying to stopping | Accepted |
| [0067](0067-booby-trapped-skills.md) | Skills of assistants that are traps | Accepted |
| [0068](0068-reporting-a-false-alarm.md) | Reporting a false alarm without telling who you are | Accepted |
| [0069](0069-assistants-that-read-secrets.md) | Assistants that read secrets | Accepted |
| [0070](0070-packages-as-they-are-installed.md) | Packages as they are installed | Accepted |

Template for a new record: [0000-template.md](0000-template.md).
