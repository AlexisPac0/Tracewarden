//! Who is never ended, whatever `tw-core` asks (ADR 0035).

use tw_schema::act::{Ask, Outcome, Role, Seen};

/// How much later than it was seen a process may have started: two clocks of the same machine.
const SLACK: i128 = 200_000_000;

/// The first account of a person, or of an administrator: below are those of Windows and of its services.
const FIRST_PERSON: u32 = 500;

/// Ours.
const OURS: &str = r"c:\program files\tracewarden\";

/// Programs of `System32` without which there is no session, or no Windows.
const VITAL: &[&str] = &[
    "csrss.exe",
    "dwm.exe",
    "fontdrvhost.exe",
    "logonui.exe",
    "lsass.exe",
    "lsaiso.exe",
    "services.exe",
    "sihost.exe",
    "smss.exe",
    "userinit.exe",
    "wininit.exe",
    "winlogon.exe",
];

const SYSTEM32: &str = r"c:\windows\system32\";

/// The desktop, which starts nearly everything.
const DESKTOP: &[&str] = &[
    r"c:\windows\explorer.exe",
    r"c:\windows\system32\svchost.exe",
    r"c:\windows\system32\taskhostw.exe",
    r"c:\windows\system32\runtimebroker.exe",
];

/// What decides whether a process may be ended.
#[derive(Debug, Clone)]
pub(super) struct Facts {
    pub(super) process: Seen,
    /// When it started, in nanoseconds of the clock of the machine.
    pub(super) started: i128,
    /// The session it is in: 0 is that of the services.
    pub(super) session: u32,
}

/// Why this process is not to be ended; `None` if it may be.
pub(super) fn spares(facts: &Facts, ask: &Ask, any_session: bool) -> Option<Outcome> {
    if facts.started > ask.seen.as_unix_nanos() + SLACK {
        return Some(Outcome::Another);
    }
    let exe = facts.process.exe.as_str().to_ascii_lowercase();
    let is_vital = exe
        .strip_prefix(SYSTEM32)
        .is_some_and(|name| VITAL.contains(&name));
    if is_vital || exe.starts_with(OURS) {
        return Some(Outcome::Vital);
    }
    if !any_session && (facts.session == 0 || facts.process.uid < FIRST_PERSON) {
        return Some(Outcome::System);
    }
    match ask.role {
        // It wrote the noise itself. Windows starts its desktop again when it ends.
        Role::Writer | Role::Sender => None,
        Role::Parent | Role::Reader | Role::Controller => {
            DESKTOP.contains(&exe.as_str()).then_some(Outcome::Desktop)
        }
    }
}

#[cfg(test)]
mod tests {
    use tw_schema::{FilePath, Timestamp};

    use super::*;

    const NOW: i128 = 1_797_000_000_000_000_000;

    fn facts(exe: &str) -> Facts {
        Facts {
            process: Seen {
                uid: 1001,
                exe: FilePath::new(exe).unwrap(),
            },
            started: NOW - 1_000_000_000,
            session: 1,
        }
    }

    #[track_caller]
    fn check(facts: &Facts, writer: Option<Outcome>, parent: Option<Outcome>) {
        for (role, expected) in [(Role::Writer, writer), (Role::Parent, parent)] {
            let ask = Ask {
                id: 1,
                pid: 4242,
                seen: Timestamp::from_unix_nanos(NOW).unwrap(),
                role,
                simulate: false,
            };
            assert_eq!(spares(facts, &ask, false), expected, "{role:?}");
        }
    }

    #[test]
    fn a_program_of_a_session_may_be_ended() {
        for exe in [
            r"C:\Users\al\Downloads\x.exe",
            r"C:\Windows\System32\WindowsPowerShell\v1.0\powershell.exe",
            r"C:\Windows\System32\cmd.exe",
            // Only the one of Windows is vital.
            r"C:\Users\al\winlogon.exe",
            r"C:\Program Files\Tracewarden2\x.exe",
        ] {
            check(&facts(exe), None, None);
        }
    }

    #[test]
    fn what_windows_and_a_session_live_by_is_spared() {
        let vital = Some(Outcome::Vital);
        for exe in [
            r"C:\WINDOWS\system32\winlogon.exe",
            r"C:\Windows\System32\csrss.exe",
            r"C:\Program Files\Tracewarden\tw-core.exe",
        ] {
            check(&facts(exe), vital, vital);
        }
        let system = Some(Outcome::System);
        let mut service = facts(r"C:\Program Files\MySQL\mysqld.exe");
        service.session = 0;
        check(&service, system, system);
        let mut of_windows = facts(r"C:\Windows\x.exe");
        of_windows.process.uid = 0;
        check(&of_windows, system, system);
        let desktop = Some(Outcome::Desktop);
        check(&facts(r"C:\Windows\explorer.exe"), None, desktop);
    }

    #[test]
    fn a_process_that_started_after_is_another_one() {
        let another = Some(Outcome::Another);
        let mut late = facts(r"C:\x.exe");
        late.started = NOW + SLACK + 1;
        check(&late, another, another);
        late.started = NOW + SLACK;
        check(&late, None, None);
    }
}
