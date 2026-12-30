//! Who is never paused, whatever `tw-core` asks (ADR 0030, ADR 0052, ADR 0061).

use std::path::Path;

use tw_schema::act::{Ask, Outcome, Role};

use super::look::Facts;

/// How much later than it was seen a process may have started: the kernel counts in hundredths of a second.
const SLACK: i128 = 200_000_000;

/// Without them there is no session, or nobody to undo a mistake.
const VITAL: &[&str] = &[
    "/usr/lib/systemd",
    "/usr/libexec/tracewarden",
    "/usr/bin/tracewarden",
    "/usr/bin/tracewarden-app",
];

/// What opens a session, or a desktop whose processes systemd does not tell apart.
const DESKTOP: &[&str] = &[
    "/usr/bin/login",
    "/bin/login",
    "/usr/bin/sudo",
    "/usr/bin/su",
    // Those in Rust, on Ubuntu.
    "/usr/lib/cargo/bin/sudo",
    "/usr/lib/cargo/bin/su",
    "/usr/sbin/sshd",
    "/usr/bin/sshd",
    "/usr/libexec/openssh",
    "/usr/lib/openssh",
    "/usr/lib/ssh",
    "/usr/libexec/gdm-session-worker",
    "/usr/lib/gdm3",
    "/usr/libexec/sddm-helper",
    "/usr/lib/sddm",
    "/usr/bin/dbus-broker",
    "/usr/bin/dbus-broker-launch",
    "/usr/bin/dbus-daemon",
    "/usr/bin/gnome-shell",
    "/usr/bin/kwin_wayland",
    "/usr/bin/kwin_x11",
    "/usr/bin/plasmashell",
    "/usr/bin/Xwayland",
];

/// Why this process is not to be paused; `None` if it may be.
pub(crate) fn spares(facts: &Facts, ask: &Ask, sessions: &str) -> Option<Outcome> {
    let exe = Path::new(facts.process.exe.as_str());
    let is_one_of = |list: &[&str]| list.iter().any(|path| exe.starts_with(path));
    if facts.started > ask.seen.as_unix_nanos() + SLACK {
        return Some(Outcome::Another);
    }
    if is_one_of(VITAL) || facts.group.ends_with("/init.scope") {
        return Some(Outcome::Vital);
    }
    // Those that are installed run as a service, which is what lets someone in. We know them by ourselves: nothing else in the system can be named here.
    if matches!(ask.role, Role::Controller | Role::Named) && facts.tool.is_some() {
        return None;
    }
    if !facts.group.starts_with(sessions) {
        return Some(Outcome::System);
    }
    let is_desktop = facts.draws || facts.group.contains("/session.slice/") || is_one_of(DESKTOP);
    match ask.role {
        // It wrote the noise itself. Were the desktop an excuse, opening the screen would be a way out.
        Role::Writer | Role::Sender => None,
        Role::Parent | Role::Reader | Role::Controller | Role::Named => {
            is_desktop.then_some(Outcome::Desktop)
        }
    }
}

#[cfg(test)]
mod tests {
    use tw_schema::act::Seen;
    use tw_schema::{FilePath, Timestamp};

    use super::super::look::{age, group};
    use super::*;

    const NOW: i128 = 1_797_000_000_000_000_000;
    const APP: &str = "/user.slice/user-1000.slice/user@1000.service/app.slice/app-x.scope";

    fn ask(role: Role) -> Ask {
        Ask {
            id: 1,
            pid: 4242,
            seen: Timestamp::from_unix_nanos(NOW).unwrap(),
            role,
            simulate: false,
        }
    }

    fn facts(exe: &str, group: &str) -> Facts {
        Facts {
            process: Seen {
                uid: 1000,
                exe: FilePath::new(exe).unwrap(),
            },
            started: NOW - 1_000_000_000,
            group: group.to_owned(),
            draws: false,
            tool: tw_os::control::tool_of(exe, &[]),
        }
    }

    #[track_caller]
    fn check(facts: &Facts, writer: Option<Outcome>, parent: Option<Outcome>) {
        assert_eq!(spares(facts, &ask(Role::Writer), "/user.slice/"), writer);
        assert_eq!(spares(facts, &ask(Role::Parent), "/user.slice/"), parent);
    }

    #[test]
    fn a_program_of_a_session_may_be_paused() {
        for exe in [
            "/tmp/x",
            "/usr/bin/bash",
            "/usr/bin/python3.14",
            "/usr/bin/sudo-x",
        ] {
            check(&facts(exe, APP), None, None);
        }
        let on_a_console = "/user.slice/user-1000.slice/session-3.scope";
        check(&facts("/home/a/x", on_a_console), None, None);
    }

    #[test]
    fn the_system_and_what_a_session_lives_by_are_spared() {
        let system = Some(Outcome::System);
        for group in [
            "/system.slice/nginx.service",
            "/",
            "",
            "/user.slice",
            "/system.slice/user.slice/x.service",
            "/machine.slice/x.scope",
        ] {
            check(&facts("/usr/bin/bash", group), system, system);
        }
        let vital = Some(Outcome::Vital);
        for exe in [
            "/usr/lib/systemd/systemd",
            "/usr/bin/tracewarden",
            "/usr/bin/tracewarden-app",
            "/usr/libexec/tracewarden/tw-core",
        ] {
            check(&facts(exe, APP), vital, vital);
        }
        let manager = "/user.slice/user-1000.slice/user@1000.service/init.scope";
        check(&facts("/x", manager), vital, vital);
    }

    #[test]
    fn the_desktop_is_spared_unless_it_wrote_the_noise_itself() {
        let desktop = Some(Outcome::Desktop);
        let shell = "/user.slice/user-1000.slice/user@1000.service/session.slice/org.gnome.Shell@wayland.service";
        check(&facts("/usr/bin/anything", shell), None, desktop);
        for exe in [
            "/usr/bin/sudo",
            "/usr/libexec/openssh/sshd-session",
            "/usr/bin/kwin_wayland",
        ] {
            check(&facts(exe, APP), None, desktop);
        }
        let mut unknown = facts("/usr/bin/niri", APP);
        unknown.draws = true;
        check(&unknown, None, desktop);
    }

    #[test]
    fn a_tool_that_controls_the_machine_may_be_paused_as_a_service_and_nothing_else() {
        let service = "/system.slice/anydesk.service";
        let asked = |facts: &Facts, role| spares(facts, &ask(role), "/user.slice/");
        let tool = facts("/usr/bin/anydesk", service);
        assert_eq!(asked(&tool, Role::Controller), None);
        assert_eq!(asked(&tool, Role::Named), None);
        assert_eq!(asked(&tool, Role::Sender), Some(Outcome::System));
        let other = facts("/usr/sbin/nginx", service);
        assert_eq!(asked(&other, Role::Controller), Some(Outcome::System));
        assert_eq!(asked(&other, Role::Named), Some(Outcome::System));
        let vital = facts("/usr/lib/systemd/anydesk", service);
        assert_eq!(asked(&vital, Role::Controller), Some(Outcome::Vital));
    }

    #[test]
    fn a_process_that_started_after_is_another_one() {
        let another = Some(Outcome::Another);
        let mut late = facts("/tmp/x", APP);
        late.started = NOW + SLACK + 1;
        check(&late, another, another);
        late.started = NOW + SLACK;
        check(&late, None, None);
    }

    #[test]
    fn age_and_group_are_read_whatever_the_name_of_the_process() {
        let stat = "42 (a) b (c) 1 2) S 1 42 42 0 -1 4194304 100 0 0 0 1 2 0 0 20 0 1 0 5000 1000 200 18446744073709551615";
        assert_eq!(age(stat, "60.25 100.00\n"), Some(10_250_000_000));
        assert_eq!(age("42 (x", "60.25 1.0"), None);
        assert_eq!(age(stat, "x"), None);
        assert_eq!(
            group("1:name=systemd:/x\n0::/user.slice/y\n"),
            Some("/user.slice/y")
        );
        assert_eq!(group("1:name=systemd:/x\n"), None);
    }
}
