//! `tw-sensor`: the privileged Tracewarden collector (see the library documentation).
//!
//! Its sources are the system journal, for logins (ADR 0014), the files that matter (ADR 0017), who
//! opens secrets (ADR 0022), files turned to noise (ADR 0029), who opens the webcams (ADR 0023), which programs start (ADR 0027), who waits on a port
//! (ADR 0024), programs with more rights (ADR 0025), the access logs of web servers (ADR 0018) and a heartbeat (ADR 0009).
//! It connects to `tw-core`, keeps reconnecting, reports dropped events at most every 10 seconds,
//! and stops on SIGTERM or SIGINT. Logs go to stderr without colours; they carry only the
//! sensor's own values (paths from its flags, counters, system errors), never text received from
//! elsewhere. `journalctl` writes its own errors to the same stderr.

#[cfg_attr(unix, path = "main/linux.rs")]
#[cfg_attr(windows, path = "main/windows.rs")]
mod system;

fn main() -> std::process::ExitCode {
    system::main()
}
