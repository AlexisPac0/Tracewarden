//! The local API socket (ADR 0010): who gets in, what a malformed request does, deadlines, the
//! connection cap, and the socket file.
//!
//! Everything runs in a temporary directory, without root. The refusal test needs a group the
//! test user is not in; it uses a gid with no entry in the group database.

#![allow(
    clippy::unwrap_used,
    clippy::expect_used,
    reason = "test fixtures, a panic fails the test"
)]

use std::io::{Read, Write};
#[cfg(unix)]
use std::os::unix::fs::{MetadataExt, PermissionsExt};
use std::path::{Path, PathBuf};
use std::time::{Duration, Instant};

use tw_api::{
    ApiError, BusStatus, JournalStatus, LastOpen, ListenerStatus, PREAMBLE, Request, Response,
    SensorStatus, Status,
};
use tw_core::api::{Access, ApiCounts, ApiServer, DEADLINE, MAX_CONNECTIONS};
use tw_os::net::UnixStream;
use tw_schema::Timestamp;

const PATIENCE: Duration = Duration::from_secs(5);

#[cfg(unix)]
/// A gid nobody holds: no group database entry, not our primary group.
const FOREIGN_GID: u32 = u32::MAX - 7;

/// Picks one counter out of the server's counts.
type Counter = fn(&ApiCounts) -> u64;

fn status() -> Status {
    Status {
        version: "test".to_owned(),
        started_at: Timestamp::now(),
        uptime_secs: 7,
        sensor: SensorStatus::default(),
        bus: BusStatus {
            published: 3,
            ..BusStatus::default()
        },
        listener: ListenerStatus::default(),
        logins: tw_api::LoginsStatus::default(),
        web: tw_api::WebStatus::default(),
        pauses: tw_api::PausesStatus::default(),
        network: tw_api::NetworkStatus::default(),
        bans: tw_api::BansStatus::default(),
        devices: tw_api::DevicesStatus::default(),
        approvals: tw_api::ApprovalsStatus::default(),
        journal: JournalStatus {
            head: None,
            segments: 1,
            last_open: LastOpen::Clean,
        },
        profile: tw_api::ProfileStatus::default(),
        rules: tw_api::RulesStatus::default(),
        alerts: tw_api::AlertsStatus::default(),
    }
}

fn answer(request: Request, _: Option<u32>) -> Response {
    match request {
        Request::Status => Response::Status(Box::new(status())),
        _ => Response::Error("not here".to_owned()),
    }
}

fn my_gid() -> u32 {
    #[cfg(unix)]
    return nix::unistd::getegid().as_raw();
    #[cfg(windows)]
    0
}

struct Setup {
    _dir: tempfile::TempDir,
    path: PathBuf,
    server: ApiServer,
}

fn start_with(access: Access) -> Setup {
    let dir = tempfile::tempdir().unwrap();
    let path = dir.path().join("run").join("api.sock");
    let server = ApiServer::start(&path, access, answer).unwrap();
    Setup {
        _dir: dir,
        path,
        server,
    }
}

/// A server for our own primary group: we are allowed.
fn start() -> Setup {
    start_with(Access::group(my_gid()))
}

fn connect(path: &Path) -> UnixStream {
    let stream = UnixStream::connect(path).unwrap();
    stream.set_read_timeout(Some(PATIENCE)).unwrap();
    stream
}

fn ask(path: &Path) -> Result<Response, ApiError> {
    let mut stream = connect(path);
    tw_api::write_request(&mut stream, &Request::Status)?;
    tw_api::read_response(&mut stream)
}

fn wait_for(server: &ApiServer, done: impl Fn(&ApiCounts) -> bool) -> ApiCounts {
    let deadline = Instant::now() + PATIENCE;
    loop {
        let counts = server.counts();
        if done(&counts) {
            return counts;
        }
        assert!(Instant::now() < deadline, "never got there: {counts:?}");
        std::thread::sleep(Duration::from_millis(5));
    }
}

/// Waits until the server closes the connection without answering.
fn assert_closed_without_answer(stream: &mut UnixStream) {
    let mut rest = Vec::new();
    match stream.read_to_end(&mut rest) {
        Ok(_) => assert!(rest.is_empty(), "unexpected answer: {rest:?}"),
        // Closing with unread data makes the kernel report a reset instead of an end of file.
        Err(error) if error.kind() == std::io::ErrorKind::ConnectionReset => {}
        Err(error) => panic!("expected the server to close the connection: {error}"),
    }
}

#[test]
fn a_member_of_the_group_gets_the_status() {
    let setup = start();
    let Response::Status(answer) = ask(&setup.path).unwrap() else {
        panic!("expected a status");
    };
    assert_eq!(answer.version, "test");
    assert_eq!(answer.bus.published, 3);
    let counts = wait_for(&setup.server, |c| c.served == 1);
    assert_eq!((counts.accepted, counts.faults()), (1, 0));
}

#[cfg(unix)]
#[test]
fn a_peer_outside_the_allowed_group_is_refused_before_reading() {
    if nix::unistd::geteuid().is_root() {
        eprintln!("skipped: root is always allowed");
        return;
    }
    // The socket keeps our group, so the kernel lets us connect; tw-core's own check must not.
    let setup = start_with(Access::new(None, FOREIGN_GID));
    let result = ask(&setup.path);
    assert!(
        matches!(result, Err(ApiError::NoAnswer | ApiError::Io(_))),
        "{result:?}"
    );
    let counts = wait_for(&setup.server, |c| c.refused_peer == 1);
    assert_eq!((counts.accepted, counts.served), (0, 0));
}

#[test]
fn each_malformed_request_closes_the_connection_and_is_counted() {
    let setup = start();
    let mut oversized = PREAMBLE.to_vec();
    oversized.extend((tw_api::MAX_REQUEST_BYTES as u32 + 1).to_le_bytes());
    let framed = |json: &[u8]| {
        let mut bytes = PREAMBLE.to_vec();
        bytes.extend(u32::try_from(json.len()).unwrap().to_le_bytes());
        bytes.extend_from_slice(json);
        bytes
    };
    let cases: [(Vec<u8>, Counter); 5] = [
        (oversized, |c| c.oversized),
        (framed(b"{not json"), |c| c.invalid),
        (framed(br#"{"request":"shutdown"}"#), |c| c.invalid),
        (framed(b""), |c| c.empty),
        (b"TWSENSR\x01".to_vec(), |c| c.bad_preamble),
    ];
    for (n, (bytes, counter)) in cases.into_iter().enumerate() {
        let mut stream = connect(&setup.path);
        stream.write_all(&bytes).unwrap();
        assert_closed_without_answer(&mut stream);
        wait_for(&setup.server, |c| c.accepted == n as u64 + 1);
        let counts = wait_for(&setup.server, |c| c.faults() == n as u64 + 1);
        assert!(counter(&counts) >= 1, "case {n}: {counts:?}");
    }

    // A request cut short: the client stops sending and closes its side.
    let mut stream = connect(&setup.path);
    stream
        .write_all(&framed(br#"{"request":"status"}"#)[..14])
        .unwrap();
    stream.shutdown(std::net::Shutdown::Write).unwrap();
    assert_closed_without_answer(&mut stream);
    let counts = wait_for(&setup.server, |c| c.truncated == 1);
    assert_eq!(counts.served, 0);

    // The server still answers a good request afterwards.
    assert!(matches!(ask(&setup.path), Ok(Response::Status(_))));
}

#[test]
fn a_client_that_stalls_is_cut_at_the_deadline() {
    let setup = start();
    let mut stream = connect(&setup.path);
    // Drips bytes, each well within the deadline, the whole well past it.
    let started = Instant::now();
    for byte in PREAMBLE {
        if stream.write_all(&[byte]).is_err() {
            break;
        }
        std::thread::sleep(DEADLINE / 4);
    }
    assert_closed_without_answer(&mut stream);
    let counts = wait_for(&setup.server, |c| c.timed_out == 1);
    assert!(started.elapsed() >= DEADLINE);
    assert_eq!(counts.served, 0);
}

#[test]
fn connections_beyond_the_cap_are_refused() {
    let setup = start();
    let idle: Vec<UnixStream> = (0..MAX_CONNECTIONS).map(|_| connect(&setup.path)).collect();
    wait_for(&setup.server, |c| c.accepted == MAX_CONNECTIONS as u64);
    let mut extra = connect(&setup.path);
    assert_closed_without_answer(&mut extra);
    wait_for(&setup.server, |c| c.refused_busy == 1);
    drop(idle);
    let counts = setup.server.stop();
    assert_eq!(counts.refused_busy, 1);
}

#[cfg(unix)]
#[test]
fn the_socket_is_0660_in_the_configured_group_and_removed_at_stop() {
    // Any group we hold works without root; prefer one that is not our primary group, so the
    // group really changes.
    let groups = nix::unistd::getgroups().unwrap();
    let gid = groups
        .iter()
        .map(|g| g.as_raw())
        .find(|&g| g != my_gid())
        .unwrap_or_else(my_gid);
    let setup = start_with(Access::group(gid));
    let meta = std::fs::metadata(&setup.path).unwrap();
    assert_eq!(meta.permissions().mode() & 0o777, 0o660);
    assert_eq!(meta.gid(), gid);
    let path = setup.path.clone();
    setup.server.stop();
    assert!(!path.exists());
}
