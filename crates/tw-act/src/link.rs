//! The connection to `tw-core`: we go to it, so nobody can come to us.

use std::io::{self, BufReader, Write as _};
use std::os::unix::fs::MetadataExt as _;
use std::os::unix::net::UnixStream;
use std::path::Path;
use std::thread;
use std::time::Duration;

use nix::sys::socket::getsockopt;
use nix::sys::socket::sockopt::PeerCredentials;
use tw_schema::act::{self, Ask, PREAMBLE};

use crate::Actor;

/// Where `tw-core` waits for us.
pub const DEFAULT_SOCKET: &str = "/run/tracewarden/act.sock";

/// Time between two tries to connect.
const RETRY: Duration = Duration::from_secs(1);

/// How many tries fail before it is said, once.
const QUIET_FAILURES: u32 = 5;

/// Obeys `tw-core`, and goes back to it each time the connection ends. Never returns.
pub fn run(socket: &Path, actor: &mut Actor) -> ! {
    let mut failures = 0_u32;
    loop {
        match connect(socket) {
            Ok(stream) => {
                tracing::info!(path = %socket.display(), "connected to tw-core");
                failures = 0;
                match obey(&stream, actor) {
                    Ok(()) => tracing::info!("tw-core closed the connection"),
                    Err(error) => tracing::warn!(%error, "left tw-core"),
                }
            }
            Err(error) => {
                failures = failures.saturating_add(1);
                // When both start, tw-core takes a moment: that is no trouble.
                if failures == QUIET_FAILURES {
                    tracing::warn!(path = %socket.display(), %error, "cannot reach tw-core; trying again");
                }
            }
        }
        thread::sleep(RETRY);
    }
}

/// Connects, and makes sure of who is there before anything is read.
///
/// # Errors
///
/// Fails if nobody is there, or if it is not the one who owns the folder of the socket.
pub fn connect(socket: &Path) -> io::Result<UnixStream> {
    let refused = |why| Err(io::Error::new(io::ErrorKind::PermissionDenied, why));
    let folder = socket.parent().unwrap_or(Path::new("/"));
    let folder = std::fs::symlink_metadata(folder)?;
    if !folder.is_dir() || folder.mode() & 0o022 != 0 {
        return refused("others than its owner can write in the folder of the socket");
    }
    let mut stream = UnixStream::connect(socket)?;
    let peer = getsockopt(&stream, PeerCredentials)?;
    if peer.uid() != folder.uid() {
        return refused("the socket is held by another user than the owner of its folder");
    }
    stream.write_all(&PREAMBLE)?;
    Ok(stream)
}

/// Answers each request until `tw-core` closes the connection.
///
/// # Errors
///
/// Fails on anything that is not a request, or if the connection breaks.
pub fn obey(stream: &UnixStream, actor: &mut Actor) -> Result<(), tw_schema::framing::FrameError> {
    let mut reader = BufReader::new(stream);
    let mut writer = stream;
    while let Some(ask) = act::read::<Ask>(&mut reader)? {
        act::write(&mut writer, &actor.answer(&ask))?;
    }
    Ok(())
}
