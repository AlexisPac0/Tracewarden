//! The connection to `tw-core`: we go to it, so nobody can come to us.

use std::io::{self, BufReader, Write as _};
use std::path::Path;
use std::thread;
use std::time::Duration;

use tw_os::net::UnixStream;
use tw_os::places;
use tw_schema::act::{self, PREAMBLE, Request};

use crate::{Actor, system};

/// Where `tw-core` waits for us.
pub const DEFAULT_SOCKET: &str = places::ACT_SOCKET;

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
/// Fails if nobody is there, or if it may be somebody else than `tw-core`: on Linux, the one who owns the folder of the socket; on Windows, the
/// only one but the system who may write there.
pub fn connect(socket: &Path) -> io::Result<UnixStream> {
    let mut stream = system::connect(socket)?;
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
    let mut writer = stream.try_clone()?;
    while let Some(request) = act::read::<Request>(&mut reader)? {
        act::write(&mut writer, &actor.reply(&request))?;
    }
    Ok(())
}
