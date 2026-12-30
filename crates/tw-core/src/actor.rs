//! The socket `tw-act` connects to (trust boundary 3, ADR 0030).
//!
//! `tw-core` asks, `tw-act` answers: about processes to the engine, about the network to [`NetworkWatch`], about what people have stopped to [`Stopper`]. There is one connection at a time, from the only user allowed: root. If `tw-act` is not there, nothing
//! is paused, and [`ActorLink::ask`] says so at once: the engine never waits for it.

use std::io::{self, BufReader};
use std::path::Path;
use std::sync::mpsc::{self, Receiver, SyncSender};
use std::sync::{Arc, Mutex, PoisonError};
use std::time::Duration;

use tw_os::net::UnixStream;
use tw_schema::Timestamp;
use tw_schema::act::{self, Answer, PREAMBLE, Reply, Request};
use tw_schema::framing::{self, FrameError};

use crate::named::Stopper;
use crate::network::NetworkWatch;
use crate::socket::{Peer, Server, ServerEvent, Service, Socket, SocketError};

/// Answers that can wait for the engine, which takes them at each turn.
const ANSWERS: usize = 256;

/// How long a new connection has to say what it is.
const PREAMBLE_TIMEOUT: Duration = Duration::from_secs(5);

/// How long a request may take to be written. It fits in the buffer of the socket: longer, and `tw-act` is stuck.
const WRITE_TIMEOUT: Duration = Duration::from_millis(100);

/// The way to `tw-act`, when it is there. Clones share it.
#[derive(Debug, Clone, Default)]
pub struct ActorLink(Arc<Mutex<Option<UnixStream>>>);

impl ActorLink {
    /// Sends a request; whether it left.
    #[must_use]
    pub fn ask(&self, request: &Request) -> bool {
        let mut slot = self.0.lock().unwrap_or_else(PoisonError::into_inner);
        let Some(stream) = slot.as_mut() else {
            return false;
        };
        match act::write(stream, request) {
            Ok(()) => true,
            Err(error) => {
                tracing::error!(%error, "cannot ask tw-act");
                // Half a request may have left: only a new connection is in step.
                let _ = stream.shutdown(std::net::Shutdown::Both);
                *slot = None;
                false
            }
        }
    }

    /// Whether `tw-act` is there.
    #[must_use]
    pub fn is_connected(&self) -> bool {
        self.0
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .is_some()
    }

    pub(crate) fn set(&self, stream: Option<UnixStream>) {
        *self.0.lock().unwrap_or_else(PoisonError::into_inner) = stream;
    }
}

/// The running socket. Stop it with [`ActorSocket::stop`]; dropping it stops it too.
#[derive(Debug)]
pub struct ActorSocket {
    server: Server,
    network: NetworkWatch,
    stopper: Stopper,
}

impl ActorSocket {
    /// Waits for `tw-act` at `path`, from the user `allowed_uid`. Gives the way to it, and where its answers come.
    ///
    /// # Errors
    ///
    /// Fails if the socket cannot be set up, by the rules of [`crate::socket`].
    pub fn start(
        path: &Path,
        allowed_uid: u32,
    ) -> Result<(Self, ActorLink, Receiver<Answer>), SocketError> {
        let socket = Socket::bind(path, None)?;
        let link = ActorLink::default();
        let (sender, answers) = mpsc::sync_channel(ANSWERS);
        let network = NetworkWatch::new(link.clone());
        let stopper = Stopper::new(link.clone());
        let service = Arc::new(Actors {
            allowed_uid,
            link: link.clone(),
            sender,
            network: network.clone(),
            stopper: stopper.clone(),
        });
        let server =
            Server::start(socket, service, 1, "tw-act").map_err(|source| SocketError::Io {
                action: "start the thread for",
                path: path.to_path_buf(),
                source,
            })?;
        let socket = Self {
            server,
            network,
            stopper,
        };
        Ok((socket, link, answers))
    }

    /// What it says of the network, and the way to cut it.
    #[must_use]
    pub fn network(&self) -> NetworkWatch {
        self.network.clone()
    }

    /// The way to have a program stopped.
    #[must_use]
    pub fn stopper(&self) -> Stopper {
        self.stopper.clone()
    }

    /// Stops waiting, and closes the connection.
    pub fn stop(mut self) {
        self.server.stop();
    }
}

struct Actors {
    allowed_uid: u32,
    link: ActorLink,
    sender: SyncSender<Answer>,
    network: NetworkWatch,
    stopper: Stopper,
}

impl Actors {
    fn listen(&self, stream: &UnixStream) -> Result<(), FrameError> {
        let mut reader = BufReader::new(stream);
        stream.set_read_timeout(Some(PREAMBLE_TIMEOUT))?;
        framing::expect_preamble(&mut reader, &PREAMBLE)?;
        stream.set_read_timeout(None)?;
        stream.set_write_timeout(Some(WRITE_TIMEOUT))?;
        self.link.set(Some(stream.try_clone()?));
        tracing::info!("tw-act is connected");
        self.network.look();
        while let Some(reply) = act::read::<Reply>(&mut reader)? {
            match reply {
                Reply::Stop(answer) => {
                    if self.sender.try_send(answer).is_err() {
                        tracing::warn!("an answer of tw-act was dropped: too many wait");
                    }
                }
                Reply::Named(answer) => self.stopper.answered(answer),
                Reply::Network(answer) => self.network.answered(answer, Timestamp::now()),
            }
        }
        Ok(())
    }
}

impl Service for Actors {
    fn admit(&self, peer: &io::Result<Peer>) -> bool {
        let admitted = matches!(peer, Ok(peer) if peer.uid == self.allowed_uid);
        if !admitted {
            tracing::warn!(
                ?peer,
                allowed_uid = self.allowed_uid,
                "refused a connection in the place of tw-act"
            );
        }
        admitted
    }

    fn note(&self, event: ServerEvent<'_>) {
        match event {
            ServerEvent::Accepted => {}
            ServerEvent::Busy { .. } => {
                tracing::warn!("refused a second tw-act: one is connected");
            }
            ServerEvent::AcceptFailed(error) | ServerEvent::SpawnFailed(error) => {
                tracing::warn!(%error, "cannot take the connection of tw-act");
            }
        }
    }

    fn serve(&self, stream: UnixStream, _: Peer) {
        let ended = self.listen(&stream);
        self.link.set(None);
        self.network.left();
        self.stopper.left();
        match ended {
            Ok(()) => tracing::info!("tw-act left"),
            Err(error) => tracing::warn!(%error, "closed the connection of tw-act"),
        }
    }
}
