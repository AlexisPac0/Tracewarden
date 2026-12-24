//! Local sockets: a file in a folder, that only programs of this machine can open.
//!
//! Both systems have them. What differs is who may connect: on Linux the kernel says who is at the other end; on Windows, the access list
//! of the folder decides before that. The types have the names and the behaviour of those of the standard library for Unix.

#[cfg(windows)]
mod windows;

#[cfg(unix)]
pub use std::os::unix::net::{UnixListener, UnixStream};
#[cfg(windows)]
pub use windows::{UnixListener, UnixStream};

#[cfg(test)]
mod tests {
    //! What our programs count on, on both systems.

    use std::io::{ErrorKind, Read, Write};
    use std::net::Shutdown;
    use std::path::PathBuf;
    use std::thread;
    use std::time::{Duration, Instant};

    use super::{UnixListener, UnixStream};

    fn pair() -> (tempfile::TempDir, UnixStream, UnixStream) {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("socket");
        let listener = UnixListener::bind(&path).unwrap();
        let client = UnixStream::connect(&path).unwrap();
        let (server, _) = listener.accept().unwrap();
        (dir, server, client)
    }

    #[test]
    fn what_is_written_is_read_and_then_the_end() {
        let (_dir, mut server, mut client) = pair();
        client.write_all(b"hello").unwrap();
        drop(client);
        let mut text = String::new();
        server.read_to_string(&mut text).unwrap();
        assert_eq!(text, "hello");
    }

    #[test]
    fn a_read_that_waits_ends_when_another_thread_closes() {
        let (_dir, server, _client) = pair();
        let mut reader = server.try_clone().unwrap();
        let waiting = thread::spawn(move || reader.read(&mut [0; 8]));
        thread::sleep(Duration::from_millis(100));
        let since = Instant::now();
        server.shutdown(Shutdown::Both).unwrap();
        assert_eq!(waiting.join().unwrap().unwrap(), 0);
        assert!(since.elapsed() < Duration::from_secs(1));
    }

    #[test]
    fn what_was_written_before_the_close_can_still_be_read() {
        let (_dir, mut server, mut client) = pair();
        client.write_all(b"last words").unwrap();
        server.shutdown(Shutdown::Both).unwrap();
        let mut text = String::new();
        server.read_to_string(&mut text).unwrap();
        assert_eq!(text, "last words");
        assert!(server.write_all(b"x").is_err());
    }

    #[test]
    fn closing_one_side_leaves_the_other() {
        let (_dir, mut server, mut client) = pair();
        client.shutdown(Shutdown::Write).unwrap();
        assert_eq!(server.read(&mut [0; 8]).unwrap(), 0);
        server.write_all(b"answer").unwrap();
        drop(server);
        let mut text = String::new();
        client.read_to_string(&mut text).unwrap();
        assert_eq!(text, "answer");
    }

    #[test]
    fn a_wait_has_an_end() {
        let (_dir, mut server, mut client) = pair();
        let limit = Duration::from_millis(80);
        server.set_read_timeout(Some(limit)).unwrap();
        let since = Instant::now();
        let error = server.read(&mut [0; 8]).unwrap_err();
        assert!(
            matches!(error.kind(), ErrorKind::TimedOut | ErrorKind::WouldBlock),
            "{error}"
        );
        assert!(since.elapsed() >= limit);
        // It still works.
        client.write_all(b"x").unwrap();
        assert_eq!(server.read(&mut [0; 8]).unwrap(), 1);
        // Nobody reads: the writer fills what the system keeps, then gives up.
        client.set_write_timeout(Some(limit)).unwrap();
        let error = loop {
            if let Err(error) = client.write_all(&[0; 4096]) {
                break error;
            }
        };
        assert!(
            matches!(error.kind(), ErrorKind::TimedOut | ErrorKind::WouldBlock),
            "{error}"
        );
        assert!(client.set_read_timeout(Some(Duration::ZERO)).is_err());
    }

    #[test]
    fn a_read_need_not_wait() {
        let (_dir, mut server, mut client) = pair();
        server.set_nonblocking(true).unwrap();
        let error = server.read(&mut [0; 8]).unwrap_err();
        assert_eq!(error.kind(), ErrorKind::WouldBlock);
        client.write_all(b"x").unwrap();
        server.set_nonblocking(false).unwrap();
        assert_eq!(server.read(&mut [0; 8]).unwrap(), 1);
    }

    #[test]
    fn large_messages_arrive_whole() {
        let (_dir, mut server, mut client) = pair();
        let sent: Vec<u8> = (0..3_000_000_u32).map(|n| (n % 251) as u8).collect();
        let copy = sent.clone();
        let writer = thread::spawn(move || client.write_all(&copy).unwrap());
        let mut received = Vec::new();
        server.read_to_end(&mut received).unwrap();
        writer.join().unwrap();
        assert!(sent == received);
    }

    #[test]
    fn who_is_not_there_and_who_does_not_listen_are_told_apart() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("socket");
        let kind = |path: &PathBuf| UnixStream::connect(path).unwrap_err().kind();
        assert_eq!(kind(&path), ErrorKind::NotFound);
        drop(UnixListener::bind(&path).unwrap());
        assert_eq!(kind(&path), ErrorKind::ConnectionRefused);
    }
}
