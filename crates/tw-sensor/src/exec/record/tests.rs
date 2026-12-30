#![allow(clippy::unwrap_used, reason = "test fixtures, a panic fails the test")]

use super::*;

/// A record as the kernel writes it.
struct Bytes(Vec<u8>);

impl Bytes {
    fn new() -> Self {
        Self(vec![0; SIZE])
    }

    fn put(mut self, at: usize, bytes: &[u8]) -> Self {
        self.0[at..at + bytes.len()].copy_from_slice(bytes);
        self
    }

    fn number(self, at: usize, number: u32) -> Self {
        self.put(at, &number.to_ne_bytes())
    }

    /// The names of a path, the last first.
    fn path(self, names: &[&str]) -> Self {
        let bytes: Vec<u8> = names
            .iter()
            .flat_map(|n| [n.as_bytes(), b"\0"].concat())
            .collect();
        let len = u32::try_from(bytes.len()).unwrap();
        self.number(36, len).put(PATH, &bytes)
    }

    fn read(&self) -> Record {
        Record::read(&self.0).unwrap()
    }
}

#[test]
fn every_field_is_read_where_the_kernel_puts_it() {
    let args = b"python3\0\0-c\0";
    let record = Bytes::new()
        .put(0, &7_u64.to_ne_bytes())
        .put(8, &8_u64.to_ne_bytes())
        .number(16, 100)
        .number(20, 99)
        .number(24, 0)
        .number(28, 1000)
        .number(32, GAINED_ROOT)
        .path(&["python3", "bin", "usr"])
        .number(40, 12)
        .number(44, 5000)
        .put(ARGS, args)
        .put(48, &[203, 0, 113, 7])
        .put(64, &AF_INET.to_ne_bytes())
        .put(66, &4444_u16.to_be_bytes())
        .number(68, 4_026_531_840)
        .number(72, 41)
        .read();
    assert_eq!(
        record,
        Record {
            inode: 7,
            before_inode: 8,
            pid: 100,
            ppid: 99,
            uid: 0,
            before_uid: 1000,
            gained_root: true,
            path: Some("/usr/bin/python3".to_owned()),
            fileless: false,
            script: None,
            args: ["python3", "", "-c"].map(str::to_owned).to_vec(),
            args_total: 5000,
            remote: Some(("203.0.113.7".parse().unwrap(), 4444)),
            network: 4_026_531_840,
            pipes: [NonZeroU32::new(41), None],
        }
    );
}

#[test]
fn a_program_without_a_file_only_has_a_name() {
    let record = Bytes::new()
        .number(32, IN_NO_FOLDER)
        .path(&["memfd:x"])
        .read();
    assert!(record.fileless);
    assert_eq!(record.path.as_deref(), Some("memfd:x"));
}

#[test]
fn a_path_that_was_too_long_is_not_told_as_another() {
    let record = Bytes::new().number(32, PATH_CUT).path(&["x"]).read();
    assert_eq!(record.path, None);
}

#[test]
fn a_script_is_only_there_when_an_interpreter_runs_it() {
    let bytes = Bytes::new().put(SCRIPT, b"/tmp/x.sh\0rest of another");
    assert_eq!(bytes.read().script, None);
    let bytes = bytes.number(32, IS_SCRIPT);
    assert_eq!(bytes.read().script.as_deref(), Some("/tmp/x.sh"));
}

#[test]
fn ipv6_is_read_and_another_kind_of_socket_is_not() {
    let bytes = Bytes::new().put(48, &[0xfe, 0x80]).put(66, &[0, 22]);
    assert_eq!(bytes.read().remote, None);
    let bytes = bytes.put(64, &AF_INET6.to_ne_bytes());
    assert_eq!(bytes.read().remote, Some(("fe80::".parse().unwrap(), 22)));
}

#[test]
fn what_is_not_a_record_is_refused() {
    assert_eq!(Record::read(&[]), None);
    assert_eq!(Record::read(&vec![0; SIZE + 1]), None);
    // Lengths past the end: never from our program, but nothing may crash on them.
    assert_eq!(Record::read(&Bytes::new().number(36, u32::MAX).0), None);
    assert_eq!(Record::read(&Bytes::new().number(40, 4097).0), None);
}
