//! What `crates/tw-ebpf/exec.bpf.c` says of one start: the same places as its `struct record`.

use std::ffi::OsStr;
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr};
use std::num::NonZeroU32;
use std::os::unix::ffi::OsStrExt as _;

use tw_program::readable;

const PATH: usize = 80;
const SCRIPT: usize = PATH + 1024 + 256;
const ARGS: usize = SCRIPT + 512;
/// The size of a record.
pub(super) const SIZE: usize = ARGS + 4096;

const GAINED_ROOT: u32 = 1;
const PATH_CUT: u32 = 2;
const IS_SCRIPT: u32 = 8;
const IN_NO_FOLDER: u32 = 16;

const AF_INET: u16 = 2;
const AF_INET6: u16 = 10;

/// One start of a program.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(super) struct Record {
    /// Which file the program is, for as long as it runs. Never told to anyone: it is an address of the kernel.
    pub(super) inode: u64,
    /// The same for what the process ran before.
    pub(super) before_inode: u64,
    pub(super) pid: u32,
    pub(super) ppid: u32,
    pub(super) uid: u32,
    pub(super) before_uid: u32,
    pub(super) gained_root: bool,
    /// `None` when it was too long.
    pub(super) path: Option<String>,
    pub(super) fileless: bool,
    /// The script as it was asked for: it can be relative to a folder.
    pub(super) script: Option<String>,
    /// As many as fit.
    pub(super) args: Vec<String>,
    /// All their bytes, with the zero at the end of each.
    pub(super) args_total: u32,
    pub(super) remote: Option<(IpAddr, u16)>,
    /// The number of the network that it sees; 0 if the kernel could not say.
    pub(super) network: u32,
    /// The numbers of the pipes that are its input and its output.
    pub(super) pipes: [Option<NonZeroU32>; 2],
}

impl Record {
    /// Reads what the kernel wrote; `None` if it is not one.
    pub(super) fn read(bytes: &[u8]) -> Option<Self> {
        if bytes.len() != SIZE {
            return None;
        }
        let u16_at = |at: usize| Some(u16::from_ne_bytes(*bytes.get(at..)?.first_chunk()?));
        let u32_at = |at: usize| Some(u32::from_ne_bytes(*bytes.get(at..)?.first_chunk()?));
        let u64_at = |at: usize| Some(u64::from_ne_bytes(*bytes.get(at..)?.first_chunk()?));
        let flags = u32_at(32)?;
        let is = |flag: u32| flags & flag != 0;

        let path_len = usize::try_from(u32_at(36)?).ok()?;
        let names = names(bytes.get(PATH..SCRIPT)?.get(..path_len)?);
        let path = if is(PATH_CUT) || (names.is_empty() && is(IN_NO_FOLDER)) {
            None
        } else if is(IN_NO_FOLDER) {
            names.into_iter().next()
        } else {
            // The kernel goes up from the file.
            Some(names.iter().rev().flat_map(|name| ["/", name]).collect())
        };
        let args_len = usize::try_from(u32_at(40)?).ok()?;
        let args = bytes.get(ARGS..)?.get(..args_len)?;
        let script = bytes.get(SCRIPT..ARGS)?.split(|byte| *byte == 0).next()?;
        let address: [u8; 16] = *bytes.get(48..)?.first_chunk()?;
        let port = u16::from_be_bytes(*bytes.get(66..)?.first_chunk()?);
        let ip = match u16_at(64)? {
            AF_INET => {
                let [a, b, c, d, ..] = address;
                Some(IpAddr::V4(Ipv4Addr::new(a, b, c, d)))
            }
            AF_INET6 => Some(IpAddr::V6(Ipv6Addr::from(address))),
            _ => None,
        };
        Some(Self {
            inode: u64_at(0)?,
            before_inode: u64_at(8)?,
            pid: u32_at(16)?,
            ppid: u32_at(20)?,
            uid: u32_at(24)?,
            before_uid: u32_at(28)?,
            gained_root: is(GAINED_ROOT),
            fileless: is(IN_NO_FOLDER),
            path,
            script: (is(IS_SCRIPT) && !script.is_empty()).then(|| text(script)),
            args: self::names(args),
            args_total: u32_at(44)?,
            remote: ip.map(|ip| (ip, port)),
            network: u32_at(68)?,
            pipes: [NonZeroU32::new(u32_at(72)?), NonZeroU32::new(u32_at(76)?)],
        })
    }
}

/// The texts of `bytes`, each with a zero at its end.
fn names(bytes: &[u8]) -> Vec<String> {
    let mut names: Vec<String> = bytes.split(|byte| *byte == 0).map(text).collect();
    // What is after the last zero: nothing, or the start of one that did not fit.
    if names.last().is_some_and(String::is_empty) {
        names.pop();
    }
    names
}

fn text(bytes: &[u8]) -> String {
    readable(OsStr::from_bytes(bytes))
}

#[cfg(test)]
mod tests;
