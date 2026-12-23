//! Reads one table of an SQLite database, from its first row to its last, and nothing else (ADR 0021).
//!
//! The format is at <https://www.sqlite.org/fileformat2.html>. A database is a list of pages. A table is a tree
//! of pages: those inside lead to others, and those at its ends hold the rows. A row too long for its page goes
//! on in a chain of others.
//!
//! What was written last may still be in a second file, the log (`-wal`), as pages that replace those of the
//! first.
//!
//! **The file may be anything**: it can come from the disk of a machine that was broken into. Every number read is
//! checked before it is used, and a tree or a chain that turns in circles ends.

use std::collections::HashMap;
use std::fs::File;
use std::io;
use std::os::unix::fs::FileExt as _;

/// Longest row read: the largest package describes hundreds of thousands of files.
const MAX_ROW: usize = 256 * 1024 * 1024;

/// Deepest tree. SQLite never goes past 20.
const MAX_DEPTH: u32 = 20;

/// Largest log read.
const MAX_LOG: u64 = 1024 * 1024 * 1024;

const MAGIC: &[u8] = b"SQLite format 3\0";

pub(super) struct Database {
    file: File,
    page_size: usize,
    /// How much of a page holds data.
    usable: usize,
    pages: u64,
    log: Option<File>,
    /// Where the latest copy of a page starts in the log, for those that are in it.
    logged: HashMap<u32, u64>,
}

fn damaged(what: &str) -> io::Error {
    io::Error::new(
        io::ErrorKind::InvalidData,
        format!("the database is damaged: {what}"),
    )
}

/// The number written in two bytes at `at`.
fn be16(bytes: &[u8], at: usize) -> io::Result<usize> {
    let two = bytes.get(at..).and_then(|rest| rest.first_chunk());
    let two = two.ok_or_else(|| damaged("a number is cut"))?;
    Ok(u16::from_be_bytes(*two).into())
}

/// The number written in four bytes at `at`.
fn be32(bytes: &[u8], at: usize) -> io::Result<u32> {
    let four = bytes.get(at..).and_then(|rest| rest.first_chunk());
    four.map(|four| u32::from_be_bytes(*four))
        .ok_or_else(|| damaged("a number is cut"))
}

/// A number of one to nine bytes at `at`, and where it ends.
fn varint(bytes: &[u8], at: usize) -> io::Result<(u64, usize)> {
    let mut value = 0;
    for n in 0..9 {
        let byte = bytes.get(at.saturating_add(n));
        let byte = *byte.ok_or_else(|| damaged("a number is cut"))?;
        if n == 8 {
            return Ok((value << 8 | u64::from(byte), at + 9));
        }
        value = value << 7 | u64::from(byte & 0x7f);
        if byte & 0x80 == 0 {
            return Ok((value, at + n + 1));
        }
    }
    Err(damaged("a number is too long"))
}

/// A size read from the file, as a number of bytes in memory.
fn size(value: u64) -> io::Result<usize> {
    usize::try_from(value)
        .ok()
        .filter(|size| *size <= MAX_ROW)
        .ok_or_else(|| damaged("a row is too long"))
}

impl Database {
    /// Opens the database in `file`, with its log, if there is one.
    pub(super) fn open(file: File, log: Option<File>) -> io::Result<Self> {
        let mut header = [0; 100];
        file.read_exact_at(&mut header, 0)?;
        if !header.starts_with(MAGIC) {
            return Err(damaged("it is not one of SQLite"));
        }
        let page_size = match be16(&header, 16)? {
            1 => 65_536,
            size if size.is_power_of_two() && size >= 512 => size,
            _ => return Err(damaged("its pages have no size")),
        };
        let usable = page_size - usize::from(header[20]);
        if usable < 480 {
            return Err(damaged("its pages hold nothing"));
        }
        let mut database = Self {
            pages: file.metadata()?.len() / page_size as u64,
            file,
            page_size,
            usable,
            log: None,
            logged: HashMap::new(),
        };
        if let Some(log) = log {
            database.read_log(log)?;
        }
        Ok(database)
    }

    /// Notes which pages the log replaces: those of the changes that were finished.
    fn read_log(&mut self, log: File) -> io::Result<()> {
        let len = log.metadata()?.len();
        let mut header = [0; 32];
        // Emptied once its pages are in the database: the ordinary case.
        if len < 32 {
            return Ok(());
        }
        if len > MAX_LOG {
            return Err(damaged("its log is too long"));
        }
        log.read_exact_at(&mut header, 0)?;
        let little = match be32(&header, 0)? {
            0x377f_0682 => true,
            0x377f_0683 => false,
            _ => return Err(damaged("its log is not one")),
        };
        if u64::from(be32(&header, 8)?) != self.page_size as u64 {
            return Err(damaged("its log is for another one"));
        }
        let mut sums = checksum(little, (0, 0), &header[..24]);
        if sums != (be32(&header, 24)?, be32(&header, 28)?) {
            // It was being started when the machine stopped: nothing is in it.
            return Ok(());
        }
        let salt = &header[16..24];
        let mut frame = vec![0; 24 + self.page_size];
        let mut at = 32;
        let mut unfinished = Vec::new();
        while at + frame.len() as u64 <= len {
            log.read_exact_at(&mut frame, at)?;
            sums = checksum(little, sums, &frame[..8]);
            sums = checksum(little, sums, &frame[24..]);
            // What follows is from before the log was last emptied.
            if &frame[8..16] != salt || sums != (be32(&frame, 16)?, be32(&frame, 20)?) {
                break;
            }
            unfinished.push((be32(&frame, 0)?, at + 24));
            let pages = be32(&frame, 4)?;
            if pages != 0 {
                self.logged.extend(unfinished.drain(..));
                self.pages = pages.into();
            }
            at += frame.len() as u64;
        }
        self.log = Some(log);
        Ok(())
    }

    /// The page `number`, from 1.
    fn page(&self, number: u32) -> io::Result<Vec<u8>> {
        if number == 0 || u64::from(number) > self.pages {
            return Err(damaged("a page is missing"));
        }
        let mut page = vec![0; self.page_size];
        match (self.logged.get(&number), &self.log) {
            (Some(at), Some(log)) => log.read_exact_at(&mut page, *at)?,
            _ => {
                let at = u64::from(number - 1) * self.page_size as u64;
                self.file.read_exact_at(&mut page, at)?;
            }
        }
        page.truncate(self.usable);
        Ok(page)
    }

    /// Gives the values of each row of `table` to `each`, in the order of their keys.
    pub(super) fn rows(
        &self,
        table: &str,
        mut each: impl FnMut(&[Value<'_>]) -> io::Result<()>,
    ) -> io::Result<()> {
        // The first page is the root of the table of tables: type, name, table, root, SQL.
        let mut root = None;
        self.walk(1, &mut |row| {
            if let [
                Value::Bytes(b"table"),
                Value::Bytes(name),
                _,
                Value::Integer(page),
                ..,
            ] = row
            {
                if *name == table.as_bytes() {
                    root = u32::try_from(*page).ok();
                }
            }
            Ok(())
        })?;
        let root = root.ok_or_else(|| damaged("it has no such table"))?;
        self.walk(root, &mut each)
    }

    fn walk(
        &self,
        root: u32,
        each: &mut dyn FnMut(&[Value<'_>]) -> io::Result<()>,
    ) -> io::Result<()> {
        // No page is in a tree twice: more visits than pages is a circle.
        let mut left = self.pages;
        self.walk_from(root, MAX_DEPTH, &mut left, each)
    }

    fn walk_from(
        &self,
        number: u32,
        depth: u32,
        left: &mut u64,
        each: &mut dyn FnMut(&[Value<'_>]) -> io::Result<()>,
    ) -> io::Result<()> {
        if depth == 0 || *left == 0 {
            return Err(damaged("a table turns in circles"));
        }
        *left -= 1;
        let page = self.page(number)?;
        // The first one starts with the header of the database.
        let start = if number == 1 { 100 } else { 0 };
        let kind = page.get(start).copied().unwrap_or_default();
        let cells = be16(&page, start + 3)?;
        match kind {
            // Inside: the pages before each key, then the last one.
            0x05 => {
                for n in 0..cells {
                    let cell = be16(&page, start + 12 + 2 * n)?;
                    self.walk_from(be32(&page, cell)?, depth - 1, left, each)?;
                }
                self.walk_from(be32(&page, start + 8)?, depth - 1, left, each)
            }
            0x0d => {
                for n in 0..cells {
                    let cell = be16(&page, start + 8 + 2 * n)?;
                    let row = self.row(&page, cell)?;
                    each(&values(&row)?)?;
                }
                Ok(())
            }
            _ => Err(damaged("a page is not of a table")),
        }
    }

    /// The bytes of the row whose cell is at `at` in `page`.
    fn row(&self, page: &[u8], at: usize) -> io::Result<Vec<u8>> {
        let (len, at) = varint(page, at)?;
        let len = size(len)?;
        let (_key, at) = varint(page, at)?;
        // How much stays in the page when the rest goes elsewhere: a formula of the format.
        let most = self.usable - 35;
        let local = if len <= most {
            len
        } else {
            let least = (self.usable - 12) * 32 / 255 - 23;
            let fits = least + (len - least) % (self.usable - 4);
            if fits <= most { fits } else { least }
        };
        let here = page.get(at..at + local);
        let mut row = here.ok_or_else(|| damaged("a row is cut"))?.to_vec();
        if local == len {
            return Ok(row);
        }
        let mut next = be32(page, at + local)?;
        // Each page adds to the row, so a chain that turns in circles ends too.
        while row.len() < len {
            let more = self.page(next)?;
            next = be32(&more, 0)?;
            let rest = &more[4..];
            row.extend(&rest[..rest.len().min(len - row.len())]);
        }
        Ok(row)
    }
}

/// A value of a row. Text is not told from bytes.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(super) enum Value<'r> {
    Null,
    Integer(i64),
    Bytes(&'r [u8]),
}

/// The values of a row: their types first, then each.
fn values(row: &[u8]) -> io::Result<Vec<Value<'_>>> {
    let (types_end, mut at) = varint(row, 0)?;
    let types_end = size(types_end)?;
    let mut value_at = types_end;
    let mut values = Vec::new();
    while at < types_end {
        let (kind, next) = varint(row, at)?;
        at = next;
        let len = match kind {
            0 | 8 | 9 => 0,
            1..=4 => size(kind)?,
            5 => 6,
            // A number, or one with a decimal point, which no caller asks for.
            6 | 7 => 8,
            10 | 11 => return Err(damaged("a value has no type")),
            _ => size((kind - 12) / 2)?,
        };
        let bytes = row.get(value_at..value_at + len);
        let bytes = bytes.ok_or_else(|| damaged("a value is cut"))?;
        value_at += len;
        values.push(match kind {
            0 | 7 => Value::Null,
            8 => Value::Integer(0),
            9 => Value::Integer(1),
            1..=6 => {
                let first = if bytes[0] & 0x80 == 0 { 0 } else { -1 };
                let add = |sum: i64, byte: &u8| sum << 8 | i64::from(*byte);
                Value::Integer(bytes.iter().fold(first, add))
            }
            _ => Value::Bytes(bytes),
        });
    }
    Ok(values)
}

/// The sums of the log over `bytes`, a whole number of times eight bytes.
fn checksum(little: bool, (mut first, mut second): (u32, u32), bytes: &[u8]) -> (u32, u32) {
    let mut words = bytes
        .chunks_exact(4)
        .filter_map(|four| four.first_chunk())
        .map(|four| {
            if little {
                u32::from_le_bytes(*four)
            } else {
                u32::from_be_bytes(*four)
            }
        });
    while let (Some(a), Some(b)) = (words.next(), words.next()) {
        first = first.wrapping_add(a).wrapping_add(second);
        second = second.wrapping_add(b).wrapping_add(first);
    }
    (first, second)
}

#[cfg(test)]
mod tests;
