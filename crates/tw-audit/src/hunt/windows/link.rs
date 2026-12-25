//! What a shortcut (`.lnk`) opens. Windows has a program to say it: this one reads the bytes, so that nothing of the machine runs.
//!
//! See [MS-SHLLINK](https://learn.microsoft.com/openspecs/windows_protocols/ms-shllink). It is a file that anyone can write: nothing in it is
//! trusted, and what is wrong gives `None`.

/// The parts that a shortcut says it has.
const HAS_LIST: u32 = 1;
const HAS_INFO: u32 = 1 << 1;
const HAS_ARGUMENTS: u32 = 1 << 5;
const IS_WIDE: u32 = 1 << 7;

/// The mark of the block that holds a path with `%NAMES%` in it.
const WITH_NAMES: u32 = 0xa000_0001;

/// The command that a shortcut runs, with quotes around its program; `None` if it opens something that is not a file.
pub(super) fn command(bytes: &[u8]) -> Option<String> {
    if long(bytes, 0)? != 0x4c {
        return None;
    }
    let flags = long(bytes, 0x14)?;
    let mut at = 0x4c;
    if flags & HAS_LIST != 0 {
        at += 2 + short(bytes, at)?;
    }
    let mut program = None;
    if flags & HAS_INFO != 0 {
        let size = usize::try_from(long(bytes, at)?).ok()?;
        program = of_info(bytes.get(at..at.checked_add(size)?)?);
        at += size;
    }
    // Its name, its path from here, its folder, its arguments and its picture, each if it is there.
    let mut arguments = String::new();
    for part in 2..7 {
        if flags & 1 << part == 0 {
            continue;
        }
        let count = short(bytes, at)?;
        let size = if flags & IS_WIDE == 0 {
            count
        } else {
            2 * count
        };
        let held = bytes.get(at + 2..at + 2 + size)?;
        if flags & 1 << part == HAS_ARGUMENTS {
            arguments = if flags & IS_WIDE == 0 {
                String::from_utf8_lossy(held).into_owned()
            } else {
                wide(held)
            };
        }
        at += 2 + size;
    }
    let program = with_names(bytes, at).or(program)?;
    Some(format!("\"{program}\" {arguments}").trim_end().to_owned())
}

/// The path of a file of this machine, in the part that says where it is.
fn of_info(info: &[u8]) -> Option<String> {
    const IS_LOCAL: u32 = 1;
    if long(info, 8)? & IS_LOCAL == 0 {
        return None;
    }
    let at = |field: usize| usize::try_from(long(info, field)?).ok();
    // A newer shortcut has it twice, the second time with every letter.
    let path = if at(4)? >= 0x24 {
        wide(info.get(at(0x1c)?..)?)
    } else {
        let bytes = info.get(at(0x10)?..)?;
        let end = bytes.iter().position(|&byte| byte == 0)?;
        String::from_utf8_lossy(&bytes[..end]).into_owned()
    };
    Some(path).filter(|path| !path.is_empty())
}

/// The path with `%NAMES%`, in the blocks at the end: the one that Windows follows.
fn with_names(bytes: &[u8], mut at: usize) -> Option<String> {
    const WIDE: usize = 8 + 260;
    loop {
        let size = usize::try_from(long(bytes, at)?).ok()?;
        if size < 8 {
            return None;
        }
        let block = bytes.get(at..at.checked_add(size)?)?;
        if long(block, 4)? == WITH_NAMES {
            return Some(wide(block.get(WIDE..)?)).filter(|path| !path.is_empty());
        }
        at += size;
    }
}

/// UTF-16, up to the first zero.
fn wide(bytes: &[u8]) -> String {
    let units = bytes
        .chunks_exact(2)
        .map(|pair| u16::from_le_bytes([pair[0], pair[1]]))
        .take_while(|&unit| unit != 0);
    char::decode_utf16(units)
        .map(|c| c.unwrap_or(char::REPLACEMENT_CHARACTER))
        .collect()
}

fn short(bytes: &[u8], at: usize) -> Option<usize> {
    let two = bytes.get(at..at.checked_add(2)?)?;
    Some(usize::from(u16::from_le_bytes(two.try_into().ok()?)))
}

fn long(bytes: &[u8], at: usize) -> Option<u32> {
    let four = bytes.get(at..at.checked_add(4)?)?;
    Some(u32::from_le_bytes(four.try_into().ok()?))
}

#[cfg(test)]
pub(super) mod tests {
    use super::*;

    fn units(text: &str) -> Vec<u8> {
        text.encode_utf16().flat_map(u16::to_le_bytes).collect()
    }

    /// A shortcut as Windows makes them.
    pub(in super::super) fn shortcut(program: &str, arguments: &str) -> Vec<u8> {
        let mut bytes = vec![0; 0x4c];
        bytes[0] = 0x4c;
        let flags = HAS_LIST | HAS_INFO | 1 << 4 | HAS_ARGUMENTS | IS_WIDE;
        bytes[0x14..0x18].copy_from_slice(&flags.to_le_bytes());
        bytes.extend([4, 0, 9, 9, 9, 9]);
        let mut info = vec![0; 0x1c];
        info[4] = 0x1c;
        info[8] = 1;
        info[0x10] = 0x1c;
        info.extend(program.bytes().chain([0]));
        info[0] = u8::try_from(info.len()).unwrap();
        bytes.extend(info);
        for text in [r"C:\folder", arguments] {
            bytes.extend(
                u16::try_from(text.encode_utf16().count())
                    .unwrap()
                    .to_le_bytes(),
            );
            bytes.extend(units(text));
        }
        bytes.extend([0; 4]);
        bytes
    }

    #[test]
    fn the_program_and_its_arguments_are_read() {
        let bytes = shortcut(r"C:\Program Files\A\a.exe", "--quiet é");
        assert_eq!(
            command(&bytes).as_deref(),
            Some("\"C:\\Program Files\\A\\a.exe\" --quiet é")
        );
    }

    #[test]
    fn the_path_that_windows_follows_comes_first() {
        let mut bytes = shortcut(r"C:\shown.exe", "");
        bytes.truncate(bytes.len() - 4);
        // A block that is not known, then the one that counts.
        bytes.extend([8, 0, 0, 0, 1, 0, 0, 0xa1]);
        let mut block = vec![0; 8 + 260 + 520];
        block[..4].copy_from_slice(&788_u32.to_le_bytes());
        block[4..8].copy_from_slice(&WITH_NAMES.to_le_bytes());
        let path = units(r"%APPDATA%\real.exe");
        block[268..268 + path.len()].copy_from_slice(&path);
        bytes.extend(block);
        assert_eq!(command(&bytes).as_deref(), Some(r#""%APPDATA%\real.exe""#));
    }

    #[test]
    fn a_shortcut_that_is_cut_or_wrong_stops_nothing() {
        let bytes = shortcut(r"C:\a.exe", "b");
        for end in 0..bytes.len() {
            let _ = command(&bytes[..end]);
        }
        for at in 0..bytes.len() {
            for byte in [0, 0x7f, 0xff] {
                let mut wrong = bytes.clone();
                wrong[at] = byte;
                let _ = command(&wrong);
            }
        }
        assert_eq!(command(b"MZ"), None);
    }
}
