//! Whether a file is not what its name says: pure functions of a name and of 4096 bytes.
//!
//! Bytes are counted and compared with a list. No length, offset or structure is taken from the file: whoever wrote it has no
//! hold on what is done here (ADR 0029).

/// How much of a file is read.
pub(crate) const START: usize = 4096;

/// With fewer bytes there is too little to tell.
pub(crate) const LEAST: usize = 256;

/// Names that promise a format, or text. What is left out has content that looks like noise honestly, or is too vague: `.ts` is
/// TypeScript and also video, `.bin`, `.dat` and `.key` are anything.
const PROMISES: &[&str] = &[
    // Pictures
    "jpg", "jpeg", "png", "gif", "webp", "heic", "heif", "avif", "bmp", "tif", "tiff", "svg", "psd",
    "xcf", "raw", "cr2", "cr3", "nef", "arw", "dng", "raf", "orf", "rw2", // Videos and music
    "mp4", "m4v", "mov", "mkv", "webm", "avi", "wmv", "mpg", "mpeg", "3gp", "mp3", "m4a", "flac",
    "ogg", "opus", "wav", // Documents
    "pdf", "doc", "docx", "xls", "xlsx", "ppt", "pptx", "odt", "ods", "odp", "odg", "rtf", "epub",
    "tex", "txt", "md", "csv", // Archives
    "zip", "7z", "rar", "gz", "tgz", "bz2", "xz", "zst", "tar", // Data and source code
    "json", "xml", "yaml", "yml", "toml", "ini", "sql", "sqlite", "html", "css", "js", "jsx",
    "tsx", "py", "c", "h", "cpp", "hpp", "rs", "go", "java", "kt", "php", "rb", "sh", "ipynb",
    "kdbx",
];

/// Compressed without any mark at the start: noise, honestly.
const NO_MARK: &str = "br";

/// Whether the name says what the file holds, anywhere: ransomware adds to it, as in `photo.jpg.locked`.
pub(crate) fn has_a_promise(name: &str) -> bool {
    let mut parts = name.split('.').skip(1);
    let last = name.rsplit('.').next();
    last != Some(NO_MARK)
        && parts.any(|part| {
            PROMISES
                .iter()
                .any(|promise| part.eq_ignore_ascii_case(promise))
        })
}

/// How the formats begin whose content is compressed or packed, so looks like noise further on. The `Salted__` that `openssl enc`
/// writes is not one: scripts of ransomware use it.
const FORMATS: &[&[u8]] = &[
    b"\xff\xd8\xff",       // JPEG
    b"\xff\x0a",           // JPEG XL
    b"\0\0\0\x0c",         // JPEG 2000, JPEG XL
    b"\x89PNG",            //
    b"GIF8",               //
    b"RIFF",               // WebP, WAV, AVI
    b"BM",                 // BMP
    b"II",                 // TIFF, and the raw pictures of most cameras
    b"MM",                 // the same, the other way round
    b"FUJIFILM",           //
    b"8BPS",               // Photoshop
    b"gimp xcf",           //
    b"%PDF",               //
    b"PK",                 // ZIP, and all that is one: docx, odt, epub
    b"\xd0\xcf\x11\xe0",   // the older Office, and the newer with a password
    b"{\\rtf",             //
    b"7z\xbc\xaf\x27\x1c", //
    b"Rar!",               //
    b"\x1f\x8b",           // gzip
    b"BZh",                //
    b"\xfd7zXZ",           //
    b"\x28\xb5\x2f\xfd",   // Zstandard
    b"\x04\x22\x4d\x18",   // LZ4
    b"\x1a\x45\xdf\xa3",   // Matroska, WebM
    b"\x30\x26\xb2\x75",   // WMV
    b"\0\0\x01",           // MPEG
    b"ID3",                // MP3
    b"fLaC",               //
    b"OggS",               //
    b"SQLite format 3",    //
    b"\x03\xd9\xa2\x9a",   // KeePass
    b"age-encryption.org", // encrypted on purpose, and it says so
];

/// Whether `start`, the first bytes of a file, cannot be told from chance, and is not a format we know.
pub(crate) fn is_scrambled(start: &[u8]) -> bool {
    if start.len() < LEAST {
        return false;
    }
    let is_known = FORMATS.iter().any(|mark| start.starts_with(mark));
    !is_known && !is_video(start) && !is_sound(start) && is_noise(start)
}

/// MP4, MOV, HEIC, AVIF: the size of the first part, then its name in letters.
fn is_video(start: &[u8]) -> bool {
    const PARTS: [&[u8]; 8] = [
        b"ftyp", b"moov", b"mdat", b"free", b"skip", b"wide", b"moof", b"styp",
    ];
    start.get(4..8).is_some_and(|name| PARTS.contains(&name))
}

/// MP3 without a title, and AAC: eleven bits at 1.
fn is_sound(start: &[u8]) -> bool {
    matches!(start, [0xff, second, ..] if second & 0xe0 == 0xe0)
}

/// The most that the test of [`is_noise`] gives for noise. It is 255 on average, and past 400 once in a hundred million times.
const MOST: u64 = 400;

/// The chi-squared test: whether the 256 values come as often as each other, but for chance.
fn is_noise(bytes: &[u8]) -> bool {
    let mut counts = [0_u64; 256];
    for byte in bytes {
        counts[usize::from(*byte)] += 1;
    }
    let size = bytes.len() as u64;
    let squares: u64 = counts.iter().map(|count| count * count).sum();
    // 256 × squares / size − size, without a division. A file of 4096 bytes is far from the limits of 64 bits.
    256 * squares < (size + MOST) * size
}

#[cfg(test)]
mod tests;
