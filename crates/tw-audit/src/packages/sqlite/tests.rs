//! The reader against files that SQLite wrote, with pages of 512 bytes so that few rows make a deep tree.

use std::fs;
use std::path::{Path, PathBuf};

use super::*;

fn fixture(name: &str) -> PathBuf {
    Path::new(env!("CARGO_MANIFEST_DIR"))
        .join("tests/fixtures/packages")
        .join(name)
}

fn open(name: &str) -> Database {
    let log = File::open(fixture(&format!("{name}-wal"))).ok();
    Database::open(File::open(fixture(name)).unwrap(), log).unwrap()
}

/// The bytes of the second value of each row.
fn blobs(database: &Database) -> io::Result<Vec<Vec<u8>>> {
    let mut blobs = Vec::new();
    database.rows("Packages", |row| {
        if let [_, Value::Bytes(blob), ..] = row {
            blobs.push(blob.to_vec());
        }
        Ok(())
    })?;
    Ok(blobs)
}

/// What the script that made `tree.sqlite` put in row `n`. The lengths go around those at which a row starts to
/// spill into other pages.
fn blob(n: usize) -> Vec<u8> {
    let len = match n {
        150 => 5000,
        151 => 950,
        152 => 20_000,
        100..140 => 360 + n,
        _ => n % 90,
    };
    (0..len)
        .map(|i| u8::try_from((n * 7 + i) % 251).unwrap())
        .collect()
}

#[test]
fn every_row_is_read_whole_and_in_order() {
    let found = blobs(&open("tree.sqlite")).unwrap();
    assert_eq!(found.len(), 300);
    for (n, found) in (1..).zip(found) {
        assert_eq!(found, blob(n), "row {n}");
    }
}

#[test]
fn numbers_of_every_size_are_read() {
    let mut found = Vec::new();
    open("tree.sqlite")
        .rows("Numbers", |row| {
            let [value, after] = row else {
                panic!("{row:?}");
            };
            assert_eq!(*after, Value::Bytes(b"after"));
            found.push(match value {
                Value::Integer(number) => Some(*number),
                Value::Null => None,
                Value::Bytes(_) => panic!("{value:?}"),
            });
            Ok(())
        })
        .unwrap();
    let mut expected: Vec<Option<i64>> = [
        0,
        1,
        -1,
        127,
        -128,
        128,
        40_000,
        -8_000_000,
        1 << 31,
        -(1 << 40),
        1 << 62,
    ]
    .map(Some)
    .to_vec();
    // Nothing, then a number with a decimal point.
    expected.extend([None, None]);
    assert_eq!(found, expected);
}

#[test]
fn what_is_finished_in_the_log_counts_and_nothing_else_does() {
    let long = vec![b'x'; 200];
    let expected = [b"new".to_vec(), b"before".to_vec(), long.clone(), long];
    for name in ["logged.sqlite", "unfinished.sqlite"] {
        assert_eq!(blobs(&open(name)).unwrap(), expected, "{name}");
    }
    // Without the log, the database is as it was before.
    let file = File::open(fixture("logged.sqlite")).unwrap();
    let before = blobs(&Database::open(file, None).unwrap()).unwrap();
    assert_eq!((before.len(), &before[0][..]), (8, &b"old"[..]));
}

#[test]
fn a_table_that_is_not_there_is_an_error_and_so_is_one_of_the_caller() {
    let error = open("tree.sqlite").rows("Nothing", |_| Ok(())).unwrap_err();
    assert!(error.to_string().contains("no such table"), "{error}");
    let mut seen = 0;
    let error = open("tree.sqlite").rows("Packages", |_| {
        seen += 1;
        Err(io::Error::other("enough"))
    });
    assert_eq!(
        (error.unwrap_err().to_string().as_str(), seen),
        ("enough", 1)
    );
}

#[test]
fn an_empty_log_or_one_barely_started_changes_nothing() {
    let dir = tempfile::tempdir().unwrap();
    let path = dir.path().join("log");
    let whole = fs::read(fixture("logged.sqlite-wal")).unwrap();
    let mut other_sum = whole.clone();
    other_sum[24] ^= 1;
    for log in [
        &[][..],
        &whole[..20],
        &whole[..32],
        &whole[..500],
        &other_sum,
    ] {
        fs::write(&path, log).unwrap();
        let file = File::open(fixture("logged.sqlite")).unwrap();
        let database = Database::open(file, Some(File::open(&path).unwrap())).unwrap();
        assert_eq!(blobs(&database).unwrap()[0], b"old");
    }
}

#[test]
fn a_damaged_file_is_an_error_or_other_rows_never_a_panic_nor_a_loop() {
    let dir = tempfile::tempdir().unwrap();
    let (path, log_path) = (dir.path().join("db"), dir.path().join("log"));
    let (db, log) = (
        fs::read(fixture("logged.sqlite")).unwrap(),
        fs::read(fixture("logged.sqlite-wal")).unwrap(),
    );
    let read = |db: &[u8], log: &[u8]| {
        fs::write(&path, db).unwrap();
        fs::write(&log_path, log).unwrap();
        let log = File::open(&log_path).unwrap();
        Database::open(File::open(&path).unwrap(), Some(log)).and_then(|db| blobs(&db))
    };
    assert_eq!(read(&db, &log).unwrap().len(), 4);
    let mut errors = 0;
    for at in 0..db.len() {
        for byte in [0x00, 0x05, 0x7f, 0x80, 0xff] {
            let mut damaged = db.clone();
            damaged[at] = byte;
            errors += u32::from(read(&damaged, &[]).is_err());
        }
    }
    assert!(errors > 100, "{errors}");
    for at in 0..log.len() {
        let mut damaged = log.clone();
        damaged[at] ^= 0xff;
        // At worst the log is refused, or what it holds from there on is left out.
        let _ = read(&db, &damaged);
    }
    for len in 0..db.len() {
        assert!(read(&db[..len], &[]).is_err(), "cut at {len}");
    }
}

#[test]
fn a_tree_that_leads_back_to_itself_ends() {
    // The header of an empty database of two pages, whose first is inside a tree and leads to itself, twice.
    let mut db = vec![0; 1024];
    db[..16].copy_from_slice(MAGIC);
    db[16] = 2;
    db[100] = 0x05;
    db[104] = 1;
    db[108 + 3] = 1;
    db[112] = 1;
    db[256 + 3] = 1;
    let dir = tempfile::tempdir().unwrap();
    let path = dir.path().join("db");
    fs::write(&path, db).unwrap();
    let database = Database::open(File::open(&path).unwrap(), None).unwrap();
    let error = blobs(&database).unwrap_err();
    assert!(error.to_string().contains("circles"), "{error}");
}

#[test]
fn a_page_shared_by_many_is_not_read_for_each() {
    // Four ways to the same empty page: with twenty levels like this one, reading would never end.
    let mut db = vec![0; 1024];
    db[..16].copy_from_slice(MAGIC);
    db[16] = 2;
    db[100] = 0x05;
    db[104] = 3;
    db[108 + 3] = 2;
    for cell in 0..3 {
        db[112 + 2 * cell] = 1;
    }
    db[256 + 3] = 2;
    db[512] = 0x0d;
    let dir = tempfile::tempdir().unwrap();
    let path = dir.path().join("db");
    fs::write(&path, db).unwrap();
    let database = Database::open(File::open(&path).unwrap(), None).unwrap();
    assert!(
        blobs(&database)
            .unwrap_err()
            .to_string()
            .contains("circles")
    );
}

#[test]
fn a_page_written_by_half_in_the_log_is_left_out_with_what_follows() {
    let mut log = fs::read(fixture("logged.sqlite-wal")).unwrap();
    // In the page of the first change, after what says which one it is.
    log[32 + 24 + 100] ^= 1;
    let dir = tempfile::tempdir().unwrap();
    let path = dir.path().join("log");
    fs::write(&path, log).unwrap();
    let file = File::open(fixture("logged.sqlite")).unwrap();
    let database = Database::open(file, Some(File::open(&path).unwrap())).unwrap();
    assert_eq!(blobs(&database).unwrap()[0], b"old");
}
