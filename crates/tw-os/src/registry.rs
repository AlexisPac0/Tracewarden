//! The registry of Windows, where it keeps its settings. It is read, and one value can be taken out, then put back as it was (ADR 0063).

use std::io;

use windows_registry::{CURRENT_USER, Key, LOCAL_MACHINE, Type, USERS, Value};

/// The values of a key, by name, each as a list of texts: see [`Hive::values`].
pub type Values = Vec<(String, Vec<String>)>;

/// A value as it is, whatever it holds.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Raw {
    /// Its type, by its number: `1` for a text.
    pub kind: u32,
    /// What it holds.
    pub bytes: Vec<u8>,
}

/// The parts of the registry that are read.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Hive {
    /// The settings of the machine: `HKEY_LOCAL_MACHINE`.
    Machine,
    /// Those of the people whose session is open, each under their SID: `HKEY_USERS`.
    Users,
    /// Those of whoever runs this program: `HKEY_CURRENT_USER`.
    Mine,
}

impl Hive {
    /// The number called `name` in `key`; `None` if there is none.
    ///
    /// # Errors
    ///
    /// Fails without the right to read it, or if it is not a number.
    pub fn number(self, key: &str, name: &str) -> io::Result<Option<u64>> {
        self.value(key, |key| key.get_u64(name))
    }

    /// The text called `name` in `key`; `None` if there is none.
    ///
    /// # Errors
    ///
    /// Fails without the right to read it, or if it is not text.
    pub fn text(self, key: &str, name: &str) -> io::Result<Option<String>> {
        self.value(key, |key| key.get_string(name))
    }

    /// The bytes called `name` in `key`, whatever they are; `None` if there are none.
    ///
    /// # Errors
    ///
    /// Fails without the right to read it.
    pub fn bytes(self, key: &str, name: &str) -> io::Result<Option<Vec<u8>>> {
        self.value(key, |key| Ok(key.get_value(name)?.to_vec()))
    }

    /// The value called `name` in `key`, as it is; `None` if there is none.
    ///
    /// # Errors
    ///
    /// Fails without the right to read it.
    pub fn raw(self, key: &str, name: &str) -> io::Result<Option<Raw>> {
        self.value(key, |key| {
            let value = key.get_value(name)?;
            Ok(Raw {
                kind: value.ty().into(),
                bytes: value.to_vec(),
            })
        })
    }

    /// Writes the value called `name` in `key`, which is made if it is not there. A text without the zero that ends it, as someone in a hurry writes, gets one: Windows
    /// asks for it, and it is the same text.
    ///
    /// # Errors
    ///
    /// Fails without the right to write it.
    pub fn put(self, key: &str, name: &str, raw: &Raw) -> io::Result<()> {
        let kind = Type::from(raw.kind);
        let mut bytes = raw.bytes.clone();
        let is_text = matches!(kind, Type::String | Type::ExpandString | Type::MultiString);
        if is_text && !bytes.ends_with(&[0, 0]) {
            bytes.extend([0, 0]);
        }
        let key = self.root().create(key);
        key.and_then(|key| key.set_bytes(name, kind, &bytes))
            .map_err(|error| plain(&error.into()))
    }

    /// Takes the value called `name` out of `key`.
    ///
    /// # Errors
    ///
    /// Fails without the right to, or if there is none.
    pub fn remove(self, key: &str, name: &str) -> io::Result<()> {
        let key = self.root().options().read().write().open(key);
        key.and_then(|key| key.remove_value(name))
            .map_err(|error| plain(&error.into()))
    }

    /// The names of the keys in `key`; `None` if there is no such key.
    ///
    /// # Errors
    ///
    /// Fails without the right to read it.
    pub fn keys(self, key: &str) -> io::Result<Option<Vec<String>>> {
        self.value(key, |key| Ok(key.keys()?.collect()))
    }

    /// The values of `key`, by name, which is empty for the default one; `None` if there is no such key.
    ///
    /// Each is a list of texts: one for a text or a number, any number of them for a list, none for bytes.
    ///
    /// # Errors
    ///
    /// Fails without the right to read it.
    pub fn values(self, key: &str) -> io::Result<Option<Values>> {
        self.value(key, |key| {
            let values = key.values()?;
            Ok(values.map(|(name, value)| (name, texts(value))).collect())
        })
    }

    fn root(self) -> &'static Key {
        match self {
            Self::Machine => LOCAL_MACHINE,
            Self::Users => USERS,
            Self::Mine => CURRENT_USER,
        }
    }

    fn value<T>(
        self,
        key: &str,
        read: impl Fn(&Key) -> windows_registry::Result<T>,
    ) -> io::Result<Option<T>> {
        match self.root().open(key).and_then(|key| read(&key)) {
            Ok(value) => Ok(Some(value)),
            Err(error) => {
                let error = plain(&io::Error::from(error));
                // An answer.
                if error.kind() == io::ErrorKind::NotFound {
                    Ok(None)
                } else {
                    Err(error)
                }
            }
        }
    }
}

/// What a value holds, as texts. Whatever is wrong with a text, something of it is given: a text made to be refused would hide.
fn texts(value: Value) -> Vec<String> {
    let text = |value: &Value| String::from_utf16_lossy(value.as_wide());
    match value.ty() {
        Type::U32 | Type::U64 => u64::try_from(value)
            .map(|number| vec![number.to_string()])
            .unwrap_or_default(),
        // It ends at the first zero, for whoever uses it.
        Type::String | Type::ExpandString => {
            let text = text(&value);
            vec![text.split('\0').next().unwrap_or_default().to_owned()]
        }
        Type::MultiString => {
            let text = text(&value);
            let texts = text.split('\0').filter(|text| !text.is_empty());
            texts.map(str::to_owned).collect()
        }
        _ => Vec::new(),
    }
}

/// The same error as the system would give to the standard library: this one has the number of the part of Windows in front.
fn plain(error: &io::Error) -> io::Error {
    let code = error.raw_os_error().unwrap_or_default();
    io::Error::from_raw_os_error(code & 0xffff)
}

#[cfg(test)]
mod tests {
    use std::io::ErrorKind;

    use windows_registry::{Type, Value};

    use super::{Hive, Raw, texts};

    const VERSION: &str = r"SOFTWARE\Microsoft\Windows NT\CurrentVersion";

    #[test]
    fn it_reads_what_every_windows_has() {
        let name = Hive::Machine.text(VERSION, "ProductName").unwrap().unwrap();
        assert!(name.starts_with("Windows"), "{name}");
        let major = Hive::Machine.number(VERSION, "CurrentMajorVersionNumber");
        assert!(major.unwrap().unwrap() >= 10);
        let users = Hive::Users.keys("").unwrap().unwrap();
        assert!(users.iter().any(|sid| sid == "S-1-5-18"), "{users:?}");
        let mine = Hive::Mine.keys("Control Panel").unwrap().unwrap();
        assert!(mine.iter().any(|key| key == "Desktop"), "{mine:?}");
    }

    #[test]
    fn every_value_of_a_key_is_read_whatever_it_is() {
        let of = |key: &str, name: &str| {
            let values = Hive::Machine.values(key).unwrap().unwrap();
            let found = values.into_iter().find(|(known, _)| known == name);
            found.map(|(_, texts)| texts)
        };
        assert_eq!(
            of(VERSION, "CurrentMajorVersionNumber"),
            Some(vec!["10".to_owned()])
        );
        // Bytes.
        assert_eq!(of(VERSION, "DigitalProductId"), Some(vec![]));
        let session = r"SYSTEM\CurrentControlSet\Control\Session Manager";
        // A list. A server adds words to it.
        let boot = of(session, "BootExecute").unwrap();
        assert!(boot[0].starts_with("autocheck autochk "), "{boot:?}");
        // Text with the name of a folder in it, left as it is.
        let run = of(&format!("{session}\\Environment"), "ComSpec").unwrap();
        assert_eq!(run, [r"%SystemRoot%\system32\cmd.exe"]);
        assert_eq!(Hive::Machine.values(r"SOFTWARE\Nothing").unwrap(), None);
    }

    #[test]
    fn a_value_is_taken_out_and_put_back_as_it_was() {
        const KEY: &str = r"Software\TracewardenTest";
        let put = |raw: &Raw| {
            Hive::Mine.put(KEY, "x", raw).unwrap();
            Hive::Mine.raw(KEY, "x").unwrap()
        };
        // Not a text, and longer than what it says: it comes back whole.
        let mut raw = Raw {
            kind: 1,
            bytes: vec![b'a', 0, 0, 0xd8, 0, 0, b'b', 0, 0, 0],
        };
        assert_eq!(put(&raw), Some(raw.clone()));
        // Bytes are left as they are, and a text gets the zero that should end it.
        let text = std::mem::replace(&mut raw.kind, 3);
        raw.bytes.truncate(8);
        assert_eq!(put(&raw), Some(raw.clone()));
        raw.kind = text;
        let ended = Raw {
            bytes: [&*raw.bytes, &[0, 0]].concat(),
            ..raw
        };
        assert_eq!(put(&raw), Some(ended));
        Hive::Mine.remove(KEY, "x").unwrap();
        assert_eq!(Hive::Mine.raw(KEY, "x").unwrap(), None);
        let gone = Hive::Mine.remove(KEY, "x").unwrap_err();
        assert_eq!(gone.kind(), ErrorKind::NotFound);
        windows_registry::CURRENT_USER.remove_tree(KEY).unwrap();
    }

    #[test]
    fn a_text_that_is_not_one_is_not_lost() {
        let of = |ty: Type, units: &[u16]| {
            let bytes: Vec<u8> = units.iter().flat_map(|unit| unit.to_le_bytes()).collect();
            let mut value = Value::from(bytes.as_slice());
            value.set_ty(ty);
            texts(value)
        };
        let (a, b) = (u16::from(b'a'), u16::from(b'b'));
        assert_eq!(of(Type::String, &[a, 0xd800, b]), ["a\u{fffd}b"]);
        assert_eq!(of(Type::ExpandString, &[a, 0, b, 0]), ["a"]);
        assert_eq!(of(Type::String, &[]), [""]);
        // Without the zeros that should end it.
        assert_eq!(of(Type::MultiString, &[a, 0, b]), ["a", "b"]);
        assert_eq!(of(Type::Bytes, &[a]), [""; 0]);
    }

    #[test]
    fn what_is_not_there_is_an_answer_and_what_is_closed_is_an_error() {
        assert_eq!(Hive::Machine.text(VERSION, "Nothing").unwrap(), None);
        assert_eq!(
            Hive::Machine.number(r"SOFTWARE\Nothing", "x").unwrap(),
            None
        );
        assert_eq!(Hive::Machine.keys(r"SOFTWARE\Nothing").unwrap(), None);
        // Even an administrator cannot read the accounts.
        let closed = Hive::Machine.keys(r"SAM\SAM").unwrap_err();
        assert_eq!(closed.kind(), ErrorKind::PermissionDenied);
        // Text, not a number.
        assert!(Hive::Machine.number(VERSION, "ProductName").is_err());
    }
}
