//! The registry of Windows, where it keeps its settings. It is only read.

use std::io;

use windows_registry::{Key, LOCAL_MACHINE, USERS};

/// The two parts of the registry that hold something of their own.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Hive {
    /// The settings of the machine: `HKEY_LOCAL_MACHINE`.
    Machine,
    /// Those of the people whose session is open, each under their SID: `HKEY_USERS`.
    Users,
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

    /// The names of the keys in `key`; `None` if there is no such key.
    ///
    /// # Errors
    ///
    /// Fails without the right to read it.
    pub fn keys(self, key: &str) -> io::Result<Option<Vec<String>>> {
        self.value(key, |key| Ok(key.keys()?.collect()))
    }

    fn value<T>(
        self,
        key: &str,
        read: impl Fn(&Key) -> windows_registry::Result<T>,
    ) -> io::Result<Option<T>> {
        let root = match self {
            Self::Machine => LOCAL_MACHINE,
            Self::Users => USERS,
        };
        match root.open(key).and_then(|key| read(&key)) {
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

/// The same error as the system would give to the standard library: this one has the number of the part of Windows in front.
fn plain(error: &io::Error) -> io::Error {
    let code = error.raw_os_error().unwrap_or_default();
    io::Error::from_raw_os_error(code & 0xffff)
}

#[cfg(test)]
mod tests {
    use std::io::ErrorKind;

    use super::Hive;

    const VERSION: &str = r"SOFTWARE\Microsoft\Windows NT\CurrentVersion";

    #[test]
    fn it_reads_what_every_windows_has() {
        let name = Hive::Machine.text(VERSION, "ProductName").unwrap().unwrap();
        assert!(name.starts_with("Windows"), "{name}");
        let major = Hive::Machine.number(VERSION, "CurrentMajorVersionNumber");
        assert!(major.unwrap().unwrap() >= 10);
        let users = Hive::Users.keys("").unwrap().unwrap();
        assert!(users.iter().any(|sid| sid == "S-1-5-18"), "{users:?}");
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
