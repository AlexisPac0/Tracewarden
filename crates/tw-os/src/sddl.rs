//! The text form of a Windows access list, as `icacls /save` writes it: `D:PAI(A;OICI;FA;;;SY)(A;;0x1200a9;;;BU)`.
//!
//! It is the same in every language, where `icacls` on the screen gives translated names.

/// Rights that change a file, a folder, or who may.
const WRITE: u32 = 0x2          // write data, or add a file
    | 0x4                       // append, or add a folder
    | 0x10                      // write extended attributes
    | 0x40                      // delete what is in the folder
    | 0x100                     // write attributes
    | 0x1_0000                  // delete
    | 0x4_0000                  // change the access list
    | 0x8_0000                  // take ownership
    | 0x1000_0000               // everything
    | 0x4000_0000; // write

/// Rights to remove or rename it, or to change who may.
const REPLACE: u32 = 0x40 | 0x1_0000 | 0x4_0000 | 0x8_0000 | 0x1000_0000;

/// One line of the list: who, and what they may do.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) struct Entry {
    /// Whether it gives rights. Otherwise it takes some away.
    pub(crate) allows: bool,
    /// Whether it is about the folder itself, and not only about what will be made inside.
    pub(crate) here: bool,
    /// The rights.
    pub(crate) rights: u32,
    /// Who: a SID, such as `S-1-5-18`.
    pub(crate) who: String,
}

impl Entry {
    /// Whether it lets them change something.
    pub(crate) fn writes(&self) -> bool {
        self.allows && self.rights & WRITE != 0
    }

    /// Whether it lets them put something else in its place, or in the place of what it holds.
    pub(crate) fn replaces(&self) -> bool {
        self.allows && self.here && self.rights & REPLACE != 0
    }
}

/// Reads the list of an SDDL text; `None` if it is not one, or holds what is not known here. A missing list is `None` too: Windows
/// reads it as "everyone may do everything".
pub(crate) fn entries(sddl: &str) -> Option<Vec<Entry>> {
    let list = sddl.trim();
    let start = list.find("D:")?;
    let list = &list[start + 2..];
    // Without a list at all, everyone has every right.
    if list.starts_with("NO_ACCESS_CONTROL") {
        return None;
    }
    let mut rest = &list[list.find('(').unwrap_or(list.len())..];
    let mut entries = Vec::new();
    while let Some(inside) = rest.strip_prefix('(') {
        let end = inside.find(')')?;
        let fields: Vec<&str> = inside[..end].split(';').collect();
        let [kind, flags, rights, _, _, who] = fields[..] else {
            // A condition, or something newer.
            return None;
        };
        let allows = match kind {
            "A" => true,
            "D" => false,
            _ => return None,
        };
        entries.push(Entry {
            allows,
            here: !flags.as_bytes().chunks(2).any(|flag| flag == b"IO"),
            rights: self::rights(rights)?,
            who: sid(who),
        });
        rest = &inside[end + 1..];
    }
    Some(entries)
}

fn rights(text: &str) -> Option<u32> {
    if let Some(hex) = text.strip_prefix("0x") {
        return u32::from_str_radix(hex, 16).ok();
    }
    if !text.is_ascii() || text.len() % 2 != 0 {
        return None;
    }
    text.as_bytes().chunks(2).try_fold(0, |all, pair| {
        let one = match pair {
            b"GA" => 0x1000_0000,
            b"GX" => 0x2000_0000,
            b"GW" => 0x4000_0000,
            b"GR" => 0x8000_0000,
            b"FA" => 0x1f_01ff,
            b"FR" => 0x12_0089,
            b"FW" => 0x12_0116,
            b"FX" => 0x12_00a0,
            b"SD" => 0x1_0000,
            b"RC" => 0x2_0000,
            b"WD" => 0x4_0000,
            b"WO" => 0x8_0000,
            b"CC" => 0x1,
            b"DC" => 0x2,
            b"LC" => 0x4,
            b"SW" => 0x8,
            b"RP" => 0x10,
            b"WP" => 0x20,
            b"DT" => 0x40,
            b"LO" => 0x80,
            b"CR" => 0x100,
            _ => return None,
        };
        Some(all | one)
    })
}

/// The SID behind the two letters that stand for the best known ones. Others are left as they are: nobody trusts them.
fn sid(who: &str) -> String {
    match who {
        "SY" => SYSTEM,
        "BA" => ADMINISTRATORS,
        "LS" => "S-1-5-19",
        "NS" => "S-1-5-20",
        "BU" => "S-1-5-32-545",
        "WD" => "S-1-1-0",
        "AU" => "S-1-5-11",
        "IU" => "S-1-5-4",
        "CO" => "S-1-3-0",
        "OW" => "S-1-3-4",
        other => other,
    }
    .to_owned()
}

/// Windows itself.
pub(crate) const SYSTEM: &str = "S-1-5-18";

/// The administrators of the machine.
pub(crate) const ADMINISTRATORS: &str = "S-1-5-32-544";

#[cfg(test)]
mod tests {
    use super::entries;

    fn writers(sddl: &str) -> Vec<String> {
        let entries = entries(sddl).unwrap();
        let writing = entries.into_iter().filter(super::Entry::writes);
        writing.map(|entry| entry.who).collect()
    }

    #[test]
    fn it_knows_who_may_write() {
        // `C:\Program Files`, on Windows 11.
        let program_files = "D:PAI(A;;FA;;;S-1-5-80-956008885-3418522649-1831038044-1853292631-2271478464)\
             (A;CIIO;GA;;;S-1-5-80-956008885-3418522649-1831038044-1853292631-2271478464)\
             (A;;0x1301bf;;;SY)(A;OICIIO;GA;;;SY)(A;;0x1301bf;;;BA)(A;OICIIO;GA;;;BA)(A;;0x1200a9;;;BU)\
             (A;OICIIO;GXGR;;;BU)(A;OICIIO;GA;;;CO)(A;;0x1200a9;;;AC)";
        let who = writers(program_files);
        assert!(who.iter().any(|who| who == "S-1-5-18"));
        assert!(who.iter().any(|who| who == "S-1-5-32-544"));
        assert!(
            who.iter().all(|who| who != "S-1-5-32-545"),
            "users only read"
        );

        assert_eq!(writers("D:AI(A;ID;FR;;;BU)(A;;DCLCRPCR;;;WD)"), ["S-1-1-0"]);
        assert_eq!(
            writers("D:P(A;;FW;;;S-1-5-21-1-2-3-1001)"),
            ["S-1-5-21-1-2-3-1001"]
        );
    }

    #[test]
    fn what_is_only_for_new_files_does_not_replace_the_folder() {
        // `C:\`, on Windows 11.
        let root = "D:PAI(A;OICI;FA;;;BA)(A;OICI;FA;;;SY)(A;OICI;0x1200a9;;;BU)(A;OICIIO;SDGXGWGR;;;AU)(A;;LC;;;AU)";
        let entries = entries(root).unwrap();
        let who = |test: fn(&super::Entry) -> bool| -> Vec<&str> {
            let found = entries.iter().filter(|entry| test(entry));
            found.map(|entry| entry.who.as_str()).collect()
        };
        assert_eq!(who(super::Entry::replaces), ["S-1-5-32-544", "S-1-5-18"]);
        assert_eq!(
            who(super::Entry::writes).len(),
            4,
            "but new folders can be made there"
        );
    }

    #[test]
    fn a_refusal_gives_nothing() {
        assert!(writers("D:(D;;FA;;;WD)").is_empty());
        assert!(!entries("D:(D;;FA;;;WD)").unwrap()[0].allows);
        assert!(entries("D:P").unwrap().is_empty(), "nobody has any right");
    }

    #[test]
    fn what_it_cannot_read_is_never_fine() {
        for sddl in [
            "",
            "O:SYG:SY",
            "D:NO_ACCESS_CONTROL",
            "D:(XA;;FX;;;S-1-1-0;(@User.Title==\"PM\"))",
            "D:(A;;FAX;;;WD)",
            "D:(A;;ZZ;;;WD)",
            "D:(A;;0xzz;;;WD)",
            "D:(A;;FA;;;WD",
            "D:(A;;FA)",
        ] {
            assert_eq!(entries(sddl), None, "{sddl}");
        }
    }
}
