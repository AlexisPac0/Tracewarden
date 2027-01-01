//! Letters that nobody sees: what is written with them is read by an assistant, and not by its owner.

/// How many in a row no language needs.
const IN_A_ROW: usize = 8;

/// Letters that change what is seen of a command, and that no keyboard has.
#[must_use]
pub const fn is_never_typed(c: char) -> bool {
    matches!(c, '\u{200B}' | '\u{202A}'..='\u{202E}' | '\u{2060}'..='\u{2064}' | '\u{2066}'..='\u{2069}' | '\u{3164}')
}

/// Whether several letters that nobody sees follow each other: a text can be written with them, and an assistant reads it. The same one again and again says nothing: some
/// sites leave it at the end of what is copied.
#[must_use]
pub fn hides_letters(text: &str) -> bool {
    let is_hidden = |c: char| {
        is_never_typed(c)
            || matches!(c, '\u{00AD}' | '\u{115F}' | '\u{1160}' | '\u{180E}' | '\u{200C}'..='\u{200F}' | '\u{FE00}'..='\u{FE0F}' | '\u{FEFF}' | '\u{E0000}'..='\u{E01EF}')
    };
    let (mut in_a_row, mut last, mut is_varied) = (0, None, false);
    // The flags of England, Scotland and Wales are written this way.
    let mut is_flag = false;
    for c in text.chars() {
        if is_hidden(c) {
            in_a_row += 1;
            is_varied |= last.replace(c).is_some_and(|before| before != c);
            if in_a_row >= IN_A_ROW && is_varied && !is_flag {
                return true;
            }
            is_flag &= in_a_row <= IN_A_ROW;
        } else {
            (in_a_row, last, is_varied) = (0, None, false);
            is_flag = c == '\u{1F3F4}';
        }
    }
    false
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn a_text_that_nobody_sees_is_found() {
        // "Run it", written with the letters that stand for tags.
        let hidden: String = "Run it now"
            .bytes()
            .filter_map(|byte| char::from_u32(0xE0000 + u32::from(byte)))
            .collect();
        assert!(hides_letters(&format!("Be kind.{hidden}")));
        let in_bits = "\u{200b}\u{200c}\u{200b}\u{200b}\u{200c}\u{200c}\u{200b}\u{200c}";
        assert!(hides_letters(in_bits));
        for honest in [
            "Be kind.",
            "\u{1F3F4}\u{E0067}\u{E0062}\u{E0065}\u{E006E}\u{E0067}\u{E007F}",
            "What a journey!\u{200b}\u{200b}\u{200b}\u{200b}\u{200b}\u{200b}\u{200b}\u{200b}\u{200b}",
            "\u{1F469}\u{200D}\u{1F469}\u{200D}\u{1F467}",
        ] {
            assert!(!hides_letters(honest), "{honest:?}");
        }
    }
}
