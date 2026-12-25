//! The command of a program of Windows, which is one text there, and not a list.

pub mod odd;

/// The words of a command, cut as Windows programs do: a word between quotes can hold spaces.
#[must_use]
pub fn words(line: &str) -> Vec<String> {
    let mut words = Vec::new();
    let (mut word, mut is_open, mut is_quoted) = (String::new(), false, false);
    let mut chars = line.chars().peekable();
    while let Some(c) = chars.next() {
        match c {
            '\\' if chars.peek() == Some(&'"') => {
                chars.next();
                word.push('"');
                is_open = true;
            }
            '"' => {
                is_quoted = !is_quoted;
                is_open = true;
            }
            c if c.is_whitespace() && !is_quoted => {
                if is_open {
                    words.push(std::mem::take(&mut word));
                    is_open = false;
                }
            }
            c => {
                word.push(c);
                is_open = true;
            }
        }
    }
    if is_open {
        words.push(word);
    }
    words
}

#[cfg(test)]
mod tests {
    use super::words;

    #[test]
    fn words_are_cut_as_windows_does() {
        assert_eq!(
            words(r#""C:\a b\x.exe"  -n "" "c \"d\"" e"f g""#),
            [r"C:\a b\x.exe", "-n", "", "c \"d\"", "ef g"]
        );
        assert!(words("  ").is_empty());
    }
}
