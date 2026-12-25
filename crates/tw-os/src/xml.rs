//! A little of XML: enough for what Windows writes, its records and its tasks, which is always of the same shape. Not for the files of others.

/// What the first `<name …>` holds; `None` if there is none.
#[must_use]
pub fn inside(text: &str, name: &str) -> Option<String> {
    let mut rest = text;
    loop {
        rest = rest.split_once(&format!("<{name}"))?.1;
        // `<Command>`, and not `<CommandLine>`.
        if rest.starts_with(['>', ' ']) {
            let text = rest.split_once('>')?.1.split('<').next()?;
            return Some(plain(text.trim()));
        }
    }
}

/// The value of `name='…'` in a tag, with either kind of quotes.
#[must_use]
pub fn attribute(tag: &str, name: &str) -> Option<String> {
    let rest = tag.split_once(&format!("{name}="))?.1;
    let quote = rest.chars().next().filter(|c| matches!(c, '\'' | '"'))?;
    rest[1..].split_once(quote).map(|(value, _)| plain(value))
}

/// Undoes what XML does to a text.
#[must_use]
pub fn plain(text: &str) -> String {
    let mut plain = String::with_capacity(text.len());
    let mut rest = text;
    while let Some((before, after)) = rest.split_once('&') {
        plain.push_str(before);
        let named = after.split_once(';').and_then(|(name, after)| {
            let c = match name {
                "lt" => '<',
                "gt" => '>',
                "amp" => '&',
                "quot" => '"',
                "apos" => '\'',
                _ => {
                    let number = name.strip_prefix('#')?;
                    let code = match number.strip_prefix('x') {
                        Some(hex) => u32::from_str_radix(hex, 16).ok()?,
                        None => number.parse().ok()?,
                    };
                    char::from_u32(code)?
                }
            };
            Some((c, after))
        });
        rest = match named {
            Some((c, after)) => {
                plain.push(c);
                after
            }
            None => {
                plain.push('&');
                after
            }
        };
    }
    plain.push_str(rest);
    plain
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn what_an_element_holds_is_read_as_it_was_before_xml() {
        let text = "<Exec a=\"1\"><CommandLine>no</CommandLine><Command> a &amp;&amp; b&#x21; &x </Command><Empty></Empty>";
        assert_eq!(inside(text, "Command").as_deref(), Some("a && b! &x"));
        assert_eq!(inside(text, "Empty").as_deref(), Some(""));
        assert_eq!(inside(text, "Arguments"), None);
        assert_eq!(
            attribute("Exec a=\"1\" b='&lt;'", "b").as_deref(),
            Some("<")
        );
        assert_eq!(attribute("Exec", "b"), None);
        assert_eq!(inside("<Command", "Command"), None);
    }
}
