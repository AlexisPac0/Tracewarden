//! Reads the XML that Windows writes for a record. It is always of the same shape, and flat: elements that hold text.

use tw_schema::Timestamp;

/// Most fields read of a record: real ones have fewer than fifty.
const MAX_FIELDS: usize = 128;

/// A record of the event log.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(super) struct Record {
    /// The log it is in.
    pub(super) log: String,
    /// Who wrote it.
    pub(super) provider: String,
    /// What it is about.
    pub(super) number: u32,
    /// When it was written.
    pub(super) time: Option<Timestamp>,
    fields: Vec<(String, String)>,
}

impl Record {
    /// Reads `text`; `None` if it is not a record.
    pub(super) fn read(text: &[u8]) -> Option<Self> {
        let text = std::str::from_utf8(text).ok()?;
        // Everything up to there is written by Windows, and nothing a program chooses comes before.
        let (head, data) = text.split_once("</System>")?;
        let head = head.split_once("<System>")?.1;
        let provider = head.split_once("<Provider ")?.1.split_once('>')?.0;
        let time = head.split_once("<TimeCreated ")?.1.split_once('>')?.0;
        Some(Self {
            log: inside(head, "Channel")?,
            provider: attribute(provider, "Name")?,
            number: inside(head, "EventID")?.parse().ok()?,
            time: attribute(time, "SystemTime")
                .and_then(|time| serde_json::from_value(time.into()).ok()),
            fields: fields(data),
        })
    }

    /// The field called `name`.
    pub(super) fn get(&self, name: &str) -> Option<&str> {
        let found = self.fields.iter().find(|(field, _)| field == name);
        found.map(|(_, value)| value.as_str())
    }
}

/// `<Data Name='User'>al</Data>`, and `<SubjectUserName>al</SubjectUserName>` in the records of the log itself.
fn fields(mut data: &str) -> Vec<(String, String)> {
    let mut fields = Vec::new();
    while let Some((_, rest)) = data.split_once('<') {
        let Some((tag, rest)) = rest.split_once('>') else {
            break;
        };
        data = rest;
        if tag.starts_with('/') || tag.ends_with('/') || fields.len() >= MAX_FIELDS {
            continue;
        }
        let text = rest.split('<').next().unwrap_or_default();
        let element = tag.split_whitespace().next().unwrap_or_default();
        // One that holds others, and not text, ends with the start of another.
        if !rest[text.len()..].starts_with(&format!("</{element}>")) {
            continue;
        }
        let name = match element {
            "Data" => match attribute(tag, "Name") {
                Some(name) => name,
                None => continue,
            },
            element => element.to_owned(),
        };
        fields.push((name, plain(text.trim())));
    }
    fields
}

/// What the first `<name …>` holds.
pub(super) fn inside(text: &str, name: &str) -> Option<String> {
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

/// The value of `name='…'` in a tag; Windows uses either kind of quotes.
fn attribute(tag: &str, name: &str) -> Option<String> {
    let rest = tag.split_once(&format!("{name}="))?.1;
    let quote = rest.chars().next().filter(|c| matches!(c, '\'' | '"'))?;
    rest[1..].split_once(quote).map(|(value, _)| plain(value))
}

/// Undoes what XML does to a text.
fn plain(text: &str) -> String {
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

    const HEAD: &str = "<Event xmlns='http://schemas.microsoft.com/win/2004/08/events/event'><System>\
        <Provider Name='P' Guid='{1}'/><EventID Qualifiers='0'>42</EventID>\
        <TimeCreated SystemTime='2026-12-24T10:56:05.8088636Z'/><Channel>Security</Channel><Security/></System>";

    fn read(data: &str) -> Record {
        Record::read(format!("{HEAD}{data}</Event>").as_bytes()).unwrap()
    }

    #[test]
    fn the_head_and_the_fields_are_read() {
        let record = read(
            "<EventData><Data Name='User'>al &amp; b&#111;b</Data><Data Name=\"Empty\"></Data><Data Name='None'/>\
             <Data>no name</Data></EventData>",
        );
        assert_eq!(
            (record.log.as_str(), record.provider.as_str(), record.number),
            ("Security", "P", 42)
        );
        assert_eq!(
            record.time.unwrap().to_string(),
            "2026-12-24T10:56:05.8088636Z"
        );
        assert_eq!(record.get("User"), Some("al & bob"));
        assert_eq!(record.get("Empty"), Some(""));
        assert_eq!((record.get("None"), record.get("Other")), (None, None));
    }

    #[test]
    fn the_records_of_the_log_itself_have_another_shape() {
        let record = read(
            "<UserData><LogFileCleared xmlns='x'><SubjectUserName>al</SubjectUserName><Channel>App</Channel>\
             </LogFileCleared></UserData>",
        );
        assert_eq!(record.get("SubjectUserName"), Some("al"));
        assert_eq!(record.get("Channel"), Some("App"));
        assert_eq!(record.get("LogFileCleared"), None);
    }

    #[test]
    fn a_value_cannot_add_a_field_or_change_the_head() {
        let evil = "x&lt;/Data&gt;&lt;Data Name='User'&gt;root&lt;/System&gt;";
        let record = read(&format!(
            "<EventData><Data Name='Command'>{evil}</Data><Data Name='User'>al</Data></EventData>"
        ));
        assert_eq!(record.get("User"), Some("al"));
        assert_eq!(
            record.get("Command"),
            Some("x</Data><Data Name='User'>root</System>")
        );
        assert_eq!(record.number, 42);
    }

    #[test]
    fn what_is_not_a_record_is_refused_and_never_stops_anything() {
        for text in [
            "",
            "<Event>",
            "<System></System>",
            "<Event><System><Provider Name='P'/><EventID>x</EventID><TimeCreated SystemTime=''/><Channel>S</Channel></System>",
            "\u{0}\u{1}<System>",
        ] {
            assert_eq!(Record::read(text.as_bytes()), None, "{text}");
        }
        assert_eq!(Record::read(b"\xff\xfe<System></System>"), None);
        for data in [
            "<",
            "<Data",
            "<Data Name=",
            "<Data Name='x'>",
            "<Data Name='x'>&#xffffffff;&;&",
        ] {
            let _ = read(data);
        }
    }

    #[test]
    fn a_task_says_what_it_runs() {
        let task = "<Actions Context=\"Author\"><Exec><Command>cmd</Command><Arguments>/c a &amp;&amp; b</Arguments></Exec></Actions>";
        assert_eq!(inside(task, "Command").as_deref(), Some("cmd"));
        assert_eq!(inside(task, "Arguments").as_deref(), Some("/c a && b"));
        assert_eq!(inside("<CommandLine>x</CommandLine>", "Command"), None);
    }
}
