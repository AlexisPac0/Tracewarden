//! What the application is asked to show when a notification is clicked (ADR 0045).
//!
//! It goes from one program to another as an argument, or as an address that Windows hands over. Anyone can write one, a web page included, so it
//! can only name a screen or the number of an alert.

use std::fmt;
use std::str::FromStr;

/// The option of the application that takes one.
pub const OPTION: &str = "--show";

/// What the addresses that Windows gives to the application start with.
pub const SCHEME: &str = "tracewarden:";

/// A screen of the application.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub enum Screen {
    /// The first one.
    #[default]
    Home,
    /// The list of alerts.
    Alerts,
    /// The alert with this number.
    Alert(u64),
    /// Who films, who listens and who waits for connections, now.
    Machine,
}

impl Screen {
    /// The one that the arguments of the application ask for. An argument that means nothing opens the first screen: the person clicked, and
    /// a window that says nothing useful is better than none.
    #[must_use]
    pub fn of_arguments(arguments: impl IntoIterator<Item = String>) -> Self {
        let mut arguments = arguments.into_iter();
        let asked = match arguments.next() {
            Some(option) if option == OPTION => arguments.next(),
            Some(address) => address.strip_prefix(SCHEME).map(str::to_owned),
            None => None,
        };
        // More than that is not from us.
        let alone = arguments.next().is_none();
        asked
            .filter(|_| alone)
            .and_then(|asked| asked.parse().ok())
            .unwrap_or_default()
    }
}

impl fmt::Display for Screen {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Home => f.write_str("home"),
            Self::Alerts => f.write_str("alerts"),
            Self::Alert(number) => write!(f, "alert/{number}"),
            Self::Machine => f.write_str("machine"),
        }
    }
}

/// It names no screen.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct NoScreen;

impl FromStr for Screen {
    type Err = NoScreen;

    fn from_str(text: &str) -> Result<Self, NoScreen> {
        Ok(match text {
            "home" => Self::Home,
            "alerts" => Self::Alerts,
            "machine" => Self::Machine,
            _ => {
                let number = text.strip_prefix("alert/").ok_or(NoScreen)?;
                if !number.bytes().all(|byte| byte.is_ascii_digit()) {
                    return Err(NoScreen);
                }
                Self::Alert(number.parse().map_err(|_| NoScreen)?)
            }
        })
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn opened(arguments: &[&str]) -> Screen {
        Screen::of_arguments(arguments.iter().map(|&argument| argument.to_owned()))
    }

    #[test]
    fn what_is_written_is_read_back() {
        for screen in [
            Screen::Home,
            Screen::Alerts,
            Screen::Alert(0),
            Screen::Alert(u64::MAX),
            Screen::Machine,
        ] {
            let text = screen.to_string();
            assert_eq!(text.parse(), Ok(screen));
            assert_eq!(opened(&[OPTION, &text]), screen);
            assert_eq!(opened(&[&format!("{SCHEME}{text}")]), screen);
        }
    }

    #[test]
    fn anything_else_opens_the_first_screen() {
        for arguments in [
            &[][..],
            &[OPTION],
            &["alerts"],
            &[OPTION, "alert/"],
            &[OPTION, "alert/-1"],
            &[OPTION, "alert/+1"],
            &[OPTION, "alert/1 "],
            &[OPTION, "alert/18446744073709551616"],
            &[OPTION, "Machine"],
            &["https://example.com/alerts"],
            &["tracewarden:alert/1/../../x"],
            // An address in which someone put another argument.
            &["tracewarden:alerts", "--remote-debugging-port=9222"],
            &[OPTION, "alerts", "x"],
        ] {
            assert_eq!(opened(arguments), Screen::Home, "{arguments:?}");
        }
    }
}
