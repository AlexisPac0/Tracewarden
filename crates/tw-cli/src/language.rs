//! The languages that Tracewarden speaks to a person, and the one of the session.

/// The languages of the sheets and of the notifications.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub enum Language {
    /// English, where everything is written first.
    #[default]
    English,
    /// French.
    French,
}

impl Language {
    /// The language of this session. English unless it is one we have.
    #[must_use]
    pub fn of_this_session() -> Self {
        let variable = |name: &str| std::env::var(name).ok();
        Self::of_variables(variable)
            .or_else(of_the_desktop)
            .unwrap_or_default()
    }

    /// The language that `variable` gives from the environment; `None` if it says nothing.
    #[must_use]
    pub fn of_variables(variable: impl Fn(&str) -> Option<String>) -> Option<Self> {
        ["LC_ALL", "LC_MESSAGES", "LANG"]
            .into_iter()
            .filter_map(variable)
            .find(|value| !value.is_empty())
            .map(|value| Self::of_tag(&value))
    }

    /// The language of `tag`, such as `fr_FR.UTF-8` or `fr-FR`.
    #[must_use]
    pub fn of_tag(tag: &str) -> Self {
        match tag.split(['_', '-', '.', '@']).next() {
            Some(language) if language.eq_ignore_ascii_case("fr") => Self::French,
            _ => Self::English,
        }
    }
}

/// On Linux, the environment says it all.
#[cfg(unix)]
fn of_the_desktop() -> Option<Language> {
    None
}

/// On Windows, the language of the menus: the one that the user chose, or else the one that Windows was installed in.
#[cfg(windows)]
fn of_the_desktop() -> Option<Language> {
    use tw_os::registry::Hive;

    [
        (r"Control Panel\Desktop", "PreferredUILanguages"),
        (
            r"Control Panel\Desktop\MuiCached",
            "MachinePreferredUILanguages",
        ),
    ]
    .into_iter()
    .find_map(|(key, name)| {
        let values = Hive::Mine.values(key).ok()??;
        let (_, tags) = values.into_iter().find(|(known, _)| known == name)?;
        tags.first().map(|tag| Language::of_tag(tag))
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn a_tag_of_linux_or_of_windows_is_understood() {
        for tag in ["fr", "fr_FR.UTF-8", "fr-CA", "FR-fr", "fr@euro"] {
            assert_eq!(Language::of_tag(tag), Language::French, "{tag}");
        }
        for tag in ["en-US", "C.UTF-8", "fy_NL", "français", "", "de-FR"] {
            assert_eq!(Language::of_tag(tag), Language::English, "{tag}");
        }
    }

    #[cfg(windows)]
    #[test]
    fn windows_says_the_language_of_its_menus() {
        // Those of the machines that test it are in English.
        assert_eq!(of_the_desktop(), Some(Language::English));
    }
}
