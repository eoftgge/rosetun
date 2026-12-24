use rosetun_config::{CountryCode, LanguageSetting};
use rosetun_i18n::FluentArgs;

#[cfg(test)]
pub(crate) use rosetun_i18n::in_language;
pub(crate) use rosetun_i18n::{LANGUAGES, Language, language, set_language, tr_in};

macro_rules! tr {
    ($key:literal $(,)?) => {
        $crate::i18n::tr_in(
            $crate::i18n::language(),
            $key,
            &rosetun_i18n::FluentArgs::new(),
        )
    };
    ($key:literal, $($name:ident = $value:expr),+ $(,)?) => {{
        let mut args = rosetun_i18n::FluentArgs::new();
        $(args.set(stringify!($name), $value);)+
        $crate::i18n::tr_in($crate::i18n::language(), $key, &args)
    }};
}

mod format;
mod system_checks;
#[cfg(test)]
mod tests;
#[cfg(test)]
mod validation;
pub(crate) use format::*;
pub(crate) use system_checks::{check_detail, check_hint, check_issue};

/// The language a setting shows; `system` is the system's language when the interface has it.
pub(crate) fn resolve_language(setting: LanguageSetting, system: Option<Language>) -> Language {
    setting.resolve(system)
}

/// The country's short name; every `CountryCode::all` code has a `country-XX` message.
pub(crate) fn country_name(code: &CountryCode) -> String {
    country_name_in(language(), code)
}

pub(crate) fn country_name_in(language: Language, code: &CountryCode) -> String {
    rosetun_i18n::format_opt(
        language,
        &format!("country-{}", code.as_str()),
        &FluentArgs::new(),
    )
    .unwrap_or_else(|| code.as_str().to_owned())
}

#[cfg(test)]
mod loader_tests {
    use super::*;

    #[test]
    fn every_language_maps_to_a_distinct_non_system_setting() {
        for info in &LANGUAGES {
            let setting = LanguageSetting::from_language(info.language);
            assert_ne!(setting, LanguageSetting::System, "{}", info.code);
            assert_eq!(setting.language(), Some(info.language), "{}", info.code);
            let others = LANGUAGES.iter().filter(|other| other.code != info.code);
            for other in others {
                assert_ne!(
                    setting,
                    LanguageSetting::from_language(other.language),
                    "{}",
                    info.code
                );
            }
        }
    }

    #[test]
    fn language_resolution_covers_all_settings_and_system_languages() {
        for (setting, system, expected) in [
            (LanguageSetting::System, None, Language::English),
            (
                LanguageSetting::System,
                Some(Language::English),
                Language::English,
            ),
            (
                LanguageSetting::System,
                Some(Language::Russian),
                Language::Russian,
            ),
            (LanguageSetting::English, None, Language::English),
            (
                LanguageSetting::English,
                Some(Language::Russian),
                Language::English,
            ),
            (LanguageSetting::Russian, None, Language::Russian),
            (
                LanguageSetting::Russian,
                Some(Language::English),
                Language::Russian,
            ),
        ] {
            assert_eq!(resolve_language(setting, system), expected);
        }
    }
}
