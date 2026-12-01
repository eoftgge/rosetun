#![forbid(unsafe_code)]

use std::collections::HashSet;
use std::sync::atomic::{AtomicU8, Ordering};
use std::sync::{Mutex, OnceLock};

use fluent_bundle::FluentResource;
use fluent_bundle::concurrent::FluentBundle;

pub use fluent_bundle::FluentArgs;

#[macro_export]
macro_rules! tr {
    ($key:literal $(,)?) => {
        $crate::tr_plain($crate::language(), $key)
    };
    ($key:literal, $($name:ident = $value:expr),+ $(,)?) => {{
        let mut args = $crate::FluentArgs::new();
        $(args.set(stringify!($name), $value);)+
        $crate::tr_in($crate::language(), $key, &args)
    }};
}

/// An interface language. Its index is its row in [`LANGUAGES`].
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum Language {
    English,
    Russian,
}

/// The writing direction of an interface language. egui lays text out left to right without
/// shaping, so a right-to-left interface language would show reversed, unjoined letters.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Direction {
    LeftToRight,
}

/// Metadata and embedded Fluent source for one supported language.
#[derive(Debug)]
pub struct LanguageInfo {
    pub language: Language,
    /// The BCP 47 language subtag: the Fluent locale and the system language it is chosen for.
    pub code: &'static str,
    /// Serialized `LanguageSetting` key in `config.json`.
    pub setting_key: &'static str,
    /// The name in the language itself, as the language selector shows it.
    pub native_name: &'static str,
    pub direction: Direction,
    source: &'static str,
}

impl LanguageInfo {
    /// Raw embedded `.ftl` source for catalog validation.
    pub fn source(&self) -> &'static str {
        self.source
    }
}

impl Language {
    /// The BCP 47 language subtag.
    pub fn code(self) -> &'static str {
        LANGUAGES
            .iter()
            .find(|info| info.language == self)
            .map_or("en", |info| info.code)
    }

    pub fn info(self) -> &'static LanguageInfo {
        &LANGUAGES[self as usize]
    }

    /// Maps a serialized `LanguageSetting` key (such as `"russian"`) to its language.
    pub fn from_setting_key(key: &str) -> Option<Self> {
        LANGUAGES
            .iter()
            .find(|info| info.setting_key == key)
            .map(|info| info.language)
    }
}

/// The supported languages, English first: it is the fallback when another language lacks a key.
/// Adding a language is a `.ftl` file in `i18n/` and a row here (with its `Language` variant and
/// stored `LanguageSetting`).
pub const LANGUAGES: [LanguageInfo; 2] = [
    LanguageInfo {
        language: Language::English,
        code: "en",
        setting_key: "english",
        native_name: "English",
        direction: Direction::LeftToRight,
        source: include_str!("../i18n/en.ftl"),
    },
    LanguageInfo {
        language: Language::Russian,
        code: "ru",
        setting_key: "russian",
        native_name: "Русский",
        direction: Direction::LeftToRight,
        source: include_str!("../i18n/ru.ftl"),
    },
];

static CURRENT: AtomicU8 = AtomicU8::new(0);
static BUNDLES: [OnceLock<FluentBundle<FluentResource>>; LANGUAGES.len()] =
    [const { OnceLock::new() }; LANGUAGES.len()];
static WARNED: OnceLock<Mutex<HashSet<(Language, String)>>> = OnceLock::new();

#[cfg(any(test, feature = "test-support"))]
thread_local! {
    static TEST_LANGUAGE: std::cell::Cell<Option<Language>> = const { std::cell::Cell::new(None) };
}

/// Runs `run` with the active language overridden on this thread only, so tests in parallel
/// keep their own.
#[cfg(any(test, feature = "test-support"))]
pub fn in_language<T>(language: Language, run: impl FnOnce() -> T) -> T {
    struct Restore(Option<Language>);
    impl Drop for Restore {
        fn drop(&mut self) {
            TEST_LANGUAGE.set(self.0);
        }
    }
    let previous = TEST_LANGUAGE.replace(Some(language));
    let _restore = Restore(previous);
    run()
}

pub fn set_language(language: Language) {
    CURRENT.store(language as u8, Ordering::Relaxed);
}

pub fn language() -> Language {
    #[cfg(any(test, feature = "test-support"))]
    if let Some(language) = TEST_LANGUAGE.with(std::cell::Cell::get) {
        return language;
    }
    LANGUAGES
        .get(usize::from(CURRENT.load(Ordering::Relaxed)))
        .map_or(Language::English, |info| info.language)
}

/// The supported language for a locale name such as `ru-RU`, `ru_RU.UTF-8` or `pt_BR@euro`.
pub fn language_of_locale(locale: &str) -> Option<Language> {
    let subtag = locale
        .split(['-', '_', '.', '@'])
        .next()
        .filter(|subtag| !subtag.is_empty())?;
    LANGUAGES
        .iter()
        .find(|info| info.code.eq_ignore_ascii_case(subtag))
        .map(|info| info.language)
}

fn bundle(language: Language) -> &'static FluentBundle<FluentResource> {
    let info = language.info();
    BUNDLES[language as usize].get_or_init(|| {
        let code = info.code;
        let resource = FluentResource::try_new(info.source.to_owned())
            .unwrap_or_else(|(_, errors)| panic!("Invalid embedded {code}.ftl: {errors:?}"));
        let locale = code.parse().expect("Valid embedded language identifier");
        let mut bundle = FluentBundle::new_concurrent(vec![locale]);
        bundle.set_use_isolating(false);
        bundle
            .add_resource(resource)
            .unwrap_or_else(|errors| panic!("Could not load embedded {code}.ftl: {errors:?}"));
        bundle
    })
}

/// Formats `key` in `language`, returning `None` if the key is missing or fails to format.
pub fn format_opt(language: Language, key: &str, args: &FluentArgs<'_>) -> Option<String> {
    let bundle = bundle(language);
    let pattern = bundle.get_message(key)?.value()?;
    let mut errors = Vec::new();
    let text = bundle.format_pattern(pattern, Some(args), &mut errors);
    errors.is_empty().then(|| text.into_owned())
}

pub fn tr_in(language: Language, key: &str, args: &FluentArgs<'_>) -> String {
    if let Some(text) = format_opt(language, key, args) {
        return text;
    }
    debug_assert!(false, "Missing or invalid Fluent message: {key}");
    let warned = WARNED.get_or_init(|| Mutex::new(HashSet::new()));
    if warned
        .lock()
        .unwrap_or_else(std::sync::PoisonError::into_inner)
        .insert((language, key.to_owned()))
    {
        tracing::warn!(
            key,
            language = language.info().code,
            "could not format interface text"
        );
    }
    format_opt(Language::English, key, args).unwrap_or_else(|| key.to_owned())
}

pub fn tr_plain(language: Language, key: &str) -> String {
    tr_in(language, key, &FluentArgs::new())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn every_language_is_its_own_row_and_english_comes_first() {
        assert_eq!(LANGUAGES[0].language, Language::English);
        for (index, info) in LANGUAGES.iter().enumerate() {
            assert_eq!(info.language as usize, index, "{}", info.code);
            assert_eq!(info.language.info().code, info.code);
            assert_eq!(info.direction, Direction::LeftToRight, "{}", info.code);
            assert!(!info.native_name.is_empty(), "{}", info.code);
            assert_eq!(
                Language::from_setting_key(info.setting_key),
                Some(info.language),
                "{}",
                info.code
            );
            let others = LANGUAGES.iter().filter(|other| other.code != info.code);
            for other in others {
                assert_ne!(info.setting_key, other.setting_key, "{}", info.code);
                assert_ne!(info.native_name, other.native_name, "{}", info.code);
            }
            assert!(!tr_plain(info.language, "connection").is_empty());
        }
    }

    #[test]
    fn locale_names_choose_a_language_by_their_language_subtag() {
        for (locale, expected) in [
            ("ru-RU", Some(Language::Russian)),
            ("ru_RU.UTF-8", Some(Language::Russian)),
            ("ru", Some(Language::Russian)),
            ("RU_ua", Some(Language::Russian)),
            ("en-GB", Some(Language::English)),
            ("en_US.UTF-8", Some(Language::English)),
            ("de_DE@euro", None),
            ("rue-SK", None),
            ("C.UTF-8", None),
            ("POSIX", None),
            ("", None),
        ] {
            assert_eq!(language_of_locale(locale), expected, "{locale}");
        }
    }

    #[test]
    fn embedded_messages_are_available_from_both_threads() {
        let worker = std::thread::spawn(|| tr_plain(Language::Russian, "connection"));
        assert_eq!(tr_plain(Language::English, "connection"), "Connection");
        assert_eq!(worker.join().unwrap(), "Подключение");
    }
}
