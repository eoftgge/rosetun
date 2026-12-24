use std::sync::OnceLock;
use std::time::{Duration, Instant, UNIX_EPOCH};

use eframe::egui;
use rosetun_core::{provider_text, terminal_text};

use crate::i18n;

pub(crate) fn safe_text(value: &str) -> String {
    let sanitized = terminal_text(value);
    regional_flags(&sanitized)
}

pub(crate) fn safe_multiline(value: &str) -> String {
    value
        .split('\n')
        .map(|line| safe_text(line.strip_suffix('\r').unwrap_or(line)))
        .collect::<Vec<_>>()
        .join("\n")
}

pub(crate) fn provider_multiline(value: &str, subscription_url: &str) -> String {
    value
        .split('\n')
        .map(|line| {
            let line = line.strip_suffix('\r').unwrap_or(line);
            safe_text(&provider_text(line, subscription_url))
        })
        .collect::<Vec<_>>()
        .join("\n")
}

pub(crate) fn drop_missing_glyphs(
    ctx: &egui::Context,
    font_id: &egui::FontId,
    text: &str,
) -> String {
    ctx.fonts_mut(|fonts| {
        text.chars()
            .filter(|&character| {
                matches!(character, '\n' | '\u{200d}' | '\u{fe0e}'..='\u{fe0f}' | '\u{e0020}'..='\u{e007f}')
                    || fonts.has_glyph(font_id, character)
            })
            .collect()
    })
}

pub(crate) fn regional_flags(value: &str) -> String {
    let mut output = String::with_capacity(value.len());
    let mut chars = value.chars().peekable();
    while let Some(character) = chars.next() {
        if is_regional_indicator(character) {
            if let Some(&next) = chars.peek()
                && is_regional_indicator(next)
            {
                chars.next();
                let first = (character as u32 - REGIONAL_START + b'A' as u32) as u8 as char;
                let second = (next as u32 - REGIONAL_START + b'A' as u32) as u8 as char;
                output.push('[');
                output.push(first);
                output.push(second);
                output.push(']');
            }
            continue;
        }
        output.push(character);
    }
    output
}

/// A flag emoji at the start of a server name, as its two-letter code, and the rest of the name.
pub(crate) fn leading_flag(name: &str) -> (Option<String>, &str) {
    let mut characters = name.trim_start().chars();
    let (Some(first), Some(second)) = (characters.next(), characters.next()) else {
        return (None, name);
    };
    if !is_regional_indicator(first) || !is_regional_indicator(second) {
        return (None, name);
    }
    let rest = characters.as_str().trim_start();
    if rest.is_empty() {
        return (None, name);
    }
    let code = [first, second]
        .map(|character| (character as u32 - REGIONAL_START + u32::from(b'A')) as u8 as char)
        .into_iter()
        .collect();
    (Some(code), rest)
}

/// The flag emoji of an uppercase two-letter code.
#[cfg(any(target_os = "linux", target_os = "macos"))]
pub(crate) fn flag_emoji(code: &str) -> String {
    code.bytes()
        .filter_map(|letter| char::from_u32(REGIONAL_START + u32::from(letter.checked_sub(b'A')?)))
        .collect()
}

const REGIONAL_START: u32 = 0x1f1e6;
const REGIONAL_END: u32 = 0x1f1ff;

fn is_regional_indicator(character: char) -> bool {
    (REGIONAL_START..=REGIONAL_END).contains(&(character as u32))
}

pub(crate) fn session_duration(since_unix: Option<u64>, now_unix: u64) -> Option<Duration> {
    since_unix.map(|since| Duration::from_secs(now_unix.saturating_sub(since)))
}

pub(crate) fn session_text(since_unix: Option<u64>, now_unix: u64) -> String {
    let duration = session_duration(since_unix, now_unix).unwrap_or_default();
    let total_seconds = duration.as_secs();
    let hours = total_seconds / 3_600;
    let minutes = (total_seconds % 3_600) / 60;
    let seconds = total_seconds % 60;
    i18n::session_time(hours, minutes, seconds)
}

pub(crate) fn now_unix() -> u64 {
    UNIX_EPOCH
        .elapsed()
        .map(|duration| duration.as_secs())
        .unwrap_or_default()
}

/// Milliseconds since the first call, on a clock that never goes back.
pub(crate) fn monotonic_ms() -> u64 {
    static START: OnceLock<Instant> = OnceLock::new();
    u64::try_from(START.get_or_init(Instant::now).elapsed().as_millis()).unwrap_or(u64::MAX)
}

pub(crate) fn safe_web_url(value: &str) -> Option<String> {
    let parsed = url::Url::parse(value).ok()?;
    if matches!(parsed.scheme(), "http" | "https") && parsed.host_str().is_some() {
        Some(parsed.to_string())
    } else {
        None
    }
}

pub(crate) fn open_web_link(ctx: &egui::Context, value: &str) -> bool {
    let Some(url) = safe_web_url(value) else {
        return false;
    };
    ctx.open_url(egui::OpenUrl::new_tab(url));
    true
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn missing_glyphs_are_removed_without_losing_line_breaks() {
        let ctx = egui::Context::default();
        let mut output = ctx.run_ui(egui::RawInput::default(), |ctx| {
            egui::CentralPanel::default().show(ctx, |ui| {
                let font_id = egui::TextStyle::Body.resolve(ui.style());
                assert_eq!(
                    drop_missing_glyphs(ui.ctx(), &font_id, "Hello\u{10ffff}\nworld"),
                    "Hello\nworld"
                );
            });
        });
        output.textures_delta.clear();
    }

    #[test]
    fn flag_pairs_are_rendered_as_country_codes() {
        assert_eq!(safe_text("DE 🇩🇪 FR 🇫🇷"), "DE [DE] FR [FR]");
    }

    #[test]
    fn adjacent_flags_are_rendered_independently() {
        assert_eq!(safe_text("🇩🇪🇫🇷"), "[DE][FR]");
    }

    #[test]
    fn leading_flags_split_country_code_from_server_name() {
        for (name, code, rest) in [
            ("🇳🇱 Amsterdam", Some("NL"), "Amsterdam"),
            ("  🇩🇪Frankfurt", Some("DE"), "Frankfurt"),
            ("Amsterdam 🇳🇱", None, "Amsterdam 🇳🇱"),
            ("🇳 Amsterdam", None, "🇳 Amsterdam"),
            ("🇳🇱", None, "🇳🇱"),
            ("🇳🇱🇩🇪 Mix", Some("NL"), "🇩🇪 Mix"),
        ] {
            assert_eq!(
                leading_flag(name),
                (code.map(str::to_owned), rest),
                "{name}"
            );
        }
    }

    #[test]
    fn isolated_regional_indicators_are_removed() {
        assert_eq!(safe_text("🇩🇪🇫"), "[DE]");
        assert_eq!(safe_text("a\u{1f1e6}b"), "ab");
        assert_eq!(safe_text("\u{1f1eb}"), "");
    }

    #[test]
    fn controls_are_sanitized_before_flags_are_rendered() {
        assert_eq!(safe_text("Provider — 100%"), "Provider — 100%");
        assert_eq!(safe_text("🇩🇪\u{202e}\t🇫🇷"), "[DE]  [FR]");
    }

    #[test]
    fn multiline_diagnostics_keep_line_boundaries() {
        assert_eq!(
            safe_multiline("first\nsecond\r\n\nthird\n"),
            "first\nsecond\n\nthird\n"
        );
    }

    #[test]
    fn provider_diagnostics_keep_line_boundaries_and_redact_url() {
        let output = provider_multiline(
            "first https://sub.example/private-token?key=query-secret\r\nsecond",
            "https://sub.example/private-token?key=query-secret",
        );
        assert_eq!(output, "first https://sub.example/…\nsecond");
        assert!(!output.contains("private-token"));
        assert!(!output.contains("query-secret"));
    }

    #[test]
    fn session_duration_handles_missing_future_and_long_sessions() {
        assert_eq!(session_duration(None, 100), None);
        assert_eq!(session_duration(Some(100), 99), Some(Duration::ZERO));
        assert_eq!(
            session_duration(Some(0), 90_061),
            Some(Duration::from_secs(90_061))
        );
        assert_eq!(session_text(None, 100), "00:00:00");
        assert_eq!(session_text(Some(100), 99), "00:00:00");
        assert_eq!(session_text(Some(0), 90_061), "25:01:01");
    }

    #[test]
    fn only_http_and_https_links_are_openable() {
        assert_eq!(
            safe_web_url("http://example.com"),
            Some("http://example.com/".to_owned())
        );
        assert_eq!(
            safe_web_url("https://example.com/path"),
            Some("https://example.com/path".to_owned())
        );
        assert_eq!(safe_web_url("file:///secret"), None);
        assert_eq!(safe_web_url("javascript:alert(1)"), None);
        assert_eq!(safe_web_url("mailto:help@example.com"), None);
        assert_eq!(safe_web_url("https://"), None);
    }
}
