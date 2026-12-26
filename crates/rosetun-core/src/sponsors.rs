//! The sponsors shown in About.
//!
//! The list lives in `sponsors.json` on its own branch, so a sponsor comes and goes without a
//! release and without a commit to the code:
//!
//! ```json
//! {"sponsors": [{
//!     "name": "Example",
//!     "text": {"en": "What they do", "ru": "Чем занимаются"},
//!     "url": "https://example.com/",
//!     "until": "2027-12-31"
//! }]}
//! ```
//!
//! Only text and a link: a picture from the network would be one more request and one more decoder.

use std::collections::BTreeMap;
use std::time::Duration;

use serde_json::Value;

use crate::updates::{self, UpdateCheckError};

const SPONSORS_URL: &str =
    "https://api.github.com/repos/eoftgge/rosetun/contents/sponsors.json?ref=sponsors";
const MAX_SPONSORS: usize = 8;
const MAX_NAME_CHARS: usize = 40;
const MAX_TEXT_CHARS: usize = 80;
const MAX_URL_BYTES: usize = 200;
const DAY_SECONDS: u64 = 24 * 60 * 60;

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Sponsor {
    pub name: String,
    pub url: String,
    /// By language code; always has `en`.
    texts: BTreeMap<String, String>,
    /// The first second after the last day, in UTC.
    ends_at: u64,
}

impl Sponsor {
    #[cfg(feature = "test-support")]
    pub fn for_tests(name: &str, en: &str, ru: &str, url: &str, ends_at: u64) -> Self {
        Self {
            name: name.to_owned(),
            url: url.to_owned(),
            texts: [("en", en), ("ru", ru)]
                .map(|(code, text)| (code.to_owned(), text.to_owned()))
                .into(),
            ends_at,
        }
    }

    pub fn text(&self, language_code: &str) -> &str {
        self.texts
            .get(language_code)
            .or_else(|| self.texts.get("en"))
            .map_or("", String::as_str)
    }

    pub fn is_current(&self, now: u64) -> bool {
        now < self.ends_at
    }
}

/// The published sponsors, those whose time is over included.
pub fn fetch_sponsors(timeout: Duration) -> Result<Vec<Sponsor>, UpdateCheckError> {
    let mut response = updates::get(
        &updates::agent(timeout),
        SPONSORS_URL,
        "application/vnd.github.raw+json",
    )?;
    let status = response.status().as_u16();
    if status != 200 {
        return Err(UpdateCheckError::Status(status));
    }
    parse(&updates::read_body(&mut response)?)
}

/// A wrong entry is left out alone, so one typo does not hide the other sponsors.
fn parse(body: &str) -> Result<Vec<Sponsor>, UpdateCheckError> {
    let document: Value = serde_json::from_str(body).map_err(|_| UpdateCheckError::Parse)?;
    let entries = document
        .get("sponsors")
        .and_then(Value::as_array)
        .ok_or(UpdateCheckError::Parse)?;
    Ok(entries
        .iter()
        .filter_map(sponsor)
        .take(MAX_SPONSORS)
        .collect())
}

fn sponsor(entry: &Value) -> Option<Sponsor> {
    let texts = entry
        .get("text")?
        .as_object()?
        .iter()
        .map(|(code, text)| Some((code.clone(), line(text, MAX_TEXT_CHARS)?)))
        .collect::<Option<BTreeMap<_, _>>>()?;
    if !texts.contains_key("en") {
        return None;
    }
    Some(Sponsor {
        name: line(entry.get("name")?, MAX_NAME_CHARS)?,
        url: web_address(entry.get("url")?.as_str()?)?,
        texts,
        ends_at: end_of_day(entry.get("until")?.as_str()?)?,
    })
}

/// One line of plain text: no control or direction characters, which could disguise it.
fn line(value: &Value, max_chars: usize) -> Option<String> {
    let text = value.as_str()?.trim();
    let fits = !text.is_empty() && text.chars().count() <= max_chars;
    (fits && crate::terminal_text(text) == text).then(|| text.to_owned())
}

fn web_address(value: &str) -> Option<String> {
    let url = url::Url::parse(value).ok()?;
    let plain = url.scheme() == "https"
        && url.host_str().is_some()
        && url.username().is_empty()
        && url.password().is_none()
        && url.as_str().len() <= MAX_URL_BYTES;
    plain.then(|| url.into())
}

/// The Unix time at which the day `YYYY-MM-DD` is over in UTC.
fn end_of_day(date: &str) -> Option<u64> {
    let bytes = date.as_bytes();
    let shaped = bytes.len() == 10
        && bytes.iter().enumerate().all(|(index, byte)| match index {
            4 | 7 => *byte == b'-',
            _ => byte.is_ascii_digit(),
        });
    if !shaped {
        return None;
    }
    let year: u64 = date[..4].parse().ok()?;
    let month: usize = date[5..7].parse().ok()?;
    let day: u64 = date[8..].parse().ok()?;
    let leap =
        |year: u64| year.is_multiple_of(4) && !year.is_multiple_of(100) || year.is_multiple_of(400);
    let february = if leap(year) { 29 } else { 28 };
    let months = [31, february, 31, 30, 31, 30, 31, 31, 30, 31, 30, 31];
    let length = *months.get(month.checked_sub(1)?)?;
    if year < 1970 || day == 0 || day > length {
        return None;
    }
    let years: u64 = (1970..year)
        .map(|year| if leap(year) { 366 } else { 365 })
        .sum();
    let days = years + months[..month - 1].iter().sum::<u64>() + day;
    Some(days * DAY_SECONDS)
}

#[cfg(test)]
mod tests {
    use serde_json::json;

    use super::{MAX_SPONSORS, Value, end_of_day, parse};

    fn entry() -> Value {
        json!({
            "name": "Example",
            "text": {"en": "Hosting", "ru": "Хостинг"},
            "url": "https://example.com/",
            "until": "2027-12-31"
        })
    }

    fn names(entries: &[Value]) -> Vec<String> {
        parse(&json!({ "sponsors": entries }).to_string())
            .unwrap()
            .into_iter()
            .map(|sponsor| sponsor.name)
            .collect()
    }

    #[test]
    fn a_sponsor_speaks_the_interface_language_or_english() {
        let list = parse(&json!({"sponsors": [entry()]}).to_string()).unwrap();
        assert_eq!(list[0].text("ru"), "Хостинг");
        assert_eq!(list[0].text("de"), "Hosting");
        assert_eq!(list[0].url, "https://example.com/");
    }

    #[test]
    fn an_empty_list_is_fine_and_a_broken_file_is_an_error() {
        assert!(names(&[]).is_empty());
        for body in ["", "[]", "{}", r#"{"sponsors": 1}"#, "<html>"] {
            assert!(parse(body).is_err(), "{body}");
        }
    }

    #[test]
    fn a_wrong_entry_is_left_out_and_the_others_stay() {
        let wrong = [
            ("name", json!("")),
            ("name", json!("x".repeat(41))),
            ("name", json!("Ex\u{202e}ample")),
            ("name", json!("Two\nlines")),
            ("text", json!({"ru": "Хостинг"})),
            ("text", json!({"en": "x".repeat(81)})),
            ("text", json!("Hosting")),
            ("url", json!("http://example.com/")),
            ("url", json!("https://user@example.com/")),
            ("url", json!("javascript:alert(1)")),
            (
                "url",
                json!(format!("https://example.com/{}", "x".repeat(200))),
            ),
            ("until", json!("2027-02-29")),
            ("until", json!(null)),
        ];
        for (field, value) in wrong {
            let mut broken = entry();
            broken[field] = value.clone();
            assert_eq!(names(&[broken, entry()]), ["Example"], "{field}: {value}");
        }
    }

    #[test]
    fn the_list_has_a_limit() {
        assert_eq!(names(&vec![entry(); MAX_SPONSORS + 5]).len(), MAX_SPONSORS);
    }

    #[test]
    fn a_sponsor_is_shown_through_the_last_day() {
        let list = parse(&json!({"sponsors": [entry()]}).to_string()).unwrap();
        // 2028-01-01 00:00:00 UTC.
        assert!(list[0].is_current(1_830_297_599));
        assert!(!list[0].is_current(1_830_297_600));
    }

    #[test]
    fn days_end_where_the_calendar_says() {
        assert_eq!(end_of_day("1970-01-01"), Some(86_400));
        assert_eq!(end_of_day("2000-02-29"), Some(951_868_800));
        for wrong in [
            "2027-13-01",
            "2027-00-10",
            "2027-04-31",
            "2100-02-29",
            "2027-1-1",
            "1969-12-31",
            "+027-01-01",
            "2027-01-0é",
        ] {
            assert_eq!(end_of_day(wrong), None, "{wrong}");
        }
    }
}
