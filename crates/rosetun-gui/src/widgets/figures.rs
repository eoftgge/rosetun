//! Figures that change while the user looks at them: the text around them stays in place.

use eframe::egui::text::{LayoutJob, TextFormat};
use eframe::egui::{self, Color32, FontId, TextStyle};

use crate::i18n;

/// `text` with every digit in the middle of an equally wide cell. The digits of the interface font
/// differ in width, even its tabular ones, and egui cannot ask for those.
pub(crate) fn steady_digits(ui: &egui::Ui, text: &str, color: Color32) -> LayoutJob {
    let mut job = LayoutJob::default();
    Digits::new(ui, color).append(&mut job, text, 0.0);
    job
}

/// The download and upload speeds. The upload stays in place whatever the download is, as long as
/// both fit the width of `ui`.
pub(crate) fn steady_rates(ui: &egui::Ui, down: u64, up: u64) -> LayoutJob {
    // The label puts its own colour in place of this one.
    let digits = Digits::new(ui, Color32::PLACEHOLDER);
    let text = i18n::traffic_rates(&i18n::rate(down), &i18n::rate(up));
    let (down, up) = halves(&text);
    let longest = longest(|speed| digits.width(halves(&i18n::traffic_rates(speed, "")).0));
    // A point less than there is: rounding must not get the upload cut.
    let free = ui.available_width() - digits.width(up) - 1.0;
    let room = longest.min(free) - digits.width(down);
    let mut job = LayoutJob::default();
    digits.append(&mut job, down, 0.0);
    digits.append(&mut job, up, room.max(0.0));
    job
}

/// The room `steady_rates` takes at any speed.
pub(crate) fn steady_rates_width(ui: &egui::Ui) -> f32 {
    let digits = Digits::new(ui, Color32::PLACEHOLDER);
    longest(|speed| digits.width(&i18n::traffic_rates(speed, speed))).ceil() + 1.0
}

/// The widest of what `width` gives for the longest speed of each unit.
fn longest(width: impl Fn(&str) -> f32) -> f32 {
    (1..=3)
        .map(|unit| {
            // Two digits before the separator and one after it take the most room.
            width(&i18n::rate(88 * 1024_u64.pow(unit)))
        })
        .fold(0.0, f32::max)
}

/// The download with the space after it, and the upload.
fn halves(rates: &str) -> (&str, &str) {
    rates.split_at(rates.find('↑').unwrap_or(rates.len()))
}

struct Digits<'a> {
    ui: &'a egui::Ui,
    font: FontId,
    color: Color32,
    widths: [f32; 10],
    cell: f32,
}

impl<'a> Digits<'a> {
    fn new(ui: &'a egui::Ui, color: Color32) -> Self {
        let font = TextStyle::Body.resolve(ui.style());
        let widths = ui.fonts_mut(|fonts| {
            ['0', '1', '2', '3', '4', '5', '6', '7', '8', '9']
                .map(|digit| fonts.glyph_width(&font, digit))
        });
        Self {
            ui,
            font,
            color,
            widths,
            cell: widths.into_iter().fold(0.0, f32::max),
        }
    }

    fn append(&self, job: &mut LayoutJob, text: &str, mut space: f32) {
        let format = || TextFormat::simple(self.font.clone(), self.color);
        let mut rest = text;
        while let Some(first) = rest.chars().next() {
            if let Some(digit) = first.to_digit(10) {
                let (digit_text, after) = rest.split_at(1);
                let side = (self.cell - self.widths[digit as usize]) / 2.0;
                job.append(digit_text, space + side, format());
                space = side;
                rest = after;
            } else {
                let end = rest.find(|c: char| c.is_ascii_digit());
                let (words, after) = rest.split_at(end.unwrap_or(rest.len()));
                job.append(words, space, format());
                space = 0.0;
                rest = after;
            }
        }
    }

    fn width(&self, text: &str) -> f32 {
        let mut job = LayoutJob::default();
        self.append(&mut job, text, 0.0);
        self.ui.painter().layout_job(job).size().x
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::i18n::{Language, in_language};
    use crate::theme;

    fn with_ui(width: f32, check: impl Fn(&egui::Ui)) {
        let ctx = egui::Context::default();
        theme::apply(&ctx);
        let mut output = ctx.run_ui(egui::RawInput::default(), |ui| {
            ui.set_max_width(width);
            check(ui);
        });
        output.textures_delta.clear();
    }

    /// Where each character of the job starts.
    fn places(ui: &egui::Ui, job: LayoutJob) -> Vec<(char, f32)> {
        let galley = ui.painter().layout_job(job);
        let row = &galley.rows[0];
        row.glyphs
            .iter()
            .map(|glyph| (glyph.chr, glyph.pos.x))
            .collect()
    }

    #[test]
    fn a_running_timer_moves_nothing_but_the_digits_that_change() {
        with_ui(400.0, |ui| {
            let colons = |time: &str| -> Vec<f32> {
                places(
                    ui,
                    steady_digits(ui, &format!("Сеанс: {time}"), Color32::WHITE),
                )
                .into_iter()
                .filter_map(|(c, x)| (c == ':').then_some(x))
                .collect()
            };
            let first = colons("00:00:00");
            assert_eq!(first.len(), 3);
            for time in ["11:11:11", "02:47:19", "88:14:56"] {
                for (a, b) in first.iter().zip(colons(time)) {
                    assert!((a - b).abs() < 0.01, "{time}: {a} {b}");
                }
            }
        });
    }

    #[test]
    fn the_upload_stays_in_place_whatever_the_download_is() {
        for language in [Language::Russian, Language::English] {
            in_language(language, || {
                with_ui(260.0, |ui| {
                    let arrow = |down| {
                        let places = places(ui, steady_rates(ui, down, 28));
                        places.iter().find(|(c, _)| *c == '↑').unwrap().1
                    };
                    let first = arrow(0);
                    for down in [7, 999, 1_024, 11_111, 888_888, 91_000_000, 94_000_000_000] {
                        assert!((arrow(down) - first).abs() < 0.01, "{language:?} {down}");
                    }
                });
            });
        }
    }

    #[test]
    fn the_room_for_the_download_never_pushes_the_upload_out() {
        with_ui(176.0, |ui| {
            let speeds = (0..40).map(|step| 3_u64.pow(step / 2) * 7 * u64::from(step + 1));
            for (down, up) in speeds
                .clone()
                .flat_map(|a| speeds.clone().map(move |b| (a, b)))
            {
                let text = i18n::traffic_rates(&i18n::rate(down), &i18n::rate(up));
                let width = |job| ui.painter().layout_job(job).size().x;
                let without_room = width(steady_digits(ui, &text, Color32::WHITE));
                let limit = without_room.max(ui.available_width());
                let taken = width(steady_rates(ui, down, up));
                assert!(taken <= limit, "{down} {up}: {taken} {limit}");
            }
        });
    }
}
