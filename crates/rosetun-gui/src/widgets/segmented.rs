use eframe::egui::{self, Color32, CornerRadius, Stroke, TextStyle};

use crate::theme::{self, RADIUS, RADIUS_INNER};

const SEGMENTED_HEIGHT: f32 = 38.0;

/// A full-width row for segmented controls beside fields and drop-downs.
///
/// `Ui::horizontal` starts at the height of a field and grows with the first segmented control, so a field before
/// it stays above the centre line of the rest. This row has its full height from the start.
pub(crate) fn toolbar_row<R>(ui: &mut egui::Ui, add: impl FnOnce(&mut egui::Ui) -> R) -> R {
    let height = SEGMENTED_HEIGHT.max(super::field_height(ui));
    ui.allocate_ui_with_layout(
        egui::vec2(ui.available_width(), height),
        egui::Layout::left_to_right(egui::Align::Center),
        add,
    )
    .inner
}

/// Natural widths are the text plus 14 on each side. With `fill`, every
/// segment gets an equal share of the inner width, but never less than the
/// widest text needs.
fn segment_widths(natural: &[f32], fill: Option<f32>, gap: f32) -> Vec<f32> {
    let Some(inner) = fill else {
        return natural.to_vec();
    };
    if natural.is_empty() {
        return Vec::new();
    }
    let share = (inner - gap * natural.len().saturating_sub(1) as f32) / natural.len() as f32;
    let width = share.max(natural.iter().copied().fold(0.0, f32::max));
    vec![width; natural.len()]
}

pub(crate) fn segmented_width<T, L: AsRef<str>>(ui: &egui::Ui, options: &[(T, L)]) -> f32 {
    let font = TextStyle::Button.resolve(ui.style());
    options
        .iter()
        .map(|(_, label)| {
            ui.painter()
                .layout_no_wrap(
                    label.as_ref().to_owned(),
                    font.clone(),
                    theme::palette().text,
                )
                .size()
                .x
                + 28.0
        })
        .sum::<f32>()
        + 2.0 * options.len().saturating_sub(1) as f32
        + 8.0
}

pub(crate) struct SegmentOption<'a, T> {
    pub(crate) value: T,
    pub(crate) label: &'a str,
    pub(crate) enabled: bool,
    pub(crate) hint: Option<&'a str>,
}

/// Options side by side on one track. Returns the option the user clicked
/// when it differs from `selected`.
pub(crate) fn segmented<T: Copy + PartialEq, L: AsRef<str>>(
    ui: &mut egui::Ui,
    id_salt: impl std::hash::Hash + std::fmt::Debug,
    selected: T,
    options: &[(T, L)],
    fill_width: bool,
    enabled: bool,
) -> Option<T> {
    let items: Vec<_> = options
        .iter()
        .map(|(value, label)| SegmentOption {
            value: *value,
            label: label.as_ref(),
            enabled: true,
            hint: None,
        })
        .collect();
    segmented_options(ui, id_salt, selected, &items, fill_width, enabled)
}

/// Options side by side on one track, with per-option availability and hover hints.
pub(crate) fn segmented_options<T: Copy + PartialEq>(
    ui: &mut egui::Ui,
    id_salt: impl std::hash::Hash + std::fmt::Debug,
    selected: T,
    options: &[SegmentOption<'_, T>],
    fill_width: bool,
    enabled: bool,
) -> Option<T> {
    if options.is_empty() {
        return None;
    }
    let track_enabled = enabled && ui.is_enabled();
    let font = TextStyle::Button.resolve(ui.style());
    let natural: Vec<_> = options
        .iter()
        .map(|option| {
            ui.painter()
                .layout_no_wrap(option.label.to_owned(), font.clone(), theme::palette().text)
                .size()
                .x
                + 28.0
        })
        .collect();
    let widths = segment_widths(
        &natural,
        fill_width.then(|| ui.available_width() - 8.0),
        2.0,
    );
    let width = widths.iter().sum::<f32>() + 2.0 * (options.len() - 1) as f32 + 8.0;
    let (track, _) =
        ui.allocate_exact_size(egui::vec2(width, SEGMENTED_HEIGHT), egui::Sense::hover());
    let fade = |color: Color32, is_enabled: bool| {
        if is_enabled {
            color
        } else {
            theme::alpha::fade(color, theme::alpha::DISABLED_ALPHA)
        }
    };
    ui.painter().rect(
        track,
        CornerRadius::same(RADIUS),
        fade(theme::palette().bg, track_enabled),
        Stroke::new(
            theme::stroke::HAIRLINE,
            fade(theme::palette().border, track_enabled),
        ),
        egui::StrokeKind::Inside,
    );
    let mut x = track.left() + 4.0;
    let id = ui.make_persistent_id(id_salt);
    let mut clicked = None;
    for (index, (option, width)) in options.iter().zip(widths).enumerate() {
        let option_enabled = track_enabled && option.enabled;
        let rect =
            egui::Rect::from_min_size(egui::pos2(x, track.top() + 4.0), egui::vec2(width, 30.0));
        let response = ui.interact(
            rect,
            id.with(index),
            if option_enabled {
                egui::Sense::click()
            } else {
                egui::Sense::hover()
            },
        );
        let active = option.value == selected;
        response.widget_info(|| {
            egui::WidgetInfo::selected(egui::Role::Button, option_enabled, active, option.label)
        });
        if option_enabled && response.clicked() && !active {
            clicked = Some(option.value);
        }
        let hovered = option_enabled && response.hovered();
        if active || hovered {
            ui.painter().rect_filled(
                rect,
                CornerRadius::same(RADIUS_INNER),
                fade(
                    if active {
                        theme::palette().accent_base
                    } else {
                        theme::palette().border
                    },
                    option_enabled || active && track_enabled,
                ),
            );
        }
        if response.has_focus() {
            ui.painter().rect_stroke(
                rect,
                CornerRadius::same(RADIUS_INNER),
                Stroke::new(
                    theme::stroke::HAIRLINE,
                    fade(theme::palette().text, option_enabled),
                ),
                egui::StrokeKind::Inside,
            );
        }
        let color = fade(
            if active {
                theme::palette().on_accent
            } else if hovered {
                theme::palette().text
            } else {
                theme::palette().text_muted
            },
            option_enabled || active && track_enabled,
        );
        let galley = ui
            .painter()
            .layout_no_wrap(option.label.to_owned(), font.clone(), color);
        ui.painter()
            .galley(rect.center() - galley.size() / 2.0, galley, color);
        let response = if option_enabled {
            response.on_hover_cursor(egui::CursorIcon::PointingHand)
        } else {
            response
        };
        if let Some(hint) = option.hint {
            response.on_hover_text(hint);
        }
        x += width + 2.0;
    }
    clicked
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn natural_widths_are_preserved_without_fill() {
        assert_eq!(
            segment_widths(&[40.0, 60.0, 50.0], None, 2.0),
            [40.0, 60.0, 50.0]
        );
    }

    #[test]
    fn fill_distributes_width_equally() {
        let share = (300.0 - 4.0) / 3.0;
        assert_eq!(
            segment_widths(&[40.0, 60.0, 50.0], Some(300.0), 2.0),
            [share; 3]
        );
    }

    #[test]
    fn fill_never_shrinks_below_the_widest_label() {
        assert_eq!(
            segment_widths(&[200.0, 60.0], Some(300.0), 2.0),
            [200.0, 200.0]
        );
    }
}
