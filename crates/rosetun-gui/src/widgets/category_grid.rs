use eframe::egui::{self, RichText};

use crate::{display, theme};

pub(crate) const CATEGORY_ROW_HEIGHT: f32 = 22.0;

pub(crate) fn category_search(
    ui: &mut egui::Ui,
    filter: &mut String,
    selected: usize,
    shown: usize,
    total: usize,
    enabled: bool,
) -> bool {
    let mut clear = false;
    egui::Sides::new()
        .height(ui.text_style_height(&egui::TextStyle::Body))
        .show(
            ui,
            |ui| {
                ui.label(
                    RichText::new(tr!("rule-list-categories"))
                        .small()
                        .color(theme::palette().text_dim),
                );
            },
            |ui| {
                if selected == 0 {
                    ui.label(
                        RichText::new(tr!("rule-list-none-selected"))
                            .small()
                            .color(theme::palette().text_dim),
                    );
                } else {
                    ui.horizontal(|ui| {
                        clear = super::link(ui, &tr!("rule-list-clear"), enabled).clicked();
                        ui.label(
                            RichText::new(tr!("rule-list-selected", n = selected.to_string()))
                                .small()
                                .color(theme::palette().accent_light),
                        );
                    });
                }
            },
        );
    ui.add_enabled_ui(enabled, |ui| {
        let width = ui.available_width();
        super::search_field_with_suffix(
            ui,
            filter,
            &tr!("rule-list-category-search-hint"),
            width,
            &tr!("rule-list-match-count", shown = shown, total = total),
        );
    });
    clear
}

pub(crate) fn category_checkbox(
    ui: &mut egui::Ui,
    checked: &mut bool,
    label: &str,
    enabled: bool,
) -> egui::Response {
    ui.scope(|ui| {
        ui.spacing_mut().interact_size.y = CATEGORY_ROW_HEIGHT;
        let width = (ui.available_width() - theme::CHECKBOX_SIDE - theme::space::S).max(0.0);
        let galley = egui::WidgetText::from(label).into_galley(
            ui,
            Some(egui::TextWrapMode::Truncate),
            width,
            egui::TextStyle::Body,
        );
        super::checkbox(ui, checked, galley, enabled).on_hover_text(label)
    })
    .inner
}

pub(crate) fn category_cell(
    ui: &mut egui::Ui,
    checked: &mut bool,
    category: &str,
    attribute: bool,
    enabled: bool,
) -> bool {
    let mut changed = false;
    let fill = if *checked {
        theme::palette().input
    } else {
        theme::palette().card
    };
    egui::Frame::new()
        .fill(fill)
        .corner_radius(theme::RADIUS_INNER)
        .inner_margin(theme::margin::symmetric(theme::space::XS, 0.0))
        .show(ui, |ui| {
            ui.set_min_width(ui.available_width());
            ui.set_min_height(CATEGORY_ROW_HEIGHT);
            changed =
                category_checkbox(ui, checked, &display::safe_text(category), enabled).changed();
            if attribute {
                ui.response().on_hover_text(tr!("rule-list-attribute"));
            }
        });
    changed
}

pub(crate) struct CategoryGrid<'a> {
    pub id: egui::Id,
    pub matches: &'a [&'a str],
    pub custom: bool,
    pub height: f32,
    pub enabled: bool,
}

impl CategoryGrid<'_> {
    pub(crate) fn show(
        &self,
        ui: &mut egui::Ui,
        mut selected: impl FnMut(&str) -> bool,
    ) -> egui::InnerResponse<Option<String>> {
        let mut toggled = None;
        let frame = egui::Frame::new()
            .fill(theme::palette().card)
            .stroke(egui::Stroke::new(
                theme::stroke::HAIRLINE,
                theme::palette().border,
            ))
            .corner_radius(theme::RADIUS)
            .inner_margin(theme::margin::same(theme::space::XS));
        frame.show(ui, |ui| {
            ui.set_min_width(ui.available_width());
            ui.spacing_mut().item_spacing.y = 0.0;
            let custom = self.custom && !self.matches.is_empty();
            if custom {
                let category = self.matches[0];
                ui.push_id(category, |ui| {
                    let mut checked = selected(category);
                    if category_cell(
                        ui,
                        &mut checked,
                        category,
                        category.contains('@'),
                        self.enabled,
                    ) {
                        toggled = Some(category.to_owned());
                    }
                });
            }
            let matches = &self.matches[usize::from(custom)..];
            let chrome = frame.total_margin().sum().y;
            let height =
                (self.height - chrome - if custom { CATEGORY_ROW_HEIGHT } else { 0.0 }).max(0.0);
            let columns = if ui.available_width() >= 540.0 { 3 } else { 2 };
            egui::ScrollArea::vertical()
                .id_salt(self.id)
                .max_height(height)
                .min_scrolled_height(height)
                .auto_shrink([false, false])
                .show_rows(
                    ui,
                    CATEGORY_ROW_HEIGHT,
                    matches.len().div_ceil(columns),
                    |ui, rows| {
                        for row in rows {
                            ui.columns(columns, |cells| {
                                for (column, cell) in cells.iter_mut().enumerate() {
                                    let Some(category) = matches.get(row * columns + column) else {
                                        continue;
                                    };
                                    cell.push_id(category, |ui| {
                                        let mut checked = selected(category);
                                        if category_cell(
                                            ui,
                                            &mut checked,
                                            category,
                                            false,
                                            self.enabled,
                                        ) {
                                            toggled = Some((*category).to_owned());
                                        }
                                    });
                                }
                            });
                        }
                    },
                );
            toggled
        })
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn filtering_keeps_selection_and_the_category_can_be_unchecked() {
        let selected = std::cell::Cell::new(false);
        let filtered = std::cell::Cell::new(false);
        let mut screen = crate::test_ui::TestScreen::new(egui::vec2(640.0, 400.0));
        let mut render = |ui: &mut egui::Ui| {
            egui::CentralPanel::default().show(ui, |ui| {
                let names: &[&str] = if filtered.get() {
                    &["alpha"]
                } else {
                    &["alpha", "beta"]
                };
                let response = CategoryGrid {
                    id: egui::Id::unique("selection"),
                    matches: names,
                    custom: false,
                    height: 120.0,
                    enabled: true,
                }
                .show(ui, |category| category == "beta" && selected.get());
                if response.inner.as_deref() == Some("beta") {
                    selected.set(!selected.get());
                }
            });
        };
        screen.click_text("beta", &mut render);
        assert!(selected.get());
        filtered.set(true);
        screen.settle(&mut render);
        assert!(selected.get());
        filtered.set(false);
        screen.click_text("beta", &mut render);
        assert!(!selected.get());
    }

    #[test]
    fn categories_fill_columns_and_keep_long_labels_inside_cells() {
        for (width, columns) in [(640.0, 3), (480.0, 2)] {
            let names = [
                "a-category-name-that-is-long-enough-to-need-an-ellipsis-in-a-cell",
                "beta",
                "gamma",
                "delta",
                "epsilon",
                "zeta",
            ];
            let mut screen = crate::test_ui::TestScreen::new(egui::vec2(width, 400.0));
            let texts = screen.settle(|ui| {
                egui::CentralPanel::default().show(ui, |ui| {
                    CategoryGrid {
                        id: egui::Id::unique("categories"),
                        matches: &names,
                        custom: false,
                        height: 120.0,
                        enabled: true,
                    }
                    .show(ui, |_| false);
                });
            });
            let rects: Vec<_> = names
                .iter()
                .map(|name| texts.iter().find(|(text, _)| text == name).unwrap().1)
                .collect();
            for rect in &rects {
                assert!(rect.width() < width / columns as f32, "{rect:?}");
                assert!(rect.left() >= 0.0 && rect.right() <= width, "{rect:?}");
            }
            for rect in &rects[..columns] {
                assert_eq!(rect.top(), rects[0].top());
            }
            assert!(rects[columns].top() > rects[0].top());
        }
    }
}
