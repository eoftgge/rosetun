use eframe::egui;

use super::{country_badge, globe_badge};
use crate::icons::{self, Icon};
use crate::theme;

const ITEM_RADIUS_PX: f32 = theme::RADIUS_INNER as f32;
const ITEM_SIDE_PADDING: f32 = theme::space::M;
const CHECK_SPACE: f32 = 24.0;
const DOT_X: f32 = 14.0;
const CHOICE_LABEL_X: f32 = 26.0;

pub(crate) enum MenuMarker<'a> {
    /// A small status dot in the given colour.
    Dot(egui::Color32),
    /// A flag or country code badge occupying `country_badge::ROW_SIZE`.
    Country { code: &'a str, show_flag: bool },
    /// A neutral globe badge occupying `country_badge::ROW_SIZE` for an exit without a country.
    Globe,
}

pub(crate) struct MenuItem<'a> {
    pub label: &'a str,
    pub enabled: bool,
    pub selected: bool,
    pub danger: bool,
    /// A short note drawn right-aligned in the item, such as "Active".
    pub note: Option<&'a str>,
}

pub(crate) fn menu_item(ui: &mut egui::Ui, item: MenuItem<'_>) -> egui::Response {
    menu_item_with_marker(ui, item, None)
}

pub(crate) fn menu_item_with_marker(
    ui: &mut egui::Ui,
    item: MenuItem<'_>,
    marker: Option<MenuMarker<'_>>,
) -> egui::Response {
    let enabled = item.enabled && ui.is_enabled();
    let sense = if enabled {
        egui::Sense::click()
    } else {
        egui::Sense::hover()
    };
    // Popup max rects span the viewport; the caller's minimum width is the menu width.
    let (rect, response) = ui.allocate_exact_size(egui::vec2(ui.min_rect().width(), 30.0), sense);
    let country_code = match marker {
        Some(MenuMarker::Country { code, .. }) => Some(code),
        _ => None,
    };
    if ui.is_rect_visible(rect) {
        let radius = item_radius(ui.ctx().pixels_per_point());
        let selected_fill = theme::palette()
            .accent_dark
            .gamma_multiply(theme::alpha::SELECTED);
        if enabled && item.danger && response.hovered() {
            ui.painter().rect_filled(
                rect,
                radius,
                theme::error().gamma_multiply(theme::alpha::TINT),
            );
        } else if item.selected {
            ui.painter().rect_filled(rect, radius, selected_fill);
        } else if enabled && response.hovered() {
            ui.painter()
                .rect_filled(rect, radius, theme::palette().border);
        }
        let color = if !enabled {
            theme::disabled()
        } else if item.danger {
            theme::error()
        } else {
            ui.visuals()
                .override_text_color
                .unwrap_or(theme::palette().text)
        };
        let mut right = rect.right() - ITEM_SIDE_PADDING;
        if item.selected {
            icons::paint(
                ui.painter(),
                egui::pos2(right - 5.0, rect.center().y),
                Icon::Check,
                if enabled {
                    theme::palette().text
                } else {
                    theme::disabled()
                },
            );
            right -= CHECK_SPACE;
        }
        if let Some(note) = item.note {
            let font = egui::TextStyle::Small.resolve(ui.style());
            let width = ui
                .painter()
                .layout_no_wrap(note.to_owned(), font.clone(), theme::palette().accent_light)
                .size()
                .x;
            ui.painter().text(
                egui::pos2(right, rect.center().y),
                egui::Align2::RIGHT_CENTER,
                note,
                font,
                if enabled {
                    theme::palette().accent_light
                } else {
                    theme::disabled()
                },
            );
            right -= width + 10.0;
        }
        let mut left = rect.left() + ui.spacing().button_padding.x.max(ITEM_SIDE_PADDING);
        if let Some(marker) = marker {
            let badge_size = egui::Vec2::from(theme::country_badge::ROW_SIZE);
            let badge = egui::Rect::from_min_size(
                egui::pos2(
                    rect.left() + ITEM_SIDE_PADDING,
                    rect.center().y - badge_size.y / 2.0,
                ),
                badge_size,
            );
            match marker {
                MenuMarker::Country { code, show_flag } => {
                    if enabled {
                        country_badge(ui, badge, code, show_flag, false);
                    } else {
                        let mut faded = ui.new_child(egui::UiBuilder::new().max_rect(badge));
                        faded.multiply_opacity(theme::alpha::DISABLED);
                        country_badge(&faded, badge, code, show_flag, false);
                    }
                    left = left.max(badge.right() + theme::space::S);
                }
                MenuMarker::Globe => {
                    if enabled {
                        globe_badge(ui, badge);
                    } else {
                        let mut faded = ui.new_child(egui::UiBuilder::new().max_rect(badge));
                        faded.multiply_opacity(theme::alpha::DISABLED);
                        globe_badge(&faded, badge);
                    }
                    left = left.max(badge.right() + theme::space::S);
                }
                MenuMarker::Dot(dot_color) => {
                    ui.painter().circle_filled(
                        egui::pos2(rect.left() + DOT_X, rect.center().y),
                        theme::radio::DOT,
                        if enabled {
                            dot_color
                        } else {
                            theme::disabled()
                        },
                    );
                }
            }
        }
        let galley = egui::WidgetText::from(egui::RichText::new(item.label).color(color))
            .into_galley(
                ui,
                Some(egui::TextWrapMode::Truncate),
                (right - left).max(0.0),
                egui::TextStyle::Button,
            );
        ui.painter().galley(
            egui::pos2(left, rect.center().y - galley.size().y / 2.0),
            galley,
            color,
        );
    }
    let spoken = country_badge::spoken_with_country(item.label, country_code);
    response.widget_info(|| {
        egui::WidgetInfo::selected(egui::Role::Button, enabled, item.selected, &spoken)
    });
    if enabled {
        response.on_hover_cursor(egui::CursorIcon::PointingHand)
    } else {
        response
    }
}

/// A menu row in its own colour, its label in line with the rows that have a marker.
pub(crate) fn menu_choice(
    ui: &mut egui::Ui,
    item: MenuItem<'_>,
    color: egui::Color32,
    marker: Option<MenuMarker<'_>>,
) -> egui::Response {
    // `menu_item` takes the width its ui already spans, and a scope starts empty.
    let width = ui.min_rect().width().max(ui.available_width());
    ui.scope(|ui| {
        ui.set_min_width(width);
        ui.spacing_mut().button_padding.x = CHOICE_LABEL_X;
        ui.visuals_mut().override_text_color = Some(color);
        menu_item_with_marker(ui, item, marker)
    })
    .inner
}

/// A line and a quiet title above a group of menu rows.
pub(crate) fn menu_section(ui: &mut egui::Ui, title: String) {
    ui.add_space(theme::space::XS);
    ui.separator();
    ui.add_space(theme::space::XXS);
    ui.horizontal(|ui| {
        ui.add_space(theme::space::M);
        ui.label(
            egui::RichText::new(title)
                .small()
                .color(theme::palette().text_dim),
        );
    });
}

fn item_radius(pixels_per_point: f32) -> egui::CornerRadius {
    let points = (ITEM_RADIUS_PX / pixels_per_point).round().clamp(1.0, 4.0) as u8;
    egui::CornerRadius::same(points)
}

/// The widths a menu opens in, beside the button that opens it.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum MenuWidth {
    Compact,
    Regular,
    Wide,
}

impl MenuWidth {
    pub(crate) const fn points(self) -> f32 {
        match self {
            Self::Compact => 180.0,
            Self::Regular => 210.0,
            Self::Wide => 230.0,
        }
    }
}

/// Gives the menu being filled one of the menu widths.
pub(crate) fn menu_width(ui: &mut egui::Ui, width: MenuWidth) {
    ui.set_width(width.points());
}

/// Sizes plain menu items to their labels and an explicit minimum.
/// Use a painted button width for the minimum: a Response can span the whole parent row.
pub(crate) fn menu_content_width(ui: &mut egui::Ui, labels: &[&str], minimum: f32) {
    content_width(ui, labels, minimum, 0.0);
}

/// Sizes choices with room for a checkmark, even when the longest item is not selected.
pub(crate) fn menu_choice_width(ui: &mut egui::Ui, labels: &[&str], minimum: f32) {
    content_width(ui, labels, minimum, CHECK_SPACE);
}

fn content_width(ui: &mut egui::Ui, labels: &[&str], minimum: f32, trailing: f32) {
    let font = egui::TextStyle::Button.resolve(ui.style());
    let longest = labels
        .iter()
        .map(|label| {
            ui.painter()
                .layout_no_wrap((*label).to_owned(), font.clone(), theme::palette().text)
                .size()
                .x
        })
        .fold(0.0, f32::max);
    let padding = ui.spacing().button_padding.x.max(ITEM_SIDE_PADDING) + ITEM_SIDE_PADDING;
    ui.set_width((longest + padding + trailing).max(minimum));
}

pub(crate) fn menu_submenu(ui: &mut egui::Ui, label: &str, content: impl FnOnce(&mut egui::Ui)) {
    let enabled = ui.is_enabled();
    let sense = if enabled {
        egui::Sense::click()
    } else {
        egui::Sense::hover()
    };
    let (rect, response) = ui.allocate_exact_size(egui::vec2(ui.min_rect().width(), 30.0), sense);
    let submenu_id = egui::containers::menu::SubMenu::id_from_widget_id(response.id);
    let is_open = egui::containers::menu::MenuState::from_ui(ui, |state, _| {
        state.open_item == Some(submenu_id)
    });
    if ui.is_rect_visible(rect) {
        let radius = item_radius(ui.ctx().pixels_per_point());
        if enabled && (response.hovered() || is_open) {
            ui.painter()
                .rect_filled(rect, radius, theme::palette().border);
        }
        let color = if enabled {
            ui.visuals()
                .override_text_color
                .unwrap_or(theme::palette().text)
        } else {
            theme::disabled()
        };
        let right = rect.right() - ITEM_SIDE_PADDING;
        icons::paint(
            ui.painter(),
            egui::pos2(right - 4.0, rect.center().y),
            Icon::Chevron { open: 0.0 },
            if enabled {
                theme::palette().text_muted
            } else {
                theme::disabled()
            },
        );
        let left = rect.left() + ui.spacing().button_padding.x.max(ITEM_SIDE_PADDING);
        let galley = egui::WidgetText::from(egui::RichText::new(label).color(color)).into_galley(
            ui,
            Some(egui::TextWrapMode::Truncate),
            (right - CHECK_SPACE - left).max(0.0),
            egui::TextStyle::Button,
        );
        ui.painter().galley(
            egui::pos2(left, rect.center().y - galley.size().y / 2.0),
            galley,
            color,
        );
    }
    response.widget_info(|| egui::WidgetInfo::labeled(egui::Role::Button, enabled, label));
    let response = if enabled {
        response.on_hover_cursor(egui::CursorIcon::PointingHand)
    } else {
        response
    };
    if enabled {
        let radius = item_radius(ui.ctx().pixels_per_point());
        let config =
            egui::containers::menu::MenuConfig::new().style(move |style: &mut egui::Style| {
                apply_menu_style(style, radius);
            });
        let mut close_parent = false;
        egui::containers::menu::SubMenu::new()
            .config(config)
            .show(ui, &response, |ui| {
                content(ui);
                if ui.should_close() {
                    close_parent = true;
                }
            });
        if close_parent {
            ui.close();
        }
    }
}

pub(crate) fn menu_popup(response: &egui::Response) -> egui::Popup<'_> {
    style_popup(egui::Popup::menu(response), response)
}

pub(crate) fn context_menu_popup(response: &egui::Response) -> egui::Popup<'_> {
    style_popup(egui::Popup::context_menu(response), response)
}

fn style_popup<'a>(popup: egui::Popup<'a>, response: &egui::Response) -> egui::Popup<'a> {
    let radius = item_radius(response.ctx.pixels_per_point());
    popup.style(move |style: &mut egui::Style| {
        apply_menu_style(style, radius);
    })
}

fn apply_menu_style(style: &mut egui::Style, radius: egui::CornerRadius) {
    egui::containers::menu::menu_style(style);
    style.spacing.button_padding = egui::vec2(10.0, 4.0);
    style.spacing.menu_margin = theme::margin::same(theme::space::XS);
    let widgets = &mut style.visuals.widgets;
    widgets.inactive.corner_radius = radius;
    widgets.hovered.corner_radius = radius;
    widgets.active.corner_radius = radius;
    widgets.open.corner_radius = radius;
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn check_menu_width_follows_translated_items_and_the_trigger() {
        for language in [
            crate::i18n::Language::English,
            crate::i18n::Language::Russian,
        ] {
            let args = fluent_bundle::FluentArgs::new();
            let labels = [
                crate::i18n::tr_in(language, "check-quick", &args),
                crate::i18n::tr_in(language, "check-full", &args),
            ];
            for minimum in [0.0, 80.0, 240.0] {
                let ctx = egui::Context::default();
                theme::apply(&ctx);
                let mut output = ctx.run_ui(egui::RawInput::default(), |ctx| {
                    egui::CentralPanel::default().show(ctx, |ui| {
                        ui.with_layout(egui::Layout::top_down_justified(egui::Align::Min), |ui| {
                            ui.set_width(800.0);
                            let trigger = ui.button("Check");
                            assert_eq!(trigger.rect.width(), 800.0);
                            menu_popup(&trigger).open(true).show(|ui| {
                                let longest = labels
                                    .iter()
                                    .map(|label| {
                                        ui.painter()
                                            .layout_no_wrap(
                                                label.clone(),
                                                egui::TextStyle::Button.resolve(ui.style()),
                                                theme::palette().text,
                                            )
                                            .size()
                                            .x
                                    })
                                    .fold(0.0, f32::max);
                                menu_content_width(
                                    ui,
                                    &labels.each_ref().map(String::as_str),
                                    minimum,
                                );
                                for label in &labels {
                                    let item = menu_item(
                                        ui,
                                        MenuItem {
                                            label,
                                            enabled: true,
                                            selected: false,
                                            danger: false,
                                            note: None,
                                        },
                                    );
                                    assert!(
                                        (item.rect.width()
                                            - (longest
                                                + ui.spacing()
                                                    .button_padding
                                                    .x
                                                    .max(ITEM_SIDE_PADDING)
                                                + ITEM_SIDE_PADDING)
                                                .max(minimum))
                                        .abs()
                                            < 1.0
                                    );
                                }
                            });
                        });
                    });
                });
                output.textures_delta.clear();
            }
        }
    }

    #[test]
    fn menu_item_radius_tracks_physical_pixels() {
        assert_eq!(item_radius(1.0), egui::CornerRadius::same(4));
        assert_eq!(item_radius(1.25), egui::CornerRadius::same(3));
        assert_eq!(item_radius(1.5), egui::CornerRadius::same(3));
        assert_eq!(item_radius(2.0), egui::CornerRadius::same(2));
    }

    #[test]
    fn menu_popup_applies_compact_rectangular_item_style() {
        for width in [150.0, 180.0, 240.0] {
            let ctx = egui::Context::default();
            theme::apply(&ctx);
            let mut output = ctx.run_ui(egui::RawInput::default(), |ctx| {
                egui::CentralPanel::default().show(ctx, |ui| {
                    let trigger = ui.button("Menu");
                    let popup = menu_popup(&trigger)
                        .open(true)
                        .show(|ui| {
                            ui.set_min_width(width);
                            assert_eq!(ui.spacing().button_padding, egui::vec2(10.0, 4.0));
                            assert_eq!(
                                ui.spacing().menu_margin,
                                theme::margin::same(theme::space::XS)
                            );
                            assert_eq!(
                                ui.visuals().widgets.hovered.corner_radius,
                                egui::CornerRadius::same(4)
                            );
                            let item = menu_item(
                                ui,
                                MenuItem {
                                    label: "Delete",
                                    enabled: true,
                                    selected: false,
                                    danger: true,
                                    note: None,
                                },
                            );
                            assert_eq!(item.rect.height(), 30.0);
                            assert_eq!(item.rect.width(), width);
                            assert!(ui.available_width() > item.rect.width());
                            let scoped_width = ui
                                .scope(|ui| {
                                    ui.set_min_width(width);
                                    ui.spacing_mut().button_padding.x = 26.0;
                                    menu_item(
                                        ui,
                                        MenuItem {
                                            label: "Direct",
                                            enabled: true,
                                            selected: true,
                                            danger: false,
                                            note: Some("Active"),
                                        },
                                    )
                                    .rect
                                    .width()
                                })
                                .inner;
                            assert_eq!(scoped_width, width);
                        })
                        .unwrap();
                    assert!(
                        popup.response.rect.width() <= width + 12.0,
                        "popup width {} for item width {width}",
                        popup.response.rect.width(),
                    );
                });
            });
            output.textures_delta.clear();
        }
    }

    #[test]
    fn context_menu_uses_the_same_item_style() {
        let ctx = egui::Context::default();
        theme::apply(&ctx);
        let mut output = ctx.run_ui(egui::RawInput::default(), |ctx| {
            egui::CentralPanel::default().show(ctx, |ui| {
                let row = ui.button("Server");
                context_menu_popup(&row).open(true).show(|ui| {
                    ui.set_min_width(200.0);
                    assert_eq!(ui.spacing().button_padding, egui::vec2(10.0, 4.0));
                    assert_eq!(
                        ui.spacing().menu_margin,
                        theme::margin::same(theme::space::XS)
                    );
                    assert_eq!(
                        ui.visuals().widgets.hovered.corner_radius,
                        egui::CornerRadius::same(4)
                    );
                    let item = menu_item(
                        ui,
                        MenuItem {
                            label: "Quick check",
                            enabled: true,
                            selected: false,
                            danger: false,
                            note: Some("TCP"),
                        },
                    );
                    assert_eq!(item.rect.height(), 30.0);
                    assert_eq!(item.rect.width(), 200.0);
                });
            });
        });
        output.textures_delta.clear();
    }

    #[test]
    fn popup_wraps_long_subscription_urls_to_its_width() {
        let ctx = egui::Context::default();
        theme::apply(&ctx);
        let mut output = ctx.run_ui(egui::RawInput::default(), |ctx| {
            egui::CentralPanel::default().show(ctx, |ui| {
                let trigger = ui.button("Menu");
                menu_popup(&trigger).open(true).show(|ui| {
                    ui.set_width(180.0);
                    ui.add(
                        egui::Label::new("https://subscriptions.example.com/a/long/redacted/path")
                            .wrap(),
                    );
                    let item = menu_item(
                        ui,
                        MenuItem {
                            label: "Rename",
                            enabled: true,
                            selected: false,
                            danger: false,
                            note: None,
                        },
                    );
                    assert_eq!(item.rect.width(), 180.0);
                });
            });
        });
        output.textures_delta.clear();
    }
}
