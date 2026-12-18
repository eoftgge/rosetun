use eframe::egui::{self, CornerRadius, Stroke};

use crate::icons::{self, Icon};
use crate::theme::{self, RADIUS};

const ALERT_ICON_SIZE: f32 = 16.0;

fn paint_alert_icon(ui: &mut egui::Ui, line_height: f32) {
    let (rect, _) = ui.allocate_exact_size(
        egui::vec2(ALERT_ICON_SIZE, line_height.max(ALERT_ICON_SIZE)),
        egui::Sense::hover(),
    );
    icons::paint(ui.painter(), rect.center(), Icon::Alert, theme::error());
}

pub(crate) fn card_frame() -> egui::Frame {
    egui::Frame::new()
        .fill(theme::palette().card)
        .stroke(Stroke::new(
            theme::stroke::HAIRLINE,
            theme::palette().border,
        ))
        .corner_radius(CornerRadius::same(RADIUS))
        .inner_margin(theme::margin::same(theme::space::L))
}

/// What `card_frame` adds around a card's content, top and bottom: margins and borders.
pub(crate) fn card_chrome_height() -> f32 {
    card_frame().total_margin().sum().y
}

pub(crate) fn modal_frame() -> egui::Frame {
    egui::Frame::new()
        .fill(theme::palette().modal)
        .stroke(Stroke::new(
            theme::stroke::HAIRLINE,
            theme::palette().border_strong,
        ))
        .corner_radius(CornerRadius::same(RADIUS))
        .inner_margin(theme::margin::same(theme::space::XL))
}

pub(crate) fn dismissible_error(ui: &mut egui::Ui, message: &str) -> bool {
    dismissible_error_with_action(ui, message, None).0
}

/// An error that stays until its cause is gone, with a row of buttons; returns
/// the index of the clicked one.
pub(crate) fn error_with_actions(
    ui: &mut egui::Ui,
    message: &str,
    actions: &[(&str, bool)],
) -> Option<usize> {
    card_frame()
        .show(ui, |ui| {
            ui.set_min_width(ui.available_width());
            let line_height = ui.text_style_height(&egui::TextStyle::Body);
            ui.horizontal_top(|ui| {
                paint_alert_icon(ui, line_height);
                ui.vertical(|ui| {
                    ui.add(egui::Label::new(message).wrap());
                    ui.add_space(theme::space::S);
                    ui.horizontal_wrapped(|ui| {
                        let mut clicked = None;
                        for (index, (label, enabled)) in actions.iter().enumerate() {
                            if crate::widgets::outline_button(ui, *label, *enabled).clicked() {
                                clicked = Some(index);
                            }
                        }
                        clicked
                    })
                    .inner
                })
                .inner
            })
            .inner
        })
        .inner
}

pub(crate) fn dismissible_error_with_action(
    ui: &mut egui::Ui,
    message: &str,
    action: Option<(&str, bool)>,
) -> (bool, bool) {
    let mut clicked = false;
    let dismissed = card_frame()
        .show(ui, |ui| {
            ui.set_min_width(ui.available_width());
            let button_height = (ui.text_style_height(&egui::TextStyle::Button)
                + 2.0 * ui.spacing().button_padding.y)
                .max(ui.spacing().interact_size.y);
            egui::Sides::new()
                .shrink_left()
                .wrap()
                .spacing(16.0)
                .show(
                    ui,
                    |ui| {
                        let body_font = egui::TextStyle::Body.resolve(ui.style());
                        let line_height = ui.text_style_height(&egui::TextStyle::Body);
                        let mark_width = ALERT_ICON_SIZE + ui.spacing().item_spacing.x;
                        let text_width = (ui.available_width() - mark_width).max(0.0);
                        let message_height = ui
                            .painter()
                            .layout(
                                message.to_owned(),
                                body_font,
                                theme::palette().text,
                                text_width,
                            )
                            .size()
                            .y;
                        let content_height = if action.is_some() {
                            message_height + ui.spacing().item_spacing.y + line_height
                        } else {
                            message_height
                        };
                        let top_pad = ((button_height - content_height) / 2.0).max(0.0);
                        ui.vertical(|ui| {
                            if top_pad > 0.0 {
                                ui.add_space(top_pad);
                            }
                            ui.horizontal_top(|ui| {
                                paint_alert_icon(ui, line_height);
                                ui.vertical(|ui| {
                                    ui.add(egui::Label::new(message).wrap());
                                    if let Some((label, enabled)) = action {
                                        clicked = ui
                                            .scope(|ui| {
                                                ui.style_mut().wrap_mode =
                                                    Some(egui::TextWrapMode::Extend);
                                                crate::widgets::link(ui, label, enabled).clicked()
                                            })
                                            .inner;
                                    }
                                });
                            });
                        });
                    },
                    |ui| ui.button(tr!("dismiss")).clicked(),
                )
                .1
        })
        .inner;
    (dismissed, clicked)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn card_chrome_is_the_height_the_frame_adds_around_its_content() {
        let ctx = egui::Context::default();
        theme::apply(&ctx);
        let mut height = 0.0;
        let mut output = ctx.run_ui(egui::RawInput::default(), |ctx| {
            egui::CentralPanel::default().show(ctx, |ui| {
                height = card_frame()
                    .show(ui, |ui| ui.allocate_space(egui::vec2(10.0, 40.0)))
                    .response
                    .rect
                    .height();
            });
        });
        output.textures_delta.clear();
        assert_eq!(height, 40.0 + card_chrome_height());
    }

    #[test]
    fn error_banner_keeps_action_on_one_line_in_compact_window() {
        let message = "Rules were not applied: the engine did not start. Try again; if it keeps happening, save a report under Settings › Service and log. Restored previous rules.";
        let action = "Restore my edits";
        for scale in [1.0, 1.25, 1.5] {
            let width = 960.0 / scale;
            let ctx = egui::Context::default();
            theme::apply(&ctx);
            let mut expected = egui::Rangef::NOTHING;
            let mut output = ctx.run_ui(
                egui::RawInput {
                    screen_rect: Some(egui::Rect::from_min_size(
                        egui::Pos2::ZERO,
                        egui::vec2(width, 640.0 / scale),
                    )),
                    ..Default::default()
                },
                |ctx| {
                    egui::CentralPanel::default().show(ctx, |ui| {
                        expected = ui.available_rect_before_wrap().x_range();
                        dismissible_error_with_action(ui, message, Some((action, true)));
                    });
                },
            );
            let text = |value: &str| {
                output.shapes.iter().find_map(|shape| match &shape.shape {
                    egui::Shape::Text(text) if text.galley.text() == value => Some(text),
                    _ => None,
                })
            };
            let message_shape = text(message).unwrap();
            let action_shape = text(action).unwrap();
            assert!(message_shape.galley.rows.len() <= 3, "{scale}");
            assert_eq!(action_shape.galley.rows.len(), 1, "{scale}");
            assert!(
                action_shape.pos.y >= message_shape.pos.y + message_shape.galley.size().y,
                "{scale}"
            );
            let banner = output
                .shapes
                .iter()
                .find_map(|shape| match &shape.shape {
                    egui::Shape::Rect(rect) if rect.fill == theme::palette().card => {
                        Some(rect.rect)
                    }
                    _ => None,
                })
                .unwrap();
            let line_height = message_shape.galley.rows[0].rect().height();
            assert_eq!(banner.x_range(), expected);
            assert!(
                banner.height() <= 3.0 * line_height + action_shape.galley.size().y + 48.0,
                "{scale}: {banner:?}"
            );
            assert!(action_shape.pos.x + action_shape.galley.size().x <= banner.right());
            output.textures_delta.clear();
        }
    }

    #[test]
    fn russian_error_banner_action_does_not_wrap() {
        let ctx = egui::Context::default();
        theme::apply(&ctx);
        let action = "Вернуть мои правки";
        let mut output = ctx.run_ui(
            egui::RawInput {
                screen_rect: Some(egui::Rect::from_min_size(
                    egui::Pos2::ZERO,
                    egui::vec2(640.0, 426.0),
                )),
                ..Default::default()
            },
            |ctx| {
                egui::CentralPanel::default().show(ctx, |ui| {
                    dismissible_error_with_action(
                        ui,
                        "Правила не применились: ядро не запустилось. Попробуйте ещё раз; если повторяется, соберите отчёт в Настройки › Служба и журнал. Вернули прежние.",
                        Some((action, true)),
                    );
                });
            },
        );
        let link = output
            .shapes
            .iter()
            .find_map(|shape| match &shape.shape {
                egui::Shape::Text(text) if text.galley.text() == action => Some(text),
                _ => None,
            })
            .unwrap();
        assert_eq!(link.galley.rows.len(), 1);
        output.textures_delta.clear();
    }

    #[test]
    fn single_line_error_banner_centers_text_with_dismiss_button() {
        let ctx = egui::Context::default();
        theme::apply(&ctx);
        let message = "Изменения не применены: служба закрыла соединение";
        let dismiss = tr!("dismiss");
        let mut expected = egui::Rangef::NOTHING;
        let mut output = ctx.run_ui(
            egui::RawInput {
                screen_rect: Some(egui::Rect::from_min_size(
                    egui::Pos2::ZERO,
                    egui::vec2(960.0, 400.0),
                )),
                ..Default::default()
            },
            |ctx| {
                egui::CentralPanel::default().show(ctx, |ui| {
                    expected = ui.available_rect_before_wrap().x_range();
                    dismissible_error(ui, message);
                });
            },
        );
        let banner = output
            .shapes
            .iter()
            .find_map(|shape| match &shape.shape {
                egui::Shape::Rect(rect) if rect.fill == theme::palette().card => Some(rect.rect),
                _ => None,
            })
            .unwrap();
        assert_eq!(banner.x_range(), expected);
        let text_center_y = |value: &str| {
            output
                .shapes
                .iter()
                .find_map(|shape| match &shape.shape {
                    egui::Shape::Text(text) if text.galley.text() == value => {
                        Some(text.pos.y + text.galley.size().y / 2.0)
                    }
                    _ => None,
                })
                .unwrap_or_else(|| panic!("missing text {value:?}"))
        };
        let banner = output
            .shapes
            .iter()
            .find_map(|shape| match &shape.shape {
                egui::Shape::Rect(rect) if rect.fill == theme::palette().card => Some(rect.rect),
                _ => None,
            })
            .unwrap();
        let mark_y = output
            .shapes
            .iter()
            .find_map(|shape| match &shape.shape {
                egui::Shape::Circle(circle)
                    if circle.stroke.color == theme::error() && circle.radius >= 5.0 =>
                {
                    Some(circle.center.y)
                }
                _ => None,
            })
            .expect("missing alert icon circle");
        let message_y = text_center_y(message);
        let dismiss_y = text_center_y(&dismiss);
        let banner_y = banner.center().y;
        assert!(
            (mark_y - message_y).abs() <= 1.0,
            "mark={mark_y}, message={message_y}"
        );
        assert!(
            (message_y - dismiss_y).abs() <= 1.0,
            "message={message_y}, dismiss={dismiss_y}"
        );
        assert!(
            (message_y - banner_y).abs() <= 1.0,
            "message={message_y}, banner={banner_y}"
        );
        output.textures_delta.clear();
    }
}
