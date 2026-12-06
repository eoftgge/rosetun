use eframe::egui::{self, RichText};

use super::{link_body, modal_frame};
use crate::theme;

pub(crate) struct NoticeAction<'a> {
    pub(crate) label: &'a str,
    pub(crate) hint: Option<&'a str>,
    pub(crate) enabled: bool,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum PendingNoticeClick {
    Apply,
    Secondary,
}

/// Standardized bottom notice for pending changes. Actions always appear in a
/// fixed order: primary apply first, then the secondary undo/revert action.
pub(crate) struct PendingNotice<'a> {
    pub(crate) text: &'a str,
    pub(crate) apply: Option<NoticeAction<'a>>,
    pub(crate) secondary: Option<NoticeAction<'a>>,
}

const BOTTOM_NOTICE_ID: &str = "bottom_action_notice";

pub(crate) fn pending_notice(
    ctx: &egui::Context,
    notice: PendingNotice<'_>,
) -> Option<PendingNoticeClick> {
    let mut actions = Vec::with_capacity(2);
    let mut slots = Vec::with_capacity(2);
    if let Some(apply) = notice.apply {
        actions.push(apply);
        slots.push(PendingNoticeClick::Apply);
    }
    if let Some(secondary) = notice.secondary {
        actions.push(secondary);
        slots.push(PendingNoticeClick::Secondary);
    }
    action_notice(ctx, BOTTOM_NOTICE_ID, notice.text, &actions).map(|index| slots[index])
}

/// Measures the inner content size of a bottom notice so its `Area` can be
/// centered on the very first frame after appearing or changing text without
/// waiting a frame for `Area`'s cached size to catch up.
fn measure_notice_size(
    ctx: &egui::Context,
    text: &str,
    actions: &[NoticeAction<'_>],
) -> egui::Vec2 {
    let body_font = egui::FontId::proportional(theme::font::BODY);
    let link_font = theme::font::semibold(theme::font::BODY);
    let min_height = ctx.global_style().spacing.interact_size.y.max(14.0);
    ctx.fonts_mut(|fonts| {
        let text_galley =
            fonts.layout_no_wrap(text.to_owned(), body_font, egui::Color32::PLACEHOLDER);
        let mut width = text_galley.size().x;
        let mut height = text_galley.size().y.max(min_height);
        for action in actions {
            let action_galley = fonts.layout_no_wrap(
                action.label.to_owned(),
                link_font.clone(),
                egui::Color32::PLACEHOLDER,
            );
            width += theme::space::M
                + theme::stroke::HAIRLINE
                + theme::space::M
                + action_galley.size().x;
            height = height.max(action_galley.size().y);
        }
        egui::vec2(width, height)
    })
}

/// A short notice at the bottom of the window with actions after it, as
/// "Rule deleted · Undo · Apply". Returns the index of the clicked action.
fn action_notice(
    ctx: &egui::Context,
    id: &str,
    text: &str,
    actions: &[NoticeAction<'_>],
) -> Option<usize> {
    let frame =
        modal_frame().inner_margin(theme::margin::symmetric(theme::space::XL, theme::space::L));
    let total_size = measure_notice_size(ctx, text, actions) + frame.total_margin().sum();
    let viewport = ctx.content_rect();
    let pos = egui::pos2(
        (viewport.center().x - total_size.x / 2.0).max(viewport.left() + theme::space::L),
        viewport.bottom() - theme::space::XL - total_size.y,
    );
    egui::Area::new(egui::Id::unique(id))
        .fixed_pos(pos)
        .default_size(total_size)
        .order(egui::Order::Foreground)
        .movable(false)
        .fade_in(false)
        .show(ctx, |ui| {
            frame
                .show(ui, |ui| {
                    ui.horizontal(|ui| {
                        ui.spacing_mut().item_spacing.x = 0.0;
                        ui.style_mut().wrap_mode = Some(egui::TextWrapMode::Extend);
                        let palette = theme::palette();
                        ui.label(
                            RichText::new(text)
                                .size(theme::font::BODY)
                                .color(palette.text),
                        );
                        let mut clicked = None;
                        for (index, action) in actions.iter().enumerate() {
                            ui.add_space(theme::space::M);
                            let (sep, _) = ui.allocate_exact_size(
                                egui::vec2(theme::stroke::HAIRLINE, 14.0),
                                egui::Sense::hover(),
                            );
                            ui.painter().vline(
                                sep.center().x,
                                sep.y_range(),
                                egui::Stroke::new(theme::stroke::HAIRLINE, palette.border_strong),
                            );
                            ui.add_space(theme::space::M);
                            let response = link_body(ui, action.label, action.enabled);
                            let response = match action.hint {
                                Some(hint) => response.on_hover_text(hint),
                                None => response,
                            };
                            if response.clicked() {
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
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::test_ui::TestScreen;

    #[test]
    fn each_action_after_the_text_reports_its_own_click() {
        let mut screen = TestScreen::new(egui::vec2(800.0, 600.0));
        let mut clicked = Vec::new();
        let mut show = |ui: &mut egui::Ui| {
            let actions = [
                NoticeAction {
                    label: "Undo",
                    hint: None,
                    enabled: true,
                },
                NoticeAction {
                    label: "Apply",
                    hint: Some("Restarts the tunnel"),
                    enabled: true,
                },
            ];
            if let Some(index) = action_notice(ui.ctx(), "test_notice", "Rule deleted", &actions) {
                clicked.push(index);
            }
        };
        let shown = screen.settle(&mut show);
        let left = |label: &str| {
            shown.iter().find(|(text, _)| text == label).map_or_else(
                || panic!("no {label:?} in {shown:?}"),
                |(_, rect)| rect.left(),
            )
        };
        assert!(left("Rule deleted") < left("Undo"));
        assert!(left("Undo") < left("Apply"));

        screen.click_text("Apply", &mut show);
        assert_eq!(clicked, [1]);
    }

    #[test]
    fn switching_notice_text_stays_centered_on_the_first_frame() {
        fn find_modal_rect(shape: &egui::Shape) -> Option<egui::Rect> {
            match shape {
                egui::Shape::Rect(rect) if rect.fill == theme::palette().modal => Some(rect.rect),
                egui::Shape::Vec(shapes) => shapes.iter().find_map(find_modal_rect),
                _ => None,
            }
        }

        let ctx = egui::Context::default();
        theme::apply(&ctx);
        let screen_size = egui::vec2(960.0, 640.0);
        let input = || egui::RawInput {
            screen_rect: Some(egui::Rect::from_min_size(egui::Pos2::ZERO, screen_size)),
            ..egui::RawInput::default()
        };
        let pill_rect = |output: &egui::FullOutput| {
            output
                .shapes
                .iter()
                .find_map(|shape| find_modal_rect(&shape.shape))
                .expect("notice pill background")
        };

        let mut short_rect = egui::Rect::NOTHING;
        for _ in 0..2 {
            let mut output = ctx.run_ui(input(), |ctx| {
                action_notice(ctx, "same_pill", "Short", &[]);
            });
            output.textures_delta.clear();
            if let Some(rect) = output
                .shapes
                .iter()
                .find_map(|shape| find_modal_rect(&shape.shape))
            {
                short_rect = rect;
            }
        }
        assert!(
            short_rect != egui::Rect::NOTHING,
            "short notice pill should be painted"
        );
        assert!(
            (short_rect.center().x - screen_size.x / 2.0).abs() <= 1.0,
            "short pill not centered: {short_rect:?}"
        );

        let actions = [
            NoticeAction {
                label: "Apply now",
                hint: None,
                enabled: true,
            },
            NoticeAction {
                label: "Revert",
                hint: None,
                enabled: true,
            },
        ];
        let mut output = ctx.run_ui(input(), |ctx| {
            action_notice(
                ctx,
                "same_pill",
                "Changes apply when you leave this tab",
                &actions,
            );
        });
        output.textures_delta.clear();
        let long_rect = pill_rect(&output);
        assert!(
            long_rect.width() > short_rect.width() + 100.0,
            "expected a much wider second pill: short={short_rect:?}, long={long_rect:?}"
        );
        assert!(
            (long_rect.center().x - screen_size.x / 2.0).abs() <= 1.5,
            "long pill jumped off-center on first frame: {long_rect:?}"
        );
    }
}
