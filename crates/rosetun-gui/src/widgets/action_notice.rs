use eframe::egui::{self, RichText};

use super::{link_body, modal_frame};
use crate::{motion, theme};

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
const NOTICE_SLIDE_OFFSET: f32 = theme::space::M;

#[derive(Clone)]
struct CachedAction {
    label: String,
    hint: Option<String>,
}

#[derive(Clone)]
struct CachedNotice {
    text: String,
    actions: Vec<CachedAction>,
    last_frame: u64,
}

pub(crate) fn pending_notice(
    ctx: &egui::Context,
    notice: Option<PendingNotice<'_>>,
    reduce_motion: bool,
) -> Option<PendingNoticeClick> {
    let Some(notice) = notice else {
        let _ = action_notice(ctx, BOTTOM_NOTICE_ID, None, reduce_motion);
        return None;
    };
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
    action_notice(
        ctx,
        BOTTOM_NOTICE_ID,
        Some((notice.text, &actions)),
        reduce_motion,
    )
    .map(|index| slots[index])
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
/// "Rule deleted · Undo · Apply". Smoothly fades and slides in on appear and
/// out when `content` becomes `None`. Returns the index of the clicked action.
fn action_notice(
    ctx: &egui::Context,
    id: &str,
    content: Option<(&str, &[NoticeAction<'_>])>,
    reduce_motion: bool,
) -> Option<usize> {
    let base_id = egui::Id::unique(id);
    let anim_id = base_id.with("visibility");
    let cache_id = base_id.with("cache");
    let frame_nr = ctx.cumulative_frame_nr();
    let duration = motion::duration(motion::NORMAL, reduce_motion);

    let (visible, cached_fallback) = match content {
        Some((text, actions)) => {
            let snapshot = CachedNotice {
                text: text.to_owned(),
                actions: actions
                    .iter()
                    .map(|action| CachedAction {
                        label: action.label.to_owned(),
                        hint: action.hint.map(str::to_owned),
                    })
                    .collect(),
                last_frame: frame_nr,
            };
            ctx.data_mut(|data| data.insert_temp(cache_id, snapshot));
            (true, None)
        }
        None => {
            let stored = ctx.data(|data| data.get_temp::<CachedNotice>(cache_id));
            match stored {
                Some(mut cached) if frame_nr <= cached.last_frame.saturating_add(1) => {
                    cached.last_frame = frame_nr;
                    ctx.data_mut(|data| data.insert_temp(cache_id, cached.clone()));
                    (false, Some(cached))
                }
                _ => {
                    ctx.data_mut(|data| data.remove::<CachedNotice>(cache_id));
                    let _ = ctx.animate_bool_with_time_and_easing(
                        anim_id,
                        false,
                        0.0,
                        motion::ease_out,
                    );
                    return None;
                }
            }
        }
    };

    let progress =
        ctx.animate_bool_with_time_and_easing(anim_id, visible, duration, motion::ease_out);
    if progress <= 0.0 {
        if !visible {
            ctx.data_mut(|data| data.remove::<CachedNotice>(cache_id));
        }
        return None;
    }

    let borrowed_actions: Vec<NoticeAction<'_>>;
    let (text, actions): (&str, &[NoticeAction<'_>]) = match content {
        Some((text, actions)) => (text, actions),
        None => {
            let cached = cached_fallback.as_ref()?;
            borrowed_actions = cached
                .actions
                .iter()
                .map(|action| NoticeAction {
                    label: &action.label,
                    hint: action.hint.as_deref(),
                    enabled: false,
                })
                .collect();
            (&cached.text, &borrowed_actions)
        }
    };

    let frame =
        modal_frame().inner_margin(theme::margin::symmetric(theme::space::XL, theme::space::L));
    let total_size = measure_notice_size(ctx, text, actions) + frame.total_margin().sum();
    let viewport = ctx.content_rect();
    let slide_y = if reduce_motion {
        0.0
    } else {
        (1.0 - progress) * NOTICE_SLIDE_OFFSET
    };
    let pos = egui::pos2(
        (viewport.center().x - total_size.x / 2.0).max(viewport.left() + theme::space::L),
        viewport.bottom() - theme::space::XL - total_size.y + slide_y,
    );
    let clicked = egui::Area::new(base_id)
        .fixed_pos(pos)
        .default_size(total_size)
        .order(egui::Order::Foreground)
        .movable(false)
        .interactable(visible)
        .fade_in(false)
        .show(ctx, |ui| {
            if progress < 1.0 {
                ui.multiply_opacity(progress);
            }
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
        .inner;
    visible.then_some(clicked).flatten()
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
            if let Some(index) = action_notice(
                ui.ctx(),
                "test_notice",
                Some(("Rule deleted", &actions)),
                false,
            ) {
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
                action_notice(ctx, "same_pill", Some(("Short", &[])), false);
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
                Some(("Changes apply when you leave this tab", &actions)),
                false,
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

    #[test]
    fn notice_fades_and_slides_out_when_dismissed() {
        fn find_pill_rect(shape: &egui::Shape) -> Option<egui::Rect> {
            match shape {
                egui::Shape::Rect(rect) if rect.fill.a() > 0 && rect.rect.width() > 40.0 => {
                    Some(rect.rect)
                }
                egui::Shape::Vec(shapes) => shapes.iter().find_map(find_pill_rect),
                _ => None,
            }
        }

        let ctx = egui::Context::default();
        theme::apply(&ctx);
        let screen_size = egui::vec2(800.0, 600.0);
        let input_at = |time: f64| egui::RawInput {
            screen_rect: Some(egui::Rect::from_min_size(egui::Pos2::ZERO, screen_size)),
            time: Some(time),
            ..egui::RawInput::default()
        };

        // Settle initial visible state at t=0.0 and t=0.016.
        let mut visible_rect = egui::Rect::NOTHING;
        for t in [0.0, 0.016] {
            let mut out = ctx.run_ui(input_at(t), |ctx| {
                action_notice(ctx, "fade_pill", Some(("Saved", &[])), false);
            });
            out.textures_delta.clear();
            if let Some(rect) = out.shapes.iter().find_map(|s| find_pill_rect(&s.shape)) {
                visible_rect = rect;
            }
        }
        assert!(
            visible_rect != egui::Rect::NOTHING,
            "visible pill should be drawn"
        );

        // Dismiss at t=0.05 (mid-animation) — still drawn, slid downward.
        let mut out_mid = ctx.run_ui(input_at(0.05), |ctx| {
            action_notice(ctx, "fade_pill", None, false);
        });
        out_mid.textures_delta.clear();
        let mid_rect = out_mid
            .shapes
            .iter()
            .find_map(|s| find_pill_rect(&s.shape))
            .expect("fading-out pill should still be drawn mid-transition");
        assert!(
            mid_rect.top() >= visible_rect.top(),
            "dismissed pill should slide down: visible={visible_rect:?}, mid={mid_rect:?}"
        );

        // Past motion::NORMAL at t=1.0 — completely gone.
        let mut out_done = ctx.run_ui(input_at(1.0), |ctx| {
            action_notice(ctx, "fade_pill", None, false);
        });
        out_done.textures_delta.clear();
        assert!(
            out_done
                .shapes
                .iter()
                .find_map(|s| find_pill_rect(&s.shape))
                .is_none(),
            "pill should be gone after fade-out completes"
        );
    }
}
