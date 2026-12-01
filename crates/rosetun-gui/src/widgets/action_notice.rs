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

/// A short notice at the bottom of the window with actions after it, as
/// "Rule deleted · Undo · Apply". Returns the index of the clicked action.
fn action_notice(
    ctx: &egui::Context,
    id: &str,
    text: &str,
    actions: &[NoticeAction<'_>],
) -> Option<usize> {
    egui::Area::new(egui::Id::unique(id))
        .anchor(
            egui::Align2::CENTER_BOTTOM,
            egui::vec2(0.0, -theme::space::XL),
        )
        .order(egui::Order::Foreground)
        .movable(false)
        .fade_in(false)
        .show(ctx, |ui| {
            modal_frame()
                .inner_margin(theme::margin::symmetric(theme::space::XL, theme::space::L))
                .show(ui, |ui| {
                    ui.horizontal(|ui| {
                        ui.spacing_mut().item_spacing.x = 0.0;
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
}
