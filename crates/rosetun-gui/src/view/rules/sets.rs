use super::*;

pub(super) fn set_controls(ui: &mut egui::Ui, state: &State, actions: &mut Vec<Action>) {
    let Some(set) = state.selected_rules() else {
        return;
    };
    let active = state.config.active_rule_set.as_ref() == Some(&set.id);
    ui.horizontal(|ui| {
        set_picker(ui, state, set, actions);
        let menu =
            icons::icon_button_sized(ui, Icon::More, true, 38.0).on_hover_text(tr!("more-actions"));
        widgets::menu_popup(&menu).show(|ui| {
            let commands = [
                (
                    format!(
                        "{}: {}",
                        tr!("rules-transfer-export"),
                        tr!("rules-transfer-all")
                    ),
                    Action::Rules(crate::state::RulesAction::OpenRulesExport(false)),
                    state.can_edit_rules(),
                ),
                (
                    format!(
                        "{}: {}",
                        tr!("rules-transfer-export"),
                        tr!("rules-transfer-selected")
                    ),
                    Action::Rules(crate::state::RulesAction::OpenRulesExport(true)),
                    state.can_edit_rules() && !state.rules.screen.selected_rules.is_empty(),
                ),
                (
                    format!(
                        "{}: {}",
                        tr!("rules-transfer-import"),
                        tr!("rules-transfer-clipboard")
                    ),
                    Action::Rules(crate::state::RulesAction::ReadRulesImport(false)),
                    state.can_edit_rules(),
                ),
                #[cfg(any(windows, target_os = "linux"))]
                (
                    format!(
                        "{}: {}",
                        tr!("rules-transfer-import"),
                        tr!("rules-transfer-file")
                    ),
                    Action::Rules(crate::state::RulesAction::ReadRulesImport(true)),
                    state.can_edit_rules(),
                ),
            ];
            let labels = [
                tr!("make-active"),
                tr!("new-set"),
                tr!("rename"),
                tr!("delete"),
            ];
            let mut menu_labels: Vec<_> = labels.iter().map(String::as_str).collect();
            menu_labels.extend(commands.iter().map(|(label, _, _)| label.as_str()));
            widgets::menu_content_width(ui, &menu_labels, widgets::MenuWidth::Wide.points());
            if !active
                && widgets::menu_item(
                    ui,
                    widgets::MenuItem {
                        label: &tr!("make-active"),
                        enabled: state.can_edit_rules(),
                        selected: false,
                        danger: false,
                        note: None,
                    },
                )
                .clicked()
            {
                actions.push(Action::Connection(
                    crate::state::ConnectionAction::SelectRuleSet(Some(set.id.clone())),
                ));
                ui.close();
            }
            if widgets::menu_item(
                ui,
                widgets::MenuItem {
                    label: &tr!("new-set"),
                    enabled: state.can_edit_rules(),
                    selected: false,
                    danger: false,
                    note: None,
                },
            )
            .clicked()
            {
                actions.push(Action::Rules(crate::state::RulesAction::OpenCreateSet));
                ui.close();
            }
            if widgets::menu_item(
                ui,
                widgets::MenuItem {
                    label: &tr!("rename"),
                    enabled: state.can_edit_rules(),
                    selected: false,
                    danger: false,
                    note: None,
                },
            )
            .clicked()
            {
                actions.push(Action::Rules(crate::state::RulesAction::OpenRenameSet));
                ui.close();
            }
            ui.separator();
            for (label, action, enabled) in commands {
                if widgets::menu_item(
                    ui,
                    widgets::MenuItem {
                        label: &label,
                        enabled,
                        selected: false,
                        danger: false,
                        note: None,
                    },
                )
                .clicked()
                {
                    actions.push(action);
                    ui.close();
                }
            }
            ui.separator();
            if widgets::menu_item(
                ui,
                widgets::MenuItem {
                    label: &tr!("delete"),
                    enabled: state.can_edit_rules(),
                    selected: false,
                    danger: true,
                    note: None,
                },
            )
            .clicked()
            {
                actions.push(Action::Rules(crate::state::RulesAction::RequestDeleteSet));
                ui.close();
            }
        });
    });
}

fn set_picker(ui: &mut egui::Ui, state: &State, set: &RuleSet, actions: &mut Vec<Action>) {
    let name = state.text(&set.name);
    let font = egui::FontId::new(
        egui::TextStyle::Body.resolve(ui.style()).size,
        egui::FontFamily::Name(theme::UI_SEMIBOLD.into()),
    );
    let name_width = ui
        .painter()
        .layout_no_wrap(name.clone(), font.clone(), theme::palette().text)
        .size()
        .x
        .min(260.0);
    let active = state.config.active_rule_set.as_ref() == Some(&set.id);
    let active_width = if active {
        ui.painter()
            .layout_no_wrap(
                tr!("active").to_owned(),
                egui::TextStyle::Small.resolve(ui.style()),
                theme::palette().accent_light,
            )
            .size()
            .x
            + 12.0
    } else {
        0.0
    };
    let width = (12.0 + name_width + active_width + 36.0).max(220.0);
    let response = ui
        .scope_builder(egui::UiBuilder::new().sense(egui::Sense::click()), |ui| {
            ui.style_mut().interaction.selectable_labels = false;
            let (rect, _) = ui.allocate_exact_size(egui::vec2(width, 38.0), egui::Sense::hover());
            let painter = ui.painter();
            painter.rect_filled(
                rect,
                theme::RADIUS,
                if ui.response().hovered() {
                    theme::palette().border
                } else {
                    theme::palette().input
                },
            );
            painter.rect_stroke(
                rect,
                theme::RADIUS,
                Stroke::new(theme::stroke::HAIRLINE, theme::palette().border_strong),
                egui::StrokeKind::Inside,
            );
            let center_y = rect.center().y;
            let left = rect.left() + 12.0;
            let name_left = left;
            let galley =
                egui::WidgetText::from(RichText::new(name).font(font).color(theme::palette().text))
                    .into_galley(
                        ui,
                        Some(egui::TextWrapMode::Truncate),
                        name_width,
                        egui::TextStyle::Body,
                    );
            painter.galley(
                egui::pos2(name_left, center_y - galley.size().y / 2.0),
                galley,
                theme::palette().text,
            );
            let icon_right = 18.0;
            if active {
                painter.text(
                    egui::pos2(rect.right() - 10.0 - icon_right, center_y),
                    egui::Align2::RIGHT_CENTER,
                    tr!("active"),
                    egui::TextStyle::Small.resolve(ui.style()),
                    theme::palette().accent_light,
                );
            }
            icons::paint(
                painter,
                egui::pos2(rect.right() - icon_right, center_y),
                Icon::Chevron { open: 1.0 },
                theme::palette().text_dim,
            );
        })
        .response
        .on_hover_cursor(egui::CursorIcon::PointingHand);
    widgets::menu_popup(&response).show(|ui| {
        let inner_width = (width - ui.spacing().menu_margin.sum().x).max(0.0);
        ui.set_min_width(inner_width);
        for item in &state.config.rule_sets {
            let selected = item.id == set.id;
            let is_active = state.config.active_rule_set.as_ref() == Some(&item.id);
            if widgets::menu_item(
                ui,
                widgets::MenuItem {
                    label: &state.text(&item.name),
                    enabled: true,
                    selected,
                    danger: false,
                    note: is_active.then_some(tr!("active")).as_deref(),
                },
            )
            .clicked()
            {
                actions.push(Action::Rules(crate::state::RulesAction::ChooseRuleSet(
                    item.id.clone(),
                )));
                ui.close();
            }
        }
    });
}
