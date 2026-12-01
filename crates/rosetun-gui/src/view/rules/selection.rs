use super::*;

pub(super) fn clear_selection_on_click_away(
    ctx: &egui::Context,
    state: &State,
    selection_regions: &[egui::Rect],
    actions: &mut Vec<Action>,
) {
    if state.rules.screen.selected_rules.is_empty()
        || state.rules.screen.name.is_some()
        || state.rules.screen.add.is_some()
        || state.rules.screen.delete_set.is_some()
        || state.rules.screen.templates_catalog.is_some()
        || state.rules.screen.group_selection.is_some()
        || state.rules.screen.group_editor.is_some()
        || state.rules.exchange.export.is_some()
        || state.rules.exchange.import.is_some()
        || state.rules.exchange.error.is_some()
        || egui::Popup::is_any_open(ctx)
        || ctx.dragged_id().is_some()
        || actions.iter().any(|action| {
            matches!(
                action,
                Action::Rules(
                    crate::state::RulesAction::OpenRulesExport(_)
                        | crate::state::RulesAction::ReadRulesImport(_)
                        | crate::state::RulesAction::SelectRule { .. }
                        | crate::state::RulesAction::DropRule(_, _)
                        | crate::state::RulesAction::DropRules(_, _)
                        | crate::state::RulesAction::MoveSelectedRulesToTop
                        | crate::state::RulesAction::MoveSelectedRulesToEnd
                        | crate::state::RulesAction::DeleteSelectedRules
                        | crate::state::RulesAction::OpenGroupSelection
                        | crate::state::RulesAction::AddRulesToGroup(_, _)
                        | crate::state::RulesAction::ToggleGroupExpanded(_)
                        | crate::state::RulesAction::ClearRuleSelection,
                )
            )
        })
    {
        return;
    }
    let click = ctx.input(|input| {
        input
            .pointer
            .primary_clicked()
            .then(|| input.pointer.interact_pos())
            .flatten()
    });
    if click.is_some_and(|pos| !selection_regions.iter().any(|rect| rect.contains(pos))) {
        actions.push(Action::Rules(crate::state::RulesAction::ClearRuleSelection));
    }
}

pub(super) fn selection_slot(
    ui: &mut egui::Ui,
    state: &State,
    check_line: Option<crate::state::CheckLine>,
    actions: &mut Vec<Action>,
) -> egui::Response {
    ui.allocate_ui_with_layout(
        egui::vec2(ui.available_width(), 38.0),
        egui::Layout::left_to_right(egui::Align::Center),
        |ui| {
            ui.set_min_height(38.0);
            if state.rules.screen.selected_rules.len() >= 2 {
                selection_toolbar(ui, state, actions);
            } else if let Some(line) = check_line {
                check::check_result(ui, line, actions);
            } else {
                ui.add(
                    egui::Label::new(
                        RichText::new(tr!("order-hint"))
                            .small()
                            .color(theme::palette().text_dim),
                    )
                    .wrap(),
                );
            }
        },
    )
    .response
}

fn selection_toolbar(ui: &mut egui::Ui, state: &State, actions: &mut Vec<Action>) {
    let can_edit = state.can_edit_rules();
    let can_move = can_edit && !state.rules.screen.filter.is_active();
    let count = state.rules.screen.selected_rules.len();
    ui.label(RichText::new(i18n::selected_rule_count(count)).color(theme::palette().text_muted));
    if widgets::outline_button_compact(ui, &tr!("group-selected"), can_edit).clicked() {
        actions.push(Action::Rules(crate::state::RulesAction::OpenGroupSelection));
    }
    for (label, action) in [
        (
            tr!("move-selected-to-top"),
            Action::Rules(crate::state::RulesAction::MoveSelectedRulesToTop),
        ),
        (
            tr!("move-to-end"),
            Action::Rules(crate::state::RulesAction::MoveSelectedRulesToEnd),
        ),
    ] {
        let button = widgets::outline_button_compact(ui, &label, can_move);
        let button = if state.rules.screen.filter.is_active() {
            button.on_hover_text(tr!("reorder-disabled"))
        } else {
            button
        };
        if button.clicked() {
            actions.push(action);
        }
    }
    let delete = ui
        .scope(|ui| {
            ui.visuals_mut().override_text_color = Some(if can_edit {
                theme::error()
            } else {
                theme::disabled()
            });
            widgets::outline_button_compact(ui, &tr!("delete"), can_edit)
        })
        .inner;
    if delete.clicked() {
        actions.push(Action::Rules(
            crate::state::RulesAction::DeleteSelectedRules,
        ));
    }
}

pub(super) fn selection_shortcuts(
    ctx: &egui::Context,
    state: &State,
    text_edit_focused: bool,
    actions: &mut Vec<Action>,
) {
    // A text field keeps Ctrl+Z for its own text; a dialog or menu keeps the keys.
    if text_edit_focused
        || state.rules.screen.name.is_some()
        || state.rules.screen.add.is_some()
        || state.rules.screen.delete_set.is_some()
        || state.rules.screen.templates_catalog.is_some()
        || state.rules.screen.group_selection.is_some()
        || state.rules.screen.group_editor.is_some()
        || state.rules.exchange.export.is_some()
        || state.rules.exchange.import.is_some()
        || state.rules.exchange.error.is_some()
        || ctx.memory(egui::Memory::top_modal_layer).is_some()
        || egui::Popup::is_any_open(ctx)
    {
        return;
    }
    let selected = !state.rules.screen.selected_rules.is_empty();
    let pressed = |modifiers, key| ctx.input_mut(|input| input.consume_key(modifiers, key));
    let redo = egui::Modifiers::COMMAND | egui::Modifiers::SHIFT;
    if pressed(redo, egui::Key::Z) || pressed(egui::Modifiers::COMMAND, egui::Key::Y) {
        actions.push(Action::Rules(crate::state::RulesAction::RedoRules));
    } else if pressed(egui::Modifiers::COMMAND, egui::Key::Z) {
        actions.push(Action::Rules(crate::state::RulesAction::UndoRules));
    } else if pressed(egui::Modifiers::COMMAND, egui::Key::A) {
        actions.push(Action::Rules(crate::state::RulesAction::SelectVisibleRules));
    } else if selected && pressed(egui::Modifiers::NONE, egui::Key::Escape) {
        actions.push(Action::Rules(crate::state::RulesAction::ClearRuleSelection));
    } else if selected && pressed(egui::Modifiers::NONE, egui::Key::ArrowDown) {
        actions.push(Action::Rules(
            crate::state::RulesAction::StepRuleSelection { down: true },
        ));
    } else if selected && pressed(egui::Modifiers::NONE, egui::Key::ArrowUp) {
        actions.push(Action::Rules(
            crate::state::RulesAction::StepRuleSelection { down: false },
        ));
    } else if selected
        && state.can_edit_rules()
        && pressed(egui::Modifiers::NONE, egui::Key::Delete)
    {
        actions.push(Action::Rules(
            crate::state::RulesAction::DeleteSelectedRules,
        ));
    }
}
