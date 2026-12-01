use super::table::TargetChoice;
use super::*;

pub(crate) fn name_dialog(ctx: &egui::Context, state: &mut State, actions: &mut Vec<Action>) {
    let Some(dialog) = &mut state.rules.screen.name else {
        return;
    };
    let busy = state.operations.rules_edit;
    let (title, submit) = match dialog.kind {
        NameDialogKind::Create => (tr!("create-rule-set"), tr!("create-rule-set")),
        NameDialogKind::Rename(_) => (tr!("rename-rule-set"), tr!("rename")),
    };
    let choice = widgets::name_modal(
        ctx,
        widgets::NameModal {
            id: "rule_set_name",
            title,
            label: tr!("set-name"),
            submit,
            name: &mut dialog.name,
            focus: &mut dialog.focus,
            error: &mut dialog.error,
            busy,
            char_limit: None,
        },
    );
    match choice {
        widgets::ModalChoice::Cancel => {
            actions.push(Action::Rules(crate::state::RulesAction::CancelSetName));
        }
        widgets::ModalChoice::Confirm => {
            actions.push(Action::Rules(crate::state::RulesAction::SubmitSetName));
        }
        widgets::ModalChoice::None => {}
    }
}

pub(crate) fn delete_dialog(ctx: &egui::Context, state: &State, actions: &mut Vec<Action>) {
    let Some(id) = &state.rules.screen.delete_set else {
        return;
    };
    let busy = state.operations.rules_edit;
    let choice = widgets::confirm_modal(
        ctx,
        widgets::ConfirmModal {
            id: "delete_rules",
            title: tr!("delete-rule-set"),
            cancel: tr!("cancel"),
            confirm: tr!("delete"),
            busy,
            confirm_enabled: !busy,
            width: widgets::DialogWidth::Standard,
        },
        |ui| {
            if let Some(set) = state.config.rule_sets.iter().find(|set| &set.id == id) {
                ui.label(state.text(&set.name));
            }
            ui.add(egui::Label::new(tr!("delete-rule-set-detail")).wrap());
            if state.config.active_rule_set.as_ref() == Some(id) {
                ui.add(
                    egui::Label::new(
                        RichText::new(tr!("delete-active-rule-set-warning")).color(theme::error()),
                    )
                    .wrap(),
                );
            }
        },
    );
    match choice {
        widgets::ModalChoice::Cancel => {
            actions.push(Action::Rules(crate::state::RulesAction::CancelDeleteSet));
        }
        widgets::ModalChoice::Confirm => {
            actions.push(Action::Rules(crate::state::RulesAction::ConfirmDeleteSet));
        }
        widgets::ModalChoice::None => {}
    }
}

pub(crate) fn group_selection_dialog(
    ctx: &egui::Context,
    state: &mut State,
    actions: &mut Vec<Action>,
) {
    if state.rules.screen.group_selection.is_none() {
        return;
    }
    let busy = state.operations.rules_edit;
    let target_choices = table::rule_target_choices(&state.config);
    let exits = state.config.exits.clone();
    let Some(dialog) = &mut state.rules.screen.group_selection else {
        return;
    };
    let mut choice = widgets::ModalChoice::None;
    let mut submitted_by_enter = false;
    let response =
        widgets::Dialog::new("group_selection", widgets::DialogWidth::Standard).show(ctx, |ui| {
            ui.heading(tr!("group-create-title"));
            ui.add_space(theme::space::M);
            ui.label(
                RichText::new(tr!("group-name-label"))
                    .small()
                    .color(theme::palette().text_muted),
            );
            ui.add_space(theme::space::XS);
            let input_id = ui.scope_id().with("group_selection_name");
            let field = ui.add(
                widgets::TextField::new(&mut dialog.name)
                    .id(input_id)
                    .hint(&tr!("group-name-hint"))
                    .char_limit(rosetun_config::RULE_GROUP_NAME_LIMIT)
                    .invalid(dialog.error.is_some())
                    .enabled(!busy),
            );
            if field.changed() {
                dialog.error = None;
            }
            if std::mem::take(&mut dialog.focus) {
                field.request_focus();
            }
            let can_submit = !busy && !dialog.name.trim().is_empty();
            if can_submit
                && field.lost_focus()
                && ui.input(|input| input.key_pressed(egui::Key::Enter))
            {
                submitted_by_enter = true;
            }
            ui.add_space(theme::space::M);
            ui.label(
                RichText::new(tr!("where-to-route"))
                    .small()
                    .color(theme::palette().text_muted),
            );
            ui.add_space(theme::space::XS);
            if let Some(target) = table::target_field(
                ui,
                "group_selection_target",
                &TargetChoice::of(dialog.target.clone(), &exits),
                &target_choices,
                !busy,
            ) {
                dialog.target = target;
            }
            if dialog.mixed_targets {
                ui.add_space(theme::space::XS);
                ui.add(
                    egui::Label::new(
                        RichText::new(tr!("group-mixed-target-hint"))
                            .small()
                            .color(theme::palette().text_dim),
                    )
                    .wrap(),
                );
            }
            if let Some(error) = &dialog.error {
                ui.add_space(theme::space::S);
                ui.add(egui::Label::new(RichText::new(error).small().color(theme::error())).wrap());
            }
            let footer = widgets::DialogFooter::new(
                if busy {
                    tr!("saving")
                } else {
                    tr!("group-create-confirm")
                },
                tr!("cancel"),
            )
            .primary_enabled(can_submit)
            .busy(busy);
            choice = widgets::dialog_footer(ui, footer).choice().into();
        });
    if submitted_by_enter {
        choice = widgets::ModalChoice::Confirm;
    } else if choice == widgets::ModalChoice::None && !busy && response.should_close() {
        choice = widgets::ModalChoice::Cancel;
    }
    match choice {
        widgets::ModalChoice::Cancel => actions.push(Action::Rules(
            crate::state::RulesAction::CancelGroupSelection,
        )),
        widgets::ModalChoice::Confirm => actions.push(Action::Rules(
            crate::state::RulesAction::SubmitGroupSelection,
        )),
        widgets::ModalChoice::None => {}
    }
}
