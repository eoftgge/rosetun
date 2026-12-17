use eframe::egui;
use rosetun_config::{ListSource, RuleMatcher, rules_exchange::Warning};

use crate::state::{Action, State};
use crate::{theme, widgets};

/// Leave room for the export choices even when many hosts are listed.
const EXPORT_HOSTS_MAX_HEIGHT: f32 = 4.0 * theme::space::XXL;

pub(crate) fn show(ctx: &egui::Context, state: &mut State, actions: &mut Vec<Action>) {
    let busy = state.rules.exchange.busy;
    let destinations: Vec<_> = state
        .config
        .rule_sets
        .iter()
        .map(|set| (set.id.clone(), state.text(&set.name)))
        .collect();
    if let Some(export) = &mut state.rules.exchange.export {
        let urls = !export.hosts.is_empty();
        let mut choice = widgets::FooterChoice::None;
        let response =
            widgets::Dialog::new("rules_export", widgets::DialogWidth::Standard).show(ctx, |ui| {
                ui.heading(tr!("rules-transfer-export"));
                ui.label(&export.name);
                ui.add_space(theme::space::M);
                ui.label(if export.selected.is_some() {
                    tr!("rules-transfer-selected")
                } else {
                    tr!("rules-transfer-all")
                });
                ui.add_space(theme::space::M);
                #[cfg(any(windows, target_os = "linux"))]
                if let Some(file) = widgets::segmented(
                    ui,
                    "rules_export_destination",
                    export.file,
                    &[
                        (true, tr!("rules-transfer-to-file")),
                        (false, tr!("rules-transfer-to-clipboard")),
                    ],
                    false,
                    !busy,
                ) {
                    export.file = file;
                }
                if urls {
                    ui.add_space(theme::space::L);
                    ui.label(tr!("rules-transfer-url-warning"));
                    egui::ScrollArea::vertical()
                        .id_salt("rules_export_hosts")
                        .max_height(EXPORT_HOSTS_MAX_HEIGHT)
                        .auto_shrink([false, true])
                        .show(ui, |ui| {
                            ui.horizontal_wrapped(|ui| {
                                ui.spacing_mut().item_spacing = egui::Vec2::splat(theme::space::XS);
                                for host in &export.hosts {
                                    widgets::text_chip(
                                        ui,
                                        host,
                                        theme::palette().text,
                                        egui::Sense::hover(),
                                        false,
                                    );
                                }
                            });
                        });
                }
                let mut footer = widgets::DialogFooter::new(
                    if urls {
                        tr!("rules-transfer-include")
                    } else {
                        tr!("rules-transfer-export")
                    },
                    tr!("cancel"),
                )
                .busy(busy);
                if urls {
                    footer = footer.other(tr!("rules-transfer-without"));
                }
                choice = widgets::dialog_footer(ui, footer).choice();
            });
        if response.should_close() && choice == widgets::FooterChoice::None {
            choice = widgets::FooterChoice::Cancel;
        }
        match choice {
            widgets::FooterChoice::Primary => actions.push(Action::Rules(
                crate::state::RulesAction::ConfirmRulesExport(urls),
            )),
            widgets::FooterChoice::Other => actions.push(Action::Rules(
                crate::state::RulesAction::ConfirmRulesExport(false),
            )),
            widgets::FooterChoice::Cancel => actions.push(Action::Rules(
                crate::state::RulesAction::CancelRulesExchange,
            )),
            widgets::FooterChoice::None => {}
        }
    } else if let Some(import) = &mut state.rules.exchange.import {
        let mut choice = widgets::FooterChoice::None;
        let response =
            widgets::Dialog::new("rules_import", widgets::DialogWidth::Standard).show(ctx, |ui| {
                ui.heading(tr!("rules-transfer-preview"));
                let selected = import
                    .destination
                    .as_ref()
                    .and_then(|id| destinations.iter().find(|(set_id, _)| set_id == id))
                    .map_or_else(|| tr!("new-set"), |(_, name)| name.clone());
                let mut destination = import.destination.clone();
                ui.label(tr!("rules-transfer-destination"));
                widgets::drop_down(ui, "rules_import_destination", None, selected, |ui| {
                    for (id, name) in &destinations {
                        if widgets::menu_item(
                            ui,
                            widgets::MenuItem {
                                label: name,
                                enabled: !busy,
                                selected: destination.as_ref() == Some(id),
                                danger: false,
                                note: None,
                            },
                        )
                        .clicked()
                        {
                            destination = Some(id.clone());
                            ui.close();
                        }
                    }
                    ui.separator();
                    if widgets::menu_item(
                        ui,
                        widgets::MenuItem {
                            label: &tr!("new-set"),
                            enabled: !busy,
                            selected: destination.is_none(),
                            danger: false,
                            note: None,
                        },
                    )
                    .clicked()
                    {
                        destination = None;
                        ui.close();
                    }
                });
                if destination != import.destination {
                    import.choose(destination);
                }
                if import.destination.is_none() {
                    ui.label(tr!("set-name"));
                    if ui
                        .add(widgets::TextField::new(&mut import.name).enabled(!busy))
                        .changed()
                    {
                        import.error = None;
                    }
                }
                if let Some(error) = &import.error {
                    ui.colored_label(theme::error(), error);
                }
                ui.add_space(theme::space::M);

                let shown = widgets::appear_progress(
                    ui.ctx(),
                    egui::Id::unique("rules_import_preview"),
                    &import.destination,
                    crate::motion::reduced(),
                );
                widgets::appear(ui, shown, |ui| {
                    ui.label(format!(
                        "{} {} · {} {} · {} {} · {} {}",
                        tr!("rules-transfer-add"),
                        import.add.rules.len(),
                        tr!("rules-transfer-duplicates"),
                        import.add.duplicates,
                        tr!("rules-transfer-disabled"),
                        import.add.rules.iter().filter(|rule| !rule.enabled).count(),
                        tr!("rules-transfer-invalid-rows"),
                        import
                            .add
                            .entries
                            .iter()
                            .filter(|entry| entry.invalid)
                            .count()
                    ));
                    if import.destination.is_some() {
                        ui.label(format!(
                            "{}: {}",
                            tr!("rules-transfer-replace"),
                            import.replace.rules.len()
                        ));
                    }
                    egui::ScrollArea::vertical()
                        .max_height(widgets::DialogWidth::Narrow.points())
                        .show(ui, |ui| {
                            for (row, rule) in import.replace.rules.iter().enumerate() {
                                let label = match &rule.matcher {
                                    RuleMatcher::List { list, category } => {
                                        let entry = import
                                            .replace
                                            .lists
                                            .iter()
                                            .chain(&state.config.lists)
                                            .find(|entry| &entry.id == list);
                                        entry.map_or_else(
                                            || tr!("rules-transfer-needs-list"),
                                            |entry| {
                                                let file = match &entry.source {
                                                    ListSource::File { original_name }
                                                        if original_name == "list-required" =>
                                                    {
                                                        String::new()
                                                    }
                                                    ListSource::File { original_name } => {
                                                        format!(" ({original_name})")
                                                    }
                                                    ListSource::Url(value) => {
                                                        url::Url::parse(value)
                                                            .ok()
                                                            .and_then(|url| {
                                                                url.host_str().map(|host| {
                                                                    format!(" ({host})")
                                                                })
                                                            })
                                                            .unwrap_or_default()
                                                    }
                                                };
                                                format!(
                                                    "{}{} {}",
                                                    entry.name,
                                                    file,
                                                    category.as_deref().unwrap_or_default()
                                                )
                                            },
                                        )
                                    }
                                    matcher => rosetun_core::rule_value_text(matcher),
                                };
                                let target = rule
                                    .exit
                                    .as_ref()
                                    .and_then(|id| {
                                        state.config.exits.iter().find(|exit| &exit.id == id)
                                    })
                                    .map_or_else(
                                        || super::target_label(rule.target),
                                        |exit| {
                                            format!(
                                                "{}: {}",
                                                super::target_label(rule.target),
                                                exit.name
                                            )
                                        },
                                    );
                                let index = import.replace.indexes[row];
                                ui.label(format!("{}: {label} → {target}", index + 1));
                                if !import.add.indexes.contains(&index) {
                                    ui.label(tr!("rules-transfer-duplicate-add"));
                                }
                            }
                            for entry in &import.replace.entries {
                                for warning in &entry.warnings {
                                    let text = match warning {
                                        Warning::OtherSystem => tr!("rules-transfer-other-system"),
                                        Warning::NeedsList => tr!("rules-transfer-needs-list"),
                                        Warning::NeedsFile => tr!("rules-transfer-needs-file"),
                                        Warning::ExitReplaced => {
                                            tr!("rules-transfer-exit-replaced")
                                        }
                                        Warning::BroadDirect => tr!("rules-transfer-broad"),
                                    };
                                    ui.colored_label(
                                        theme::error(),
                                        format!("{}: {text}", entry.index + 1),
                                    );
                                }
                            }
                        });
                });
                if let Some(target) = import.add.default_target {
                    widgets::checkbox(
                        ui,
                        &mut import.default_target,
                        format!(
                            "{}: {}?",
                            tr!("rules-transfer-default"),
                            super::target_label(target)
                        ),
                        !busy,
                    );
                    if target == rosetun_config::RuleTarget::Direct {
                        ui.colored_label(theme::error(), tr!("rules-transfer-broad"));
                    }
                }
                let mut footer = widgets::DialogFooter::new(
                    if import.destination.is_none() {
                        tr!("rules-transfer-import")
                    } else {
                        tr!("rules-transfer-add")
                    },
                    tr!("cancel"),
                )
                .busy(busy);
                if import.destination.is_some() {
                    footer = footer.other(tr!("rules-transfer-replace"));
                }
                choice = widgets::dialog_footer(ui, footer).choice();
            });
        if response.should_close() && choice == widgets::FooterChoice::None {
            choice = widgets::FooterChoice::Cancel;
        }
        match choice {
            widgets::FooterChoice::Primary => actions.push(Action::Rules(
                crate::state::RulesAction::ConfirmRulesImport(false),
            )),
            widgets::FooterChoice::Other => actions.push(Action::Rules(
                crate::state::RulesAction::ConfirmRulesImport(true),
            )),
            widgets::FooterChoice::Cancel => actions.push(Action::Rules(
                crate::state::RulesAction::CancelRulesExchange,
            )),
            widgets::FooterChoice::None => {}
        }
    } else if let Some(error) = &state.rules.exchange.error {
        let choice = widgets::confirm_modal(
            ctx,
            widgets::ConfirmModal {
                id: "rules_exchange_error",
                title: tr!("rules-transfer-import"),
                cancel: tr!("cancel"),
                confirm: tr!("done"),
                busy: false,
                confirm_enabled: true,
                width: widgets::DialogWidth::Standard,
            },
            |ui| {
                ui.label(error);
            },
        );
        if choice != widgets::ModalChoice::None {
            actions.push(Action::Rules(
                crate::state::RulesAction::CancelRulesExchange,
            ));
        }
    }
}

#[cfg(test)]
mod tests {
    use rosetun_config::{List, ListFormat, ListId, Rule, RuleId, RuleSet, RuleSetId, RuleTarget};

    use super::*;
    use crate::i18n::{self, Language};
    use crate::state::Screen;
    use crate::test_ui::TestScreen;
    use crate::worker::{RulesExportOutcome, WorkerEvent};

    fn state() -> State {
        let mut state = State::default();
        state.config_ready = true;
        state.screen = Screen::Rules;
        let mut set = RuleSet::new(RuleSetId::new("1"), "Main", RuleTarget::Proxy);
        let list = ListId::new("1");
        state.config.lists.push(List {
            id: list.clone(),
            name: "Sites".into(),
            source: ListSource::Url("https://lists.example.com/private-token".into()),
            format: ListFormat::Text,
            auto_update: true,
            updated_at: None,
            size: None,
            sha256: None,
            categories: vec![],
        });
        set.rules.push(Rule {
            id: RuleId::new("1"),
            enabled: true,
            matcher: RuleMatcher::List {
                list,
                category: None,
            },
            target: RuleTarget::Proxy,
            exit: None,

            priority: rosetun_config::FlowPriority::Normal,
        });
        state.rules.screen.selected_set = Some(set.id.clone());
        state.config.active_rule_set = Some(set.id.clone());
        state.config.rule_sets.push(set);
        state
    }

    #[test]
    fn the_rule_set_picker_only_selects_sets() {
        i18n::in_language(Language::English, || {
            let mut state = state();
            let mut screen = TestScreen::new(egui::vec2(1440.0, 1000.0));
            let shown = screen.settle(|ui| {
                crate::view::show(ui, &mut state);
            });
            assert!(
                !shown
                    .iter()
                    .any(|(text, _)| text == &tr!("rules-transfer-export")
                        || text == &tr!("rules-transfer-import"))
            );
            let shown = screen.click_text("Main", |ui| {
                crate::view::show(ui, &mut state);
            });
            for label in [
                format!(
                    "{}: {}",
                    tr!("rules-transfer-export"),
                    tr!("rules-transfer-all")
                ),
                format!(
                    "{}: {}",
                    tr!("rules-transfer-import"),
                    tr!("rules-transfer-clipboard")
                ),
            ] {
                assert!(
                    !shown.iter().any(|(text, _)| text == &label),
                    "exchange command leaked into set picker: {label}"
                );
            }
        });
    }

    #[test]
    fn exporting_another_set_does_not_activate_it() {
        let mut state = state();
        let active = state.config.active_rule_set.clone();
        let mut other = RuleSet::new(RuleSetId::new("2"), "Other", RuleTarget::Direct);
        other.rules.push(Rule {
            id: RuleId::new("2"),
            enabled: true,
            matcher: RuleMatcher::IpCidr("192.0.2.0/24".into()),
            target: RuleTarget::Block,
            exit: None,

            priority: rosetun_config::FlowPriority::Normal,
        });
        state.config.rule_sets.push(other);
        state.act(Action::Rules(crate::state::RulesAction::ChooseRuleSet(
            RuleSetId::new("2"),
        )));
        state.act(Action::Rules(crate::state::RulesAction::OpenRulesExport(
            false,
        )));
        assert_eq!(state.rules.exchange.export.as_ref().unwrap().name, "Other");
        let Some(crate::state::Job::Rules(crate::state::RulesJob::WriteRules(document, _))) = state
            .act(Action::Rules(
                crate::state::RulesAction::ConfirmRulesExport(false),
            ))
        else {
            panic!("export job");
        };
        assert!(document.contains("192.0.2.0/24"));
        assert!(!document.contains("Sites"));
        assert_eq!(state.config.active_rule_set, active);
    }

    #[test]
    fn without_links_exports_to_the_chosen_destination_and_reports_copying() {
        i18n::in_language(Language::English, || {
            let mut state = state();
            state.act(Action::Rules(crate::state::RulesAction::OpenRulesExport(
                false,
            )));
            assert_eq!(
                state.rules.exchange.export.as_ref().unwrap().file,
                cfg!(windows)
            );
            let mut screen = TestScreen::new(egui::vec2(1440.0, 1000.0));
            let mut area = None;
            screen.settle(|ui| {
                crate::view::show(ui, &mut state);
                area = ui
                    .ctx()
                    .memory(|memory| memory.area_rect(egui::Id::unique("rules_export")));
            });
            assert!(area.unwrap().center().distance(egui::pos2(720.0, 500.0)) < 1.0);
            #[cfg(windows)]
            screen.click_text(&tr!("rules-transfer-to-clipboard"), |ui| {
                crate::view::show(ui, &mut state);
            });
            let mut actions = Vec::new();
            screen.click_text(&tr!("rules-transfer-without"), |ui| {
                actions.extend(crate::view::show(ui, &mut state));
            });
            assert!(actions.iter().any(|action| matches!(
                action,
                Action::Rules(crate::state::RulesAction::ConfirmRulesExport(false))
            )));
            let Some(crate::state::Job::Rules(crate::state::RulesJob::WriteRules(document, file))) =
                state.act(Action::Rules(
                    crate::state::RulesAction::ConfirmRulesExport(false),
                ))
            else {
                panic!("export job");
            };
            assert!(!file);
            assert!(!document.contains("private-token"));
            assert!(!document.contains("lists.example.com"));
            state.reduce(WorkerEvent::Rules(crate::worker::RulesEvent::RulesWritten(
                Ok(RulesExportOutcome::Copied),
            )));
            let shown = screen.settle(|ui| {
                crate::view::show(ui, &mut state);
            });
            assert!(
                shown
                    .iter()
                    .any(|(text, _)| text == &tr!("rules-transfer-copied"))
            );
        });
    }

    #[test]
    fn export_source_hosts_wrap_as_chips_and_keep_the_consent_choices_visible() {
        i18n::in_language(Language::English, || {
            let mut state = state();
            state.act(Action::Rules(crate::state::RulesAction::OpenRulesExport(
                false,
            )));
            let hosts: Vec<_> = (1..=8)
                .map(|n| format!("list-source-{n}.example.com"))
                .collect();
            state.rules.exchange.export.as_mut().unwrap().hosts = hosts.clone();
            let mut screen = TestScreen::new(egui::vec2(900.0, 720.0));
            let shown = screen.settle(|ui| {
                crate::view::show(ui, &mut state);
            });
            let rect = |label: &str| {
                shown
                    .iter()
                    .find(|(text, _)| text == label)
                    .unwrap_or_else(|| panic!("missing {label}"))
                    .1
            };
            assert_eq!(rect(&hosts[0]).top(), rect(&hosts[1]).top());
            assert!(rect(&hosts[0]).top() < rect(&hosts[7]).top());
            assert!(rect(&hosts[7]).bottom() < rect(&tr!("rules-transfer-include")).top());
        });
    }

    #[test]
    fn exporting_without_url_lists_has_no_link_consent_buttons() {
        i18n::in_language(Language::English, || {
            let mut state = state();
            state.config.rule_sets[0].rules.clear();
            state.act(Action::Rules(crate::state::RulesAction::OpenRulesExport(
                false,
            )));
            let mut screen = TestScreen::new(egui::vec2(900.0, 720.0));
            let shown = screen.settle(|ui| {
                crate::view::show(ui, &mut state);
            });
            assert!(
                !shown
                    .iter()
                    .any(|(text, _)| text == &tr!("rules-transfer-without")
                        || text == &tr!("rules-transfer-include"))
            );
        });
    }
    #[test]
    fn opening_set_menu_and_exporting_keeps_selected_rules() {
        i18n::in_language(Language::English, || {
            let mut state = state();
            state.rules.screen.selected_rules.insert(RuleId::new("1"));
            let mut screen = TestScreen::new(egui::vec2(900.0, 720.0));
            let mut show = |ui: &mut egui::Ui| {
                let mut actions = Vec::new();
                super::super::sets::set_controls(ui, &state, &mut actions);
                super::super::selection::clear_selection_on_click_away(
                    ui.ctx(),
                    &state,
                    &[],
                    &mut actions,
                );
                for action in actions {
                    state.act(action);
                }
            };
            let (_, circles) = screen.settle_with_circles(&mut show);
            let pos = circles
                .iter()
                .find(|(_, radius)| *radius < 3.0)
                .expect("ellipsis dot")
                .0;
            for pressed in [true, false] {
                screen.run(
                    vec![
                        egui::Event::PointerMoved(pos),
                        egui::Event::PointerButton {
                            pos,
                            button: egui::PointerButton::Primary,
                            pressed,
                            modifiers: egui::Modifiers::NONE,
                        },
                    ],
                    &mut show,
                );
            }
            screen.click_text(
                &format!(
                    "{}: {}",
                    tr!("rules-transfer-export"),
                    tr!("rules-transfer-selected")
                ),
                &mut show,
            );
            assert_eq!(state.rules.screen.selected_rules.len(), 1);
            assert_eq!(
                state
                    .rules
                    .exchange
                    .export
                    .as_ref()
                    .unwrap()
                    .selected
                    .as_ref()
                    .unwrap(),
                &[RuleId::new("1")]
            );
        });
    }
    #[test]
    fn import_dialog_offers_a_named_new_set_without_replace() {
        i18n::in_language(Language::English, || {
            let mut state = state();
            state.reduce(WorkerEvent::Rules(crate::worker::RulesEvent::RulesRead(Ok(Some(r#"{"format":"rosetun-rules","version":1,"exported_by":"test","system":"windows","rules":[],"lists":[]}"#.into())))));
            let mut screen = TestScreen::new(egui::vec2(900.0, 720.0));
            let mut show = |ui: &mut egui::Ui| {
                show(ui.ctx(), &mut state, &mut Vec::new());
            };
            screen.click_text("Main", &mut show);
            let shown = screen.click_text(&tr!("new-set"), &mut show);
            assert!(shown.iter().any(|(text, _)| text == &tr!("set-name")));
            assert!(
                shown
                    .iter()
                    .any(|(text, _)| text == &tr!("rules-transfer-import"))
            );
            assert!(
                !shown
                    .iter()
                    .any(|(text, _)| text == &tr!("rules-transfer-replace"))
            );
            assert!(
                state
                    .rules
                    .exchange
                    .import
                    .as_ref()
                    .unwrap()
                    .destination
                    .is_none()
            );
            assert_eq!(state.config.rule_sets.len(), 1);
        });
    }

    #[test]
    fn import_destination_menu_shows_the_first_name_and_can_select_another_set() {
        i18n::in_language(Language::Russian, || {
            let mut state = state();
            state.config.rule_sets[0].name = "Основной".into();
            let other = RuleSetId::new("2");
            state
                .config
                .rule_sets
                .push(RuleSet::new(other.clone(), "Другой", RuleTarget::Direct));
            state.reduce(WorkerEvent::Rules(crate::worker::RulesEvent::RulesRead(Ok(Some(r#"{"format":"rosetun-rules","version":1,"exported_by":"test","system":"windows","rules":[],"lists":[]}"#.into())))));
            let mut screen = TestScreen::new(egui::vec2(900.0, 720.0));
            let mut show = |ui: &mut egui::Ui| {
                show(ui.ctx(), &mut state, &mut Vec::new());
            };
            let open = screen.click_text("Основной", &mut show);
            let main: Vec<_> = open
                .iter()
                .filter(|(text, _)| text == "Основной")
                .map(|(_, rect)| *rect)
                .collect();
            assert_eq!(main.len(), 2, "{open:?}");
            assert!((main[0].width() - main[1].width()).abs() < 2.0);
            let changed = screen.click_text("Другой", &mut show);
            assert!(changed.iter().any(|(text, _)| text == "Другой"));
            assert_eq!(
                state.rules.exchange.import.as_ref().unwrap().destination,
                Some(other)
            );
        });
    }
}
