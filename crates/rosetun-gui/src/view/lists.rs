use std::collections::BTreeSet;

use eframe::egui::{self, RichText, Stroke};
use rosetun_config::{List, ListFormat, ListSource};

use crate::display;
use crate::errors;
use crate::icons::{self, Icon};
use crate::state::{Action, AddListDialog, ListOutcome, State, source_file_name, used_by};
use crate::{i18n, theme, widgets};

const CARD_HEIGHT: f32 = theme::RULE_ROW;
// The card keeps the height of a rule row: the borders and the margin above and below are
// taken out of it.
const CARD_CONTENT_HEIGHT: f32 =
    CARD_HEIGHT - 2.0 * theme::stroke::HAIRLINE - 2.0 * theme::space::XS;

pub(crate) fn format_name(format: ListFormat) -> String {
    match format {
        ListFormat::SingBoxBinary | ListFormat::SingBoxSource => tr!("list-format-singbox"),
        ListFormat::GeoSite => tr!("list-format-geosite"),
        ListFormat::GeoIp => tr!("list-format-geoip"),
        ListFormat::Text => tr!("list-format-text"),
    }
}

fn source_name(source: &ListSource) -> String {
    match source {
        ListSource::Url(value) => url::Url::parse(value)
            .ok()
            .and_then(|url| url.host_str().map(str::to_owned))
            .map_or_else(
                || tr!("list-source-unknown"),
                |host| display::safe_text(&host),
            ),
        ListSource::File { original_name } => {
            tr!("list-source-file", name = display::safe_text(original_name))
        }
    }
}

fn header_has_add_button(state: &State) -> bool {
    state.config_ready && !state.config.lists.is_empty()
}

pub(crate) fn show(ui: &mut egui::Ui, state: &State, actions: &mut Vec<Action>) {
    egui::Sides::new().shrink_left().wrap().show(
        ui,
        |ui| {
            ui.vertical(|ui| {
                ui.heading(tr!("lists-title"));
                ui.add(
                    egui::Label::new(
                        RichText::new(tr!("lists-empty")).color(theme::palette().text_muted),
                    )
                    .wrap(),
                );
            });
        },
        |ui| {
            if header_has_add_button(state)
                && widgets::button_fill(ui, tr!("new-list-button"), true).clicked()
            {
                actions.push(Action::Lists(crate::state::ListsAction::OpenAddList));
            }
        },
    );
    ui.add_space(theme::space::L);
    if let Some(error) = &state.lists.error
        && widgets::dismissible_error(ui, error)
    {
        actions.push(Action::Lists(crate::state::ListsAction::DismissListsError));
    }
    if let Some(error) = &state.lists.scan_error {
        ui.colored_label(theme::error(), error);
    }
    if !state.config_ready {
        ui.colored_label(theme::palette().text_dim, tr!("loading"));
        return;
    }
    base_lists_section(ui, state, actions);
    if state.config.lists.is_empty() {
        ui.add_space(theme::space::M);
        widgets::card_frame().show(ui, |ui| {
            ui.set_min_width(ui.available_width());
            ui.vertical_centered(|ui| {
                ui.add_space(theme::space::L);
                icons::icon_badge(ui, Icon::List, 40.0);
                ui.add_space(theme::space::S);
                ui.add(egui::Label::new(tr!("lists-empty-prompt")).wrap());
                ui.add_space(theme::space::M);
                if widgets::button_fill(ui, tr!("new-list-button"), true).clicked() {
                    actions.push(Action::Lists(crate::state::ListsAction::OpenAddList));
                }
                ui.add_space(theme::space::L);
            });
        });
        return;
    }
    ui.add_space(theme::space::M);
    egui::ScrollArea::vertical()
        .id_salt("lists_cards")
        .max_height(ui.available_height().max(320.0))
        .show_rows(ui, CARD_HEIGHT, state.config.lists.len(), |ui, rows| {
            for index in rows {
                ui.push_id(&state.config.lists[index].id, |ui| {
                    list_card(ui, state, &state.config.lists[index], actions);
                });
            }
        });
}

fn base_lists_section(ui: &mut egui::Ui, state: &State, actions: &mut Vec<Action>) {
    widgets::card_frame()
        .stroke(Stroke::new(
            theme::stroke::HAIRLINE,
            theme::palette().border,
        ))
        .show(ui, |ui| {
            ui.set_min_width(ui.available_width());
            ui.label(RichText::new(tr!("lists-base-title")).strong());
            ui.add(
                egui::Label::new(
                    RichText::new(tr!("lists-base-detail"))
                        .small()
                        .color(theme::palette().text_muted),
                )
                .wrap(),
            );
            ui.add_space(theme::space::S);
            ui.horizontal_wrapped(|ui| {
                ui.spacing_mut().item_spacing = egui::vec2(theme::space::S, theme::space::S);
                for preset in rosetun_core::LIST_PRESETS {
                    let added = state.config.lists.iter().any(
                        |list| matches!(&list.source, ListSource::Url(url) if url == preset.url),
                    );
                    let downloading = state.lists.adding_preset == Some(preset.id);
                    let enabled = !added
                        && state.lists.adding_preset.is_none()
                        && state.lists.confirm_preset.is_none()
                        && state.lists.add.is_none();
                    let label = if downloading {
                        tr!("lists-base-downloading", name = preset.name)
                    } else if added {
                        tr!("lists-base-added", name = preset.name)
                    } else {
                        preset.name.to_owned()
                    };
                    if widgets::outline_button(ui, &label, enabled).clicked() {
                        actions.push(Action::Lists(crate::state::ListsAction::RequestListPreset(
                            preset.id,
                        )));
                    }
                }
            });
        });
    ui.add_space(theme::space::S);
}

fn list_card(
    ui: &mut egui::Ui,
    state: &State,
    list: &List,
    actions: &mut Vec<Action>,
) -> egui::Response {
    let busy = state.operations.update_all || state.operations.updating_lists.contains(&list.id);
    let used = used_by(&state.config, &list.id);
    let source = source_name(&list.source);
    let updated = list.updated_at.map_or_else(
        || tr!("never-updated"),
        |time| i18n::last_updated(&i18n::updated_ago(time, display::now_unix())),
    );
    let size = list
        .size
        .map_or_else(|| tr!("list-size-unknown"), i18n::bytes);
    let detail = if list.format.has_categories() {
        tr!(
            "list-row-detail-categories",
            source = &source,
            size = &size,
            updated = &updated,
            count = list.categories.len(),
            n = list.categories.len().to_string()
        )
    } else {
        tr!(
            "list-row-detail",
            source = &source,
            size = &size,
            updated = &updated
        )
    };
    let outcome = state.lists.outcomes.get(&list.id);
    let failed = outcome.and_then(|outcome| match outcome {
        ListOutcome::Failed(error) => Some(state.text(&errors::list(i18n::language(), error))),
        ListOutcome::Updated { .. } => None,
    });
    let applies_later = matches!(
        outcome,
        Some(ListOutcome::Updated {
            applies_later: true
        })
    );
    let affected: Vec<_> = state
        .lists
        .missing
        .iter()
        .filter(|missing| missing.list == list.id)
        .collect();
    let warning = if affected.is_empty() {
        None
    } else {
        let categories = affected
            .iter()
            .map(|missing| state.text(&missing.category))
            .collect::<BTreeSet<_>>()
            .into_iter()
            .collect::<Vec<_>>()
            .join(", ");
        Some(tr!(
            "list-missing-card",
            categories = &categories,
            count = affected.len(),
            n = affected.len().to_string()
        ))
    };
    let has_warning = failed.is_some() || !affected.is_empty();
    let detail = failed.or(warning).unwrap_or_else(|| {
        if applies_later {
            tr!("list-updated-later")
        } else {
            detail
        }
    });
    let name = tr!(
        "list-name-format",
        name = state.text(&list.name),
        format = format_name(list.format)
    );
    let count = state
        .config
        .rule_sets
        .iter()
        .flat_map(|set| &set.rules)
        .filter(|rule| crate::state::matcher_uses_list(&rule.matcher, &list.id))
        .count();
    let usage = if count == 0 {
        tr!("list-unused")
    } else {
        tr!("list-used-rules", count = count, n = count.to_string())
    };
    widgets::card_frame()
        .stroke(Stroke::new(
            theme::stroke::HAIRLINE,
            theme::palette().border,
        ))
        .inner_margin(egui::Margin {
            left: theme::margin::side(theme::space::M),
            right: theme::margin::side(theme::space::M),
            top: theme::margin::side(theme::space::XS),
            bottom: theme::margin::side(theme::space::XS),
        })
        .show(ui, |ui| {
            ui.set_min_width(ui.available_width());
            ui.set_min_height(CARD_CONTENT_HEIGHT);
            ui.allocate_ui_with_layout(
                egui::vec2(ui.available_width(), CARD_CONTENT_HEIGHT),
                egui::Layout::left_to_right(egui::Align::Center),
                |ui| {
                    ui.set_min_height(CARD_CONTENT_HEIGHT);
                    ui.spacing_mut().item_spacing.x = theme::space::S;
                    icons::icon_badge(ui, Icon::List, 32.0);
                    let width = (ui.available_width() - 170.0).max(100.0);
                    let text_height = ui.text_style_height(&egui::TextStyle::Body)
                        + ui.text_style_height(&egui::TextStyle::Small);
                    ui.allocate_ui_with_layout(
                        egui::vec2(width, text_height),
                        egui::Layout::top_down(egui::Align::Min),
                        |ui| {
                            ui.set_width(width);
                            ui.spacing_mut().item_spacing.y = 0.0;
                            ui.add(egui::Label::new(RichText::new(&name).strong()).truncate())
                                .on_hover_text(&name);
                            ui.add(
                                egui::Label::new(RichText::new(&detail).small().color(
                                    if has_warning {
                                        theme::warning()
                                    } else if applies_later {
                                        theme::palette().accent_light
                                    } else {
                                        theme::palette().text_muted
                                    },
                                ))
                                .truncate(),
                            )
                            .on_hover_text(&detail);
                        },
                    );
                    ui.with_layout(egui::Layout::right_to_left(egui::Align::Center), |ui| {
                        list_menu(ui, state, list, &used, busy, actions);
                        ui.add(
                            egui::Label::new(
                                RichText::new(&usage)
                                    .small()
                                    .color(theme::palette().text_dim),
                            )
                            .truncate(),
                        )
                        .on_hover_text(&usage);
                    });
                },
            );
        })
        .response
}

fn list_menu(
    ui: &mut egui::Ui,
    state: &State,
    list: &List,
    used: &[String],
    busy: bool,
    actions: &mut Vec<Action>,
) {
    let menu =
        icons::icon_button_sized(ui, Icon::More, true, 28.0).on_hover_text(tr!("more-actions"));
    widgets::menu_popup(&menu).show(|ui| {
        widgets::menu_width(ui, widgets::MenuWidth::Regular);
        let update = widgets::menu_item(
            ui,
            widgets::MenuItem {
                label: &tr!("update"),
                enabled: !busy,
                selected: false,
                danger: false,
                note: None,
            },
        );
        if update.clicked() {
            actions.push(match &list.source {
                ListSource::Url(_) => {
                    Action::Lists(crate::state::ListsAction::UpdateListManual(list.id.clone()))
                }
                ListSource::File { .. } => {
                    Action::Lists(crate::state::ListsAction::UpdateListFile(list.id.clone()))
                }
            });
            ui.close();
        }
        let configure_label = if matches!(list.source, ListSource::Url(_)) {
            tr!("configure-list")
        } else {
            tr!("rename")
        };
        if widgets::menu_item(
            ui,
            widgets::MenuItem {
                label: &configure_label,
                enabled: !busy && state.lists.rename.is_none(),
                selected: false,
                danger: false,
                note: None,
            },
        )
        .clicked()
        {
            actions.push(Action::Lists(crate::state::ListsAction::OpenRenameList(
                list.id.clone(),
            )));
            ui.close();
        }
        let remove = widgets::menu_item(
            ui,
            widgets::MenuItem {
                label: &tr!("delete"),
                enabled: !busy && used.is_empty() && state.lists.remove.is_none(),
                selected: false,
                danger: true,
                note: None,
            },
        );
        if !used.is_empty() {
            remove.on_hover_text(tr!(
                "list-delete-in-use",
                sets = display::safe_text(&used.join(", "))
            ));
        } else if remove.clicked() {
            actions.push(Action::Lists(crate::state::ListsAction::OpenRemoveList(
                list.id.clone(),
            )));
            ui.close();
        }
    });
}

pub(crate) fn add_dialog(
    ctx: &egui::Context,
    dialog: &mut AddListDialog,
    actions: &mut Vec<Action>,
) {
    let busy = dialog.busy || dialog.browsing;
    let response =
        widgets::Dialog::new("add_list", widgets::DialogWidth::Standard).show(ctx, |ui| {
            ui.heading(tr!("add-list"));
            ui.add_space(theme::space::L);
            if let Some((format, categories, entries)) = dialog.result {
                let summary = if format.has_categories() {
                    tr!(
                        "list-added-categories",
                        format = format_name(format),
                        count = categories,
                        n = categories.to_string()
                    )
                } else if let Some(entries) = entries {
                    tr!(
                        "list-added-entries",
                        format = format_name(format),
                        count = entries,
                        n = entries.to_string()
                    )
                } else {
                    format_name(format)
                };
                ui.label(summary);
                if widgets::dialog_done(ui, tr!("done")).clicked() {
                    actions.push(Action::Lists(crate::state::ListsAction::CancelAddList));
                }
                return;
            }
            ui.label(tr!("list-url"));
            let mut value = dialog.url.clone();
            let input = ui.add(widgets::TextField::new(&mut value).enabled(!busy));
            if dialog.focus_url {
                input.request_focus();
                dialog.focus_url = false;
            }
            if input.changed() {
                dialog.update_url(value);
            }
            ui.add_space(theme::space::S);
            if widgets::outline_button(ui, tr!("choose-list-file"), !busy).clicked() {
                actions.push(Action::Lists(crate::state::ListsAction::BrowseListFile));
            }
            if dialog.dialog_missing {
                ui.add(
                    egui::Label::new(
                        RichText::new(tr!("file-dialog-unavailable-path"))
                            .color(theme::palette().text_dim),
                    )
                    .wrap(),
                );
            }
            if let Some(path) = &dialog.file {
                ui.label(tr!(
                    "list-selected-file",
                    name = display::safe_text(&source_file_name(path))
                ));
            }
            ui.add_space(theme::space::L);
            ui.label(tr!("name"));
            if ui
                .add(widgets::TextField::new(&mut dialog.name).enabled(!busy))
                .changed()
            {
                dialog.name_manual = true;
                dialog.error = None;
            }
            if let Some(error) = &dialog.error {
                ui.add_space(theme::space::S);
                ui.add(
                    egui::Label::new(
                        RichText::new(errors::list(i18n::language(), error)).color(theme::error()),
                    )
                    .wrap(),
                );
            }
            let footer = widgets::DialogFooter::new(
                if busy { tr!("adding") } else { tr!("add") },
                tr!("cancel"),
            )
            .primary_enabled(
                !busy
                    && !dialog.name.trim().is_empty()
                    && (dialog.file.is_some() || !dialog.url.trim().is_empty()),
            )
            .busy(busy);
            match widgets::dialog_footer(ui, footer).choice() {
                widgets::FooterChoice::Primary => {
                    actions.push(Action::Lists(crate::state::ListsAction::SubmitAddList));
                }
                widgets::FooterChoice::Cancel => {
                    actions.push(Action::Lists(crate::state::ListsAction::CancelAddList));
                }
                widgets::FooterChoice::Other | widgets::FooterChoice::None => {}
            }
        });
    if !busy && response.should_close() {
        actions.push(Action::Lists(crate::state::ListsAction::CancelAddList));
    }
}

pub(crate) fn rename_dialog(ctx: &egui::Context, state: &mut State, actions: &mut Vec<Action>) {
    let global_auto_update = state.config.interface.auto_update_lists;
    let interval_hours = state.config.interface.list_auto_update_hours;
    let Some(dialog) = &mut state.lists.rename else {
        return;
    };
    if !dialog.is_url {
        let choice = widgets::name_modal(
            ctx,
            widgets::NameModal {
                id: "rename_list",
                title: tr!("rename-list"),
                label: tr!("name"),
                submit: tr!("rename"),
                name: &mut dialog.name,
                focus: &mut dialog.focus,
                error: &mut dialog.error,
                busy: dialog.busy,
                char_limit: None,
            },
        );
        match choice {
            widgets::ModalChoice::Cancel => {
                actions.push(Action::Lists(crate::state::ListsAction::CancelRenameList));
            }
            widgets::ModalChoice::Confirm => {
                actions.push(Action::Lists(crate::state::ListsAction::SubmitRenameList));
            }
            widgets::ModalChoice::None => {}
        }
        return;
    }

    let busy = dialog.busy;
    let response =
        widgets::Dialog::new("list_settings", widgets::DialogWidth::Standard).show(ctx, |ui| {
            ui.heading(tr!("list-settings-title"));
            ui.add_space(theme::space::L);
            ui.label(tr!("name"));
            let input = ui.add(widgets::TextField::new(&mut dialog.name).enabled(!busy));
            if dialog.focus {
                input.request_focus();
                dialog.focus = false;
            }
            if input.changed() {
                dialog.error = None;
            }
            let submitted =
                input.lost_focus() && ui.input(|input| input.key_pressed(egui::Key::Enter));
            ui.add_space(theme::space::L);
            widgets::checkbox(ui, &mut dialog.auto_update, tr!("list-auto-update"), !busy);
            ui.add(
                egui::Label::new(
                    RichText::new(if global_auto_update {
                        tr!("list-auto-update-detail", hours = interval_hours)
                    } else {
                        tr!("list-auto-update-global-off-detail")
                    })
                    .small()
                    .color(theme::palette().text_muted),
                )
                .wrap(),
            );
            if let Some(error) = &dialog.error {
                ui.add_space(theme::space::S);
                ui.add(egui::Label::new(RichText::new(error).color(theme::error())).wrap());
            }
            let can_save = !busy && !dialog.name.trim().is_empty();
            let footer = widgets::DialogFooter::new(
                if busy { tr!("saving") } else { tr!("save") },
                tr!("cancel"),
            )
            .primary_enabled(can_save)
            .busy(busy);
            match widgets::dialog_footer(ui, footer).choice() {
                widgets::FooterChoice::Primary => {
                    actions.push(Action::Lists(crate::state::ListsAction::SubmitRenameList));
                }
                widgets::FooterChoice::Cancel => {
                    actions.push(Action::Lists(crate::state::ListsAction::CancelRenameList));
                }
                widgets::FooterChoice::Other | widgets::FooterChoice::None => {
                    if submitted && can_save {
                        actions.push(Action::Lists(crate::state::ListsAction::SubmitRenameList));
                    }
                }
            }
        });
    if !busy && response.should_close() {
        actions.push(Action::Lists(crate::state::ListsAction::CancelRenameList));
    }
}

pub(crate) fn preset_confirm_dialog(ctx: &egui::Context, state: &State, actions: &mut Vec<Action>) {
    let Some(preset_id) = state.lists.confirm_preset else {
        return;
    };
    let Some(preset) = rosetun_core::LIST_PRESETS
        .iter()
        .find(|preset| preset.id == preset_id)
    else {
        return;
    };
    let host = url::Url::parse(preset.url)
        .ok()
        .and_then(|url| url.host_str().map(str::to_owned))
        .unwrap_or_else(|| "github.com".to_owned());
    let choice = widgets::confirm_modal(
        ctx,
        widgets::ConfirmModal {
            id: "confirm_list_preset",
            title: tr!("lists-preset-confirm-title"),
            cancel: tr!("cancel"),
            confirm: tr!("lists-preset-confirm-download"),
            busy: false,
            confirm_enabled: true,
            width: widgets::DialogWidth::Standard,
        },
        |ui| {
            ui.label(RichText::new(preset.name).strong());
            ui.add_space(theme::space::S);
            ui.add(
                egui::Label::new(
                    RichText::new(tr!("lists-preset-confirm-body", host = host))
                        .color(theme::palette().text_muted),
                )
                .wrap(),
            );
        },
    );
    match choice {
        widgets::ModalChoice::Cancel => {
            actions.push(Action::Lists(crate::state::ListsAction::CancelListPreset));
        }
        widgets::ModalChoice::Confirm => {
            actions.push(Action::Lists(crate::state::ListsAction::ConfirmListPreset));
        }
        widgets::ModalChoice::None => {}
    }
}

pub(crate) fn remove_dialog(ctx: &egui::Context, state: &State, actions: &mut Vec<Action>) {
    let Some(dialog) = &state.lists.remove else {
        return;
    };
    let choice = widgets::confirm_modal(
        ctx,
        widgets::ConfirmModal {
            id: "remove_list",
            title: tr!("delete-list"),
            cancel: tr!("cancel"),
            confirm: tr!("delete"),
            busy: dialog.busy,
            confirm_enabled: !dialog.busy,
            width: widgets::DialogWidth::Standard,
        },
        |ui| {
            if let Some(list) = state.config.lists.iter().find(|list| list.id == dialog.id) {
                ui.label(state.text(&list.name));
            }
            ui.add_space(theme::space::M);
            ui.add(egui::Label::new(tr!("delete-list-detail")).wrap());
            if let Some(error) = &dialog.error {
                ui.add(egui::Label::new(RichText::new(error).color(theme::error())).wrap());
            }
        },
    );
    match choice {
        widgets::ModalChoice::Cancel => {
            actions.push(Action::Lists(crate::state::ListsAction::CancelRemoveList));
        }
        widgets::ModalChoice::Confirm => {
            actions.push(Action::Lists(crate::state::ListsAction::ConfirmRemoveList));
        }
        widgets::ModalChoice::None => {}
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn card_source_contains_only_the_url_host() {
        let source =
            ListSource::Url("https://user:secret@example.com/private/path?token=secret".into());
        assert_eq!(source_name(&source), "example.com");
    }

    #[test]
    fn add_list_button_moves_between_header_and_empty_state() {
        use rosetun_config::ListId;

        let mut state = State::default();
        state.config_ready = true;
        assert!(!header_has_add_button(&state));
        state.config.lists.push(List {
            id: ListId::new("example"),
            name: "Example".into(),
            source: ListSource::Url("https://example.com/list.txt".into()),
            format: ListFormat::Text,
            auto_update: true,
            updated_at: None,
            size: None,
            sha256: None,
            categories: Vec::new(),
        });
        assert!(header_has_add_button(&state));
    }

    #[test]
    fn populated_list_card_matches_rule_row_height() {
        use rosetun_config::ListId;

        let list = List {
            id: ListId::new("example"),
            name: "Example".into(),
            source: ListSource::Url("https://example.com/lists/sites.txt".into()),
            format: ListFormat::Text,
            auto_update: true,
            updated_at: None,
            size: Some(12),
            sha256: None,
            categories: Vec::new(),
        };
        let mut state = State::default();
        state.config_ready = true;
        let ctx = egui::Context::default();
        theme::apply(&ctx);
        let mut height = 0.0;
        let mut output = ctx.run_ui(egui::RawInput::default(), |ctx| {
            egui::CentralPanel::default().show(ctx, |ui| {
                ui.set_width(800.0);
                height = list_card(ui, &state, &list, &mut Vec::new()).rect.height();
            });
        });
        let badge = output
            .shapes
            .iter()
            .find_map(|shape| match &shape.shape {
                egui::Shape::Rect(rect)
                    if rect.fill == theme::palette().input
                        && rect.rect.size() == egui::vec2(32.0, 32.0) =>
                {
                    Some(rect.rect)
                }
                _ => None,
            })
            .expect("list badge must be visible");
        let text_rows: Vec<_> = output
            .shapes
            .iter()
            .filter_map(|shape| match &shape.shape {
                egui::Shape::Text(text)
                    if text.galley.text().contains("Example")
                        || text.galley.text().contains("example.com") =>
                {
                    Some(egui::Rect::from_min_size(text.pos, text.galley.size()))
                }
                _ => None,
            })
            .collect();
        assert_eq!(text_rows.len(), 2);
        let text_center = (text_rows[0].top() + text_rows[1].bottom()) / 2.0;
        assert!((badge.center().y - text_center).abs() <= 2.0);
        output.textures_delta.clear();
        assert_eq!(height, theme::RULE_ROW);
    }
}
