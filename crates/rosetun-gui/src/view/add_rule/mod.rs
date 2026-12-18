mod address;
mod destination;
pub(super) mod list;
pub(super) mod process;
#[cfg(test)]
mod tests;

use std::collections::HashMap;
use std::path::Path;

use eframe::egui::{self, Color32, RichText, Stroke};
use rosetun_config::{AppConfig, ExitTarget, FlowPriority, List, ListId, ProcessMatch, RuleTarget};
use rosetun_core::{IpCidrError, NewExit, RuleDestination};

use crate::display;
use crate::errors;
use crate::icons::{self, Icon};
use crate::rules::{ProcessGroup, ProcessMatchMode, ProgramKey, process_matches_filter};
use crate::state::{
    Action, AddRuleDialog, AddressError, ChosenProgram, MAX_ADDRESSES, MAX_PROGRAMS, RecentSite,
    RuleInputKind,
};
use crate::view::rules::{destination_color, destination_label, target_color, target_label};
use crate::{constants, destinations, i18n, motion, theme, widgets};

const ERROR_HEIGHT: f32 = 28.0;
const PROCESS_ROW_HEIGHT: f32 = 40.0;
/// A row with the path under the name.
const PROCESS_ROW_HEIGHT_TWO_LINES: f32 = 48.0;
/// The room at a row's left and right edges and between its tile and its text.
const PROCESS_ROW_INSET: f32 = theme::space::M;
const PROCESS_TILE_SIDE: f32 = 28.0;
/// The tick box of a program row.
const PROCESS_TICK_SIDE: f32 = 20.0;
const PROCESS_ROW_GAP: f32 = theme::space::XS;
const CATEGORY_VIEW_HEIGHT: f32 = 120.0;
/// The content area of every kind: the list kind with its categories is the tallest.
const CONTENT_HEIGHT: f32 = 300.0;
/// The least the content area shrinks to in a short window.
const MIN_CONTENT_HEIGHT: f32 = 160.0;
/// The rest of the dialog: its frame, the title, the kinds, the destination row and the
/// footer, with the gaps between them, and room above and below it.
const DIALOG_CHROME: f32 = 320.0;
pub(crate) const ADVANCED_POPOVER_WIDTH: f32 = 280.0;
/// The rows of chips the address field grows to before it scrolls.
const ADDRESS_ROWS: usize = 5;
/// The rows of chips the address field is tall enough for while it is empty.
const ADDRESS_MIN_ROWS: usize = 3;
const DESTINATION_POPUP_MARGIN: f32 = theme::space::XL;
const MIN_DESTINATION_POPUP: f32 = 120.0;

use address::address_input;
#[cfg(test)]
pub(crate) use destination::destination_popup_id;
use destination::{destination_note, destination_picker};
use list::list_input;
#[cfg(test)]
use list::{category_matches, category_view};
use process::process_input;
#[cfg(test)]
use process::tile_color;
#[cfg(test)]
use widgets::{category_cell, category_checkbox};

/// The height of the content area in a window `window` points high: the same for every kind
/// and every state of the dialog, so the dialog never changes its height while it is open.
fn content_height(window: f32) -> f32 {
    (window - DIALOG_CHROME).clamp(MIN_CONTENT_HEIGHT, CONTENT_HEIGHT)
}

pub(super) fn editor_heading(ui: &mut egui::Ui, title: String, busy: bool) -> bool {
    let (_, close) = egui::Sides::new().show(
        ui,
        |ui| ui.heading(title),
        |ui| icons::icon_button(ui, Icon::Close, !busy).on_hover_text(tr!("close-window")),
    );
    close.clicked()
}

pub(crate) fn show(
    ctx: &egui::Context,
    dialog: &mut AddRuleDialog,
    config: &AppConfig,
    can_temporary: bool,
    existing_list_rules: usize,
    recent: &[RecentSite],
    actions: &mut Vec<Action>,
) {
    let lists = &config.lists;
    if !can_temporary {
        dialog.temporary_only = false;
    }
    let height = content_height(ctx.content_rect().height());
    let response = widgets::Dialog::new("add_rule", widgets::DialogWidth::Wide).show(ctx, |ui| {
        ui.spacing_mut().item_spacing.y = theme::space::XS;
        let title = if dialog.editing.is_some() {
            tr!("edit-rule")
        } else {
            tr!("new-rule")
        };
        if editor_heading(ui, title, dialog.busy) {
            actions.push(Action::Rules(crate::state::RulesAction::CancelAddRule));
        }
        ui.add_space(theme::space::S);
        if let Some(kind) = widgets::segmented(
            ui,
            "rule_input_kind",
            dialog.kind,
            &[
                (RuleInputKind::Process, tr!("rule-kind-app")),
                (RuleInputKind::Address, tr!("rule-kind-address")),
                (RuleInputKind::List, tr!("rule-kind-list")),
            ],
            true,
            !dialog.busy && dialog.editing.is_none(),
        ) {
            actions.push(Action::Rules(crate::state::RulesAction::SelectRuleInput(
                kind,
            )));
        }
        ui.add_space(theme::space::S);
        let error = dialog.error.clone();
        let kind_shown = kind_progress(ui.ctx(), dialog.kind, motion::reduced());
        let valid = content_area(ui, height, error.as_deref(), |ui| {
            widgets::appear(ui, kind_shown, |ui| match dialog.kind {
                RuleInputKind::Process => process_input(ui, dialog, actions),
                RuleInputKind::Address => {
                    scrolled(ui, |ui| address_input(ui, dialog, recent, actions))
                }
                RuleInputKind::List => scrolled(ui, |ui| list_input(ui, dialog, lists, actions)),
            })
        });
        ui.add_space(theme::space::S);
        destination_row(ui, dialog, config, can_temporary);
        let exceeds_list_limit = dialog.kind == RuleInputKind::List
            && dialog
                .list
                .as_ref()
                .and_then(|id| lists.iter().find(|list| &list.id == id))
                .is_some_and(|list| {
                    dialog.exceeds_list_limit(existing_list_rules, list.format.has_categories())
                });
        let too_many_programs = dialog.kind == RuleInputKind::Process && dialog.too_many_programs();
        let can_submit = valid
            && !exceeds_list_limit
            && !dialog.busy
            && (!dialog.temporary_only || can_temporary);
        let reason = if dialog.busy || dialog.error.is_some() || can_submit {
            None
        } else if exceeds_list_limit {
            Some(tr!("list-rule-limit"))
        } else if too_many_programs {
            Some(tr!("program-limit", n = MAX_PROGRAMS.to_string()))
        } else if dialog.temporary_only && !can_temporary {
            Some(tr!("temporary-needs-connection"))
        } else {
            Some(match dialog.kind {
                RuleInputKind::Process => tr!("choose-program"),
                RuleInputKind::Address => address_reason(dialog),
                RuleInputKind::List => tr!("choose-list-category"),
            })
        };
        let footer = widgets::DialogFooter::new(submit_label(dialog), tr!("cancel"))
            .primary_enabled(can_submit)
            .primary_hint(reason.as_deref())
            .busy(dialog.busy);
        match widgets::dialog_footer(ui, footer).choice() {
            widgets::FooterChoice::Primary => {
                actions.push(Action::Rules(crate::state::RulesAction::SubmitAddRule));
            }
            widgets::FooterChoice::Cancel => {
                actions.push(Action::Rules(crate::state::RulesAction::CancelAddRule));
            }
            widgets::FooterChoice::Other | widgets::FooterChoice::None => {}
        }
    });
    if !dialog.busy && response.should_close() {
        actions.push(Action::Rules(crate::state::RulesAction::CancelAddRule));
    }
}

/// How far the content of `kind` has appeared: it fades in whenever another kind is chosen.
fn kind_progress(ctx: &egui::Context, kind: RuleInputKind, reduce_motion: bool) -> f32 {
    widgets::appear_progress(
        ctx,
        egui::Id::unique("rule_input_body"),
        kind,
        reduce_motion,
    )
}

/// "Add", "Add N rules" for several, "Save" for an edit.
fn submit_label(dialog: &AddRuleDialog) -> String {
    if dialog.busy {
        return if dialog.editing.is_some() {
            tr!("saving")
        } else {
            tr!("adding-rule")
        };
    }
    if dialog.editing.is_some() {
        return tr!("save");
    }
    let count = match dialog.kind {
        RuleInputKind::Process => dialog.process_rule_count(),
        RuleInputKind::Address => dialog.address_rule_count(),
        RuleInputKind::List => dialog.selected_categories.len(),
    };
    i18n::add_rules(count.max(1))
}

/// Why the address field adds nothing yet.
fn address_reason(dialog: &AddRuleDialog) -> String {
    if dialog.too_many_addresses() {
        return tr!("address-limit", n = MAX_ADDRESSES.to_string());
    }
    dialog.address_errors().into_iter().next().map_or_else(
        || tr!("enter-address"),
        |(item, error)| i18n::item_error(&item, &address_error_text(&error)),
    )
}

fn address_error_text(error: &AddressError) -> String {
    match error {
        AddressError::Domain(error) => errors::rule_input(i18n::language(), error),
        AddressError::Ip(IpCidrError::Invalid) => tr!("ip-invalid"),
        AddressError::Ip(IpCidrError::HostBits { corrected }) => {
            tr!("ip-host-bits", corrected = corrected)
        }
    }
}

/// The area under the kinds, `height` high whatever it holds, with the dialog's error at its
/// bottom.
fn content_area(
    ui: &mut egui::Ui,
    height: f32,
    error: Option<&str>,
    add: impl FnOnce(&mut egui::Ui) -> bool,
) -> bool {
    let width = ui.available_width();
    ui.allocate_ui_with_layout(
        egui::vec2(width, height),
        egui::Layout::top_down(egui::Align::Min),
        |ui| {
            ui.set_min_size(egui::vec2(width, height));
            ui.set_max_height(height);
            let body = height
                - if error.is_some() {
                    ERROR_HEIGHT + ui.spacing().item_spacing.y
                } else {
                    0.0
                };
            let valid = ui
                .allocate_ui_with_layout(
                    egui::vec2(width, body),
                    egui::Layout::top_down(egui::Align::Min),
                    |ui| {
                        ui.set_min_size(egui::vec2(width, body));
                        ui.set_max_height(body);
                        add(ui)
                    },
                )
                .inner;
            if let Some(error) = error {
                ui.add_sized(
                    egui::vec2(width, ERROR_HEIGHT),
                    egui::Label::new(RichText::new(error).color(theme::error())).truncate(),
                )
                .on_hover_text(error);
            }
            valid
        },
    )
    .inner
}

/// A kind's content that scrolls when it is taller than the content area.
fn scrolled(ui: &mut egui::Ui, add: impl FnOnce(&mut egui::Ui) -> bool) -> bool {
    egui::ScrollArea::vertical()
        .id_salt("add_rule_content")
        .max_height(ui.available_height())
        .auto_shrink([false, false])
        .show(ui, |ui| {
            ui.set_width(ui.available_width());
            add(ui)
        })
        .inner
}

/// "Send to", the destination picker, and the advanced options popover at the right edge.
fn destination_row(
    ui: &mut egui::Ui,
    dialog: &mut AddRuleDialog,
    config: &AppConfig,
    can_temporary: bool,
) {
    ui.separator();
    let show_folder = dialog.kind == RuleInputKind::Process;
    let show_temporary = dialog.editing.is_none();
    let show_priority = dialog.target != RuleDestination::Block;
    ui.allocate_ui_with_layout(
        egui::vec2(ui.available_width(), widgets::field_height(ui)),
        egui::Layout::right_to_left(egui::Align::Center),
        |ui| {
            if show_folder || show_temporary || show_priority {
                advanced_options_button(
                    ui,
                    dialog,
                    can_temporary,
                    show_folder,
                    show_temporary,
                    show_priority,
                );
                ui.add_space(theme::space::M);
            }
            ui.with_layout(egui::Layout::left_to_right(egui::Align::Center), |ui| {
                ui.label(RichText::new(tr!("where-to-route")).color(theme::palette().text_muted));
                ui.add_space(theme::space::S);
                destination_picker(ui, dialog, config);
            });
        },
    );
}

/// Shared traffic-priority selector used inside the "Advanced" popover of rule
/// and group dialogs.
pub(crate) fn priority_picker(ui: &mut egui::Ui, priority: &mut FlowPriority, enabled: bool) {
    ui.label(RichText::new(tr!("rule-priority")).color(theme::palette().text));
    ui.add_space(theme::space::XS);
    let options = [
        (FlowPriority::High, tr!("rule-priority-high")),
        (FlowPriority::Normal, tr!("rule-priority-normal")),
        (FlowPriority::Low, tr!("rule-priority-low")),
    ];
    if let Some(chosen) =
        widgets::segmented(ui, "rule_priority", *priority, &options, true, enabled)
    {
        *priority = chosen;
    }
    ui.add_space(theme::space::XS);
    ui.add(
        egui::Label::new(
            RichText::new(tr!("rule-priority-hint"))
                .small()
                .color(theme::palette().text_dim),
        )
        .wrap(),
    );
}

/// Popover panel for less-frequent rule options (folder match mode, temporary rule, priority).
fn advanced_options_button(
    ui: &mut egui::Ui,
    dialog: &mut AddRuleDialog,
    can_temporary: bool,
    show_folder: bool,
    show_temporary: bool,
    show_priority: bool,
) {
    let label = tr!("section-advanced");
    let button = widgets::outline_button_menu(ui, &label, !dialog.busy);
    let folder_non_default = show_folder
        && (dialog.match_mode != ProcessMatchMode::Name
            || (!dialog.chosen.is_empty() && !dialog.folder_setting_applies()));
    let priority_non_default = show_priority && dialog.priority != FlowPriority::Normal;
    if dialog.temporary_only || folder_non_default || priority_non_default {
        ui.painter().circle_filled(
            egui::pos2(button.rect.right() - 7.0, button.rect.top() + 7.0),
            3.0,
            theme::palette().accent_base,
        );
    }
    if dialog.busy {
        return;
    }
    widgets::menu_popup(&button)
        .align(egui::RectAlign::TOP_END)
        .close_behavior(egui::PopupCloseBehavior::CloseOnClickOutside)
        .show(|ui| {
            egui::Frame::NONE
                .inner_margin(theme::margin::symmetric(theme::space::S, theme::space::XS))
                .show(ui, |ui| {
                    ui.set_width(ADVANCED_POPOVER_WIDTH);
                    ui.spacing_mut().item_spacing.y = theme::space::XS;
                    if show_folder {
                        let selected = if dialog.match_mode == ProcessMatchMode::Name
                            && !dialog.chosen.is_empty()
                            && !dialog.folder_setting_applies()
                        {
                            ProcessMatchMode::Path
                        } else {
                            dialog.match_mode
                        };
                        for (mode, label) in [
                            (ProcessMatchMode::Name, tr!("match-by-name")),
                            (ProcessMatchMode::Path, tr!("match-this-folder")),
                            (ProcessMatchMode::Dir, tr!("match-directory")),
                            (ProcessMatchMode::Regex, tr!("match-regex")),
                        ] {
                            let enabled =
                                mode != ProcessMatchMode::Path || dialog.full_path_available();
                            if widgets::menu_item(
                                ui,
                                widgets::MenuItem {
                                    label: &label,
                                    enabled,
                                    selected: selected == mode,
                                    danger: false,
                                    note: None,
                                },
                            )
                            .clicked()
                            {
                                dialog.set_process_match_mode(mode);
                            }
                        }
                        if show_temporary || show_priority {
                            ui.add_space(theme::space::XS);
                            ui.separator();
                            ui.add_space(theme::space::XS);
                        }
                    }
                    if show_temporary {
                        let detail = if can_temporary {
                            tr!("temporary-dialog-hint")
                        } else {
                            tr!("temporary-needs-connection")
                        };
                        widgets::toggle_row(
                            ui,
                            tr!("temporary-only"),
                            None,
                            detail,
                            &mut dialog.temporary_only,
                            can_temporary && !dialog.busy,
                        );
                        if show_priority {
                            ui.add_space(theme::space::XS);
                            ui.separator();
                            ui.add_space(theme::space::XS);
                        }
                    }
                    if show_priority {
                        priority_picker(ui, &mut dialog.priority, !dialog.busy);
                    }
                });
        });
}

fn sentence(text: String) -> String {
    let mut chars = text.chars();
    match chars.next() {
        Some(first) => first.to_uppercase().chain(chars).collect(),
        None => text,
    }
}
