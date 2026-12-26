use std::time::Duration;

use eframe::egui::{self, Color32, RichText, Stroke};
use rosetun_config::{
    ConnectionState, ListSource, Node, NodeId, Outbound, Subscription, SubscriptionId,
    SubscriptionInfo,
};

use crate::brand;
use crate::errors;
use crate::icons::{self, Icon};
use crate::reorder::drop_target;
use crate::state::{Action, PingResult, State, UpdateOutcome, shared_auto_update_hours};
use crate::{constants, display, i18n, theme, widgets};

mod card;
mod servers;

use card::subscription_card;

pub(super) fn panel_toggle(ui: &mut egui::Ui, state: &mut State) {
    let collapsed = state.subscriptions.collapsed;
    let label = if collapsed {
        tr!("servers-expand")
    } else {
        tr!("servers-collapse")
    };
    let button = icons::icon_button(ui, Icon::Sidebar { collapsed }, true).on_hover_text(&label);
    button.widget_info(|| egui::WidgetInfo::labeled(egui::Role::Button, true, &label));
    if button.clicked() {
        state.subscriptions.collapsed = !collapsed;
    }
}

pub(crate) fn show(ui: &mut egui::Ui, state: &mut State, actions: &mut Vec<Action>) {
    const FOOTER_HEIGHT: f32 = 92.0;

    egui::Panel::bottom("subscriptions_footer")
        .exact_size(FOOTER_HEIGHT)
        .frame(egui::Frame::new())
        .show(ui, |ui| {
            ui.spacing_mut().item_spacing.y = 0.0;
            ui.add_space(theme::space::XL);
            let (update_all, add) = egui::Sides::new()
                .height(36.0)
                .shrink_left()
                .truncate()
                .show(
                    ui,
                    |ui| {
                        let enabled = state.config_ready
                            && (!state.config.subscriptions.is_empty()
                                || state
                                    .config
                                    .lists
                                    .iter()
                                    .any(|list| matches!(&list.source, ListSource::Url(_))))
                            && !state.operations.update_all
                            && state.operations.updating.is_empty()
                            && state.operations.updating_lists.is_empty()
                            && !state.operations.removing;
                        widgets::outline_button(
                            ui,
                            if state.operations.update_all {
                                tr!("updating")
                            } else {
                                tr!("update-all")
                            },
                            enabled,
                        )
                        .clicked()
                    },
                    |ui| {
                        widgets::button_fill(
                            ui,
                            tr!("add-short"),
                            state.subscriptions.add.is_none(),
                        )
                        .clicked()
                    },
                );
            if update_all {
                actions.push(Action::Subscriptions(
                    crate::state::SubscriptionsAction::UpdateAll,
                ));
            }
            if add {
                actions.push(Action::Subscriptions(
                    crate::state::SubscriptionsAction::OpenAdd,
                ));
            }
            ui.add_space(theme::space::S);
            let width = ui.available_width();
            ui.allocate_ui_with_layout(
                egui::vec2(width, 18.0),
                egui::Layout::left_to_right(egui::Align::Center),
                |ui| {
                    if state.config.interface.auto_update_subscriptions
                        && !state.config.subscriptions.is_empty()
                    {
                        let text = shared_auto_update_hours(&state.config.subscriptions)
                            .map_or_else(
                                || tr!("auto-update-on"),
                                |hours| tr!("auto-update-every", hours = hours.to_string()),
                            );
                        ui.add(
                            egui::Label::new(
                                RichText::new(text).small().color(theme::palette().text_dim),
                            )
                            .truncate(),
                        );
                    }
                },
            );
        });
    if !ui.ctx().egui_wants_keyboard_input()
        && ui.input_mut(|input| {
            input.consume_shortcut(&egui::KeyboardShortcut::new(
                egui::Modifiers::COMMAND,
                egui::Key::F,
            ))
        })
    {
        state.subscriptions.search_open = true;
        state.subscriptions.search_focus = true;
    }
    let search_open = state.subscriptions.search_open || !state.subscriptions.search.is_empty();
    let search_id = ui.scope_id().with("server_search_reveal");
    let search_progress = widgets::reveal_progress(
        ui.ctx(),
        search_id,
        search_open,
        state.config.interface.reduce_motion,
    );
    ui.horizontal(|ui| {
        ui.spacing_mut().item_spacing.x = theme::space::S;
        panel_toggle(ui, state);
        ui.label(
            RichText::new(tr!("servers-heading"))
                .color(theme::palette().text)
                .font(theme::font::semibold(theme::font::BODY)),
        );
        ui.with_layout(egui::Layout::right_to_left(egui::Align::Center), |ui| {
            let label = tr!("search-servers");
            let toggle = icons::icon_button(ui, Icon::Search, true).on_hover_text(&label);
            toggle.widget_info(|| egui::WidgetInfo::labeled(egui::Role::Button, true, &label));
            if toggle.clicked() {
                if search_open {
                    state.subscriptions.search.clear();
                    state.subscriptions.search_open = false;
                    state.subscriptions.search_focus = false;
                } else {
                    state.subscriptions.search_open = true;
                    state.subscriptions.search_focus = true;
                }
            }
        });
    });
    widgets::reveal_full(ui, search_id, search_progress, |ui| {
        ui.multiply_opacity(search_progress);
        ui.horizontal(|ui| {
            let width =
                (ui.available_width() - icons::ICON_BUTTON - ui.spacing().item_spacing.x).max(60.0);
            let field = widgets::search_field(
                ui,
                &mut state.subscriptions.search,
                &tr!("search-servers"),
                width,
            );
            if state.subscriptions.search_focus {
                field.request_focus();
                state.subscriptions.search_focus = false;
            }
            if field.has_focus() && ui.input(|input| input.key_pressed(egui::Key::Escape)) {
                state.subscriptions.search.clear();
                state.subscriptions.search_open = false;
                field.surrender_focus();
            }
            let label = tr!("clear-server-search");
            let clear = icons::icon_button(ui, Icon::Close, true).on_hover_text(&label);
            clear.widget_info(|| egui::WidgetInfo::labeled(egui::Role::Button, true, &label));
            if clear.clicked() {
                state.subscriptions.search.clear();
                state.subscriptions.search_open = false;
            }
        });
    });
    let search = state.subscriptions.search.trim().to_lowercase();
    ui.add_space(theme::space::M);
    egui::ScrollArea::vertical()
        .id_salt("subscription_scroll")
        .auto_shrink([false, false])
        .show(ui, |ui| {
            let progress = widgets::appear_progress(
                ui.ctx(),
                ui.scope_id().with("server_order"),
                search.is_empty(),
                state.config.interface.reduce_motion,
            );
            ui.multiply_opacity(progress);
            if !search.is_empty() {
                if !server_section(ui, state, &search, actions) {
                    ui.colored_label(theme::palette().text_dim, tr!("no-server-matches"));
                }
                return;
            }
            // Before the settings are read, "no favorites" would be animated away at every start.
            if state.config_ready {
                let favorites_id = egui::Id::unique("favorite_servers");
                let progress = widgets::reveal_progress(
                    ui.ctx(),
                    favorites_id,
                    !state.subscriptions.favorites.is_empty(),
                    state.config.interface.reduce_motion,
                );
                widgets::reveal(ui, favorites_id, progress, |ui| {
                    ui.multiply_opacity(progress);
                    ui.label(RichText::new(tr!("favorite-servers")).strong());
                    ui.push_id("favorites", |ui| server_section(ui, state, "", actions));
                    ui.add_space(theme::space::M);
                });
            }
            ui.label(RichText::new(tr!("subscriptions-title")).strong());
            if state.config.subscriptions.is_empty() {
                ui.colored_label(theme::palette().text_muted, tr!("no-subscriptions"));
                ui.add_space(theme::space::S);
                ui.add(
                    egui::Label::new(
                        RichText::new(tr!("empty-subscriptions")).color(theme::palette().text_dim),
                    )
                    .wrap(),
                );
            }
            ui.scope(|ui| {
                let item_spacing = ui.spacing().item_spacing.y;
                ui.spacing_mut().item_spacing.y = 0.0;
                for (index, subscription) in state.config.subscriptions.iter().enumerate() {
                    ui.push_id(subscription.id.as_str(), |ui| {
                        let response = egui::Frame::new()
                            .inner_margin(theme::margin::symmetric(0.0, theme::space::XS))
                            .show(ui, |ui| {
                                ui.spacing_mut().item_spacing.y = item_spacing;
                                subscription_card(ui, state, subscription, actions)
                            });
                        if state.subscriptions.reveal_card.as_ref() == Some(&subscription.id) {
                            response.response.scroll_to_me(Some(egui::Align::Min));
                            actions.push(Action::Subscriptions(
                                crate::state::SubscriptionsAction::RevealDone,
                            ));
                        }
                        if state.can_reorder_subscriptions()
                            && let Some(dragged_id) =
                                response.response.dnd_hover_payload::<SubscriptionId>()
                            && let Some(from) = state
                                .config
                                .subscriptions
                                .iter()
                                .position(|item| item.id == *dragged_id)
                            && let Some(pointer) = ui.ctx().pointer_hover_pos()
                        {
                            let above = pointer.y < response.inner.rect.center().y;
                            let slot = index + usize::from(!above);
                            if drop_target(from, slot, state.config.subscriptions.len()).is_some() {
                                let rect = response.response.rect;
                                let y = if above { rect.top() } else { rect.bottom() };
                                ui.painter().line_segment(
                                    [egui::pos2(rect.left(), y), egui::pos2(rect.right(), y)],
                                    Stroke::new(theme::stroke::MARK, theme::palette().accent_base),
                                );
                                if let Some(payload) =
                                    response.response.dnd_release_payload::<SubscriptionId>()
                                {
                                    actions.push(Action::Subscriptions(
                                        crate::state::SubscriptionsAction::DropSubscription(
                                            (*payload).clone(),
                                            slot,
                                        ),
                                    ));
                                }
                            }
                        }
                    });
                }
            });
            if state.config.subscriptions.is_empty() {
                let remaining = ui.available_rect_before_wrap();
                let connected = state
                    .visible_status()
                    .is_some_and(|status| matches!(status.state, ConnectionState::Connected));
                brand::paint_sidebar_rose(ui.painter(), remaining, connected);
            }
        });
}

fn server_section(
    ui: &mut egui::Ui,
    state: &State,
    search: &str,
    actions: &mut Vec<Action>,
) -> bool {
    if search.is_empty() {
        let favorites: Vec<_> = state
            .config
            .subscriptions
            .iter()
            .flat_map(|sub| {
                sub.nodes
                    .iter()
                    .filter(|node| {
                        state
                            .subscriptions
                            .favorites
                            .contains(&(sub.id.clone(), node.id.clone()))
                    })
                    .map(move |node| (sub, node))
            })
            .collect();
        if favorites.is_empty() {
            return false;
        }
        card::flat_server_rows(ui, state, &favorites, false, actions);
        return true;
    }
    let mut any = false;
    for sub in &state.config.subscriptions {
        let whole = state.text(&sub.name).to_lowercase().contains(search);
        let nodes = sub
            .nodes
            .iter()
            .filter(|node| whole || state.text(&node.name).to_lowercase().contains(search))
            .collect::<Vec<_>>();
        if nodes.is_empty() {
            continue;
        }
        if any {
            ui.add_space(theme::space::XS);
        }
        any = true;
        let redundant_heading =
            sub.nodes.len() == 1 && state.text(&sub.name) == state.text(&nodes[0].name);
        ui.push_id(&sub.id, |ui| {
            if !redundant_heading {
                ui.add(
                    egui::Label::new(
                        RichText::new(state.text(&sub.name))
                            .small()
                            .color(theme::palette().text_muted),
                    )
                    .truncate(),
                );
            }
            card::server_rows(ui, state, sub, nodes, false, actions);
        });
    }
    any
}

fn provider_text(ui: &egui::Ui, state: &State, value: &str, style: egui::TextStyle) -> String {
    display::drop_missing_glyphs(ui.ctx(), &style.resolve(ui.style()), &state.text(value))
}

fn menu_link(ui: &mut egui::Ui, text: &str, enabled: bool) -> egui::Response {
    let font = egui::TextStyle::Small.resolve(ui.style());
    let text_width = ui
        .painter()
        .layout_no_wrap(text.to_owned(), font.clone(), theme::palette().accent_light)
        .size()
        .x;
    let (rect, response) = ui.allocate_exact_size(
        egui::vec2(
            text_width + 20.0,
            ui.text_style_height(&egui::TextStyle::Small),
        ),
        if enabled {
            egui::Sense::click()
        } else {
            egui::Sense::hover()
        },
    );
    if ui.is_rect_visible(rect) {
        let color = if enabled {
            theme::palette().accent_light
        } else {
            theme::palette().text_dim
        };
        ui.painter().text(
            rect.left_center(),
            egui::Align2::LEFT_CENTER,
            text,
            font,
            color,
        );
        icons::paint(
            ui.painter(),
            egui::pos2(rect.right() - 7.0, rect.center().y),
            Icon::Chevron { open: 1.0 },
            color,
        );
        if enabled && response.hovered() {
            ui.painter().line_segment(
                [
                    rect.left_bottom() + egui::vec2(0.0, -1.0),
                    egui::pos2(rect.left() + text_width, rect.bottom() - 1.0),
                ],
                Stroke::new(theme::stroke::HAIRLINE, theme::palette().accent_light),
            );
        }
    }
    if enabled {
        response.on_hover_cursor(egui::CursorIcon::PointingHand)
    } else {
        response
    }
}

/// `shown` is the link as `rosetun_core::provider_link` cleaned it; `link`
/// itself only goes to the browser.
fn provider_link(ui: &mut egui::Ui, state: &State, label: &str, link: &str, shown: &str) {
    if display::safe_web_url(link).is_some() {
        let response = widgets::link(ui, label, true);
        if response.clicked() {
            display::open_web_link(ui.ctx(), link);
        }
        response.on_hover_text(state.text(shown));
    } else {
        ui.add(
            egui::Label::new(
                RichText::new(state.text(&i18n::plain_link(label, shown)))
                    .color(theme::palette().text_dim),
            )
            .truncate(),
        );
    }
}

fn user_agent_choice_label(choice: crate::state::UserAgentChoice) -> String {
    match choice {
        crate::state::UserAgentChoice::Rosetun => tr!("user-agent-rosetun"),
        crate::state::UserAgentChoice::Happ => "Happ".to_owned(),
        crate::state::UserAgentChoice::Custom => tr!("user-agent-custom"),
    }
}

pub(crate) fn user_agent_field(
    ui: &mut egui::Ui,
    id_salt: &str,
    draft: &mut crate::state::UserAgentDraft,
    enabled: bool,
) -> (bool, Option<egui::Response>) {
    use crate::state::UserAgentChoice;

    ui.label(tr!("subscription-user-agent"));
    let previous = draft.choice;
    ui.add_enabled_ui(enabled, |ui| {
        widgets::drop_down(
            ui,
            id_salt,
            None,
            user_agent_choice_label(draft.choice),
            |ui| {
                for choice in [
                    UserAgentChoice::Rosetun,
                    UserAgentChoice::Happ,
                    UserAgentChoice::Custom,
                ] {
                    ui.selectable_value(&mut draft.choice, choice, user_agent_choice_label(choice));
                }
            },
        );
    });
    let mut changed = draft.choice != previous;
    let mut custom_input = None;
    if draft.choice == UserAgentChoice::Custom {
        ui.add_space(theme::space::XS);
        let input = ui.add(
            widgets::TextField::new(&mut draft.custom)
                .hint(rosetun_core::DEFAULT_USER_AGENT)
                .char_limit(rosetun_core::SUBSCRIPTION_USER_AGENT_LIMIT)
                .enabled(enabled),
        );
        if input.changed() {
            changed = true;
        }
        custom_input = Some(input);
    }
    if draft.is_valid() {
        ui.add(
            egui::Label::new(
                RichText::new(tr!("subscription-user-agent-help"))
                    .small()
                    .color(theme::palette().text_dim),
            )
            .wrap(),
        );
    } else {
        ui.add(
            egui::Label::new(RichText::new(tr!("error-fetch-user-agent")).color(theme::error()))
                .wrap(),
        );
    }
    (changed, custom_input)
}

pub(crate) fn rename_dialog(ctx: &egui::Context, state: &mut State, actions: &mut Vec<Action>) {
    let Some(dialog) = &mut state.subscriptions.rename else {
        return;
    };
    let busy = state.operations.renaming;
    let mut choice = widgets::ModalChoice::None;
    let response = widgets::Dialog::new("rename_subscription", widgets::DialogWidth::Standard)
        .show(ctx, |ui| {
            ui.heading(tr!("rename-subscription"));
            ui.add_space(theme::space::M);
            ui.spacing_mut().item_spacing.y = theme::space::XS;
            ui.label(tr!("subscription-name"));
            let name_input = ui.add(
                widgets::TextField::new(&mut dialog.name)
                    .char_limit(rosetun_core::SUBSCRIPTION_NAME_LIMIT)
                    .enabled(!busy),
            );
            if dialog.focus {
                name_input.request_focus();
                dialog.focus = false;
            }
            if name_input.changed() {
                dialog.error = None;
            }

            ui.add_space(theme::space::L);
            let (ua_changed, ua_input) = user_agent_field(
                ui,
                "edit_subscription_user_agent",
                &mut dialog.user_agent,
                !busy,
            );
            if ua_changed {
                dialog.error = None;
            }

            let valid = !busy && !dialog.name.trim().is_empty() && dialog.user_agent_valid();
            let ua_focused = ua_input
                .as_ref()
                .is_some_and(|input| input.has_focus() || input.lost_focus());
            if valid
                && (name_input.has_focus() || name_input.lost_focus() || ua_focused)
                && ui.input(|input| input.key_pressed(egui::Key::Enter))
            {
                choice = widgets::ModalChoice::Confirm;
            }
            if let Some(error) = dialog.error.as_ref() {
                ui.add_space(theme::space::S);
                ui.add(egui::Label::new(RichText::new(error).color(theme::error())).wrap());
            }
            let footer = widgets::DialogFooter::new(tr!("save"), tr!("cancel"))
                .primary_enabled(valid)
                .busy(busy);
            let clicked = widgets::ModalChoice::from(widgets::dialog_footer(ui, footer).choice());
            if clicked != widgets::ModalChoice::None {
                choice = clicked;
            }
        });
    if choice == widgets::ModalChoice::None && !busy && response.should_close() {
        choice = widgets::ModalChoice::Cancel;
    }
    match choice {
        widgets::ModalChoice::Cancel => actions.push(Action::Subscriptions(
            crate::state::SubscriptionsAction::CancelRename,
        )),
        widgets::ModalChoice::Confirm => actions.push(Action::Subscriptions(
            crate::state::SubscriptionsAction::SubmitRename,
        )),
        widgets::ModalChoice::None => {}
    }
}

pub(crate) fn remove_dialog(ctx: &egui::Context, state: &State, actions: &mut Vec<Action>) {
    let Some(dialog) = &state.subscriptions.remove else {
        return;
    };
    let choice = widgets::confirm_modal(
        ctx,
        widgets::ConfirmModal {
            id: "remove_subscription",
            title: tr!("remove-subscription"),
            cancel: tr!("cancel"),
            confirm: if state.operations.removing {
                tr!("removing")
            } else {
                tr!("remove")
            },
            busy: state.operations.removing,
            confirm_enabled: !state.operations.removing,
            width: widgets::DialogWidth::Standard,
        },
        |ui| {
            if let Some(subscription) = state
                .config
                .subscriptions
                .iter()
                .find(|sub| sub.id == dialog.id)
            {
                ui.label(provider_text(
                    ui,
                    state,
                    &subscription.name,
                    egui::TextStyle::Body,
                ));
            }
            ui.add_space(theme::space::M);
            ui.add(egui::Label::new(tr!("remove-detail")).wrap());
            if state
                .config
                .active
                .as_ref()
                .is_some_and(|selection| selection.subscription == dialog.id)
            {
                ui.add(
                    egui::Label::new(
                        RichText::new(tr!("remove-selected-warning")).color(theme::error()),
                    )
                    .wrap(),
                );
            }
            if let Some(error) = &dialog.error {
                ui.add(
                    egui::Label::new(RichText::new(state.text(error)).color(theme::error())).wrap(),
                );
            }
        },
    );
    match choice {
        widgets::ModalChoice::Cancel => actions.push(Action::Subscriptions(
            crate::state::SubscriptionsAction::CancelRemove,
        )),
        widgets::ModalChoice::Confirm => actions.push(Action::Subscriptions(
            crate::state::SubscriptionsAction::ConfirmRemove,
        )),
        widgets::ModalChoice::None => {}
    }
}
