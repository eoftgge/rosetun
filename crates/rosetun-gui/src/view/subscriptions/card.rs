use super::servers::{CardColumns, check_menu_items, ping_label, ping_millis, server_row};
use super::*;
use rosetun_config::OptionChoice;

/// The spinner that takes the place of the refresh button while a subscription updates.
const SPINNER_SIZE: f32 = 18.0;
/// The refresh button, and the gap a manual proxy leaves in its place.
const REFRESH_SLOT: f32 = 28.0;

pub(super) fn subscription_card(
    ui: &mut egui::Ui,
    state: &State,
    subscription: &Subscription,
    actions: &mut Vec<Action>,
) -> egui::Response {
    let reorder = state.can_reorder_subscriptions();
    let dragged = reorder
        && egui::DragAndDrop::payload::<SubscriptionId>(ui.ctx())
            .is_some_and(|id| *id == subscription.id);
    let expanded = state.subscriptions.expanded.contains(&subscription.id);
    let open = widgets::reveal_progress(
        ui.ctx(),
        egui::Id::unique(("subscription_open", &subscription.id)),
        expanded,
        state.config.interface.reduce_motion,
    );
    let selected = state
        .config
        .active
        .as_ref()
        .is_some_and(|selection| selection.subscription == subscription.id);
    let now = display::now_unix();
    let updated = subscription.updated_at_unix.map_or_else(
        || tr!("never-updated").to_owned(),
        |timestamp| i18n::last_updated(&i18n::updated_ago(timestamp, now)),
    );
    let mut frame = widgets::card_frame()
        .inner_margin(theme::margin::same(theme::space::M))
        .stroke(Stroke::new(
            theme::stroke::HAIRLINE,
            theme::palette().border,
        ));
    // The grip is drawn in this margin, left of the header row.
    let grip_margin = f32::from(frame.inner_margin.left) + frame.stroke.width;
    if dragged {
        let card = theme::palette().card;
        frame = frame.fill(theme::alpha::fade(card, theme::alpha::DISABLED_ALPHA));
    }
    ui.scope_builder(
        egui::UiBuilder::new()
            .id_salt("card")
            .sense(egui::Sense::hover()),
        |ui| {
            let response = frame.show(ui, |ui| {
                ui.set_min_width(ui.available_width());
                if dragged {
                    ui.multiply_opacity(0.5);
                }
                // Only the grip drags the card, as only a rule's handle drags its row.
                // It lies in the margin, clear of the chevron, the name and the buttons.
                let origin = ui.next_widget_position();
                let grip_drag = reorder.then(|| {
                    ui.interact(
                        egui::Rect::from_min_max(
                            egui::pos2(origin.x - grip_margin, origin.y),
                            egui::pos2(origin.x - 1.0, origin.y + 28.0),
                        ),
                        ui.scope_id().with("grip_drag"),
                        egui::Sense::drag(),
                    )
                });
                if grip_drag.as_ref().is_some_and(egui::Response::hovered) {
                    ui.ctx().set_cursor_icon(egui::CursorIcon::Grab);
                }
                ui.horizontal(|ui| {
                    let chevron = icons::icon_button(ui, Icon::Chevron { open }, true)
                        .on_hover_text(if expanded {
                            constants::COLLAPSE
                        } else {
                            constants::EXPAND
                        });
                    if chevron.clicked() {
                        actions.push(Action::Subscriptions(
                            crate::state::SubscriptionsAction::ToggleExpanded(
                                subscription.id.clone(),
                            ),
                        ));
                    }
                    let name_width =
                        (ui.available_width() - 2.0 * 28.0 - 2.0 * ui.spacing().item_spacing.x)
                            .max(0.0);
                    let name = provider_text(ui, state, &subscription.name, egui::TextStyle::Body);
                    ui.allocate_ui_with_layout(
                        egui::vec2(name_width, 22.0),
                        egui::Layout::left_to_right(egui::Align::Center),
                        |ui| {
                            ui.set_width(name_width);
                            if ui
                                .add(
                                    egui::Label::new(
                                        RichText::new(&name).color(theme::palette().text).font(
                                            egui::FontId::new(
                                                egui::TextStyle::Body.resolve(ui.style()).size,
                                                egui::FontFamily::Name(theme::UI_SEMIBOLD.into()),
                                            ),
                                        ),
                                    )
                                    .truncate()
                                    .sense(egui::Sense::click()),
                                )
                                .on_hover_cursor(egui::CursorIcon::PointingHand)
                                .on_hover_text(name)
                                .clicked()
                            {
                                actions.push(Action::Subscriptions(
                                    crate::state::SubscriptionsAction::ToggleExpanded(
                                        subscription.id.clone(),
                                    ),
                                ));
                            }
                        },
                    );
                    if state.operations.update_all
                        || state.operations.updating.contains(&subscription.id)
                    {
                        ui.allocate_ui_with_layout(
                            egui::vec2(28.0, 28.0),
                            egui::Layout::centered_and_justified(egui::Direction::LeftToRight),
                            |ui| {
                                ui.add(egui::Spinner::new().size(SPINNER_SIZE));
                            },
                        )
                        .response
                        .on_hover_text(format!("{}\n{updated}", tr!("updating")));
                    } else if rosetun_core::is_local_subscription(subscription) {
                        // Nothing to fetch: the slot stays empty so the menu button keeps its column.
                        ui.allocate_space(egui::vec2(REFRESH_SLOT, REFRESH_SLOT));
                    } else {
                        let refresh = icons::icon_button_sized(
                            ui,
                            Icon::Refresh,
                            !state.subscription_busy(&subscription.id),
                            REFRESH_SLOT,
                        )
                        .on_hover_text(format!("{}\n{updated}", tr!("update")));
                        if refresh.clicked() {
                            actions.push(Action::Subscriptions(
                                crate::state::SubscriptionsAction::Update(subscription.id.clone()),
                            ));
                        }
                    }
                    let menu = icons::icon_button_sized(ui, Icon::More, true, 28.0)
                        .on_hover_text(tr!("more-actions"));
                    widgets::menu_popup(&menu).show(|ui| {
                        widgets::menu_width(ui, widgets::MenuWidth::Compact);
                        ui.add(
                            egui::Label::new(
                                RichText::new(menu_title(i18n::language(), subscription))
                                    .small()
                                    .color(theme::palette().text_dim),
                            )
                            .wrap(),
                        );
                        ui.separator();
                        if widgets::menu_item(
                            ui,
                            widgets::MenuItem {
                                label: &if rosetun_core::is_local_proxy(subscription) {
                                    tr!("proxy-edit")
                                } else {
                                    tr!("edit")
                                },
                                enabled: state.config_ready
                                    && !state.operations.renaming
                                    && state.subscriptions.rename.is_none()
                                    && state.subscriptions.remove.is_none(),
                                selected: false,
                                danger: false,
                                note: None,
                            },
                        )
                        .clicked()
                        {
                            actions.push(Action::Subscriptions(
                                crate::state::SubscriptionsAction::RequestRename(
                                    subscription.id.clone(),
                                ),
                            ));
                            ui.close();
                        }
                        if widgets::menu_item(
                            ui,
                            widgets::MenuItem {
                                label: &tr!("remove"),
                                enabled: !state.subscription_busy(&subscription.id)
                                    && !state.operations.removing,
                                selected: false,
                                danger: true,
                                note: None,
                            },
                        )
                        .clicked()
                        {
                            actions.push(Action::Subscriptions(
                                crate::state::SubscriptionsAction::RequestRemove(
                                    subscription.id.clone(),
                                ),
                            ));
                            ui.close();
                        }
                    });
                });
                if grip_drag.is_some_and(|grip_drag| grip_drag.drag_started()) {
                    egui::DragAndDrop::set_payload(ui.ctx(), subscription.id.clone());
                }
                let best = if expanded {
                    None
                } else {
                    state.best_ping(subscription)
                };
                let expire = subscription.info.as_ref().and_then(|info| info.expire_unix);
                let via_name = rosetun_core::subscription_via_node(&state.config, subscription)
                    .map(|node| {
                        let (_, stripped) = display::leading_flag(&node.name);
                        let raw = if stripped.is_empty() {
                            node.name.as_str()
                        } else {
                            stripped
                        };
                        state.text(raw)
                    });
                ui.horizontal(|ui| {
                    ui.add_space(icons::ICON_BUTTON + ui.spacing().item_spacing.x);
                    ui.vertical(|ui| {
                        subscription_summary(
                            ui,
                            subscription.nodes.len(),
                            expire,
                            now,
                            best,
                            via_name.as_deref(),
                        );
                    });
                });
                if let Some(UpdateOutcome::Error(error)) =
                    state.subscriptions.outcomes.get(&subscription.id)
                    && widgets::dismissible_error(
                        ui,
                        &state.text(&errors::update_subscription(i18n::language(), error)),
                    )
                {
                    actions.push(Action::Subscriptions(
                        crate::state::SubscriptionsAction::DismissOutcome(subscription.id.clone()),
                    ));
                }
                if state.dns_hint_for_update(&subscription.id) {
                    crate::view::settings::dns_hint(ui, actions);
                }
                unknown_options(ui, state, subscription, actions);
                widgets::reveal(
                    ui,
                    egui::Id::unique(("subscription_details", &subscription.id)),
                    open,
                    |ui| details(ui, state, subscription, now, actions),
                );
            });
            if reorder
                && ui
                    .ctx()
                    .pointer_hover_pos()
                    .is_some_and(|pointer| response.response.rect.contains(pointer))
            {
                icons::paint(
                    ui.painter(),
                    egui::pos2(
                        response.response.rect.left() + 6.0,
                        response.response.rect.top() + 26.0,
                    ),
                    Icon::Grip,
                    theme::palette().text_dim,
                );
            }
            if selected {
                let rect = response.response.rect;
                ui.painter().rect_filled(
                    egui::Rect::from_min_max(
                        egui::pos2(rect.left(), rect.top() + f32::from(theme::RADIUS)),
                        egui::pos2(rect.left() + 3.0, rect.bottom() - f32::from(theme::RADIUS)),
                    ),
                    0.0,
                    theme::palette().accent_base,
                );
            }
        },
    )
    .response
}

/// The names of the options answered this way, and how many servers carry them.
fn options_answered(
    subscription: &Subscription,
    choice: OptionChoice,
) -> Option<(Vec<String>, usize)> {
    let options = &subscription.unknown_options;
    let servers = rosetun_core::option_nodes(options, choice).len();
    (servers > 0).then(|| {
        let names = options
            .iter()
            .filter(|option| option.choice == choice)
            .map(|option| option.name.clone())
            .collect();
        (names, servers)
    })
}

/// A provider can send dozens of names; the rest are in the tooltip.
fn option_names(state: &State, names: &[String]) -> String {
    const SHOWN: usize = 6;
    let mut text = state.text(&names[..names.len().min(SHOWN)].join(", "));
    if names.len() > SHOWN {
        text.push_str(", …");
    }
    text
}

/// Asks about servers with options Rosetun does not know. It also shows on a collapsed
/// card, because an automatic update can bring the question.
fn unknown_options(
    ui: &mut egui::Ui,
    state: &State,
    subscription: &Subscription,
    actions: &mut Vec<Action>,
) {
    let Some((names, servers)) = options_answered(subscription, OptionChoice::Ask) else {
        return;
    };
    let enabled = state.can_answer_options(&subscription.id);
    ui.add_space(theme::space::XS);
    widgets::card_frame()
        .fill(theme::palette().bg)
        .corner_radius(theme::RADIUS)
        .inner_margin(theme::margin::same(theme::space::S))
        .show(ui, |ui| {
            ui.set_min_width(ui.available_width());
            ui.add(
                egui::Label::new(
                    RichText::new(tr!("unknown-options", names = option_names(state, &names)))
                        .color(theme::warning()),
                )
                .wrap(),
            )
            .on_hover_text(state.text(&names.join(", ")));
            ui.add(
                egui::Label::new(
                    RichText::new(tr!(
                        "unknown-options-detail",
                        servers = i18n::servers(servers)
                    ))
                    .small()
                    .color(theme::palette().text_muted),
                )
                .wrap(),
            );
            ui.horizontal_wrapped(|ui| {
                for (label, choice) in [
                    (tr!("unknown-options-keep"), OptionChoice::Keep),
                    (tr!("unknown-options-skip"), OptionChoice::Skip),
                ] {
                    if widgets::outline_button(ui, label, enabled).clicked() {
                        actions.push(Action::Subscriptions(
                            crate::state::SubscriptionsAction::AnswerOptions(
                                subscription.id.clone(),
                                names.clone(),
                                choice,
                            ),
                        ));
                    }
                }
            });
        });
}

/// Servers the user left out, with the way back.
fn left_out_servers(
    ui: &mut egui::Ui,
    state: &State,
    subscription: &Subscription,
    actions: &mut Vec<Action>,
) {
    let Some((names, servers)) = options_answered(subscription, OptionChoice::Skip) else {
        return;
    };
    ui.horizontal_wrapped(|ui| {
        ui.add(
            egui::Label::new(
                RichText::new(tr!(
                    "unknown-options-left-out",
                    servers = i18n::servers(servers),
                    names = option_names(state, &names)
                ))
                .small()
                .color(theme::palette().text_dim),
            )
            .wrap(),
        )
        .on_hover_text(state.text(&names.join(", ")));
        // An imported file has nothing to fetch the servers from again.
        if !rosetun_core::is_local_subscription(subscription)
            && widgets::link(
                ui,
                &tr!("unknown-options-return"),
                state.can_answer_options(&subscription.id),
            )
            .clicked()
        {
            actions.push(Action::Subscriptions(
                crate::state::SubscriptionsAction::ReturnServers(subscription.id.clone(), names),
            ));
        }
    });
}

/// The quota, provider notes and servers under an expanded card.
fn subscription_summary(
    ui: &mut egui::Ui,
    servers: usize,
    expire: Option<u64>,
    now: u64,
    best: Option<Duration>,
    via_name: Option<&str>,
) {
    let muted = egui::TextFormat {
        font_id: egui::TextStyle::Small.resolve(ui.style()),
        color: theme::palette().text_dim,
        ..Default::default()
    };
    let mut summary = egui::text::LayoutJob::default();
    summary.append(&i18n::servers(servers), 0.0, muted.clone());
    if let Some(via) = via_name {
        summary.append(" · ", 0.0, muted.clone());
        summary.append(&tr!("proxy-via-summary", server = via), 0.0, muted.clone());
    }
    if let Some(expire) = expire {
        summary.append(" · ", 0.0, muted.clone());
        let (term, _) = i18n::term_left(expire, now);
        summary.append(
            &term,
            0.0,
            egui::TextFormat {
                color: expiry_color(expire, now),
                ..muted.clone()
            },
        );
    }
    let Some(best) = best else {
        ui.add(egui::Label::new(summary).wrap());
        return;
    };
    let ms = ping_millis(best).to_string();
    let full = tr!("ping-best", ms = ms.clone());
    let width = ui.available_width();
    let summary_width = ui.painter().layout_job(summary.clone()).size().x;
    let remaining = width - summary_width - ui.spacing().item_spacing.x;
    let fits = |label: &str| {
        ui.painter()
            .layout_no_wrap(label.to_owned(), muted.font_id.clone(), muted.color)
            .size()
            .x
            .ceil()
            <= remaining.floor()
    };
    let label = |text: &str| RichText::new(text).small().color(muted.color);
    let compact = tr!("ping-ms", ms = ms);
    let show_full = fits(&full);
    if !show_full && !fits(&compact) {
        summary.append("\n", 0.0, muted.clone());
        summary.append(&full, 0.0, muted);
        ui.add(egui::Label::new(summary).wrap());
        return;
    }
    egui::Sides::new().show(
        ui,
        |ui| {
            ui.add(egui::Label::new(summary).wrap());
        },
        |ui| {
            if show_full {
                ui.label(label(&full));
            } else {
                ui.label(label(&compact)).on_hover_text(&full);
            }
        },
    );
}

fn details(
    ui: &mut egui::Ui,
    state: &State,
    subscription: &Subscription,
    now: u64,
    actions: &mut Vec<Action>,
) {
    ui.add_space(theme::space::XS);
    if let Some(info) = &subscription.info {
        let used = i18n::bytes(info.upload.saturating_add(info.download));
        let traffic = info.total.map_or_else(
            || tr!("quota-used", used = &used),
            |total| tr!("quota-used-of", used = &used, total = i18n::bytes(total)),
        );
        egui::Sides::new().shrink_left().show(
            ui,
            |ui| {
                ui.add(
                    egui::Label::new(
                        RichText::new(traffic)
                            .small()
                            .color(theme::palette().text_muted),
                    )
                    .truncate(),
                );
            },
            |ui| {
                if let Some(expire) = info.expire_unix {
                    let (term, _) = i18n::term_left(expire, now);
                    ui.label(RichText::new(term).small().color(expiry_color(expire, now)));
                }
            },
        );
        if let Some(fraction) = quota_fraction(info, now) {
            let (bar, _) =
                ui.allocate_exact_size(egui::vec2(ui.available_width(), 4.0), egui::Sense::hover());
            ui.painter().rect_filled(bar, 2.0, theme::palette().input);
            if fraction > 0.0 {
                ui.painter().rect_filled(
                    egui::Rect::from_min_size(bar.min, egui::vec2(bar.width() * fraction, 4.0)),
                    2.0,
                    if fraction >= 1.0 {
                        theme::error()
                    } else {
                        theme::palette().accent_dark
                    },
                );
            }
        }
    }
    if subscription.announce.is_some() || !subscription.notices.is_empty() {
        widgets::card_frame()
            .fill(theme::palette().bg)
            .stroke(Stroke::new(
                theme::stroke::HAIRLINE,
                theme::palette().border,
            ))
            .corner_radius(theme::RADIUS)
            .inner_margin(theme::margin::same(theme::space::S))
            .show(ui, |ui| {
                ui.set_min_width(ui.available_width());
                ui.style_mut().interaction.selectable_labels = true;
                if let Some(announce) = &subscription.announce {
                    ui.add(
                        egui::Label::new(
                            RichText::new(provider_text(
                                ui,
                                state,
                                announce,
                                egui::TextStyle::Small,
                            ))
                            .small()
                            .color(theme::palette().text_muted),
                        )
                        .wrap(),
                    );
                }
                for notice in &subscription.notices {
                    ui.add(
                        egui::Label::new(
                            RichText::new(provider_text(ui, state, notice, egui::TextStyle::Small))
                                .small()
                                .color(theme::palette().text_muted),
                        )
                        .wrap(),
                    );
                }
            });
    }
    let shown_link =
        |link| rosetun_core::provider_link(link, &subscription.url).map(|shown| (link, shown));
    let support = subscription.support_url.as_deref().and_then(shown_link);
    let web_page = subscription.web_page_url.as_deref().and_then(shown_link);
    if support.is_some() || web_page.is_some() {
        ui.horizontal(|ui| {
            if let Some((link, shown)) = &support {
                provider_link(ui, state, &tr!("support"), link, shown);
            }
            if let Some((link, shown)) = &web_page {
                provider_link(ui, state, &tr!("website"), link, shown);
            }
        });
    }
    if let Some(UpdateOutcome::Success(report)) = state.subscriptions.outcomes.get(&subscription.id)
    {
        ui.add(
            egui::Label::new(
                RichText::new(i18n::updated(report.added, report.removed, report.retained))
                    .color(theme::palette().accent_light),
            )
            .wrap(),
        );
        if report.selection_cleared {
            ui.add(
                egui::Label::new(RichText::new(tr!("selection-cleared")).color(theme::error()))
                    .wrap(),
            );
        }
        for line in errors::skipped_lines(
            i18n::language(),
            &report.skipped,
            &report.unsupported_protocols,
        ) {
            ui.add(egui::Label::new(state.text(&line)).wrap());
        }
    }
    left_out_servers(ui, state, subscription, actions);
    egui::Sides::new().shrink_left().show(
        ui,
        |ui| {
            ui.label(
                RichText::new(tr!("servers-heading"))
                    .small()
                    .color(theme::palette().text_dim),
            );
        },
        |ui| {
            let checking = state.operations.pinging.contains(&subscription.id);
            if checking {
                ui.label(
                    RichText::new(tr!("ping-checking"))
                        .small()
                        .color(theme::palette().text_dim),
                );
            } else {
                let enabled = state.config_ready
                    && !subscription.nodes.is_empty()
                    && !state.subscription_busy(&subscription.id);
                let menu =
                    menu_link(ui, &tr!("check-menu"), enabled).on_hover_text(tr!("check-hint"));
                widgets::menu_popup(&menu).show(|ui| {
                    check_menu_items(ui, state, subscription, None, enabled, actions);
                });
            }
        },
    );
    if subscription.nodes.is_empty() {
        ui.colored_label(theme::palette().text_dim, tr!("no-servers"));
    }
    server_rows(
        ui,
        state,
        subscription,
        subscription.nodes.iter().collect(),
        true,
        actions,
    );
}

pub(super) fn server_rows(
    ui: &mut egui::Ui,
    state: &State,
    subscription: &Subscription,
    nodes: Vec<&Node>,
    in_card: bool,
    actions: &mut Vec<Action>,
) {
    let items: Vec<(&Subscription, &Node)> =
        nodes.into_iter().map(|node| (subscription, node)).collect();
    flat_server_rows(ui, state, &items, in_card, actions);
}

pub(super) fn flat_server_rows(
    ui: &mut egui::Ui,
    state: &State,
    items: &[(&Subscription, &Node)],
    in_card: bool,
    actions: &mut Vec<Action>,
) {
    let show_flags = items
        .iter()
        .any(|(_, node)| display::leading_flag(&node.name).0.is_some());
    let font = egui::TextStyle::Small.resolve(ui.style());
    let ping_width = items
        .iter()
        .filter_map(|(subscription, node)| {
            state
                .subscriptions
                .pings
                .get(&(subscription.id.clone(), node.id.clone()))
                .map(|&result| (*node, result))
        })
        .map(|(node, result)| {
            let (label, _, _) = ping_label(
                result,
                matches!(
                    &node.outbound,
                    Outbound::Hysteria2(_) | Outbound::Tuic(_) | Outbound::WireGuard(_)
                ),
            );
            ui.painter()
                .layout_no_wrap(label, font.clone(), theme::palette().text_dim)
                .size()
                .x
        })
        .reduce(f32::max)
        .map(|width| width.max(70.0));
    let xray_count = items
        .iter()
        .filter(|(_, node)| rosetun_core::uses_xray(node, &state.config.settings))
        .count();
    let columns = CardColumns {
        in_card,
        flags: show_flags,
        ping_width,
    };
    ui.scope(|ui| {
        ui.spacing_mut().item_spacing.y = theme::space::XXS;
        for &(subscription, node) in items {
            ui.push_id((subscription.id.as_str(), node.id.as_str()), |ui| {
                ui.allocate_ui_with_layout(
                    egui::vec2(ui.available_width(), theme::SERVER_ROW),
                    egui::Layout::left_to_right(egui::Align::Center),
                    |ui| {
                        ui.spacing_mut().item_spacing.x = theme::space::XXS;
                        let selected = state
                            .subscriptions
                            .favorites
                            .contains(&(subscription.id.clone(), node.id.clone()));
                        let label = if selected {
                            tr!("favorite-remove")
                        } else {
                            tr!("favorite-add")
                        };
                        let enabled =
                            state.config_ready && !state.subscriptions.favorites_unavailable;
                        let progress = widgets::reveal_progress(
                            ui.ctx(),
                            ui.scope_id().with("favorite"),
                            selected,
                            state.config.interface.reduce_motion,
                        );
                        let star = icons::icon_button(ui, Icon::Favorite { progress }, enabled)
                            .on_hover_text(&label);
                        star.widget_info(|| {
                            egui::WidgetInfo::selected(
                                egui::Role::CheckBox,
                                enabled,
                                selected,
                                &label,
                            )
                        });
                        if star.clicked() {
                            ui.ctx().request_repaint();
                            actions.push(Action::Subscriptions(
                                crate::state::SubscriptionsAction::ToggleFavorite(
                                    subscription.id.clone(),
                                    node.id.clone(),
                                ),
                            ));
                        }
                        server_row(ui, state, subscription, node, columns, actions);
                    },
                );
            });
        }
    });
    if in_card
        && xray_count > 0
        && let Some((subscription, _)) = items.first()
    {
        ui.add(egui::Label::new(
            RichText::new(tr!(
                "xray-server-count",
                used = xray_count.to_string(),
                total = subscription.nodes.len().to_string()
            ))
            .small()
            .color(theme::palette().text_dim),
        ));
    }
}

/// The menu's first line: the provider's host, or the protocol of a manual proxy, whose
/// address and login are not shown.
fn menu_title(language: i18n::Language, subscription: &Subscription) -> String {
    if rosetun_core::is_local_import(subscription) {
        return i18n::tr_in(
            language,
            "import-tab-config",
            &fluent_bundle::FluentArgs::new(),
        );
    }
    if !rosetun_core::is_local_proxy(subscription) {
        return display::safe_text(&rosetun_core::redacted_subscription_url(&subscription.url));
    }
    let mut args = fluent_bundle::FluentArgs::new();
    match subscription.nodes.first() {
        Some(node) => {
            args.set(
                "protocol",
                rosetun_core::node_protocol(node).to_ascii_uppercase(),
            );
            i18n::tr_in(language, "proxy-menu-title", &args)
        }
        None => i18n::tr_in(language, "import-tab-proxy", &args),
    }
}

fn expiry_color(expire: u64, now: u64) -> Color32 {
    if expire <= now {
        theme::expired()
    } else if expire - now < 7 * 86_400 {
        theme::warning()
    } else {
        theme::palette().text_dim
    }
}

/// How much of the plan is used up, 0.0..=1.0: traffic against the limit, or
/// without a limit, the last 30 days before expiry.
fn quota_fraction(info: &SubscriptionInfo, now: u64) -> Option<f32> {
    const THIRTY_DAYS: u64 = 30 * 86_400;

    if let Some(total) = info.total {
        let used = info.upload.saturating_add(info.download);
        return Some(if total == 0 {
            1.0
        } else {
            (used as f64 / total as f64).clamp(0.0, 1.0) as f32
        });
    }
    info.expire_unix
        .map(|expire| 1.0 - expire.saturating_sub(now).min(THIRTY_DAYS) as f32 / THIRTY_DAYS as f32)
}

/// Signal bars for a ping: 3 under 80 ms, 2 up to 150 ms, 1 above, 0 without an answer.
#[cfg(test)]
mod tests {
    use super::*;

    const WIDTH: f32 = 800.0;
    // The panel has no margin; the card adds its 12 px margin and 1 px stroke.
    const ROW_Y: f32 = 27.0;

    fn card_subscription() -> Subscription {
        Subscription {
            id: SubscriptionId::new("card"),
            name: "Provider".into(),
            url: "https://example.com/subscription".into(),
            nodes: vec![],
            auto_update: false,
            updated_at_unix: None,
            user_agent: None,
            send_hwid: true,
            hwid_scope: rosetun_config::HwidScope::Machine,
            info: None,
            update_interval_hours: None,
            support_url: None,
            web_page_url: None,
            announce: None,
            notices: vec![],
            unknown_options: Vec::new(),
            via: None,
        }
    }

    fn card_frame_actions(
        ctx: &egui::Context,
        state: &State,
        subscription: &Subscription,
        events: Vec<egui::Event>,
    ) -> Vec<Action> {
        card_frame(ctx, state, subscription, events).0
    }

    fn card_frame(
        ctx: &egui::Context,
        state: &State,
        subscription: &Subscription,
        events: Vec<egui::Event>,
    ) -> (Vec<Action>, egui::CursorIcon) {
        let mut actions = Vec::new();
        let mut output = ctx.run_ui(
            egui::RawInput {
                screen_rect: Some(egui::Rect::from_min_size(
                    egui::Pos2::ZERO,
                    egui::vec2(WIDTH, 200.0),
                )),
                events,
                ..egui::RawInput::default()
            },
            |ctx| {
                egui::CentralPanel::default()
                    .frame(egui::Frame::new())
                    .show(ctx, |ui| {
                        ui.style_mut().interaction.selectable_labels = false;
                        subscription_card(ui, state, subscription, &mut actions);
                    });
            },
        );
        output.textures_delta.clear();
        (actions, output.platform_output.cursor_icon)
    }

    fn press(pos: egui::Pos2, pressed: bool) -> egui::Event {
        egui::Event::PointerButton {
            pos,
            button: egui::PointerButton::Primary,
            pressed,
            modifiers: egui::Modifiers::NONE,
        }
    }

    #[derive(Debug, Clone, Copy, PartialEq, Eq)]
    enum Spot {
        /// The chevron, the update and menu buttons, the name.
        Button,
        /// Empty header space right of the name.
        Blank,
        Grip,
    }

    fn header_points(ctx: &egui::Context) -> [(egui::Pos2, Spot); 6] {
        let spacing = ctx.global_style().spacing.item_spacing.x;
        let right = WIDTH - 13.0;
        [
            (egui::pos2(24.0, ROW_Y), Spot::Button),
            (
                egui::pos2(right - 28.0 - spacing - 14.0, ROW_Y),
                Spot::Button,
            ),
            (egui::pos2(right - 14.0, ROW_Y), Spot::Button),
            (
                egui::pos2(13.0 + 22.0 + spacing + 12.0, ROW_Y),
                Spot::Button,
            ),
            (egui::pos2(WIDTH / 2.0, ROW_Y), Spot::Blank),
            (egui::pos2(6.0, ROW_Y), Spot::Grip),
        ]
    }

    #[test]
    fn best_ping_leaves_the_expiry_visible_in_both_languages() {
        for language in [i18n::Language::Russian, i18n::Language::English] {
            i18n::in_language(language, || {
                let expiry = 94 * 86_400;
                let (term, _) = i18n::term_left(expiry, 0);
                for (width, count, ms) in [
                    (220.0, 6, 296),
                    (144.0, 6, 296),
                    (136.0, 1234, 12345),
                    (360.0, 6, 296),
                ] {
                    let mut screen = crate::test_ui::TestScreen::new(egui::vec2(width, 120.0));
                    let texts = screen.settle(|ui| {
                        subscription_summary(
                            ui,
                            count,
                            Some(expiry),
                            0,
                            Some(Duration::from_millis(ms)),
                            None,
                        );
                    });
                    let shown = texts
                        .iter()
                        .map(|(text, _)| text.as_str())
                        .collect::<Vec<_>>()
                        .join(" ");
                    assert!(
                        shown.contains(&term) && shown.contains(&ms.to_string()),
                        "{texts:?}"
                    );
                    if width == 360.0 {
                        assert!(shown.contains(&tr!("ping-best", ms = ms.to_string())));
                    }
                    for (_, rect) in &texts {
                        assert!(
                            rect.left() >= -1.0 && rect.right() <= width + 1.0,
                            "{texts:?}"
                        );
                    }
                    if let [(_, left), (_, right)] = texts.as_slice() {
                        assert!(!left.intersects(*right), "{texts:?}");
                    }
                }
            });
        }
    }

    #[test]
    fn card_drags_from_its_grip_only() {
        let subscription = card_subscription();
        let mut state = State::default();
        state.config_ready = true;
        for (pos, spot) in header_points(&egui::Context::default()) {
            let drags = spot == Spot::Grip;
            let ctx = egui::Context::default();
            theme::apply(&ctx);
            card_frame_actions(&ctx, &state, &subscription, Vec::new());
            card_frame_actions(
                &ctx,
                &state,
                &subscription,
                vec![egui::Event::PointerMoved(pos), press(pos, true)],
            );
            let moved = pos + egui::vec2(0.0, 20.0);
            card_frame_actions(
                &ctx,
                &state,
                &subscription,
                vec![egui::Event::PointerMoved(moved)],
            );
            assert_eq!(
                egui::DragAndDrop::payload::<SubscriptionId>(&ctx).as_deref(),
                drags.then_some(&subscription.id),
                "drag from {pos:?}"
            );
        }
    }

    #[test]
    fn only_the_grip_starts_a_drag_and_shows_the_drag_cursor() {
        let subscription = card_subscription();
        let mut state = State::default();
        state.config_ready = true;
        for (pos, spot) in header_points(&egui::Context::default()) {
            let drags = spot == Spot::Grip;
            let ctx = egui::Context::default();
            theme::apply(&ctx);
            card_frame(&ctx, &state, &subscription, Vec::new());
            card_frame(
                &ctx,
                &state,
                &subscription,
                vec![egui::Event::PointerMoved(pos), press(pos, true)],
            );
            let moved = pos + egui::vec2(0.0, 20.0);
            let (_, cursor) = card_frame(
                &ctx,
                &state,
                &subscription,
                vec![egui::Event::PointerMoved(moved)],
            );
            assert_eq!(ctx.dragged_id().is_some(), drags, "drag from {pos:?}");
            assert_eq!(
                egui::DragAndDrop::payload::<SubscriptionId>(&ctx).as_deref(),
                drags.then_some(&subscription.id),
                "payload from {pos:?}"
            );
            if !drags {
                // winit shows Grab on Windows as the same move cross as the others.
                assert!(
                    !matches!(
                        cursor,
                        egui::CursorIcon::Grab
                            | egui::CursorIcon::Grabbing
                            | egui::CursorIcon::Move
                            | egui::CursorIcon::AllScroll
                    ),
                    "cursor {cursor:?} after a drag from {pos:?}"
                );
            }
        }
    }

    #[test]
    fn the_grab_cursor_shows_on_the_grip_only() {
        let subscription = card_subscription();
        let mut state = State::default();
        state.config_ready = true;
        let ctx = egui::Context::default();
        theme::apply(&ctx);
        card_frame(&ctx, &state, &subscription, Vec::new());
        for (pos, spot) in header_points(&ctx) {
            card_frame(
                &ctx,
                &state,
                &subscription,
                vec![egui::Event::PointerMoved(pos)],
            );
            let (_, cursor) = card_frame(&ctx, &state, &subscription, Vec::new());
            match spot {
                Spot::Grip => assert_eq!(cursor, egui::CursorIcon::Grab, "hover at {pos:?}"),
                Spot::Button => {
                    assert_eq!(cursor, egui::CursorIcon::PointingHand, "hover at {pos:?}");
                }
                Spot::Blank => assert_ne!(cursor, egui::CursorIcon::Grab, "hover at {pos:?}"),
            }
        }
    }

    fn unknown_option(name: &str, choice: OptionChoice) -> rosetun_config::UnknownOption {
        rosetun_config::UnknownOption {
            name: name.to_owned(),
            choice,
            nodes: vec![NodeId::new("node")],
        }
    }

    #[test]
    fn a_collapsed_card_asks_about_unknown_options_until_they_are_answered() {
        let ctx = egui::Context::default();
        theme::apply(&ctx);
        let mut state = State::default();
        state.config_ready = true;
        let mut subscription = card_subscription();
        subscription.unknown_options = vec![
            unknown_option("known", OptionChoice::Keep),
            unknown_option("new", OptionChoice::Ask),
        ];
        assert_eq!(
            options_answered(&subscription, OptionChoice::Ask),
            Some((vec!["new".to_owned()], 1))
        );

        // Whatever is clicked over the whole card, only the open question is answered.
        let answers = |state: &State, subscription: &Subscription| {
            let mut answers = Vec::new();
            for y in (40..200).step_by(6) {
                for x in (20..500).step_by(20) {
                    let pos = egui::pos2(x as f32, y as f32);
                    card_frame_actions(
                        &ctx,
                        state,
                        subscription,
                        vec![egui::Event::PointerMoved(pos)],
                    );
                    card_frame_actions(&ctx, state, subscription, vec![press(pos, true)]);
                    for action in
                        card_frame_actions(&ctx, state, subscription, vec![press(pos, false)])
                    {
                        if let Action::Subscriptions(
                            crate::state::SubscriptionsAction::AnswerOptions(_, names, choice),
                        ) = action
                        {
                            assert_eq!(names, ["new"]);
                            if !answers.contains(&choice) {
                                answers.push(choice);
                            }
                        }
                    }
                }
            }
            answers
        };
        assert_eq!(
            answers(&state, &subscription),
            [OptionChoice::Keep, OptionChoice::Skip]
        );

        state.operations.answering_options = true;
        assert!(answers(&state, &subscription).is_empty());
        state.operations.answering_options = false;
        subscription.unknown_options[1].choice = OptionChoice::Keep;
        assert!(answers(&state, &subscription).is_empty());
    }

    #[test]
    fn update_button_still_clicks() {
        let subscription = card_subscription();
        let mut state = State::default();
        state.config_ready = true;
        let ctx = egui::Context::default();
        theme::apply(&ctx);
        let (pos, _) = header_points(&ctx)[1];
        card_frame_actions(&ctx, &state, &subscription, Vec::new());
        card_frame_actions(
            &ctx,
            &state,
            &subscription,
            vec![egui::Event::PointerMoved(pos), press(pos, true)],
        );
        let actions = card_frame_actions(&ctx, &state, &subscription, vec![press(pos, false)]);
        assert!(
            actions
                .iter()
                .any(|action| matches!(action, Action::Subscriptions(crate::state::SubscriptionsAction::Update(id)) if *id == subscription.id))
        );
        assert!(egui::DragAndDrop::payload::<SubscriptionId>(&ctx).is_none());
    }

    fn manual_proxy(uri: &str) -> Subscription {
        Subscription {
            url: "local-proxy://card".into(),
            nodes: vec![rosetun_core::parse_proxy_uri(uri).unwrap()],
            ..card_subscription()
        }
    }

    #[test]
    fn check_menu_does_not_inherit_a_stretched_link_width() {
        for language in [i18n::Language::English, i18n::Language::Russian] {
            i18n::in_language(language, || {
                for width in [400.0, 800.0, 1200.0] {
                    let ctx = egui::Context::default();
                    theme::apply(&ctx);
                    let state = State::default();
                    let subscription = card_subscription();
                    let mut output = ctx.run_ui(egui::RawInput::default(), |ui| {
                        ui.with_layout(egui::Layout::top_down_justified(egui::Align::Min), |ui| {
                            ui.set_width(width);
                            let trigger = menu_link(ui, &tr!("check-menu"), true);
                            assert!(trigger.rect.width() >= width);
                            widgets::menu_popup(&trigger).open(true).show(|ui| {
                                check_menu_items(
                                    ui,
                                    &state,
                                    &subscription,
                                    None,
                                    true,
                                    &mut Vec::new(),
                                );
                                let longest = [tr!("check-quick"), tr!("check-full")]
                                    .iter()
                                    .map(|label| {
                                        ui.painter()
                                            .layout_no_wrap(
                                                label.clone(),
                                                egui::TextStyle::Button.resolve(ui.style()),
                                                theme::palette().text,
                                            )
                                            .size()
                                            .x
                                    })
                                    .fold(0.0, f32::max);
                                assert!((ui.min_rect().width() - longest - 24.0).abs() < 1.0);
                            });
                        });
                    });
                    output.textures_delta.clear();
                }
            });
        }
    }

    #[test]
    fn a_manual_proxy_menu_names_the_protocol_in_both_languages() {
        let cases = [
            ("http://192.0.2.1:8080", "HTTP"),
            ("https://proxy.example.com:443", "HTTPS"),
            ("socks5://user:secret@[2001:db8::1]:1080", "SOCKS5"),
        ];
        for (uri, protocol) in cases {
            let subscription = manual_proxy(uri);
            assert_eq!(
                menu_title(i18n::Language::English, &subscription),
                format!("Proxy · {protocol}")
            );
            assert_eq!(
                menu_title(i18n::Language::Russian, &subscription),
                format!("Прокси · {protocol}")
            );
            for language in [i18n::Language::English, i18n::Language::Russian] {
                let title = menu_title(language, &subscription);
                assert!(
                    !title.contains("redacted") && !title.contains('‹'),
                    "{title}"
                );
                assert!(!title.contains("secret"), "{title}");
            }
        }
    }

    #[test]
    fn a_subscription_menu_keeps_showing_its_host() {
        let subscription = card_subscription();
        for language in [i18n::Language::English, i18n::Language::Russian] {
            assert_eq!(
                menu_title(language, &subscription),
                display::safe_text(&rosetun_core::redacted_subscription_url(&subscription.url))
            );
        }
    }

    #[test]
    fn a_manual_proxy_has_no_refresh_button_and_its_menu_stays_in_place() {
        let mut state = State::default();
        state.config_ready = true;
        let regular = card_subscription();
        let proxy = manual_proxy("socks5://192.0.2.1:1080");
        let click = |subscription: &Subscription, pos: egui::Pos2| {
            let ctx = egui::Context::default();
            theme::apply(&ctx);
            card_frame_actions(&ctx, &state, subscription, Vec::new());
            card_frame_actions(
                &ctx,
                &state,
                subscription,
                vec![egui::Event::PointerMoved(pos), press(pos, true)],
            );
            let actions = card_frame_actions(&ctx, &state, subscription, vec![press(pos, false)]);
            card_frame_actions(&ctx, &state, subscription, Vec::new());
            (actions, egui::Popup::is_any_open(&ctx))
        };
        let points = header_points(&egui::Context::default());
        let (refresh, menu) = (points[1].0, points[2].0);
        assert!(!click(&regular, refresh).0.is_empty());
        let (actions, popup) = click(&proxy, refresh);
        assert!(actions.is_empty() && !popup);
        assert!(click(&regular, menu).1);
        assert!(click(&proxy, menu).1);
    }

    #[test]
    fn expiry_colors_change_within_seven_days_and_after_expiry() {
        let now = 1_000_000;
        let week = 7 * 86_400;
        assert_eq!(expiry_color(now + week, now), theme::palette().text_dim);
        assert_eq!(expiry_color(now + week - 1, now), theme::warning());
        assert_eq!(expiry_color(now + 1, now), theme::warning());
        assert_eq!(expiry_color(now, now), theme::expired());
        assert_eq!(expiry_color(now - 1, now), theme::expired());
    }

    #[test]
    fn quota_progress_clamps_usage_and_counts_down_to_expiry() {
        let mut info = SubscriptionInfo {
            upload: 10,
            download: 15,
            total: Some(100),
            expire_unix: None,
        };
        assert_eq!(quota_fraction(&info, 0), Some(0.25));
        info.upload = 75;
        info.download = 75;
        assert_eq!(quota_fraction(&info, 0), Some(1.0));
        info.upload = u64::MAX;
        info.download = u64::MAX;
        assert_eq!(quota_fraction(&info, 0), Some(1.0));
        info.total = None;
        info.expire_unix = Some(15 * 86_400);
        assert_eq!(quota_fraction(&info, 0), Some(0.5));
        info.expire_unix = Some(60 * 86_400);
        assert_eq!(quota_fraction(&info, 0), Some(0.0));
        info.expire_unix = Some(10);
        assert_eq!(quota_fraction(&info, 11), Some(1.0));
        info.expire_unix = None;
        assert_eq!(quota_fraction(&info, 0), None);
    }
}
