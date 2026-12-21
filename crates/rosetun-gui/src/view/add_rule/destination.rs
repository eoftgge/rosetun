use super::*;

pub(super) fn destination_picker(
    ui: &mut egui::Ui,
    dialog: &mut AddRuleDialog,
    config: &AppConfig,
) {
    let enabled = !dialog.busy && ui.is_enabled();
    let (label, country) = match &dialog.target {
        RuleDestination::NewExit(NewExit::Node { name, .. }) => {
            let (country, name) = display::leading_flag(name);
            (tr!("target-exit", name = display::safe_text(name)), country)
        }
        target => {
            let country = match target {
                RuleDestination::Exit(id) => config
                    .exits
                    .iter()
                    .find(|exit| &exit.id == id)
                    .and_then(|exit| destinations::exit_display_country(config, exit)),
                RuleDestination::NewExit(NewExit::Country { code, .. }) => {
                    Some(code.as_str().to_owned())
                }
                _ => None,
            };
            (destination_label(target, &config.exits), country)
        }
    };
    let color = if enabled {
        destination_color(&dialog.target)
    } else {
        theme::disabled()
    };
    // Whole points, so the list that opens as wide as the field has whole-point items.
    let (rect, response) = ui.allocate_exact_size(
        egui::vec2(ui.available_width().floor(), widgets::field_height(ui)),
        if enabled {
            egui::Sense::click()
        } else {
            egui::Sense::hover()
        },
    );
    let spoken = widgets::spoken_with_country(&label, country.as_deref());
    response.widget_info(|| egui::WidgetInfo::labeled(egui::Role::ComboBox, enabled, &spoken));
    let open = egui::Popup::is_id_open(ui.ctx(), destination_popup_id());
    if !open && dialog.picking_new_exit {
        dialog.picking_new_exit = false;
        dialog.node_search.clear();
    }
    if ui.is_rect_visible(rect) {
        let painter = ui.painter();
        painter.rect(
            rect,
            theme::RADIUS,
            theme::palette().input,
            Stroke::new(
                theme::stroke::HAIRLINE,
                if open {
                    theme::palette().accent_base
                } else if response.hovered() && enabled {
                    theme::palette().border_strong
                } else {
                    theme::palette().border
                },
            ),
            egui::StrokeKind::Inside,
        );
        let left = if let Some(code) = country.as_deref() {
            let size = egui::Vec2::from(theme::country_badge::ROW_SIZE);
            let badge = egui::Rect::from_min_size(
                egui::pos2(
                    rect.left() + theme::space::M,
                    rect.center().y - size.y / 2.0,
                ),
                size,
            );
            widgets::country_badge(ui, badge, code, config.interface.show_country_flags, false);
            badge.right() + theme::space::S
        } else if matches!(
            dialog.target,
            RuleDestination::Exit(_) | RuleDestination::NewExit(_)
        ) {
            let size = egui::Vec2::from(theme::country_badge::ROW_SIZE);
            let badge = egui::Rect::from_min_size(
                egui::pos2(
                    rect.left() + theme::space::M,
                    rect.center().y - size.y / 2.0,
                ),
                size,
            );
            widgets::globe_badge(ui, badge);
            badge.right() + theme::space::S
        } else {
            painter.circle_filled(egui::pos2(rect.left() + 14.0, rect.center().y), 3.5, color);
            rect.left() + 26.0
        };
        let galley = egui::WidgetText::from(RichText::new(&label).color(color)).into_galley(
            ui,
            Some(egui::TextWrapMode::Truncate),
            (rect.right() - left - theme::space::XL - theme::space::M).max(0.0),
            egui::TextStyle::Body,
        );
        painter.galley(
            egui::pos2(left, rect.center().y - galley.size().y / 2.0),
            galley,
            color,
        );
        icons::paint(
            painter,
            egui::pos2(rect.right() - 16.0, rect.center().y),
            Icon::Chevron { open: 1.0 },
            if enabled {
                theme::palette().text_dim
            } else {
                theme::disabled()
            },
        );
    }
    let response = match &dialog.target {
        RuleDestination::NewExit(NewExit::Country { name, .. } | NewExit::Node { name, .. }) => {
            response.on_hover_text(tr!("where-new-exit", name = display::safe_text(name)))
        }
        _ => response,
    };
    if !enabled {
        return;
    }
    let response = response.on_hover_cursor(egui::CursorIcon::PointingHand);
    let screen = ui.ctx().content_rect();
    let room = (screen.bottom() - rect.bottom()).max(rect.top() - screen.top());
    let mut chosen = None;
    let popup_inner_width =
        (rect.width() - 2.0 * (theme::space::XS + theme::stroke::HAIRLINE)).max(0.0);
    widgets::menu_popup(&response)
        .id(destination_popup_id())
        .close_behavior(egui::PopupCloseBehavior::CloseOnClickOutside)
        .width(rect.width())
        .show(|ui| {
            ui.set_min_width(popup_inner_width);
            egui::ScrollArea::vertical()
                .max_height((room - DESTINATION_POPUP_MARGIN).max(MIN_DESTINATION_POPUP))
                .show(ui, |ui| {
                    // As in `list_picker`: `menu_item` takes the width the ui already spans.
                    ui.set_min_width(popup_inner_width);
                    chosen = destination_menu(ui, dialog, config);
                });
        });
    if let Some(destination) = chosen {
        dialog.target = destination;
        dialog.picking_new_exit = false;
        dialog.node_search.clear();
        dialog.error = None;
    }
}

pub(crate) fn destination_popup_id() -> egui::Id {
    egui::Id::unique("rule_destination")
}

struct DestinationItem<'a> {
    label: &'a str,
    color: Color32,
    enabled: bool,
    selected: bool,
    hint: Option<&'a str>,
    marker: widgets::MenuMarker<'a>,
}

fn destination_item(ui: &mut egui::Ui, item: DestinationItem<'_>) -> bool {
    // `menu_item` takes the width its ui already spans, and a scope starts empty.
    let width = ui.min_rect().width().max(ui.available_width());
    let response = ui
        .scope(|ui| {
            ui.set_min_width(width);
            ui.spacing_mut().button_padding.x = 26.0;
            ui.visuals_mut().override_text_color = Some(item.color);
            widgets::menu_item_with_marker(
                ui,
                widgets::MenuItem {
                    label: item.label,
                    enabled: item.enabled,
                    selected: item.selected,
                    danger: false,
                    note: None,
                },
                Some(item.marker),
            )
        })
        .inner;
    let response = match item.hint {
        Some(hint) => response.on_hover_text(hint),
        None => response,
    };
    if response.clicked() {
        ui.close();
        return true;
    }
    false
}

fn destination_section(ui: &mut egui::Ui, title: String) {
    ui.add_space(theme::space::XS);
    ui.separator();
    ui.add_space(theme::space::XXS);
    ui.horizontal(|ui| {
        ui.add_space(theme::space::M);
        ui.label(
            RichText::new(title)
                .small()
                .color(theme::palette().text_dim),
        );
    });
}

fn destination_search(ui: &mut egui::Ui, value: &mut String, hint: &str, enabled: bool) {
    let inset = theme::space::M;
    let width = (ui.available_width() - 2.0 * inset).max(0.0);
    ui.add_space(theme::space::XXS);
    ui.horizontal(|ui| {
        ui.add_space(inset);
        ui.add_enabled_ui(enabled, |ui| {
            widgets::search_field(ui, value, hint, width);
        });
    });
    ui.add_space(theme::space::XXS);
}

pub(super) fn destination_note(ui: &mut egui::Ui, note: String) {
    ui.add(
        egui::Label::new(
            RichText::new(note)
                .small()
                .color(theme::palette().text_muted),
        )
        .wrap(),
    );
}

fn exits_full_note(ui: &mut egui::Ui) {
    destination_note(
        ui,
        tr!(
            "where-exits-full",
            count = rosetun_ipc::MAX_EXTRA_NODES.to_string()
        ),
    );
}

fn destination_menu(
    ui: &mut egui::Ui,
    dialog: &mut AddRuleDialog,
    config: &AppConfig,
) -> Option<RuleDestination> {
    if dialog.picking_new_exit {
        return new_exit_menu(ui, dialog, config);
    }
    let mut chosen = None;
    let flags = config.interface.show_country_flags;
    for target in [RuleTarget::Proxy, RuleTarget::Direct, RuleTarget::Block] {
        let destination = RuleDestination::from(target);
        let selected = dialog.target == destination;
        let hint = (target == RuleTarget::Proxy).then(|| tr!("where-proxy-hint"));
        let color = target_color(target);
        if destination_item(
            ui,
            DestinationItem {
                label: &target_label(target),
                color,
                enabled: true,
                selected,
                hint: hint.as_deref(),
                marker: widgets::MenuMarker::Dot(color),
            },
        ) {
            chosen = Some(destination);
        }
    }
    if !config.exits.is_empty() {
        destination_section(ui, tr!("where-section-exits"));
        let show_search = config.exits.len() > 6;
        if show_search {
            destination_search(ui, &mut dialog.node_search, &tr!("where-exit-search"), true);
        }
        let needle = dialog.node_search.trim().to_lowercase();
        let mut shown = 0;
        for exit in &config.exits {
            if show_search && !needle.is_empty() && !exit.name.to_lowercase().contains(&needle) {
                continue;
            }
            shown += 1;
            let name = display::safe_text(&exit.name);
            let country = destinations::exit_display_country(config, exit);
            let destination = RuleDestination::Exit(exit.id.clone());
            let selected = dialog.target == destination;
            let marker = country
                .as_deref()
                .map_or(widgets::MenuMarker::Globe, |code| {
                    widgets::MenuMarker::Country {
                        code,
                        show_flag: flags,
                    }
                });
            if destination_item(
                ui,
                DestinationItem {
                    label: &name,
                    color: theme::exit(),
                    enabled: true,
                    selected,
                    hint: None,
                    marker,
                },
            ) {
                chosen = Some(destination);
            }
        }
        if show_search && shown == 0 {
            destination_note(ui, tr!("where-node-none"));
        }
    }
    let has_nodes = config
        .subscriptions
        .iter()
        .any(|subscription| !subscription.nodes.is_empty());
    if has_nodes {
        let full = destinations::exits_full(config);
        ui.add_space(theme::space::XS);
        ui.separator();
        ui.add_space(theme::space::XXS);
        let full_hint = full.then(|| {
            tr!(
                "where-exits-full",
                count = rosetun_ipc::MAX_EXTRA_NODES.to_string()
            )
        });
        let width = ui.min_rect().width().max(ui.available_width());
        let button = ui
            .scope(|ui| {
                ui.set_min_width(width);
                ui.visuals_mut().override_text_color = Some(if full {
                    theme::disabled()
                } else {
                    theme::exit()
                });
                widgets::menu_item(
                    ui,
                    widgets::MenuItem {
                        label: &tr!("new-exit-button"),
                        enabled: !full,
                        selected: matches!(dialog.target, RuleDestination::NewExit(_)),
                        danger: false,
                        note: None,
                    },
                )
            })
            .inner;
        let button = match full_hint {
            Some(hint) => button.on_disabled_hover_text(hint),
            None => button,
        };
        if button.clicked() {
            dialog.picking_new_exit = true;
            dialog.node_search.clear();
        }
    }
    chosen
}

fn new_exit_menu(
    ui: &mut egui::Ui,
    dialog: &mut AddRuleDialog,
    config: &AppConfig,
) -> Option<RuleDestination> {
    let mut chosen = None;
    let flags = config.interface.show_country_flags;
    let width = ui.min_rect().width().max(ui.available_width());
    let back = ui
        .scope(|ui| {
            ui.set_min_width(width);
            ui.visuals_mut().override_text_color = Some(theme::palette().text_muted);
            widgets::menu_item(
                ui,
                widgets::MenuItem {
                    label: &tr!("where-exit-back"),
                    enabled: true,
                    selected: false,
                    danger: false,
                    note: None,
                },
            )
        })
        .inner;
    let full = destinations::exits_full(config);
    let countries = destinations::new_countries(config);
    let has_country_exit = config
        .exits
        .iter()
        .any(|exit| matches!(exit.target, ExitTarget::Country(_)));
    if !countries.is_empty() || has_country_exit {
        destination_section(ui, tr!("where-section-country"));
        if full {
            exits_full_note(ui);
        }
        if countries.is_empty() {
            destination_note(ui, tr!("where-country-none"));
        }
        for code in countries {
            let name = i18n::country_name(&code);
            let selected = matches!(
                &dialog.target,
                RuleDestination::NewExit(NewExit::Country { code: picked, .. }) if picked == &code
            );
            if destination_item(
                ui,
                DestinationItem {
                    label: &name,
                    color: theme::exit(),
                    enabled: !full,
                    selected,
                    hint: None,
                    marker: widgets::MenuMarker::Country {
                        code: code.as_str(),
                        show_flag: flags,
                    },
                },
            ) {
                chosen = Some(RuleDestination::NewExit(NewExit::Country { code, name }));
            }
        }
    }
    if config
        .subscriptions
        .iter()
        .any(|subscription| !subscription.nodes.is_empty())
    {
        destination_section(ui, tr!("where-section-node"));
        if full {
            exits_full_note(ui);
        }
        destination_search(
            ui,
            &mut dialog.node_search,
            &tr!("where-node-search"),
            !full,
        );
        let nodes = destinations::matching_nodes(config, &dialog.node_search);
        if nodes.is_empty() {
            destination_note(ui, tr!("where-node-none"));
        }
        for node in nodes {
            let selected = match (&dialog.target, node.exit) {
                (RuleDestination::Exit(picked), Some(exit)) => picked == exit,
                (RuleDestination::NewExit(NewExit::Node { selection, .. }), _) => {
                    selection == &node.selection
                }
                _ => false,
            };
            let enabled = !full || node.exit.is_some();
            let (country, name) = display::leading_flag(node.name);
            let label = display::safe_text(name);
            let marker = country
                .as_deref()
                .map_or(widgets::MenuMarker::Globe, |code| {
                    widgets::MenuMarker::Country {
                        code,
                        show_flag: flags,
                    }
                });
            if destination_item(
                ui,
                DestinationItem {
                    label: &label,
                    color: theme::exit(),
                    enabled,
                    selected,
                    hint: None,
                    marker,
                },
            ) {
                chosen = Some(match node.exit {
                    Some(exit) => RuleDestination::Exit(exit.clone()),
                    None => RuleDestination::NewExit(NewExit::Node {
                        selection: node.selection,
                        name: node.name.to_owned(),
                    }),
                });
            }
        }
    }
    // egui uses this frame's height to place the popup on the next frame.
    // Finish laying out the submenu before switching back.
    if back.clicked() {
        dialog.picking_new_exit = false;
        dialog.node_search.clear();
        return None;
    }
    chosen
}
