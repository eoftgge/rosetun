use std::path::Path;

use eframe::egui::{self, Color32, RichText};
use rosetun_config::{ConnectionNetwork, ConnectionRoute, LiveConnection};

use crate::icons::{self, Icon};
use crate::state::{
    Action, ConnectionRow, ConnectionsNotice, ConnectionsTab, ConnectionsView, ProgramGroup,
    RouteFilter, State,
};
use crate::{motion, theme, widgets};

const TABLE_ROW_HEIGHT: f32 = 26.0;
/// Program rows and the connection rows under them share one height.
const PROGRAM_ROW_HEIGHT: f32 = 34.0;
/// A program's icon in its 24-point tile slot.
const PROGRAM_ICON_SIDE: f32 = 20.0;
/// Right of the name: connections or network, routes, speed, transferred or time.
const PROGRAM_COLUMNS: [f32; 4] = [96.0, 56.0, 92.0, 76.0];
/// Chevron and letter tile with their gaps; connection rows start after it.
const PROGRAM_LEAD: f32 = 16.0 + theme::space::S + 24.0 + theme::space::S;
const ROUTE_FILTER_WIDTH: f32 = 200.0;
const DETAIL_LABEL_WIDTH: f32 = 88.0;
/// The programs keep their places this long after the pointer left the list:
/// the pointer often reaches a row across the edge.
const HOLD_ORDER_AFTER_SECS: f64 = 1.5;

/// A row of the program list at its place in the scrolled content.
struct PlacedRow<'a> {
    top: f32,
    /// Where an opening program's block of connections is cut off.
    bottom: f32,
    row: Placed<'a>,
}

enum Placed<'a> {
    /// A program with how far it has opened.
    Program(&'a ProgramGroup<'a>, f32),
    Connection(&'a LiveConnection),
}

/// The list, and the selected connection's details in a dialog over it.
pub(super) fn section(ui: &mut egui::Ui, state: &State, actions: &mut Vec<Action>) {
    card(ui, state, actions);
    if let Some(connection) = state.traffic.connections.selected_connection() {
        details(ui.ctx(), state, connection, actions);
    }
}

fn details(
    ctx: &egui::Context,
    state: &State,
    connection: &LiveConnection,
    actions: &mut Vec<Action>,
) {
    let list = &state.traffic.connections;
    let name = crate::display::safe_text(&list.programs.name(connection.process.as_deref()));
    let path = connection.process.as_deref().map(crate::display::safe_text);
    let host = crate::display::safe_text(&connection.host);
    let destination = crate::display::safe_text(&crate::i18n::connection_destination(
        &connection.host,
        connection.port,
    ));
    let mut dismissed = false;
    let response = widgets::Dialog::new("connection_details", widgets::DialogWidth::Standard).show(
        ctx,
        |ui| {
            ui.horizontal(|ui| {
                let close = 22.0;
                ui.add_sized(
                    egui::vec2(
                        (ui.available_width() - close - ui.spacing().item_spacing.x).max(0.0),
                        close,
                    ),
                    egui::Label::new(RichText::new(&destination).monospace().strong()).truncate(),
                )
                .on_hover_text(&destination);
                if close_button(ui, close)
                    .on_hover_text(tr!("connections-details-close"))
                    .clicked()
                {
                    dismissed = true;
                }
            });
            ui.add_space(theme::space::M);
            if connection.end_unix_ms.is_some() {
                detail_row(ui, &tr!("connections-state"), |ui| {
                    ui.label(
                        RichText::new(tr!("connections-state-closed")).color(theme::palette().text),
                    );
                });
            }
            detail_row(ui, &tr!("connections-route"), |ui| {
                ui.label(
                    RichText::new(state.connection_route_label(&connection.route))
                        .color(route_color(&connection.route)),
                );
            });
            let reason = state.route_reason(connection);
            detail_row(ui, &tr!("connections-why"), |ui| {
                let text = ui.add(
                    egui::Label::new(RichText::new(&reason.text).color(theme::palette().text))
                        .wrap(),
                );
                if let Some(hint) = &reason.hint {
                    text.on_hover_text(hint);
                }
                for note in [
                    reason.nameless.then(|| tr!("connections-why-nameless")),
                    reason.changed.then(|| tr!("connections-why-changed")),
                ]
                .into_iter()
                .flatten()
                {
                    ui.add(
                        egui::Label::new(
                            RichText::new(note).small().color(theme::palette().text_dim),
                        )
                        .wrap(),
                    );
                }
                if let Some(rule) = &reason.edit
                    && widgets::link(ui, &tr!("connections-why-edit"), state.can_edit_rules())
                        .clicked()
                {
                    actions.push(Action::Rules(crate::state::RulesAction::OpenActiveRules));
                    actions.push(Action::Rules(crate::state::RulesAction::OpenEditRule(
                        rule.clone(),
                    )));
                }
            });
            detail_row(ui, &tr!("connections-network"), |ui| {
                ui.label(
                    RichText::new(network_label(connection.network)).color(theme::palette().text),
                );
            });
            detail_row(ui, &tr!("connections-address"), |ui| {
                ui.add(
                    egui::Label::new(
                        RichText::new(&destination)
                            .monospace()
                            .color(theme::palette().text),
                    )
                    .selectable(true)
                    .wrap(),
                );
            });
            detail_row(ui, &tr!("connections-program"), |ui| {
                ui.add(egui::Label::new(RichText::new(&name).color(theme::palette().text)).wrap());
                if let Some(path) = &path {
                    ui.add(
                        egui::Label::new(
                            RichText::new(path).small().color(theme::palette().text_dim),
                        )
                        .selectable(true)
                        .wrap(),
                    );
                }
            });
            let now = crate::display::now_unix();
            detail_row(ui, &tr!("connections-started"), |ui| {
                ui.label(
                    RichText::new(crate::i18n::updated_ago(
                        connection.start_unix_ms / 1000,
                        now,
                    ))
                    .color(theme::palette().text),
                );
            });
            detail_row(ui, &tr!("connections-transferred"), |ui| {
                ui.add(
                    egui::Label::new(
                        RichText::new(crate::i18n::traffic_rates(
                            &crate::i18n::bytes(connection.download),
                            &crate::i18n::bytes(connection.upload),
                        ))
                        .monospace()
                        .color(theme::palette().text),
                    )
                    .extend(),
                );
            });
            detail_row(ui, &tr!("connections-speed"), |ui| {
                let speed = list.rate(connection).map_or_else(
                    || "·".to_owned(),
                    |(down, up)| {
                        crate::i18n::traffic_rates(&crate::i18n::rate(down), &crate::i18n::rate(up))
                    },
                );
                ui.add(
                    egui::Label::new(
                        RichText::new(speed)
                            .monospace()
                            .color(theme::palette().text),
                    )
                    .extend(),
                );
            });

            ui.add_space(theme::space::S);
            divider(ui);
            ui.add_space(theme::space::M);
            ui.label(
                RichText::new(tr!("connections-create-rule"))
                    .small()
                    .color(theme::palette().text_dim),
            );
            ui.add_space(theme::space::XS);
            let can_add = state.can_edit_rules();
            ui.spacing_mut().item_spacing.y = theme::space::S;
            let site = tr!("connections-rule-site", host = host.as_str());
            if widgets::outline_button_full(ui, &site, can_add)
                .on_hover_text(&host)
                .clicked()
            {
                actions.push(Action::Rules(crate::state::RulesAction::OpenAddRuleFor(
                    crate::state::site_rule(&connection.host),
                )));
            }
            if let Some(process) = connection.process.as_deref() {
                let program = tr!("connections-rule-program", name = name.as_str());
                if widgets::outline_button_full(ui, &program, can_add)
                    .on_hover_text(path.as_deref().unwrap_or_default())
                    .clicked()
                {
                    actions.push(Action::Rules(crate::state::RulesAction::OpenAddRuleFor(
                        crate::state::program_rule(process),
                    )));
                }
            }

            if list.can_close(connection) {
                ui.add_space(theme::space::M);
                divider(ui);
                ui.add_space(theme::space::M);
                let closing = list.closing.as_deref() == Some(connection.id.as_str());
                let label = if closing {
                    tr!("connections-closing")
                } else {
                    tr!("connections-close")
                };
                let enabled = list.closing.is_none() && state.connections_available();
                if widgets::outline_button(ui, label, enabled).clicked() {
                    actions.push(Action::Traffic(
                        crate::state::TrafficAction::CloseConnection(connection.id.clone()),
                    ));
                }
                ui.spacing_mut().item_spacing.y = theme::space::XS;
                ui.label(
                    RichText::new(tr!("connections-close-note"))
                        .small()
                        .color(theme::palette().text_dim),
                );
            }
        },
    );
    if dismissed || response.should_close() {
        actions.push(Action::Traffic(
            crate::state::TrafficAction::SelectConnection(None),
        ));
    }
}

fn detail_row(ui: &mut egui::Ui, label: &str, value: impl FnOnce(&mut egui::Ui)) {
    ui.horizontal_top(|ui| {
        ui.allocate_ui_with_layout(
            egui::vec2(DETAIL_LABEL_WIDTH, 18.0),
            egui::Layout::left_to_right(egui::Align::Min),
            |ui| {
                ui.set_width(DETAIL_LABEL_WIDTH);
                ui.add(
                    egui::Label::new(
                        RichText::new(label)
                            .small()
                            .color(theme::palette().text_dim),
                    )
                    .truncate(),
                );
            },
        );
        ui.vertical(|ui| {
            ui.set_width(ui.available_width());
            ui.spacing_mut().item_spacing.y = theme::space::XXS;
            value(ui);
        });
    });
    ui.add_space(theme::space::XS);
}

fn close_button(ui: &mut egui::Ui, size: f32) -> egui::Response {
    let (rect, response) = ui.allocate_exact_size(egui::vec2(size, size), egui::Sense::click());
    if response.hovered() {
        ui.painter()
            .rect_filled(rect, theme::RADIUS_INNER, theme::palette().input);
    }
    let color = if response.hovered() {
        theme::palette().text
    } else {
        theme::palette().text_dim
    };
    let half = 4.5;
    let center = rect.center();
    for (from, to) in [
        (egui::vec2(-half, -half), egui::vec2(half, half)),
        (egui::vec2(-half, half), egui::vec2(half, -half)),
    ] {
        ui.painter().line_segment(
            [center + from, center + to],
            egui::Stroke::new(theme::stroke::GLYPH, color),
        );
    }
    response
}

fn card(ui: &mut egui::Ui, state: &State, actions: &mut Vec<Action>) {
    let list = &state.traffic.connections;
    widgets::card_frame().show(ui, |ui| {
        ui.set_min_width(ui.available_width());
        ui.label(RichText::new(tr!("connections-title")).strong());
        ui.add_space(theme::space::M);
        toolbar(ui, state, actions);
        ui.add_space(theme::space::M);
        let widths = table_widths(ui.available_width());
        if list.view == ConnectionsView::All {
            table_header(ui, &widths);
        }
        divider(ui);
        if let Some(notice) = state.connections_notice() {
            let text = match notice {
                ConnectionsNotice::Disconnected => tr!("connections-disconnected"),
                ConnectionsNotice::Denied => tr!("connections-denied"),
                ConnectionsNotice::Loading => tr!("connections-loading"),
                ConnectionsNotice::Empty => match list.tab {
                    ConnectionsTab::Active => tr!("connections-empty"),
                    ConnectionsTab::Closed => tr!("connections-closed-empty"),
                },
                ConnectionsNotice::NoRouteMatch => tr!("connections-no-route-match"),
                ConnectionsNotice::NoMatch => tr!("connections-no-match"),
            };
            ui.add_space(theme::space::L);
            ui.vertical_centered(|ui| {
                ui.label(RichText::new(text).small().color(theme::palette().text_dim));
            });
            ui.add_space(theme::space::L);
        } else {
            let now_ms = crate::display::now_unix().saturating_mul(1000);
            let shown = widgets::appear_progress(
                ui.ctx(),
                egui::Id::unique("connections_appear"),
                (list.tab, list.view),
                state.config.interface.reduce_motion,
            );
            widgets::appear(ui, shown, |ui| match list.view {
                ConnectionsView::ByProgram => program_list(ui, state, now_ms, actions),
                ConnectionsView::All => table(ui, state, &widths, now_ms, actions),
            });
        }
        ui.add_space(theme::space::M);
        ui.label(
            RichText::new(tr!("connections-note"))
                .small()
                .color(theme::palette().text_dim),
        );
    });
}

struct ToolbarRects {
    search: egui::Rect,
    view: egui::Rect,
    tabs: egui::Rect,
    route: egui::Rect,
    compact_route: bool,
    two_rows: bool,
}

/// Search first, as on the Rules tab. When full controls do not fit on one row,
/// the route drop-down shrinks to a square icon button; only if one row still
/// does not fit do the tabs and route filter move to a second row.
fn toolbar(ui: &mut egui::Ui, state: &State, actions: &mut Vec<Action>) -> ToolbarRects {
    let list = &state.traffic.connections;
    let views = [
        (ConnectionsView::ByProgram, tr!("connections-by-program")),
        (ConnectionsView::All, tr!("connections-all")),
    ];
    let tab_labels = |active: usize, closed: usize| {
        [
            (
                ConnectionsTab::Active,
                tr!("connections-active", n = active.to_string()),
            ),
            (
                ConnectionsTab::Closed,
                tr!("connections-closed", n = closed.to_string()),
            ),
        ]
    };
    let tabs = tab_labels(list.active.len(), list.closed.len());
    let mut rects = ToolbarRects {
        search: egui::Rect::NOTHING,
        view: egui::Rect::NOTHING,
        tabs: egui::Rect::NOTHING,
        route: egui::Rect::NOTHING,
        compact_route: false,
        two_rows: false,
    };
    ui.scope(|ui| {
        ui.spacing_mut().item_spacing = egui::vec2(theme::space::S, theme::space::S);
        let available = ui.available_width();
        let view_width = widgets::segmented_width(ui, &views);
        // Measured with the largest counts the service sends, so a changing
        // count never moves the break between layouts.
        let tabs_width = widgets::segmented_width(
            ui,
            &tab_labels(
                rosetun_ipc::MAX_ACTIVE_CONNECTIONS,
                rosetun_ipc::MAX_CLOSED_CONNECTIONS,
            ),
        );
        let side = widgets::field_height(ui);
        let gaps = 3.0 * theme::space::S;
        rects.compact_route =
            widgets::SEARCH_WIDTH + view_width + tabs_width + ROUTE_FILTER_WIDTH + gaps > available;
        let compact_beside = view_width + tabs_width + side + gaps;
        rects.two_rows =
            rects.compact_route && widgets::MIN_SEARCH_WIDTH + compact_beside > available;
        let primary = |ui: &mut egui::Ui,
                       search_width: f32,
                       rects: &mut ToolbarRects,
                       actions: &mut Vec<Action>| {
            rects.search = search(ui, state, search_width, actions);
            rects.view = ui
                .scope(|ui| {
                    if let Some(view) =
                        widgets::segmented(ui, "connections_view", list.view, &views, false, true)
                    {
                        actions.push(Action::Traffic(
                            crate::state::TrafficAction::SetConnectionsView(view),
                        ));
                    }
                })
                .response
                .rect;
        };
        let secondary = |ui: &mut egui::Ui,
                         compact_route: bool,
                         rects: &mut ToolbarRects,
                         actions: &mut Vec<Action>| {
            rects.tabs = ui
                .scope(|ui| {
                    if let Some(tab) = widgets::segmented(
                        ui,
                        "connections_tab",
                        list.tab,
                        &tabs,
                        false,
                        state.connections_available(),
                    ) {
                        actions.push(Action::Traffic(
                            crate::state::TrafficAction::SetConnectionsTab(tab),
                        ));
                    }
                })
                .response
                .rect;
            rects.route = route_filter(ui, state, compact_route, actions);
        };
        if rects.two_rows {
            let search_width = widgets::search_width_beside(ui, view_width);
            widgets::toolbar_row(ui, |ui| primary(ui, search_width, &mut rects, actions));
            widgets::toolbar_row(ui, |ui| {
                secondary(ui, rects.compact_route, &mut rects, actions);
            });
        } else {
            let search_width = if rects.compact_route {
                (available - compact_beside).clamp(widgets::MIN_SEARCH_WIDTH, widgets::SEARCH_WIDTH)
            } else {
                widgets::SEARCH_WIDTH
            };
            widgets::toolbar_row(ui, |ui| {
                primary(ui, search_width, &mut rects, actions);
                secondary(ui, rects.compact_route, &mut rects, actions);
            });
        }
    });
    rects
}

fn search(ui: &mut egui::Ui, state: &State, width: f32, actions: &mut Vec<Action>) -> egui::Rect {
    let list = &state.traffic.connections;
    let mut filter = list.filter.clone();
    let rect = widgets::search_field(ui, &mut filter, &tr!("connections-filter"), width).rect;
    if filter != list.filter {
        actions.push(Action::Traffic(
            crate::state::TrafficAction::SetConnectionsFilter(filter),
        ));
    }
    rect
}

fn route_filter(
    ui: &mut egui::Ui,
    state: &State,
    compact: bool,
    actions: &mut Vec<Action>,
) -> egui::Rect {
    let selected = &state.traffic.connections.route;
    let label = |filter: &RouteFilter| match filter {
        RouteFilter::Any => tr!("connections-route-any"),
        RouteFilter::Proxy => tr!("proxy"),
        RouteFilter::Direct => tr!("direct"),
        RouteFilter::Exit(id) => super::rules::exit_name(&state.config.exits, id)
            .unwrap_or_else(|| state.connection_route_label(&ConnectionRoute::Exit(id.clone()))),
    };
    let active_color = |filter: &RouteFilter| match filter {
        RouteFilter::Any => None,
        RouteFilter::Proxy => Some(route_color(&ConnectionRoute::Proxy)),
        RouteFilter::Direct => Some(route_color(&ConnectionRoute::Direct)),
        RouteFilter::Exit(id) => Some(route_color(&ConnectionRoute::Exit(id.clone()))),
    };
    let text = |filter: &RouteFilter| {
        let text = RichText::new(label(filter));
        match active_color(filter) {
            Some(color) => text.color(color),
            None => text,
        }
    };
    let mut choice = None;
    let mut menu = |ui: &mut egui::Ui| {
        for option in [RouteFilter::Any, RouteFilter::Proxy, RouteFilter::Direct] {
            let color = active_color(&option);
            if super::rules::filter_choice(ui, &label(&option), &option == selected, color) {
                choice = Some(option);
            }
        }
        if state.config.exits.is_empty() {
            return;
        }
        widgets::menu_section(ui, tr!("where-section-exits"));
        let current = match selected {
            RouteFilter::Exit(id) => Some(id),
            _ => None,
        };
        if let Some(exit) = super::rules::exit_filter_choices(ui, &state.config, current) {
            choice = Some(RouteFilter::Exit(exit));
        }
    };
    let rect = if compact {
        widgets::filter_combo_icon(
            ui,
            "connections_route_filter",
            ROUTE_FILTER_WIDTH,
            active_color(selected),
            label(selected),
            &mut menu,
        )
        .rect
    } else {
        widgets::filter_combo(
            ui,
            "connections_route_filter",
            ROUTE_FILTER_WIDTH,
            text(selected),
            label(selected),
            &mut menu,
        )
        .rect
    };
    if let Some(choice) = choice
        && &choice != selected
    {
        actions.push(Action::Traffic(
            crate::state::TrafficAction::SetConnectionsRoute(choice),
        ));
    }
    rect
}

pub(super) fn route_color(route: &ConnectionRoute) -> Color32 {
    match route {
        ConnectionRoute::Proxy => theme::palette().accent_light,
        ConnectionRoute::Direct => theme::palette().text_muted,
        ConnectionRoute::Exit(_) => theme::exit(),
        ConnectionRoute::Other => theme::palette().text_dim,
    }
}

/// "Through VPN · <exit>" on hover for an exit, otherwise the label itself.
fn route_hover(state: &State, route: &ConnectionRoute) -> String {
    let label = state.connection_route_label(route);
    match route {
        ConnectionRoute::Exit(_) => tr!("target-exit", name = label),
        _ => label,
    }
}

fn divider(ui: &mut egui::Ui) {
    let (line, _) =
        ui.allocate_exact_size(egui::vec2(ui.available_width(), 1.0), egui::Sense::hover());
    ui.painter().hline(
        line.x_range(),
        line.center().y,
        egui::Stroke::new(theme::stroke::HAIRLINE, theme::palette().border),
    );
}

fn reveal_room(ui: &egui::Ui) -> f32 {
    let clip_height = ui.clip_rect().height();
    let height = if clip_height.is_finite() {
        clip_height
    } else {
        ui.ctx().content_rect().height()
    };
    height.max(PROGRAM_ROW_HEIGHT)
}

fn program_list(ui: &mut egui::Ui, state: &State, now_ms: u64, actions: &mut Vec<Action>) {
    let rows = state.traffic.connections.rows();
    let stride = PROGRAM_ROW_HEIGHT + ui.spacing().item_spacing.y;
    let reduce_motion = state.config.interface.reduce_motion;
    let room = reveal_room(ui);
    // Rows are placed by hand and culled against the page's clip rect so a
    // program's connections can slide open without a nested scroll area.
    let mut placed = Vec::with_capacity(rows.len());
    let mut height = 0.0;
    let mut block = (0.0, 0.0, 0);
    for row in &rows {
        match row {
            ConnectionRow::Program { group, expanded } => {
                let open = widgets::reveal_progress(
                    ui.ctx(),
                    egui::Id::unique(("program_open", group.path)),
                    *expanded,
                    reduce_motion,
                );
                placed.push(PlacedRow {
                    top: height,
                    bottom: f32::INFINITY,
                    row: Placed::Program(group, open),
                });
                height += stride;
                if open <= 0.0 {
                    continue;
                }
                let shown =
                    motion::reveal_height(group.connections.len() as f32 * stride, open, room);
                block = (height, shown, 0);
                height += shown;
                // A closing program's connections are no longer among the rows.
                if !*expanded {
                    for (index, connection) in group.connections.iter().enumerate() {
                        let top = block.0 + index as f32 * stride;
                        if top >= block.0 + shown {
                            break;
                        }
                        placed.push(PlacedRow {
                            top,
                            bottom: block.0 + shown,
                            row: Placed::Connection(connection),
                        });
                    }
                }
            }
            ConnectionRow::Connection(connection) => {
                let (block_top, shown, index) = block;
                block.2 += 1;
                let top = block_top + index as f32 * stride;
                if top < block_top + shown {
                    placed.push(PlacedRow {
                        top,
                        bottom: block_top + shown,
                        row: Placed::Connection(connection),
                    });
                }
            }
        }
    }
    let total_height = (height - ui.spacing().item_spacing.y).max(0.0);
    let list_rect = ui
        .allocate_space(egui::vec2(ui.available_width(), total_height))
        .1;
    let origin = list_rect.min;
    let width = list_rect.width();
    let clip = ui.clip_rect();
    let visible_top = clip.min.y - origin.y;
    let visible_bottom = clip.max.y - origin.y;
    for placed in &placed {
        if placed.top + PROGRAM_ROW_HEIGHT < visible_top || placed.top > visible_bottom {
            continue;
        }
        let rect = egui::Rect::from_min_size(
            origin + egui::vec2(0.0, placed.top),
            egui::vec2(width, PROGRAM_ROW_HEIGHT),
        );
        let salt = match placed.row {
            Placed::Program(group, _) => egui::Id::unique(("program", group.path)),
            Placed::Connection(connection) => egui::Id::unique(("connection", &connection.id)),
        };
        let mut row_ui = ui.new_child(
            egui::UiBuilder::new()
                .id_salt(salt)
                .max_rect(rect)
                .layout(egui::Layout::top_down(egui::Align::Min)),
        );
        if placed.bottom.is_finite() {
            let mut row_clip = row_ui.clip_rect();
            row_clip.max.y = row_clip.max.y.min(origin.y + placed.bottom);
            row_ui.set_clip_rect(row_clip);
        }
        match placed.row {
            Placed::Program(group, open) => {
                program_row(&mut row_ui, state, group, open, actions);
            }
            Placed::Connection(connection) => {
                program_connection_row(&mut row_ui, state, connection, now_ms, actions);
            }
        }
    }
    hold_order(ui, state, list_rect.intersect(clip), origin.y, actions);
}

/// Holds the programs' order while the pointer is over the list, the list
/// scrolls or a connection's details are open, and releases it
/// `HOLD_ORDER_AFTER_SECS` after the last of these.
fn hold_order(
    ui: &egui::Ui,
    state: &State,
    area: egui::Rect,
    offset: f32,
    actions: &mut Vec<Action>,
) {
    let id = egui::Id::unique("connections_hold_order");
    let now = ui.input(|input| input.time);
    let (last_offset, last_busy) = ui
        .data(|data| data.get_temp::<(f32, f64)>(id))
        .unwrap_or((offset, f64::NEG_INFINITY));
    let busy = ui.rect_contains_pointer(area)
        || offset != last_offset
        || state.traffic.connections.selected.is_some();
    let busy_at = if busy { now } else { last_busy };
    ui.data_mut(|data| data.insert_temp(id, (offset, busy_at)));
    let remaining = busy_at + HOLD_ORDER_AFTER_SECS - now;
    let hold = remaining > 0.0;
    if hold && !busy {
        ui.ctx()
            .request_repaint_after(std::time::Duration::from_secs_f64(remaining));
    }
    if hold != state.traffic.connections.order_held() {
        actions.push(Action::Traffic(
            crate::state::TrafficAction::HoldConnectionOrder(hold),
        ));
    }
}

/// A full-width row that highlights under the pointer.
fn row_frame(
    ui: &mut egui::Ui,
    height: f32,
    selected: bool,
    add: impl FnOnce(&mut egui::Ui),
) -> egui::Response {
    ui.scope_builder(egui::UiBuilder::new().sense(egui::Sense::click()), |ui| {
        ui.style_mut().interaction.selectable_labels = false;
        let rect =
            egui::Rect::from_min_size(ui.cursor().min, egui::vec2(ui.available_width(), height));
        let fill = if selected {
            Some(theme::palette().border)
        } else if ui.response().hovered() {
            Some(theme::palette().input)
        } else {
            None
        };
        if let Some(fill) = fill {
            ui.painter().rect_filled(rect, theme::RADIUS_INNER, fill);
        }
        ui.horizontal(|ui| {
            ui.set_height(height);
            ui.spacing_mut().item_spacing.x = theme::space::S;
            add(ui);
        });
    })
    .response
}

/// The name's share of a grouped row once the fixed columns are placed.
fn program_name_width(ui: &egui::Ui) -> f32 {
    (ui.available_width() - PROGRAM_COLUMNS.iter().sum::<f32>() - theme::space::S * 4.0).max(80.0)
}

fn program_row(
    ui: &mut egui::Ui,
    state: &State,
    group: &ProgramGroup<'_>,
    open: f32,
    actions: &mut Vec<Action>,
) {
    let list = &state.traffic.connections;
    let name = crate::display::safe_text(&list.programs.name(group.path));
    let path = group.path.map(crate::display::safe_text);
    let measured = group
        .connections
        .iter()
        .any(|connection| list.rate(connection).is_some());
    let response = row_frame(ui, PROGRAM_ROW_HEIGHT, false, |ui| {
        let (chevron, _) =
            ui.allocate_exact_size(egui::vec2(16.0, PROGRAM_ROW_HEIGHT), egui::Sense::hover());
        icons::paint(
            ui.painter(),
            chevron.center(),
            Icon::Chevron { open },
            theme::palette().text_dim,
        );
        program_tile(ui, group.path, &name);
        let width = program_name_width(ui);
        ui.allocate_ui_with_layout(
            egui::vec2(width, PROGRAM_ROW_HEIGHT),
            egui::Layout::left_to_right(egui::Align::Center),
            |ui| {
                ui.set_width(width);
                ui.spacing_mut().item_spacing.x = theme::space::XS;
                let response = ui.add(
                    egui::Label::new(RichText::new(&name).color(theme::palette().text)).truncate(),
                );
                if let Some(path) = &path {
                    response.on_hover_text(path);
                    ui.add(
                        egui::Label::new(
                            RichText::new(crate::programs::file_name(path))
                                .small()
                                .color(theme::palette().text_dim),
                        )
                        .truncate(),
                    );
                }
            },
        );
        let count = group.connections.len();
        cell(
            ui,
            PROGRAM_COLUMNS[0],
            PROGRAM_ROW_HEIGHT,
            RichText::new(tr!(
                "connections-count",
                count = count,
                n = count.to_string()
            ))
            .small()
            .color(theme::palette().text_muted),
            None,
        );
        route_dots(ui, state, &group.routes);
        cell(
            ui,
            PROGRAM_COLUMNS[2],
            PROGRAM_ROW_HEIGHT,
            mono(&speed_text(measured.then_some(group.down_rate))),
            None,
        );
        cell(
            ui,
            PROGRAM_COLUMNS[3],
            PROGRAM_ROW_HEIGHT,
            mono(&crate::i18n::bytes(group.transferred)),
            None,
        );
    });
    if response.clicked() {
        actions.push(Action::Traffic(
            crate::state::TrafficAction::ToggleProgramGroup(group.path.map(str::to_owned)),
        ));
    }
}

fn program_connection_row(
    ui: &mut egui::Ui,
    state: &State,
    connection: &LiveConnection,
    now_ms: u64,
    actions: &mut Vec<Action>,
) {
    let list = &state.traffic.connections;
    let destination = crate::display::safe_text(&crate::i18n::connection_destination(
        &connection.host,
        connection.port,
    ));
    let response = row_frame(
        ui,
        PROGRAM_ROW_HEIGHT,
        is_selected(state, connection),
        |ui| {
            ui.add_space(PROGRAM_LEAD);
            cell(
                ui,
                program_name_width(ui),
                PROGRAM_ROW_HEIGHT,
                RichText::new(&destination)
                    .small()
                    .monospace()
                    .color(theme::palette().text),
                Some(&destination),
            );
            cell(
                ui,
                PROGRAM_COLUMNS[0],
                PROGRAM_ROW_HEIGHT,
                RichText::new(network_label(connection.network))
                    .small()
                    .color(theme::palette().text_muted),
                None,
            );
            route_dots(ui, state, &[&connection.route]);
            cell(
                ui,
                PROGRAM_COLUMNS[2],
                PROGRAM_ROW_HEIGHT,
                mono(&speed_text(list.rate(connection).map(|(down, _)| down))),
                None,
            );
            cell(
                ui,
                PROGRAM_COLUMNS[3],
                PROGRAM_ROW_HEIGHT,
                mono(&duration(connection, now_ms)),
                None,
            );
        },
    );
    select_on_click(&response, connection, actions);
}

fn is_selected(state: &State, connection: &LiveConnection) -> bool {
    !connection.id.is_empty()
        && state.traffic.connections.selected.as_deref() == Some(connection.id.as_str())
}

fn select_on_click(
    response: &egui::Response,
    connection: &LiveConnection,
    actions: &mut Vec<Action>,
) {
    if response.clicked() && !connection.id.is_empty() {
        actions.push(Action::Traffic(
            crate::state::TrafficAction::SelectConnection(Some(connection.id.clone())),
        ));
    }
}

/// The program's own icon, or a tile with its first letter.
fn program_tile(ui: &mut egui::Ui, path: Option<&str>, name: &str) {
    let (rect, _) = ui.allocate_exact_size(egui::vec2(24.0, 24.0), egui::Sense::hover());
    if path.is_some_and(|path| {
        crate::program_icons::paint(ui, rect, PROGRAM_ICON_SIDE, Path::new(path))
    }) {
        return;
    }
    ui.painter()
        .rect_filled(rect, theme::RADIUS_INNER, theme::palette().input);
    let letter: String = name
        .chars()
        .find(|character| character.is_alphanumeric())
        .map(|character| character.to_uppercase().collect())
        .unwrap_or_default();
    ui.painter().text(
        rect.center(),
        egui::Align2::CENTER_CENTER,
        letter,
        egui::FontId::proportional(theme::font::CAPTION),
        theme::palette().text_muted,
    );
}

fn route_dots(ui: &mut egui::Ui, state: &State, routes: &[&ConnectionRoute]) {
    let (rect, response) = ui.allocate_exact_size(
        egui::vec2(PROGRAM_COLUMNS[1], PROGRAM_ROW_HEIGHT),
        egui::Sense::hover(),
    );
    for (index, route) in routes.iter().enumerate() {
        let x = rect.left() + 4.0 + index as f32 * 12.0;
        if x + 4.0 > rect.right() {
            break;
        }
        ui.painter()
            .circle_filled(egui::pos2(x, rect.center().y), 4.0, route_color(route));
    }
    if !routes.is_empty() {
        response.on_hover_text(
            routes
                .iter()
                .map(|route| route_hover(state, route))
                .collect::<Vec<_>>()
                .join("\n"),
        );
    }
}

fn network_label(network: ConnectionNetwork) -> &'static str {
    match network {
        ConnectionNetwork::Tcp => "TCP",
        ConnectionNetwork::Udp => "UDP",
    }
}

/// "·" until the connection was in two answers.
fn speed_text(down: Option<u64>) -> String {
    down.map_or_else(
        || "·".to_owned(),
        |down| {
            format!(
                "{} {}",
                crate::constants::DOWN_ARROW,
                crate::i18n::rate(down)
            )
        },
    )
}

fn duration(connection: &LiveConnection, now_ms: u64) -> String {
    let end = connection.end_unix_ms.unwrap_or(now_ms);
    crate::i18n::connection_duration(end.saturating_sub(connection.start_unix_ms) / 1000)
}

fn mono(text: &str) -> RichText {
    RichText::new(text)
        .small()
        .monospace()
        .color(theme::palette().text_muted)
}

/// Program, destination, route, speed, down, up and time.
fn table_widths(available: f32) -> [f32; 7] {
    let spacing = theme::space::S * 6.0;
    let fixed = [92.0, 76.0, 76.0, 64.0];
    let flexible = (available - spacing - fixed.iter().sum::<f32>()).max(120.0);
    [
        flexible * 0.32,
        flexible * 0.43,
        flexible * 0.25,
        fixed[0],
        fixed[1],
        fixed[2],
        fixed[3],
    ]
}

fn table_header(ui: &mut egui::Ui, widths: &[f32; 7]) {
    let titles = [
        tr!("connections-program"),
        tr!("connections-destination"),
        tr!("connections-route"),
        tr!("connections-speed"),
        crate::constants::DOWN_ARROW.to_owned(),
        crate::constants::UP_ARROW.to_owned(),
        tr!("connections-duration"),
    ];
    ui.horizontal(|ui| {
        ui.spacing_mut().item_spacing.x = theme::space::S;
        for (title, width) in titles.into_iter().zip(widths) {
            cell(
                ui,
                *width,
                TABLE_ROW_HEIGHT,
                RichText::new(title)
                    .small()
                    .color(theme::palette().text_dim),
                None,
            );
        }
    });
}

fn table(
    ui: &mut egui::Ui,
    state: &State,
    widths: &[f32; 7],
    now_ms: u64,
    actions: &mut Vec<Action>,
) {
    let visible = state.traffic.connections.visible();
    if visible.is_empty() {
        return;
    }
    let stride = TABLE_ROW_HEIGHT + ui.spacing().item_spacing.y;
    let total_height = (visible.len() as f32 * stride - ui.spacing().item_spacing.y).max(0.0);
    let list_rect = ui
        .allocate_space(egui::vec2(ui.available_width(), total_height))
        .1;
    let origin = list_rect.min;
    let width = list_rect.width();
    let clip = ui.clip_rect();
    let first = (((clip.min.y - origin.y) / stride).floor().max(0.0) as usize).min(visible.len());
    let last = (((clip.max.y - origin.y) / stride).ceil().max(0.0) as usize).min(visible.len());
    for (index, connection) in visible.iter().enumerate().take(last).skip(first) {
        let top = index as f32 * stride;
        let rect = egui::Rect::from_min_size(
            origin + egui::vec2(0.0, top),
            egui::vec2(width, TABLE_ROW_HEIGHT),
        );
        let mut row_ui = ui.new_child(
            egui::UiBuilder::new()
                .id_salt(egui::Id::unique((
                    "table_connection",
                    &connection.id,
                    index,
                )))
                .max_rect(rect)
                .layout(egui::Layout::top_down(egui::Align::Min)),
        );
        table_row(&mut row_ui, state, connection, widths, now_ms, actions);
    }
}

fn table_row(
    ui: &mut egui::Ui,
    state: &State,
    connection: &LiveConnection,
    widths: &[f32; 7],
    now_ms: u64,
    actions: &mut Vec<Action>,
) {
    let list = &state.traffic.connections;
    let program = crate::display::safe_text(&list.programs.name(connection.process.as_deref()));
    let path = connection.process.as_deref().map(crate::display::safe_text);
    let destination = crate::display::safe_text(&crate::i18n::connection_destination(
        &connection.host,
        connection.port,
    ));
    let route = state.connection_route_label(&connection.route);
    let response = row_frame(ui, TABLE_ROW_HEIGHT, is_selected(state, connection), |ui| {
        cell(
            ui,
            widths[0],
            TABLE_ROW_HEIGHT,
            RichText::new(&program).small().color(theme::palette().text),
            path.as_deref(),
        );
        cell(
            ui,
            widths[1],
            TABLE_ROW_HEIGHT,
            RichText::new(&destination)
                .small()
                .color(theme::palette().text),
            Some(&destination),
        );
        cell(
            ui,
            widths[2],
            TABLE_ROW_HEIGHT,
            RichText::new(&route)
                .small()
                .color(route_color(&connection.route)),
            Some(&route_hover(state, &connection.route)),
        );
        cell(
            ui,
            widths[3],
            TABLE_ROW_HEIGHT,
            mono(&speed_text(list.rate(connection).map(|(down, _)| down))),
            None,
        );
        for (value, width) in [
            (connection.download, widths[4]),
            (connection.upload, widths[5]),
        ] {
            cell(
                ui,
                width,
                TABLE_ROW_HEIGHT,
                mono(&crate::i18n::bytes(value)),
                None,
            );
        }
        cell(
            ui,
            widths[6],
            TABLE_ROW_HEIGHT,
            mono(&duration(connection, now_ms)),
            None,
        );
    });
    select_on_click(&response, connection, actions);
}

fn cell(ui: &mut egui::Ui, width: f32, height: f32, text: RichText, hover: Option<&str>) {
    ui.allocate_ui_with_layout(
        egui::vec2(width, height),
        egui::Layout::left_to_right(egui::Align::Center),
        |ui| {
            ui.set_width(width);
            let response = ui.add(egui::Label::new(text).truncate());
            if let Some(hover) = hover {
                response.on_hover_text(hover);
            }
        },
    );
}

#[cfg(test)]
mod toolbar_tests {
    use super::*;

    fn connection(index: usize) -> LiveConnection {
        LiveConnection {
            id: index.to_string(),
            start_unix_ms: 0,
            end_unix_ms: None,
            process: None,
            host: "example.com".to_owned(),
            ip: None,
            port: 443,
            network: ConnectionNetwork::Tcp,
            route: ConnectionRoute::Proxy,
            download: 0,
            upload: 0,
        }
    }

    fn layout(
        state: &State,
        width: f32,
        scale: f32,
        language: crate::i18n::Language,
    ) -> (ToolbarRects, f32) {
        crate::i18n::in_language(language, || {
            let ctx = egui::Context::default();
            theme::apply(&ctx);
            let mut rects = None;
            let mut field_height = 0.0;
            let mut output = ctx.run_ui(
                egui::RawInput {
                    screen_rect: Some(egui::Rect::from_min_size(
                        egui::Pos2::ZERO,
                        egui::vec2(width / scale, 640.0 / scale),
                    )),
                    ..Default::default()
                },
                |ctx| {
                    egui::CentralPanel::default()
                        .frame(
                            egui::Frame::new().inner_margin(theme::margin::same(theme::space::XXL)),
                        )
                        .show(ctx, |ui| {
                            field_height = widgets::field_height(ui);
                            rects = Some(toolbar(ui, state, &mut Vec::new()));
                        });
                },
            );
            output.textures_delta.clear();
            (rects.unwrap(), field_height)
        })
    }

    #[test]
    fn toolbar_controls_do_not_overlap_or_move_with_the_counts() {
        let few = State::default();
        let mut many = State::default();
        many.traffic.connections.active = (0..rosetun_ipc::MAX_ACTIVE_CONNECTIONS)
            .map(connection)
            .collect();
        many.traffic.connections.closed = (0..rosetun_ipc::MAX_CLOSED_CONNECTIONS)
            .map(connection)
            .collect();
        for language in [
            crate::i18n::Language::English,
            crate::i18n::Language::Russian,
        ] {
            for (width, scale) in [(960.0, 1.0), (960.0, 1.25), (960.0, 1.5), (1920.0, 1.0)] {
                let (rects, field_height) = layout(&few, width, scale, language);
                let (moved, _) = layout(&many, width, scale, language);
                let right = width / scale - theme::space::XXL;
                for rects in [&rects, &moved] {
                    assert!(
                        rects.search.right() <= rects.view.left(),
                        "{language:?} {width} {scale}"
                    );
                    assert!(
                        rects.tabs.right() <= rects.route.left(),
                        "{language:?} {width} {scale}"
                    );
                    assert!(rects.view.right() <= right, "{language:?} {width} {scale}");
                    assert!(rects.route.right() <= right, "{language:?} {width} {scale}");
                    if rects.compact_route {
                        assert_eq!(
                            rects.route.size(),
                            egui::vec2(field_height, field_height),
                            "{language:?} {width} {scale}"
                        );
                    } else {
                        assert!(
                            rects.route.width() >= ROUTE_FILTER_WIDTH,
                            "{language:?} {width} {scale}"
                        );
                    }
                    let first_row = [rects.search, rects.view];
                    let second_row = [rects.tabs, rects.route];
                    let rows = if rects.two_rows {
                        vec![first_row.to_vec(), second_row.to_vec()]
                    } else {
                        vec![[first_row, second_row].concat()]
                    };
                    for row in rows {
                        for rect in &row {
                            assert!(
                                (rect.center().y - row[0].center().y).abs() < 0.5,
                                "{language:?} {width} {scale}: {row:?}"
                            );
                        }
                    }
                    if rects.two_rows {
                        assert!(
                            rects.search.bottom() <= rects.tabs.top(),
                            "{language:?} {width} {scale}"
                        );
                        assert!(
                            rects.view.bottom() <= rects.route.top(),
                            "{language:?} {width} {scale}"
                        );
                    } else {
                        assert!(
                            rects.view.right() <= rects.tabs.left(),
                            "{language:?} {width} {scale}"
                        );
                    }
                }
                assert_eq!(
                    rects.compact_route, moved.compact_route,
                    "{language:?} {width} {scale}"
                );
                assert_eq!(
                    rects.two_rows, moved.two_rows,
                    "{language:?} {width} {scale}"
                );
                assert_eq!(rects.search, moved.search, "{language:?} {width} {scale}");
                assert_eq!(rects.view, moved.view, "{language:?} {width} {scale}");
                assert_eq!(
                    rects.tabs.left(),
                    moved.tabs.left(),
                    "{language:?} {width} {scale}"
                );
            }
            let (wide, _) = layout(&few, 1920.0, 1.0, language);
            assert!(!wide.compact_route && !wide.two_rows, "{language:?}");
            let (narrow, _) = layout(&few, 960.0, 1.25, language);
            assert!(narrow.compact_route, "{language:?}");
        }
    }

    #[test]
    fn the_details_dialog_has_the_standard_width() {
        let ctx = egui::Context::default();
        theme::apply(&ctx);
        let state = State::default();
        let open = connection(0);
        for frame in 1..=10 {
            let mut output = ctx.run_ui(
                egui::RawInput {
                    screen_rect: Some(egui::Rect::from_min_size(
                        egui::Pos2::ZERO,
                        egui::vec2(1440.0, 1000.0),
                    )),
                    time: Some(f64::from(frame) * 0.1),
                    ..Default::default()
                },
                |ui| details(ui.ctx(), &state, &open, &mut Vec::new()),
            );
            output.textures_delta.clear();
        }
        let area = ctx
            .memory(|memory| memory.area_rect(egui::Id::unique("connection_details")))
            .unwrap();
        let chrome = widgets::modal_frame().total_margin().sum().x;
        assert_eq!(
            area.width() - chrome,
            widgets::DialogWidth::Standard.points()
        );
    }

    fn connected_state(count: usize, view: ConnectionsView) -> State {
        let mut state = State::default();
        state.helper_available = true;
        state.status.state = rosetun_config::ConnectionState::Connected;
        state.traffic.connections.received = true;
        state.traffic.connections.view = view;
        state.traffic.connections.active = (0..count)
            .map(|index| LiveConnection {
                id: index.to_string(),
                start_unix_ms: index as u64 * 1_000,
                end_unix_ms: None,
                process: Some(format!("C:\\Apps\\app-{index:03}.exe")),
                host: format!("host-{index:03}.example.com"),
                ip: None,
                port: 443,
                network: ConnectionNetwork::Tcp,
                route: ConnectionRoute::Proxy,
                download: (count - index) as u64 * 1024,
                upload: 0,
            })
            .collect();
        state
    }

    fn painted_texts(shapes: &[epaint::ClippedShape]) -> Vec<String> {
        let mut texts = Vec::new();
        for clipped in shapes {
            collect_shape_texts(&clipped.shape, &mut texts);
        }
        texts
    }

    fn collect_shape_texts(shape: &egui::Shape, out: &mut Vec<String>) {
        match shape {
            egui::Shape::Text(text) => out.push(text.galley.text().to_owned()),
            egui::Shape::Vec(shapes) => {
                for shape in shapes {
                    collect_shape_texts(shape, out);
                }
            }
            _ => {}
        }
    }

    #[test]
    fn single_page_scroll_virtualizes_both_views_at_minimum_and_usual_sizes() {
        for language in [
            crate::i18n::Language::English,
            crate::i18n::Language::Russian,
        ] {
            for (width, height) in [(960.0, 640.0), (1440.0, 900.0)] {
                for view in [ConnectionsView::ByProgram, ConnectionsView::All] {
                    crate::i18n::in_language(language, || {
                        let ctx = egui::Context::default();
                        theme::apply(&ctx);
                        let state = connected_state(100, view);
                        let (first_marker, last_marker) = match view {
                            ConnectionsView::ByProgram => ("app-000.exe", "app-099.exe"),
                            ConnectionsView::All => {
                                ("host-000.example.com", "host-099.example.com")
                            }
                        };
                        let mut content_height = 0.0;
                        let run = |offset: f32, content_height: &mut f32| {
                            let mut output = ctx.run_ui(
                                egui::RawInput {
                                    screen_rect: Some(egui::Rect::from_min_size(
                                        egui::Pos2::ZERO,
                                        egui::vec2(width, height),
                                    )),
                                    ..Default::default()
                                },
                                |ctx| {
                                    egui::CentralPanel::default().show(ctx, |ui| {
                                        let area = egui::ScrollArea::vertical()
                                            .id_salt("page_scroll")
                                            .vertical_scroll_offset(offset)
                                            .show(ui, |ui| {
                                                card(ui, &state, &mut Vec::new());
                                            });
                                        *content_height = area.content_size.y;
                                    });
                                },
                            );
                            output.textures_delta.clear();
                            painted_texts(&output.shapes)
                        };
                        // Warm up one frame so ScrollArea knows content size, then inspect top.
                        let _ = run(0.0, &mut content_height);
                        let at_top = run(0.0, &mut content_height);
                        assert!(
                            content_height > 2_000.0,
                            "{language:?} {width}x{height} {view:?} height={content_height}"
                        );
                        assert!(
                            at_top.iter().any(|text| text.contains(first_marker)),
                            "{language:?} {width}x{height} {view:?} missing first row at top"
                        );
                        assert!(
                            !at_top.iter().any(|text| text.contains(last_marker)),
                            "{language:?} {width}x{height} {view:?} painted off-screen last row at top"
                        );

                        let bottom_offset = (content_height - height).max(0.0);
                        let at_bottom = run(bottom_offset, &mut content_height);
                        assert!(
                            at_bottom.iter().any(|text| text.contains(last_marker)),
                            "{language:?} {width}x{height} {view:?} missing last row at bottom"
                        );
                        assert!(
                            !at_bottom.iter().any(|text| text.contains(first_marker)),
                            "{language:?} {width}x{height} {view:?} painted off-screen first row at bottom"
                        );
                    });
                }
            }
        }
    }

    #[test]
    fn expanding_a_program_group_animates_normally_and_is_instant_with_reduce_motion() {
        let program = "C:\\Apps\\browser.exe".to_owned();
        let make_state = |reduce_motion: bool| {
            let mut state = connected_state(10, ConnectionsView::ByProgram);
            state.config.interface.reduce_motion = reduce_motion;
            for connection in &mut state.traffic.connections.active {
                connection.process = Some(program.clone());
            }
            state
        };
        let measure = |ctx: &egui::Context, state: &State, time: f64| {
            let mut height = 0.0;
            let mut output = ctx.run_ui(
                egui::RawInput {
                    screen_rect: Some(egui::Rect::from_min_size(
                        egui::Pos2::ZERO,
                        egui::vec2(960.0, 640.0),
                    )),
                    time: Some(time),
                    ..Default::default()
                },
                |ctx| {
                    egui::CentralPanel::default().show(ctx, |ui| {
                        height = ui
                            .scope(|ui| program_list(ui, state, 0, &mut Vec::new()))
                            .response
                            .rect
                            .height();
                    });
                },
            );
            output.textures_delta.clear();
            height
        };

        // Reduced motion jumps straight to the final expanded height on the first frame.
        let ctx = egui::Context::default();
        theme::apply(&ctx);
        let mut reduced = make_state(true);
        let collapsed_height = measure(&ctx, &reduced, 0.0);
        reduced
            .traffic
            .connections
            .expanded
            .insert(Some(program.clone()));
        let expanded_instant = measure(&ctx, &reduced, 0.016);
        let expanded_settled = measure(&ctx, &reduced, 1.0);
        assert!(expanded_instant > collapsed_height);
        assert_eq!(expanded_instant, expanded_settled);

        // Normal motion is intermediate on the first frame and settles after NORMAL.
        let ctx = egui::Context::default();
        theme::apply(&ctx);
        let mut animated = make_state(false);
        let collapsed = measure(&ctx, &animated, 0.0);
        animated.traffic.connections.expanded.insert(Some(program));
        let mid = measure(&ctx, &animated, 0.05);
        let done = measure(&ctx, &animated, f64::from(motion::NORMAL) + 0.1);
        assert!(
            mid > collapsed && mid < done,
            "collapsed={collapsed} mid={mid} done={done}"
        );
        assert_eq!(done, expanded_settled);
    }

    #[test]
    fn scrolling_the_page_holds_and_releases_program_order() {
        let ctx = egui::Context::default();
        theme::apply(&ctx);
        let mut state = connected_state(40, ConnectionsView::ByProgram);
        let run = |state: &State, offset: f32, time: f64| {
            let mut actions = Vec::new();
            let mut output = ctx.run_ui(
                egui::RawInput {
                    screen_rect: Some(egui::Rect::from_min_size(
                        egui::Pos2::ZERO,
                        egui::vec2(960.0, 640.0),
                    )),
                    time: Some(time),
                    ..Default::default()
                },
                |ctx| {
                    egui::CentralPanel::default().show(ctx, |ui| {
                        egui::ScrollArea::vertical()
                            .id_salt("page_scroll_hold")
                            .vertical_scroll_offset(offset)
                            .show(ui, |ui| {
                                program_list(ui, state, 0, &mut actions);
                            });
                    });
                },
            );
            output.textures_delta.clear();
            actions
        };

        let initial = run(&state, 0.0, 1.0);
        assert!(initial.is_empty());

        let scrolled = run(&state, 80.0, 1.1);
        assert!(scrolled.iter().any(|action| matches!(
            action,
            Action::Traffic(crate::state::TrafficAction::HoldConnectionOrder(true))
        )));
        state.act(Action::Traffic(
            crate::state::TrafficAction::HoldConnectionOrder(true),
        ));

        let released = run(&state, 80.0, 1.1 + HOLD_ORDER_AFTER_SECS + 0.1);
        assert!(released.iter().any(|action| matches!(
            action,
            Action::Traffic(crate::state::TrafficAction::HoldConnectionOrder(false))
        )));
    }
}
