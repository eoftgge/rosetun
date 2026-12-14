use rosetun_config::Rule;

use super::*;
use crate::rules::RuleCaption;
use crate::state::SettingsSection;

pub(super) fn control_cards(ui: &mut egui::Ui, state: &State, actions: &mut Vec<Action>) {
    let progress = routing_progress(ui, state);
    let has_exits = progress > 0.0 && !state.session_exit_rows().is_empty();
    let show_exits = |ui: &mut egui::Ui, actions: &mut Vec<Action>| {
        let id = egui::Id::unique("home_exits").with(ui.is_sizing_pass());
        widgets::reveal(ui, id, progress, |ui| {
            ui.multiply_opacity(progress);
            exits_card(ui, state, actions);
        });
    };
    let max_rules = if has_exits { 5 } else { 2 };
    if ui.available_width() < 520.0 {
        protection_card(ui, state, actions, 0.0);
        ui.add_space(theme::SECTION_GAP);
        rules_card(ui, state, actions, 0.0, 2);
        if has_exits {
            show_exits(ui, actions);
        }
        return;
    }
    ui.scope(|ui| {
        ui.spacing_mut().item_spacing.x = theme::SECTION_GAP;
        ui.columns(2, |columns| {
            let mut left = columns[0].new_child(
                egui::UiBuilder::new()
                    .max_rect(columns[0].available_rect_before_wrap())
                    .sizing_pass()
                    .invisible(),
            );
            protection_card(&mut left, state, &mut Vec::new(), 0.0);
            if has_exits {
                show_exits(&mut left, &mut Vec::new());
            }
            let left_height = left.min_rect().height();
            let mut right = columns[1].new_child(
                egui::UiBuilder::new()
                    .max_rect(columns[1].available_rect_before_wrap())
                    .sizing_pass()
                    .invisible(),
            );
            rules_card(&mut right, state, &mut Vec::new(), 0.0, max_rules);
            let right_height = right.min_rect().height();
            let height = left_height.max(right_height).ceil();
            if has_exits {
                protection_card(&mut columns[0], state, actions, 0.0);
                show_exits(&mut columns[0], actions);
            } else {
                protection_card(&mut columns[0], state, actions, height);
            }
            rules_card(&mut columns[1], state, actions, height, max_rules);
        });
    });
}

fn protection_card(ui: &mut egui::Ui, state: &State, actions: &mut Vec<Action>, height: f32) {
    widgets::card_frame().show(ui, |ui| {
        ui.set_min_width(ui.available_width());
        ui.set_min_height((height - widgets::card_chrome_height()).max(0.0));
        let lockdown = state.lockdown_active();
        egui::Sides::new().shrink_left().show(
            ui,
            |ui| {
                ui.colored_label(theme::palette().text_dim, tr!("protection"));
            },
            |ui| {
                if state.visible_status().is_some()
                    && state.helper_available
                    && (!state.lockdown_unavailable() || lockdown)
                {
                    let label = if lockdown {
                        tr!("home-lockdown-on")
                    } else {
                        tr!("home-lockdown-off")
                    };
                    if widgets::link(ui, &label, true).clicked() {
                        actions.push(Action::Settings(
                            crate::state::SettingsAction::OpenSettingsSection(
                                SettingsSection::Connection,
                            ),
                        ));
                    }
                }
            },
        );
        let unavailable = state.kill_switch_unavailable();
        let mut kill_switch = !unavailable && (state.config.settings.kill_switch || lockdown);
        let dim = theme::palette().text_dim;
        let waits = state.waits_for_next_connect(SessionPart::Protection);
        if widgets::toggle_row_with_detail(
            ui,
            tr!("kill-switch"),
            None,
            |ui| {
                if unavailable {
                    ui.add(
                        egui::Label::new(
                            RichText::new(tr!("kill-switch-unavailable"))
                                .small()
                                .color(dim),
                        )
                        .wrap(),
                    );
                    return;
                }
                if !lockdown {
                    widgets::row_detail(ui, &state.session_kill_switch_detail(), waits);
                    return;
                }
                ui.horizontal_wrapped(|ui| {
                    ui.spacing_mut().item_spacing.x = 0.0;
                    ui.label(
                        RichText::new(tr!("kill-switch-lockdown"))
                            .small()
                            .color(dim),
                    );
                    ui.label(RichText::new(tr!("apply-separator")).small().color(dim));
                    if widgets::link(ui, &tr!("settings"), true).clicked() {
                        actions.push(Action::Settings(
                            crate::state::SettingsAction::OpenSettingsSection(
                                SettingsSection::Connection,
                            ),
                        ));
                    }
                    if waits {
                        let muted = theme::palette().text_muted;
                        ui.label(RichText::new(tr!("apply-separator")).small().color(dim));
                        ui.label(RichText::new(tr!("next-connect")).small().color(muted));
                    }
                });
            },
            &mut kill_switch,
            state.config_ready
                && !unavailable
                && !state.operations.kill_switch
                && !state.operations.helper
                && !lockdown,
        )
        .changed()
        {
            actions.push(Action::Connection(
                crate::state::ConnectionAction::SetKillSwitch(kill_switch),
            ));
        }
        row_divider(ui);
        let mut connect_on_start = state.config.interface.connect_on_start;
        if widgets::toggle_row(
            ui,
            tr!("connect-on-start"),
            None,
            tr!("connect-on-start-detail"),
            &mut connect_on_start,
            state.can_edit_settings(),
        )
        .changed()
        {
            actions.push(Action::Settings(
                crate::state::SettingsAction::SetConnectOnStart(connect_on_start),
            ));
        }
    });
}

/// The 1 px BORDER line `widgets::settings_card` draws between its rows.
fn row_divider(ui: &mut egui::Ui) {
    let (line, _) =
        ui.allocate_exact_size(egui::vec2(ui.available_width(), 1.0), egui::Sense::hover());
    ui.painter().hline(
        line.x_range(),
        line.center().y,
        (1.0, theme::palette().border),
    );
}

fn rules_card(
    ui: &mut egui::Ui,
    state: &State,
    actions: &mut Vec<Action>,
    height: f32,
    max_rules: usize,
) {
    widgets::card_frame().show(ui, |ui| {
        ui.set_min_width(ui.available_width());
        ui.set_min_height((height - widgets::card_chrome_height()).max(0.0));
        egui::Sides::new().shrink_left().show(
            ui,
            |ui| {
                ui.colored_label(theme::palette().text_dim, tr!("rules-title"));
            },
            |ui| {
                if ui
                    .add(
                        egui::Label::new(
                            RichText::new(tr!("open-link")).color(theme::palette().accent_light),
                        )
                        .sense(egui::Sense::click()),
                    )
                    .on_hover_cursor(egui::CursorIcon::PointingHand)
                    .clicked()
                {
                    actions.push(Action::Rules(crate::state::RulesAction::OpenActiveRules));
                }
            },
        );
        // Beside the set, not above its rules: the count is about the session, and a line of
        // its own would make both cards taller when the first temporary rule appears.
        let row_height = picker_height(ui);
        egui::Sides::new().height(row_height).shrink_left().show(
            ui,
            |ui| rule_set_picker(ui, state, actions),
            |ui| {
                if state.session.temporary_rules.is_empty() {
                    return;
                }
                ui.label(
                    RichText::new(i18n::temporary_count(state.session.temporary_rules.len()))
                        .small()
                        .color(theme::palette().text_dim),
                )
                .on_hover_text(tr!("temporary-hint"));
            },
        );
        let progress = if ui.is_sizing_pass() {
            1.0
        } else {
            widgets::appear_progress(
                ui.ctx(),
                egui::Id::unique("connection_rule_set_preview"),
                &state.config.active_rule_set,
                state.config.interface.reduce_motion,
            )
        };
        widgets::appear(ui, progress, |ui| {
            rule_preview(ui, state, actions, max_rules);
        });
    });
}

fn routing_expanded(ui: &egui::Ui) -> bool {
    ui.data(|data| {
        data.get_temp::<bool>(egui::Id::unique("routing_details"))
            .unwrap_or_default()
    })
}

fn routing_progress(ui: &egui::Ui, state: &State) -> f32 {
    widgets::reveal_progress(
        ui.ctx(),
        egui::Id::unique("routing_open"),
        routing_expanded(ui),
        state.config.interface.reduce_motion,
    )
}

fn rule_preview(ui: &mut egui::Ui, state: &State, actions: &mut Vec<Action>, max_rules: usize) {
    let expanded = routing_expanded(ui);
    let active = state.config.active_rules();
    let count = active.map_or(0, |set| {
        set.rules.iter().filter(|rule| rule.enabled).count()
    });
    let exits = state.session_exit_rows().len();
    if count > 0 || exits > 0 {
        let summary_progress = 1.0 - routing_progress(ui, state);
        let summary_id = egui::Id::unique("home_summary").with(ui.is_sizing_pass());
        widgets::reveal(ui, summary_id, summary_progress, |ui| {
            ui.multiply_opacity(summary_progress);
            let summary = tr!(
                "routing-summary",
                rules = count.to_string(),
                exits = exits.to_string()
            );
            ui.label(
                RichText::new(summary)
                    .small()
                    .color(theme::palette().text_muted),
            );
        });
        let caption = if expanded {
            tr!("hide-details")
        } else {
            tr!("routing-preview")
        };
        if ui
            .scope_builder(
                egui::UiBuilder::new().layout(egui::Layout::top_down(egui::Align::Min)),
                |ui| {
                    let text = ui.painter().layout_no_wrap(
                        caption.clone(),
                        egui::TextStyle::Small.resolve(ui.style()),
                        theme::palette().accent_light,
                    );
                    ui.set_max_width(text.size().x.ceil().min(ui.available_width()));
                    widgets::link(ui, &caption, true)
                },
            )
            .inner
            .clicked()
        {
            ui.data_mut(|data| data.insert_temp(egui::Id::unique("routing_details"), !expanded));
        }
    }
    if let Some(rules) = active.filter(|_| count > 0) {
        let progress = routing_progress(ui, state);
        let id = egui::Id::unique("home_rules").with(ui.is_sizing_pass());
        widgets::reveal(ui, id, progress, |ui| {
            ui.multiply_opacity(progress);
            let mut enabled = rules.rules.iter().filter(|rule| rule.enabled);
            for rule in enabled.by_ref().take(max_rules) {
                rule_row(ui, state, rule);
            }
            let remaining = enabled.count();
            if remaining > 0 {
                ui.label(
                    RichText::new(i18n::more_rules(remaining))
                        .small()
                        .color(theme::palette().text_dim),
                );
            }
        });
    }
    if count == 0 && exits == 0 {
        ui.add(
            egui::Label::new(
                RichText::new(tr!("no-rules-yet"))
                    .small()
                    .color(theme::palette().text_dim),
            )
            .wrap(),
        );
    }
    let missing = state.active_missing_categories();
    if missing > 0 {
        ui.horizontal(|ui| {
            ui.colored_label(
                theme::error(),
                tr!("list-missing-summary", n = missing.to_string()),
            );
            if widgets::link(ui, &tr!("rules"), true).clicked() {
                actions.push(Action::Rules(crate::state::RulesAction::OpenActiveRules));
            }
        });
    }
}

pub(super) fn routing_pending_notice(
    ctx: &egui::Context,
    state: &State,
    actions: &mut Vec<Action>,
) {
    if state.config_ready
        && !state.rule_history_transition_pending()
        && tunnel_up(state)
        && state.pending_reconnect(SessionPart::Rules)
    {
        crate::view::rules::rule_apply_notice(ctx, state, &tr!("not-applied"), actions);
    } else {
        widgets::pending_notice(ctx, None, state.config.interface.reduce_motion);
    }
}

/// Fewest characters of a rule's value kept before its target gives way.
const MIN_VALUE_CHARS: usize = 4;

/// One rule: the value on the left, cut with "…" when short of room, and the target on the
/// right. The target is measured first, so the value gets what it leaves; only when even
/// a few characters of the value would not fit does the target give way too. Returns the
/// rectangles of the value and of the target.
fn rule_row(ui: &mut egui::Ui, state: &State, rule: &Rule) -> (egui::Rect, egui::Rect) {
    let (value, path) = match &rule.matcher {
        RuleMatcher::List { list, category } => {
            (state.list_rule_name(list, category.as_deref()), None)
        }
        matcher => match crate::rules::rule_lines(matcher) {
            (name, RuleCaption::Path(path)) => (name, Some(state.text(&path))),
            (value, _) => (value, None),
        },
    };
    let value = state.text(&value);
    let target = rule_label(rule, &state.config.exits);
    ui.horizontal(|ui| {
        let font = egui::TextStyle::Body.resolve(ui.style());
        let measure = |text: &str| {
            ui.painter()
                .layout_no_wrap(text.to_owned(), font.clone(), Color32::PLACEHOLDER)
                .size()
                .x
                .ceil()
        };
        let total = ui.available_width();
        let gap = ui.spacing().item_spacing.x;
        let kept: String = value.chars().take(MIN_VALUE_CHARS).collect();
        let kept = if kept == value {
            value.clone()
        } else {
            format!("{kept}…")
        };
        let value_width = (total - gap - measure(&target))
            .max(measure(&kept))
            .min((total - gap).max(0.0));
        let target_width = (total - gap - value_width).max(0.0);
        let height = ui.text_style_height(&egui::TextStyle::Body);
        let value_rect = ui
            .allocate_ui_with_layout(
                egui::vec2(value_width, height),
                egui::Layout::left_to_right(egui::Align::Center),
                |ui| {
                    ui.set_width(value_width);
                    let label = egui::Label::new(value).truncate();
                    match path {
                        Some(path) => ui
                            .add(label.show_tooltip_when_elided(false))
                            .on_hover_text(path),
                        None => ui.add(label),
                    }
                    .rect
                },
            )
            .inner;
        let target_rect = ui
            .allocate_ui_with_layout(
                egui::vec2(target_width, height),
                egui::Layout::right_to_left(egui::Align::Center),
                |ui| {
                    ui.set_width(target_width);
                    ui.add(
                        egui::Label::new(RichText::new(target).color(target_color(rule.target)))
                            .truncate(),
                    )
                    .rect
                },
            )
            .inner;
        (value_rect, target_rect)
    })
    .inner
}

/// The rule set picker's row height; what sits beside it is centred on it.
fn picker_height(ui: &egui::Ui) -> f32 {
    ui.text_style_height(&egui::TextStyle::Body) + 8.0
}

fn rule_set_picker(ui: &mut egui::Ui, state: &State, actions: &mut Vec<Action>) {
    let name = state.config.active_rules().map_or_else(
        || tr!("default-rules").to_owned(),
        |rules| state.text(&rules.name),
    );
    let font = egui::FontId::new(
        egui::TextStyle::Body.resolve(ui.style()).size,
        egui::FontFamily::Name(theme::UI_SEMIBOLD.into()),
    );
    let available = ui.available_width();
    let name_width = ui
        .painter()
        .layout_no_wrap(name.clone(), font.clone(), theme::palette().text)
        .size()
        .x;
    let text_width = name_width.min((available - 22.0).max(0.0));
    let enabled = state.can_edit_rules();
    let sense = if enabled {
        egui::Sense::click()
    } else {
        egui::Sense::hover()
    };
    let (rect, response) =
        ui.allocate_exact_size(egui::vec2(text_width + 22.0, picker_height(ui)), sense);
    if ui.is_rect_visible(rect) {
        if enabled && response.hovered() {
            ui.painter().rect_filled(
                rect.expand2(egui::vec2(6.0, 0.0)),
                theme::RADIUS_INNER,
                theme::palette().border,
            );
        }
        let color = if enabled {
            theme::palette().text
        } else {
            theme::palette().text_dim
        };
        let galley = egui::WidgetText::from(RichText::new(name).font(font).color(color))
            .into_galley(
                ui,
                Some(egui::TextWrapMode::Truncate),
                text_width,
                egui::TextStyle::Body,
            );
        ui.painter().galley(
            egui::pos2(rect.left(), rect.center().y - galley.size().y / 2.0),
            galley,
            color,
        );
        icons::paint(
            ui.painter(),
            egui::pos2(rect.left() + text_width + 12.0, rect.center().y),
            Icon::Chevron { open: 1.0 },
            theme::palette().text_dim,
        );
    }
    if !enabled {
        return;
    }
    let response = response.on_hover_cursor(egui::CursorIcon::PointingHand);
    widgets::menu_popup(&response).show(|ui| {
        let mut labels = vec![tr!("default-rules")];
        labels.extend(
            state
                .config
                .rule_sets
                .iter()
                .map(|rules| state.text(&rules.name)),
        );
        widgets::menu_choice_width(
            ui,
            &labels.iter().map(String::as_str).collect::<Vec<_>>(),
            rect.width(),
        );
        if widgets::menu_item(
            ui,
            widgets::MenuItem {
                label: &tr!("default-rules"),
                enabled: true,
                selected: state.config.active_rule_set.is_none(),
                danger: false,
                note: None,
            },
        )
        .clicked()
        {
            if state.config.active_rule_set.is_some() {
                actions.push(Action::Connection(
                    crate::state::ConnectionAction::SelectRuleSet(None),
                ));
            }
            ui.close();
        }
        for rules in &state.config.rule_sets {
            if widgets::menu_item(
                ui,
                widgets::MenuItem {
                    label: &state.text(&rules.name),
                    enabled: true,
                    selected: state.config.active_rule_set.as_ref() == Some(&rules.id),
                    danger: false,
                    note: None,
                },
            )
            .clicked()
            {
                if state.config.active_rule_set.as_ref() != Some(&rules.id) {
                    actions.push(Action::Connection(
                        crate::state::ConnectionAction::SelectRuleSet(Some(rules.id.clone())),
                    ));
                }
                ui.close();
            }
        }
    });
}

fn tunnel_up(state: &State) -> bool {
    state
        .visible_status()
        .is_some_and(|status| status.state.is_active() || status.state.is_transitional())
}

#[cfg(test)]
mod tests {
    use std::path::PathBuf;

    use rosetun_config::{
        CountryCode, DomainMatch, ExitTarget, ProcessMatch, RuleId, RuleSet, RuleSetId, RuleTarget,
    };

    use super::*;
    use crate::destinations::tests::{config, exit};
    use crate::i18n::{self, Language};

    const LONG_PATH: &str = r"E:\Games\Example Games\Example Client\ExampleClientServices.exe";
    const FILE_NAME: &str = "ExampleClientServices.exe";
    /// As long as a target can be and still leave a few characters of the value in the
    /// narrowest two-column card.
    const EXIT_NAME: &str = "Berlin";

    /// The first column's width where `control_cards` still uses two columns.
    const TWO_COLUMN_WIDTH: f32 = 520.0;

    struct Shown {
        text: String,
        rect: egui::Rect,
        elided: bool,
    }

    struct Frame {
        shown: Vec<Shown>,
        /// The cards' outlines in drawing order; the last two are the visible ones.
        cards: Vec<egui::Rect>,
        menu_items: Vec<egui::Rect>,
        actions: Vec<Action>,
    }

    impl Frame {
        fn find(&self, text: &str) -> &Shown {
            self.shown
                .iter()
                .find(|found| found.text == text)
                .unwrap_or_else(|| panic!("{text:?} not drawn"))
        }

        fn has(&self, text: &str) -> bool {
            self.shown.iter().any(|found| found.text == text)
        }
    }

    fn rule(id: &str, matcher: RuleMatcher, target: RuleTarget, exit: Option<&str>) -> Rule {
        Rule {
            id: RuleId::new(id),
            enabled: true,
            matcher,
            target,
            exit: exit.map(rosetun_config::ExitId::new),
        }
    }

    fn state(exit_name: &str) -> State {
        let mut state = State::default();
        state.helper_available = true;
        state.config_ready = true;
        let mut long_exit = exit("a", ExitTarget::Country(CountryCode::parse("NL").unwrap()));
        long_exit.name = exit_name.to_owned();
        state.config = config(&[("main", "Main node")], vec![long_exit]);
        let mut set = RuleSet::new(RuleSetId::new("set"), "Example set", RuleTarget::Proxy);
        set.rules = vec![
            rule(
                "path",
                RuleMatcher::Process(ProcessMatch::Path(PathBuf::from(LONG_PATH))),
                RuleTarget::Exit,
                Some("a"),
            ),
            rule(
                "domain",
                RuleMatcher::Domain(DomainMatch::Exact("example.com".into())),
                RuleTarget::Direct,
                None,
            ),
        ];
        state.config.rule_sets = vec![set];
        state.config.active_rule_set = Some(RuleSetId::new("set"));
        state
    }

    fn with_lockdown(lockdown: bool) -> State {
        let mut state = state(EXIT_NAME);
        state.status.lockdown = lockdown;
        state
    }

    fn run(
        ctx: &egui::Context,
        state: &State,
        window: egui::Vec2,
        column: f32,
        events: Vec<egui::Event>,
    ) -> Frame {
        ctx.data_mut(|data| data.insert_temp(egui::Id::unique("routing_details"), true));
        let mut actions = Vec::new();
        let mut output = ctx.run_ui(
            egui::RawInput {
                screen_rect: Some(egui::Rect::from_min_size(egui::Pos2::ZERO, window)),
                events,
                ..egui::RawInput::default()
            },
            |ctx| {
                egui::CentralPanel::default().show(ctx, |ui| {
                    ui.scope(|ui| {
                        ui.set_max_width(column);
                        control_cards(ui, state, &mut actions);
                    });
                });
            },
        );
        output.textures_delta.clear();
        let mut shown = Vec::new();
        let mut cards = Vec::new();
        let mut menu_items = Vec::new();
        for shape in &output.shapes {
            match &shape.shape {
                egui::Shape::Text(text) => shown.push(Shown {
                    text: text.galley.text().to_owned(),
                    rect: text.galley.rect.translate(text.pos.to_vec2()),
                    elided: text.galley.elided,
                }),
                egui::Shape::Rect(rect) if rect.fill == theme::palette().card => {
                    cards.push(rect.rect);
                }
                egui::Shape::Rect(rect)
                    if rect.fill
                        == theme::palette()
                            .accent_dark
                            .gamma_multiply(theme::alpha::SELECTED) =>
                {
                    menu_items.push(rect.rect);
                }
                _ => {}
            }
        }
        Frame {
            shown,
            cards,
            menu_items,
            actions,
        }
    }

    fn themed(state: &State, window: egui::Vec2, column: f32) -> Frame {
        let ctx = egui::Context::default();
        theme::apply(&ctx);
        run(&ctx, state, window, column, Vec::new())
    }

    /// Draws the screen, then presses and releases the pointer on the end of `text`.
    fn click(state: &State, window: egui::Vec2, text: &str) -> Vec<Action> {
        let ctx = egui::Context::default();
        theme::apply(&ctx);
        // The first frame lays the card out before it knows its own size.
        run(&ctx, state, window, 944.0, Vec::new());
        // Text wrapped after other text has the space before it in its rectangle, so aim at
        // the end of it.
        let rect = run(&ctx, state, window, 944.0, Vec::new()).find(text).rect;
        let pos = egui::pos2(rect.right() - 4.0, rect.center().y);
        let button = |pressed| egui::Event::PointerButton {
            pos,
            button: egui::PointerButton::Primary,
            pressed,
            modifiers: egui::Modifiers::NONE,
        };
        run(
            &ctx,
            state,
            window,
            944.0,
            vec![egui::Event::PointerMoved(pos), button(true)],
        );
        run(&ctx, state, window, 944.0, vec![button(false)]).actions
    }

    #[test]
    fn switching_rule_sets_shows_actions_in_the_bottom_notice() {
        use rosetun_ipc::ConnectRequest;

        use crate::worker::{ConnectionEvent, WorkerEvent};

        let mut state = state(EXIT_NAME);
        state.config.active = Some(rosetun_config::Selection {
            subscription: rosetun_config::SubscriptionId::new("sub"),
            node: rosetun_config::NodeId::new("main"),
        });
        let request = ConnectRequest::from_config(&state.config).unwrap();
        state.reduce(WorkerEvent::Connection(ConnectionEvent::Connect(Ok(
            request,
        ))));
        state.reduce(WorkerEvent::Connection(ConnectionEvent::Status(
            rosetun_config::Status {
                state: ConnectionState::Connected,
                ..rosetun_config::Status::default()
            },
        )));
        let mut screen = crate::test_ui::TestScreen::new(egui::vec2(960.0, 640.0));
        let mut actions = Vec::new();
        let before = screen.settle(|ui| routing_pending_notice(ui.ctx(), &state, &mut actions));
        assert!(!before.iter().any(|(text, _)| *text == tr!("apply-now")));

        let mut config = state.config.clone();
        config.active_rule_set = None;
        state.reduce(WorkerEvent::Config {
            generation: 1,
            config,
        });
        let shown = screen.settle(|ui| routing_pending_notice(ui.ctx(), &state, &mut actions));
        let bottom = |label: String| {
            shown
                .iter()
                .find(|(text, _)| *text == label)
                .unwrap_or_else(|| panic!("missing {label:?}"))
                .1
                .bottom()
        };
        assert!(bottom(tr!("not-applied")) > 590.0);
        assert!(bottom(tr!("apply-now")) > 590.0);
        assert!(bottom(tr!("revert-rules")) > 590.0);
        assert!(actions.is_empty());

        screen.click_text(&tr!("apply-now"), |ui| {
            routing_pending_notice(ui.ctx(), &state, &mut actions);
        });
        assert!(matches!(
            actions.as_slice(),
            [Action::Session(crate::state::SessionAction::Apply)]
        ));
        actions.clear();
        screen.click_text(&tr!("revert-rules"), |ui| {
            routing_pending_notice(ui.ctx(), &state, &mut actions);
        });
        assert!(matches!(
            actions.as_slice(),
            [Action::Rules(crate::state::RulesAction::RevertRules)]
        ));
    }

    #[test]
    fn rule_preview_fades_after_a_set_change_unless_motion_is_reduced() {
        for reduced in [false, true] {
            let mut state = state(EXIT_NAME);
            state.config.interface.reduce_motion = reduced;
            let mut screen = crate::test_ui::TestScreen::new(egui::vec2(960.0, 640.0));
            let summary = screen.settle(|ui| control_cards(ui, &state, &mut Vec::new()));
            assert!(!summary.iter().any(|(text, _)| text == "example.com"));
            let before = screen.click_text(&tr!("routing-preview"), |ui| {
                control_cards(ui, &state, &mut Vec::new());
            });
            assert!(before.iter().any(|(text, _)| text == "example.com"));

            state.config.active_rule_set = None;
            let first = screen.run(Vec::new(), |ui| {
                control_cards(ui, &state, &mut Vec::new());
            });
            let shows_empty_preview = |texts: &crate::test_ui::Texts| {
                texts.iter().any(|(text, _)| *text == tr!("no-rules-yet"))
            };
            assert_eq!(shows_empty_preview(&first), reduced);
            let after = screen.settle(|ui| control_cards(ui, &state, &mut Vec::new()));
            assert!(shows_empty_preview(&after));
        }
    }

    #[test]
    fn rule_set_popup_fits_labels_in_a_wide_card() {
        for language in [Language::English, Language::Russian] {
            i18n::in_language(language, || {
                let state = state(EXIT_NAME);
                let ctx = egui::Context::default();
                theme::apply(&ctx);
                let window = egui::vec2(1440.0, 1000.0);
                for _ in 0..20 {
                    run(&ctx, &state, window, 1060.0, Vec::new());
                }
                let before = run(&ctx, &state, window, 1060.0, Vec::new());
                let pos = before.find("Example set").rect.center();
                for pressed in [true, false] {
                    run(
                        &ctx,
                        &state,
                        window,
                        1060.0,
                        vec![
                            egui::Event::PointerMoved(pos),
                            egui::Event::PointerButton {
                                pos,
                                button: egui::PointerButton::Primary,
                                pressed,
                                modifiers: egui::Modifiers::NONE,
                            },
                        ],
                    );
                }
                for _ in 0..20 {
                    run(&ctx, &state, window, 1060.0, Vec::new());
                }
                let after = run(&ctx, &state, window, 1060.0, Vec::new());
                assert_eq!(after.cards, before.cards);
                let item = after.menu_items.first().expect("selected menu item");
                let label = after.find(&tr!("default-rules"));
                assert!(!label.elided);
                let spare = item.width() - label.rect.width();
                assert!(
                    (40.0..65.0).contains(&spare),
                    "{language:?}: excess menu width {spare}"
                );
            });
        }
    }

    #[test]
    fn a_rules_target_stays_whole_and_clear_of_its_value() {
        for language in [Language::English, Language::Russian] {
            i18n::in_language(language, || {
                let state = state(EXIT_NAME);
                let exit_target = tr!("target-exit", name = EXIT_NAME);
                let direct = tr!("direct");
                for column in [944.0, TWO_COLUMN_WIDTH] {
                    let frame = themed(&state, egui::vec2(960.0, 640.0), column);
                    let place = format!("{language:?}, column {column}");
                    let value = frame.find(FILE_NAME);
                    let target = frame.find(&exit_target);
                    assert!(!value.rect.intersects(target.rect), "{place}");
                    assert!(!target.elided, "{place}: target cut");
                    assert!(value.rect.right() <= target.rect.left(), "{place}");
                    assert_eq!(value.elided, column == TWO_COLUMN_WIDTH, "{place}");
                    let domain = frame.find("example.com");
                    let direct = frame.find(&direct);
                    assert!(!domain.rect.intersects(direct.rect), "{place}");
                    assert!(!domain.elided && !direct.elided, "{place}");
                }
            });
        }
    }

    #[test]
    fn a_target_too_long_for_the_card_is_cut_instead_of_covering_the_value() {
        for language in [Language::English, Language::Russian] {
            i18n::in_language(language, || {
                let name = "An exit whose name is far longer than any card can hold";
                let state = state(name);
                let frame = themed(&state, egui::vec2(960.0, 640.0), TWO_COLUMN_WIDTH);
                let value = frame.find(FILE_NAME);
                let target = frame.find(&tr!("target-exit", name = name));
                assert!(target.elided, "{language:?}");
                assert!(value.elided, "{language:?}");
                assert!(value.rect.width() > 0.0, "{language:?}");
                assert!(value.rect.right() <= target.rect.left(), "{language:?}");
            });
        }
    }

    #[test]
    fn the_connection_screen_has_no_lockdown_switch() {
        for language in [Language::English, Language::Russian] {
            i18n::in_language(language, || {
                for lockdown in [false, true] {
                    let frame = themed(&with_lockdown(lockdown), egui::vec2(960.0, 640.0), 944.0);
                    let place = format!("{language:?}, lockdown {lockdown}");
                    assert!(!frame.has(&tr!("lockdown")), "{place}");
                    assert!(!frame.has(&tr!("experimental")), "{place}");
                    assert!(frame.has(&tr!("kill-switch")), "{place}");
                    assert!(frame.has(&tr!("connect-on-start")), "{place}");
                }
            });
        }
    }

    #[test]
    fn a_kill_switch_held_by_lockdown_links_to_the_settings() {
        for language in [Language::English, Language::Russian] {
            i18n::in_language(language, || {
                let window = egui::vec2(960.0, 640.0);
                let on = with_lockdown(true);
                let frame = themed(&on, window, 944.0);
                assert!(frame.has(&tr!("kill-switch-lockdown")), "{language:?}");
                assert!(!frame.has(&tr!("kill-switch-detail")), "{language:?}");
                let actions = click(&on, window, &tr!("settings"));
                assert!(
                    matches!(
                        actions.as_slice(),
                        [Action::Settings(
                            crate::state::SettingsAction::OpenSettingsSection(
                                SettingsSection::Connection
                            )
                        )]
                    ),
                    "{language:?}: {} actions",
                    actions.len()
                );
                let off = with_lockdown(false);
                let frame = themed(&off, window, 944.0);
                assert!(!frame.has(&tr!("settings")), "{language:?}");
                assert!(!frame.has(&tr!("kill-switch-lockdown")), "{language:?}");
                assert!(frame.has(&tr!("kill-switch-detail")), "{language:?}");
            });
        }
    }

    #[test]
    fn a_kill_switch_the_helper_cannot_give_says_so_and_does_not_react() {
        let window = egui::vec2(960.0, 640.0);
        for language in [Language::English, Language::Russian] {
            i18n::in_language(language, || {
                let mut none = state(EXIT_NAME);
                none.config.settings.kill_switch = true;
                none.protection = Some(rosetun_config::ProtectionCapabilities::default());
                let frame = themed(&none, window, 944.0);
                assert!(frame.has(&tr!("kill-switch-unavailable")), "{language:?}");
                assert!(!frame.has(&tr!("kill-switch-detail")), "{language:?}");
                let actions = click(&none, window, &tr!("kill-switch-unavailable"));
                assert!(
                    actions.is_empty(),
                    "{language:?}: {} actions",
                    actions.len()
                );

                for protection in [None, Some(crate::worker::FULL_PROTECTION)] {
                    let mut known = state(EXIT_NAME);
                    known.config.settings.kill_switch = true;
                    known.protection = protection;
                    let frame = themed(&known, window, 944.0);
                    let place = format!("{language:?}, {protection:?}");
                    assert!(frame.has(&tr!("kill-switch-detail")), "{place}");
                    assert!(!frame.has(&tr!("kill-switch-unavailable")), "{place}");
                    assert!(
                        matches!(
                            click(&known, window, &tr!("kill-switch-detail")).as_slice(),
                            [Action::Connection(
                                crate::state::ConnectionAction::SetKillSwitch(false)
                            )]
                        ),
                        "{place}"
                    );
                }
            });
        }
    }

    #[test]
    fn both_cards_are_as_tall_as_the_taller_one() {
        for language in [Language::English, Language::Russian] {
            i18n::in_language(language, || {
                for lockdown in [false, true] {
                    for column in [944.0, TWO_COLUMN_WIDTH] {
                        let frame =
                            themed(&with_lockdown(lockdown), egui::vec2(960.0, 640.0), column);
                        let place = format!("{language:?}, lockdown {lockdown}, column {column}");
                        // The sizing passes that measure the cards draw them too.
                        let [left, right] = frame.cards[frame.cards.len() - 2..] else {
                            panic!("{place}: two cards expected");
                        };
                        assert!(
                            (left.height() - right.height()).abs() < 0.5,
                            "{place} {left:?} {right:?}"
                        );
                    }
                }
            });
        }
    }

    #[test]
    fn temporary_rules_sit_beside_the_set_and_keep_the_cards_still() {
        for language in [Language::English, Language::Russian] {
            i18n::in_language(language, || {
                for column in [944.0, TWO_COLUMN_WIDTH] {
                    let place = format!("{language:?}, column {column}");
                    let plain = state(EXIT_NAME);
                    let mut temporary = state(EXIT_NAME);
                    temporary.session.temporary_rules = temporary.config.rule_sets[0].rules.clone();
                    let window = egui::vec2(960.0, 640.0);
                    let before = themed(&plain, window, column);
                    let after = themed(&temporary, window, column);
                    let count = i18n::temporary_count(2);
                    assert!(!before.has(&count), "{place}");
                    // The sizing passes draw the cards too; the last text is the visible one.
                    let last = |text: &str| {
                        after
                            .shown
                            .iter()
                            .rev()
                            .find(|found| found.text == text)
                            .unwrap_or_else(|| panic!("{text:?} not drawn"))
                    };
                    let count = last(&count);
                    assert!(!count.elided, "{place}");
                    let set = last("Example set");
                    assert!(
                        (count.rect.center().y - set.rect.center().y).abs() < 2.0,
                        "{place}: {:?} {:?}",
                        count.rect,
                        set.rect
                    );
                    assert!(count.rect.left() > set.rect.right(), "{place}");
                    let visible = |frame: &Frame| frame.cards[frame.cards.len() - 2..].to_vec();
                    for (old, new) in visible(&before).iter().zip(visible(&after)) {
                        assert!((old.height() - new.height()).abs() < 0.5, "{place}");
                    }
                }
            });
        }
    }
}
