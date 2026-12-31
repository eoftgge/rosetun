use super::*;

/// Between the connect button and the state line when the window is wide.
const BUTTON_TEXT_GAP: f32 = 36.0;

fn server_check_available(kind: FailureKind) -> bool {
    kind != FailureKind::NoNetwork
}

#[cfg(test)]
mod tests {
    use super::*;

    fn failed_state(kind: Option<FailureKind>, protected: bool) -> State {
        use rosetun_config::{HwidScope, Selection, Subscription, SubscriptionId};

        let node = rosetun_config::Node {
            id: rosetun_config::NodeId::new("server"),
            name: "Server".into(),
            server: "server.example.com".into(),
            port: 443,
            outbound: Outbound::Vless(rosetun_config::VlessParams {
                uuid: "00000000-0000-0000-0000-000000000000".into(),
                flow: None,
            }),
            stream: rosetun_config::StreamSettings {
                tls: TlsMode::Reality(rosetun_config::RealityParams {
                    sni: Some("example.com".into()),
                    public_key: "test-public-key".into(),
                    short_id: None,
                    fingerprint: None,
                    mldsa65_verify: None,
                }),
                ..Default::default()
            },
            raw: None,
        };
        let subscription = SubscriptionId::new("provider");
        let mut state = State::default();
        state.config_ready = true;
        state.helper_available = true;
        state.failure_details_open = true;
        state.config.settings.xray = XrayUse::Off;
        state.config.active = Some(Selection {
            subscription: subscription.clone(),
            node: node.id.clone(),
        });
        state.config.subscriptions.push(Subscription {
            id: subscription,
            name: "Provider".into(),
            url: "https://example.com/subscription".into(),
            nodes: vec![node],
            auto_update: false,
            updated_at_unix: None,
            user_agent: None,
            send_hwid: true,
            hwid_scope: HwidScope::Machine,
            info: None,
            update_interval_hours: None,
            support_url: None,
            web_page_url: None,
            announce: None,
            notices: vec![],
            unknown_options: Vec::new(),
            favorites: Vec::new(),
            via: None,
        });
        state.status.state = if protected {
            ConnectionState::FailedProtected {
                reason: "connection failed".into(),
                failure_kind: kind,
            }
        } else {
            ConnectionState::Failed {
                reason: "connection failed".into(),
                failure_kind: kind,
            }
        };
        state
    }

    #[test]
    fn recovery_actions_keep_their_order_and_availability() {
        use FailureAction::{Check, OtherServer, ProtectionOff, XrayAuto, XrayRelease};
        for protected in [false, true] {
            for (kind, expected) in [
                (None, vec![]),
                (Some(FailureKind::NoNetwork), vec![]),
                (Some(FailureKind::ServerUnreachable), vec![Check]),
                (Some(FailureKind::XrayStartFailed), vec![Check, XrayRelease]),
                (
                    Some(FailureKind::ServerRejected),
                    vec![Check, XrayAuto, OtherServer],
                ),
            ] {
                let mut state = failed_state(kind, protected);
                let mut wanted: Vec<_> = expected.iter().map(|item| (*item, true)).collect();
                if protected {
                    wanted.push((ProtectionOff, true));
                }
                assert_eq!(available_failure_actions(&state), wanted);
                state.operations.helper = true;
                let busy: Vec<_> = expected
                    .iter()
                    .map(|item| (*item, *item == XrayRelease))
                    .collect();
                assert_eq!(available_failure_actions(&state), busy);
                state.operations.helper = false;
                state.config.active = None;
                assert!(
                    !available_failure_actions(&state)
                        .iter()
                        .any(|(item, _)| matches!(item, Check | XrayAuto | OtherServer))
                );
            }
        }
        let mut state = failed_state(Some(FailureKind::ServerRejected), true);
        state.status.xray_use = Some(XrayUse::Auto);
        assert_eq!(
            available_failure_actions(&state),
            vec![(Check, true), (ProtectionOff, true)]
        );
    }

    fn text_rect(texts: &crate::test_ui::Texts, label: &str) -> egui::Rect {
        texts
            .iter()
            .find(|(text, _)| text == label)
            .unwrap_or_else(|| panic!("missing {label:?}"))
            .1
    }

    #[test]
    fn failure_details_and_actions_share_rows_in_both_languages() {
        for language in [i18n::Language::English, i18n::Language::Russian] {
            i18n::in_language(language, || {
                for size in [egui::vec2(960.0, 640.0), egui::vec2(1200.0, 900.0)] {
                    for kind in [
                        None,
                        Some(FailureKind::ServerUnreachable),
                        Some(FailureKind::XrayStartFailed),
                        Some(FailureKind::ServerRejected),
                    ] {
                        let state = failed_state(kind, true);
                        let mut screen = crate::test_ui::TestScreen::new(size);
                        let mut actions = Vec::new();
                        let texts = screen.settle(|ui| {
                            egui::CentralPanel::default()
                                .show(ui, |ui| hero_card(ui, &state, &mut actions));
                        });
                        let hide = text_rect(&texts, &tr!("hide-details"));
                        let copy = text_rect(&texts, &tr!("copy"));
                        assert!((hide.center().y - copy.center().y).abs() < 1.0);
                        assert!(copy.left() > hide.right());
                        let items = available_failure_actions(&state);
                        let rects: Vec<_> = items
                            .iter()
                            .map(|(item, _)| text_rect(&texts, &item.label()))
                            .collect();
                        for pair in rects.windows(2) {
                            assert!(pair[1].center().y >= pair[0].center().y);
                            if (pair[1].center().y - pair[0].center().y).abs() < 1.0 {
                                assert!(pair[1].left() > pair[0].right());
                            }
                        }
                        if kind == Some(FailureKind::ServerUnreachable) {
                            assert!((rects[0].center().y - rects[1].center().y).abs() < 1.0);
                        }
                        assert!(rects[0].top() > copy.bottom());
                    }
                }
            });
        }
    }

    #[test]
    fn recovery_buttons_wrap_only_when_the_row_runs_out_of_room() {
        for language in [i18n::Language::English, i18n::Language::Russian] {
            i18n::in_language(language, || {
                let state = failed_state(Some(FailureKind::XrayStartFailed), true);
                for width in [280.0, 1000.0] {
                    let mut screen = crate::test_ui::TestScreen::new(egui::vec2(width, 640.0));
                    let texts = screen.settle(|ui| {
                        egui::CentralPanel::default()
                            .show(ui, |ui| failure_actions(ui, &state, &mut Vec::new()));
                    });
                    let check = text_rect(&texts, &tr!("check-full"));
                    let release = text_rect(&texts, &tr!("xray-open-release"));
                    let protection = text_rect(&texts, &tr!("turn-off-protection"));
                    if width > 900.0 {
                        assert!((check.center().y - release.center().y).abs() < 1.0);
                        assert!((check.center().y - protection.center().y).abs() < 1.0);
                    } else {
                        assert!(protection.center().y > check.center().y);
                    }
                }
            });
        }
    }

    #[test]
    fn copied_details_show_feedback_then_restore_the_copy_link() {
        let state = failed_state(Some(FailureKind::ServerUnreachable), true);
        let mut screen = crate::test_ui::TestScreen::new(egui::vec2(960.0, 640.0));
        let mut actions = Vec::new();
        let mut show = |ui: &mut egui::Ui| {
            egui::CentralPanel::default().show(ui, |ui| failure_details(ui, &state, &mut actions));
        };
        let copied = screen.click_text(&tr!("copy"), &mut show);
        text_rect(&copied, &tr!("copied"));
        screen.settle(&mut show);
        let expired = screen.settle(&mut show);
        text_rect(&expired, &tr!("copy"));
    }

    #[test]
    fn hero_title_tells_an_unavailable_service_from_one_not_answered_yet() {
        let mut state = State::default();
        assert_eq!(hero_title(&state), (tr!("checking"), theme::disconnected()));
        state.helper_error = Some(rosetun_ipc::ClientError::Closed);
        assert_eq!(
            hero_title(&state),
            (tr!("connection-unavailable"), theme::error())
        );
        state.helper_available = true;
        state.helper_error = None;
        assert_eq!(hero_title(&state), state_style(&state.status.state));
    }

    #[test]
    fn missing_network_does_not_offer_a_server_check() {
        assert!(!server_check_available(FailureKind::NoNetwork));
        assert!(server_check_available(FailureKind::ServerUnreachable));
    }

    fn engine_row(xray: bool, fragmented: bool, requested: bool, xray_use: XrayUse) -> Vec<String> {
        let mut state = State::default();
        state.config_ready = true;
        state.helper_available = true;
        state.status = rosetun_config::Status {
            state: ConnectionState::Connected,
            xray,
            xray_use: Some(xray_use),
            fragmented,
            fragment_requested: requested,
            ..rosetun_config::Status::default()
        };
        let mut actions = Vec::new();
        let mut screen = crate::test_ui::TestScreen::new(egui::vec2(1200.0, 900.0));
        screen
            .settle(|ui| {
                egui::CentralPanel::default().show(ui, |ui| hero_card(ui, &state, &mut actions));
            })
            .into_iter()
            .map(|(text, _)| text)
            .collect()
    }

    #[test]
    fn the_engine_row_tells_applied_and_unapplied_fragmentation_in_both_languages() {
        use crate::i18n::{self, Language};
        for language in [Language::English, Language::Russian] {
            i18n::in_language(language, || {
                let applied = engine_row(true, true, true, XrayUse::Auto);
                assert!(applied.contains(&tr!("fragment-engine-direct")));
                assert!(!applied.contains(&tr!("fragment-engine-none")));

                let unsupported = engine_row(false, false, true, XrayUse::Auto);
                assert!(unsupported.contains(&tr!("fragment-engine-none")));
                assert!(!unsupported.contains(&tr!("fragment-engine-direct")));

                let off = engine_row(false, false, false, XrayUse::Auto);
                assert!(!off.contains(&tr!("fragment-engine-none")));
                assert!(!off.contains(&tr!("fragment-engine-direct")));

                let plain = engine_row(true, false, false, XrayUse::Auto);
                assert!(plain.contains(&tr!("xray-engine-direct")));
            });
        }
    }

    fn delay_state(mode: rosetun_config::DelayMode) -> State {
        let mut state = State::default();
        state.config_ready = true;
        state.helper_available = true;
        state.config.interface.delay_mode = mode;
        state.status = rosetun_config::Status {
            state: ConnectionState::Connected,
            ..rosetun_config::Status::default()
        };
        state.tunnel_delay = TunnelDelay::Done(rosetun_ipc::TunnelDelays {
            proxy: ProbeOutcome::Works { millis: 42 },
            exits: Vec::new(),
        });
        state
    }

    #[test]
    fn metrics_share_a_row_only_where_every_value_stays_whole() {
        let mut state = failed_state(None, false);
        state.failure_details_open = false;
        state.status = delay_state(rosetun_config::DelayMode::default()).status;
        state.status.node = Some(rosetun_config::NodeId::new("server"));
        state.exit = ExitLookup::Known {
            route: ExitRoute::Tunnel,
            info: rosetun_core::ExitInfo {
                ip: "203.0.113.10".parse().unwrap(),
                country: None,
            },
        };
        // The longest rates of each unit.
        state.status.traffic.down_bps = 1_000_000;
        state.status.traffic.up_bps = 1_000_000;
        for language in [i18n::Language::English, i18n::Language::Russian] {
            i18n::in_language(language, || {
                let labels = [
                    tr!("external-ip"),
                    tr!("protocol"),
                    tr!("delay"),
                    tr!("traffic"),
                ];
                let tops = |state: &State, width: f32| {
                    let mut screen = crate::test_ui::TestScreen::new(egui::vec2(width, 640.0));
                    let show = |ui: &mut egui::Ui| {
                        egui::CentralPanel::default()
                            .show(ui, |ui| hero_card(ui, state, &mut Vec::new()));
                    };
                    let texts = screen.settle(show);
                    let cut = crate::test_ui::cut_labels(&screen.paint(Vec::new(), show));
                    assert_eq!(cut, [""; 0], "{language:?} {width}");
                    labels
                        .each_ref()
                        .map(|label| text_rect(&texts, label).top())
                };
                let [ip, protocol, delay, traffic] = tops(&state, 1160.0);
                assert!(ip == protocol && ip == delay && ip == traffic);

                let [ip, protocol, delay, traffic] = tops(&state, 760.0);
                assert!(ip == protocol && delay == traffic && delay > ip);

                // A long address has a wider column, and showing it moves nothing.
                let mut long = failed_state(None, false);
                long.failure_details_open = false;
                long.status = state.status.clone();
                long.exit = ExitLookup::Known {
                    route: ExitRoute::Tunnel,
                    info: rosetun_core::ExitInfo {
                        ip: "2001:db8:1111:2222:3333:4444:5555:6666".parse().unwrap(),
                        country: None,
                    },
                };
                let hidden = tops(&long, 1160.0);
                assert!(hidden[2] > hidden[0]);
                long.exit_revealed = true;
                assert_eq!(tops(&long, 1160.0), hidden);
            });
        }
    }

    /// Widths of the screen's content at 1200 and 960 px, with the server list closed and open.
    const CONTENT_WIDTHS: [f32; 4] = [1080.0, 880.0, 820.0, 580.0];

    fn session_state(connection: ConnectionState) -> State {
        let mut state = failed_state(None, false);
        state.failure_details_open = false;
        state.status.node = Some(rosetun_config::NodeId::new("server"));
        if connection.is_transitional() {
            state.status.connect_stage = Some(rosetun_config::ConnectStage::WaitingForAdapter);
            state.status.stage_since_unix = Some(display::now_unix());
        }
        if connection == ConnectionState::Connected {
            state.status.since_unix = Some(display::now_unix());
            state.tunnel_delay = TunnelDelay::Done(rosetun_ipc::TunnelDelays {
                proxy: ProbeOutcome::Works { millis: 42 },
                exits: Vec::new(),
            });
        }
        state.status.state = connection;
        state
    }

    /// The hero's own height and the server card's place in it.
    fn hero_frame(state: &State, width: f32) -> (f32, egui::Rect) {
        let mut screen = crate::test_ui::TestScreen::new(egui::vec2(width, 640.0));
        let mut height = 0.0;
        let mut show = |ui: &mut egui::Ui| {
            hero_card(ui, state, &mut Vec::new());
            height = ui.min_rect().height();
        };
        let texts = screen.settle(&mut show);
        let server = text_rect(&texts, "Server");
        (height, server)
    }

    #[test]
    fn connecting_moves_nothing_in_the_hero() {
        for language in [i18n::Language::English, i18n::Language::Russian] {
            i18n::in_language(language, || {
                for width in CONTENT_WIDTHS {
                    let idle = hero_frame(&session_state(ConnectionState::Disconnected), width);
                    for connection in [
                        ConnectionState::Connecting,
                        ConnectionState::Connected,
                        ConnectionState::Reconnecting,
                    ] {
                        let frame = hero_frame(&session_state(connection.clone()), width);
                        assert_eq!(frame, idle, "{language:?} {width} {connection:?}");
                    }
                }
            });
        }
    }

    #[test]
    fn cancel_takes_the_reconnect_place_on_the_server_card() {
        for language in [i18n::Language::English, i18n::Language::Russian] {
            i18n::in_language(language, || {
                let mut state = session_state(ConnectionState::Connecting);
                let mut action = ServerCardAction::None;
                let mut screen = crate::test_ui::TestScreen::new(egui::vec2(520.0, 640.0));
                screen.click_text(&tr!("cancel-connection"), |ui| {
                    let shown = server_button(ui, &state);
                    if !matches!(shown, ServerCardAction::None) {
                        action = shown;
                    }
                });
                assert!(matches!(action, ServerCardAction::Cancel));

                state.cancel_in_flight = true;
                let mut action = ServerCardAction::None;
                screen.click_text(&tr!("cancelling"), |ui| {
                    let shown = server_button(ui, &state);
                    if !matches!(shown, ServerCardAction::None) {
                        action = shown;
                    }
                });
                assert!(matches!(action, ServerCardAction::None));
            });
        }
    }

    #[test]
    fn the_server_card_names_the_running_server_until_another_is_applied() {
        i18n::in_language(i18n::Language::English, || {
            let mut state = session_state(ConnectionState::Connected);
            let mut other = state.config.subscriptions[0].nodes[0].clone();
            other.id = rosetun_config::NodeId::new("other");
            other.name = "Other".into();
            state.config.subscriptions[0].nodes.push(other);
            if let Some(active) = &mut state.config.active {
                active.node = rosetun_config::NodeId::new("other");
            }
            let card = |state: &State| {
                crate::test_ui::TestScreen::new(egui::vec2(760.0, 640.0))
                    .settle(|ui| {
                        server_button(ui, state);
                    })
                    .into_iter()
                    .map(|(text, _)| text)
                    .collect::<Vec<_>>()
            };
            assert!(card(&state).contains(&"Server".to_owned()));
            assert!(!card(&state).contains(&"Other".to_owned()));

            // An update dropped the running server from the list.
            state.config.subscriptions[0].nodes.remove(0);
            assert!(card(&state).contains(&tr!("running-server-unlisted")));
            assert!(!card(&state).contains(&"Other".to_owned()));

            state.status.state = ConnectionState::Disconnected;
            assert!(card(&state).contains(&"Other".to_owned()));
        });
    }

    #[test]
    fn a_closed_internet_is_named_only_while_lockdown_holds_it() {
        let mut state = session_state(ConnectionState::Disconnected);
        let closed = tr!("lockdown-internet-closed");
        assert_ne!(session_line(&state).0, closed);
        state.status.lockdown = true;
        assert_eq!(session_line(&state).0, closed);
        state.status.protection.check_failed = true;
        assert_ne!(session_line(&state).0, closed);
        state.status.protection.check_failed = false;
        state.status.state = ConnectionState::Connected;
        assert_ne!(session_line(&state).0, closed);
    }

    #[test]
    fn metrics_share_a_row_in_the_usual_window_with_the_list_closed() {
        let mut state = session_state(ConnectionState::Connected);
        state.status.traffic.down_bps = 88 * 1024 * 1024;
        state.status.traffic.up_bps = 88 * 1024 * 1024;
        for language in [i18n::Language::English, i18n::Language::Russian] {
            i18n::in_language(language, || {
                let mut screen =
                    crate::test_ui::TestScreen::new(egui::vec2(CONTENT_WIDTHS[0], 640.0));
                let show = |ui: &mut egui::Ui| hero_card(ui, &state, &mut Vec::new());
                let texts = screen.settle(show);
                let cut = crate::test_ui::cut_labels(&screen.paint(Vec::new(), show));
                assert_eq!(cut, [""; 0], "{language:?}");
                assert_eq!(
                    text_rect(&texts, &tr!("external-ip")).top(),
                    text_rect(&texts, &tr!("delay")).top(),
                );
            });
        }
    }

    #[test]
    fn notice_and_hero_have_the_same_horizontal_bounds() {
        let state = delay_state(rosetun_config::DelayMode::default());
        let mut screen = crate::test_ui::TestScreen::new(egui::vec2(800.0, 848.0));
        for _ in 0..8 {
            let shapes = screen.paint(Vec::new(), |ui| {
                egui::CentralPanel::default().show(ui, |ui| {
                    egui::ScrollArea::vertical().show(ui, |ui| {
                        widgets::reveal_full(ui, egui::Id::unique("notice"), 1.0, |ui| {
                            widgets::appear(ui, 1.0, |ui| {
                                widgets::dismissible_error(ui, "Check already running");
                            });
                        });
                        widgets::appear(ui, 1.0, |ui| hero_card(ui, &state, &mut Vec::new()));
                    });
                });
            });
            let cards: Vec<_> = shapes
                .iter()
                .filter_map(|shape| match shape {
                    egui::Shape::Rect(rect)
                        if rect.fill == theme::palette().card && rect.rect.width() > 500.0 =>
                    {
                        Some(rect.rect)
                    }
                    _ => None,
                })
                .collect();
            assert!(cards.len() >= 2, "{cards:?}");
            assert_eq!(cards[0].x_range(), cards[1].x_range(), "{cards:?}");
        }
    }

    #[test]
    fn the_delay_row_shows_the_number_without_the_way_of_measuring() {
        use rosetun_config::DelayMode;

        use crate::i18n::{self, Language};
        use crate::view::settings::delay_mode_label;
        for language in [Language::English, Language::Russian] {
            i18n::in_language(language, || {
                for mode in DelayMode::ALL {
                    let state = delay_state(mode);
                    let mut actions = Vec::new();
                    let mut screen = crate::test_ui::TestScreen::new(egui::vec2(960.0, 640.0));
                    let texts = screen.settle(|ui| {
                        egui::CentralPanel::default()
                            .show(ui, |ui| hero_card(ui, &state, &mut actions));
                    });
                    assert!(
                        texts
                            .iter()
                            .any(|(text, _)| text == &tr!("ping-ms", ms = "42"))
                    );
                    for name in DelayMode::ALL.map(delay_mode_label) {
                        assert!(!texts.iter().any(|(text, _)| *text == name), "{name}");
                    }
                }
            });
        }
    }

    #[test]
    fn server_button_without_selected_server_vertically_centers_placeholder() {
        for language in [i18n::Language::English, i18n::Language::Russian] {
            i18n::in_language(language, || {
                let state = State::default();
                let mut screen = crate::test_ui::TestScreen::new(egui::vec2(960.0, 640.0));
                let texts = screen.settle(|ui| {
                    server_button(ui, &state);
                });
                let select_rect = text_rect(&texts, &tr!("select-server"));
                let change_rect = text_rect(&texts, &tr!("server-change"));
                assert!(
                    (select_rect.center().y - change_rect.center().y).abs() <= 2.0,
                    "placeholder y: {}, change y: {}",
                    select_rect.center().y,
                    change_rect.center().y,
                );
            });
        }
    }
}

/// Without a status the service either has not answered yet (start-up) or
/// is unreachable; only the second is an error.
fn hero_title(state: &State) -> (String, Color32) {
    let Some(status) = state.visible_status() else {
        return if state.helper_error.is_some() {
            (tr!("connection-unavailable"), theme::error())
        } else {
            (tr!("checking"), theme::disconnected())
        };
    };
    if matches!(status.state, ConnectionState::Reconnecting)
        && status.reconnect_failure_kind == Some(FailureKind::NoNetwork)
    {
        (tr!("error-code-no-network"), theme::error())
    } else if status.xray_stopped && matches!(status.state, ConnectionState::Reconnecting) {
        (tr!("xray-reconnecting-title"), theme::error())
    } else {
        state_style(&status.state)
    }
}

/// The line under the state. The connecting stage takes the session's place, so the server below
/// stays where it is.
fn session_line(state: &State) -> (String, Color32) {
    let muted = theme::palette().text_muted;
    if let Some(stage) = state.stage_line(display::now_unix()) {
        return (stage.text, muted);
    }
    let status = state.visible_status();
    if status.is_some_and(|status| status.state == ConnectionState::Disconnected)
        && state.lockdown_active()
        && !state.protection_unverified()
    {
        return (tr!("lockdown-internet-closed"), theme::palette().text);
    }
    let session = status.and_then(|status| status.since_unix).map_or_else(
        || tr!("no-session").to_owned(),
        |since| display::session_text(Some(since), display::now_unix()),
    );
    (i18n::plain_link(&tr!("session"), &session), muted)
}

pub(super) fn hero_card(ui: &mut egui::Ui, state: &State, actions: &mut Vec<Action>) {
    let narrow = ui.available_width() < 560.0;
    let tight = ui.available_width() < 680.0;
    widgets::card_frame()
        .inner_margin(theme::margin::symmetric(
            if tight {
                theme::space::M
            } else {
                theme::space::XL
            },
            theme::space::L,
        ))
        .show(ui, |ui| {
            ui.set_min_width(ui.available_width());
            let visible_status = state.visible_status();
            let (label, color) = hero_title(state);
            let server_pending = state.pending_reconnect(SessionPart::Server);
            let selection_changed =
                visible_status.filter(|status| {
                    (status.state.is_active() || status.state.is_transitional())
                        && (server_pending
                            || state.config.active.as_ref().is_none_or(|selection| {
                                status.node.as_ref() != Some(&selection.node)
                            }))
                });
            ui.with_layout(
                if narrow {
                    egui::Layout::top_down(egui::Align::Center)
                } else {
                    egui::Layout::left_to_right(egui::Align::Min)
                },
                |ui| {
                    ui.allocate_ui_with_layout(
                        rose_button::BUTTON_SIZE,
                        egui::Layout::top_down(egui::Align::Center),
                        |ui| {
                            if !narrow {
                                ui.add_space(theme::space::S);
                            }
                            let action = state.primary_action();
                            let phase = rose_button::rose_phase(
                                state.helper_available,
                                visible_status.map(|status| &status.state),
                            );
                            let button_label = if phase == RosePhase::Unavailable {
                                tr!("unavailable").to_owned()
                            } else {
                                primary_label(state)
                            };
                            if rose_button::rose_button(
                                ui,
                                phase,
                                &button_label,
                                action != PrimaryAction::Disabled,
                                state.config.interface.reduce_motion,
                                motion::continuous_frames(
                                    motion::WindowView::of(ui.ctx(), state.window_hidden()),
                                    state.config.interface.reduce_motion,
                                ),
                            ) {
                                actions.push(Action::Connection(
                                    crate::state::ConnectionAction::Primary,
                                ));
                            }
                        },
                    );
                    ui.add_space(if tight {
                        theme::space::S
                    } else {
                        BUTTON_TEXT_GAP
                    });
                    let right_width = ui.available_width().max(0.0);
                    ui.allocate_ui_with_layout(
                        egui::vec2(right_width, 0.0),
                        egui::Layout::top_down(egui::Align::Min),
                        |ui| {
                            ui.set_min_width(right_width);
                            ui.set_max_width(right_width);
                            ui.spacing_mut().item_spacing.y = theme::space::S;
                            ui.vertical(|ui| {
                                ui.spacing_mut().item_spacing.y = theme::space::XS;
                                ui.label(
                                    RichText::new(label)
                                        .size(theme::font::STATE_LINE)
                                        .color(color),
                                );
                                let (line, line_color) = session_line(state);
                                ui.add(
                                    egui::Label::new(widgets::steady_digits(ui, &line, line_color))
                                        .truncate(),
                                );
                            });
                            if state.xhttp_without_xray() {
                                ui.add(
                                    egui::Label::new(
                                        RichText::new(tr!("xhttp-needs-xray"))
                                            .color(theme::error()),
                                    )
                                    .wrap(),
                                );
                                if widgets::button_fill(
                                    ui,
                                    tr!("xhttp-connect-through-xray"),
                                    state.can_edit_settings()
                                        && state.helper_available
                                        && !state.operations.helper,
                                )
                                .clicked()
                                {
                                    actions.push(Action::Settings(
                                        crate::state::SettingsAction::EnableXrayAutoAndConnect,
                                    ));
                                }
                            }
                            if let Some(status) = visible_status {
                                if matches!(status.state, ConnectionState::Reconnecting)
                                    && status.reconnect_failure_kind == Some(FailureKind::NoNetwork)
                                {
                                    ui.add(
                                        egui::Label::new(
                                            RichText::new(tr!("no-network-waiting-hint"))
                                                .small()
                                                .color(theme::palette().text_muted),
                                        )
                                        .wrap(),
                                    );
                                    if state.running_session_protected() {
                                        ui.colored_label(
                                            theme::error(),
                                            tr!("no-network-protected"),
                                        );
                                    }
                                } else if status.xray_stopped
                                    && matches!(status.state, ConnectionState::Reconnecting)
                                {
                                    ui.add(
                                        egui::Label::new(
                                            RichText::new(tr!("xray-reconnecting-detail"))
                                                .small()
                                                .color(theme::palette().text_muted),
                                        )
                                        .wrap(),
                                    );
                                }
                                if let Some(stage) = state.stage_line(display::now_unix()) {
                                    if let Some(hint) = stage.hint {
                                        ui.add(
                                            egui::Label::new(
                                                RichText::new(hint)
                                                    .small()
                                                    .color(theme::palette().text_muted),
                                            )
                                            .wrap(),
                                        );
                                    }
                                    ui.ctx()
                                        .request_repaint_after(std::time::Duration::from_secs(1));
                                }
                                if let ConnectionState::Failed { failure_kind, .. }
                                | ConnectionState::FailedProtected { failure_kind, .. } =
                                    &status.state
                                {
                                    ui.vertical(|ui| {
                                        ui.spacing_mut().item_spacing.y = theme::space::M;
                                        if let Some(kind) = failure_kind {
                                            let (title, hint) = i18n::connection_failure(
                                                *kind,
                                                state.config.active_node().map(|(_, node)| node),
                                                status
                                                    .xray_use
                                                    .unwrap_or(state.config.settings.xray),
                                                state.lockdown_active(),
                                            );
                                            let response = ui.colored_label(theme::error(), title);
                                            if let Some(details) = state.failure_details() {
                                                response.on_hover_text(details);
                                            }
                                            if *kind == FailureKind::NoNetwork
                                                && matches!(
                                                    status.state,
                                                    ConnectionState::FailedProtected { .. }
                                                )
                                            {
                                                ui.colored_label(
                                                    theme::error(),
                                                    tr!("no-network-protected"),
                                                );
                                            }
                                            ui.add(
                                                egui::Label::new(
                                                    RichText::new(hint)
                                                        .small()
                                                        .color(theme::palette().text_muted),
                                                )
                                                .wrap(),
                                            );
                                            failure_details(ui, state, actions);
                                            if let Some(conflicts) = &state.failure_interference {
                                                if !conflicts.other_vpns.is_empty() {
                                                    ui.add(
                                                        egui::Label::new(i18n::other_vpn(
                                                            &conflict_names(
                                                                state,
                                                                &conflicts.other_vpns,
                                                            ),
                                                        ))
                                                        .wrap(),
                                                    );
                                                }
                                                if !conflicts.traffic_tools.is_empty() {
                                                    ui.add(
                                                        egui::Label::new(i18n::traffic_tool(
                                                            &conflict_names(
                                                                state,
                                                                &conflicts.traffic_tools,
                                                            ),
                                                        ))
                                                        .wrap(),
                                                    );
                                                }
                                            }
                                        } else {
                                            let text = state.failure_details().unwrap_or_default();
                                            ui.add(
                                                egui::Label::new(
                                                    RichText::new(text)
                                                        .small()
                                                        .color(theme::error()),
                                                )
                                                .wrap(),
                                            );
                                            failure_details(ui, state, actions);
                                        }
                                        if let Some(warning) = &state.system_checks.failure_warning
                                        {
                                            ui.horizontal_wrapped(|ui| {
                                                ui.colored_label(
                                                    theme::warning(),
                                                    tr!(
                                                        "system-check-found",
                                                        issue = i18n::check_issue(warning)
                                                    ),
                                                );
                                                if ui.link(tr!("system-check-more")).clicked() {
                                                    actions.push(Action::ShowSystemChecks);
                                                }
                                            });
                                        }
                                        if state.dns_hint_for_failure() {
                                            crate::view::settings::dns_hint(ui, actions);
                                        }
                                        failure_actions(ui, state, actions);
                                    });
                                }
                            }
                            match server_button(ui, state) {
                                ServerCardAction::Reveal => actions.push(Action::Subscriptions(
                                    crate::state::SubscriptionsAction::RevealServer,
                                )),
                                ServerCardAction::Reconnect => actions.push(Action::Connection(
                                    crate::state::ConnectionAction::Reconnect,
                                )),
                                ServerCardAction::Cancel => actions.push(Action::Connection(
                                    crate::state::ConnectionAction::CancelConnection,
                                )),
                                ServerCardAction::None => {}
                            }
                            if selection_changed.is_some() {
                                let applying = server_pending && state.operations.helper;
                                let can_apply = server_pending && state.can_apply();
                                let (message, country) = state.config.active_node().map_or_else(
                                    || (tr!("selection-cleared"), None),
                                    |(_, node)| {
                                        let (country, name) = display::leading_flag(&node.name);
                                        let name = display::drop_missing_glyphs(
                                            ui.ctx(),
                                            &egui::TextStyle::Body.resolve(ui.style()),
                                            &state.text(name),
                                        );
                                        let message = if applying {
                                            i18n::switching_to(&name)
                                        } else if can_apply {
                                            i18n::selected_not_applied(&name)
                                        } else {
                                            i18n::selected_pending(&name)
                                        };
                                        (message, country)
                                    },
                                );
                                ui.horizontal_wrapped(|ui| {
                                    ui.spacing_mut().item_spacing.x = 0.0;
                                    ui.add(
                                        egui::WidgetAtom::new(widgets::country_label(
                                            RichText::new(message)
                                                .small()
                                                .color(theme::palette().accent_light),
                                            country.as_deref(),
                                            state.config.interface.show_country_flags,
                                            false,
                                        ))
                                        .wrap_mode(egui::TextWrapMode::Wrap),
                                    );
                                    if can_apply {
                                        ui.label(
                                            RichText::new(tr!("apply-separator"))
                                                .small()
                                                .color(theme::palette().accent_light),
                                        );
                                        let hint = tr!("apply-hint-live");
                                        if widgets::link(ui, &tr!("apply"), true)
                                            .on_hover_text(hint)
                                            .clicked()
                                        {
                                            actions.push(Action::Session(
                                                crate::state::SessionAction::Apply,
                                            ));
                                        }
                                    }
                                });
                            }
                            let protocol = state.shown_server().node().map_or_else(
                                || tr!("ping-pending").to_owned(),
                                |node| {
                                    i18n::node_details(
                                        rosetun_core::node_protocol(node),
                                        rosetun_core::node_tls(node),
                                        rosetun_core::node_transport(node),
                                    )
                                },
                            );
                            let engine = visible_status
                                .and_then(|status| status.engine)
                                .unwrap_or(state.config.settings.engine);
                            let (ip, ip_color, toggle) =
                                exit_line(&state.exit, state.exit_revealed);
                            let is_connected = visible_status.is_some_and(|status| {
                                matches!(status.state, ConnectionState::Connected)
                            });
                            let traffic_status = visible_status.filter(|status| {
                                matches!(
                                    status.state,
                                    ConnectionState::Connected | ConnectionState::Reconnecting
                                )
                            });
                            let show_ip = |ui: &mut egui::Ui, actions: &mut Vec<Action>| {
                                let reduced = state.config.interface.reduce_motion;
                                metric_cell(ui, &tr!("external-ip"), |ui| {
                                    ui.horizontal(|ui| {
                                        ui.spacing_mut().item_spacing.x = theme::space::XS;
                                        let fade = widgets::appear_progress(
                                            ui.ctx(),
                                            egui::Id::unique("external_ip_appear"),
                                            state.exit_revealed,
                                            reduced,
                                        );
                                        let label = widgets::appear(ui, fade, |ui| {
                                            ui.add(
                                                egui::Label::new(
                                                    RichText::new(&ip).color(ip_color),
                                                )
                                                .selectable(state.exit_revealed)
                                                .sense(
                                                    if !state.exit_revealed && toggle.is_some() {
                                                        egui::Sense::click()
                                                    } else {
                                                        egui::Sense::hover()
                                                    },
                                                )
                                                .truncate(),
                                            )
                                        });
                                        let label_clicked = if let Some(toggle) = &toggle
                                            && !state.exit_revealed
                                        {
                                            label
                                                .on_hover_text(toggle)
                                                .on_hover_cursor(egui::CursorIcon::PointingHand)
                                                .clicked()
                                        } else {
                                            false
                                        };
                                        let icon_clicked = if let Some(toggle) = &toggle {
                                            let slash = ui.ctx().animate_bool_with_time_and_easing(
                                                egui::Id::unique("external_ip_eye"),
                                                state.exit_revealed,
                                                motion::duration(motion::FAST, reduced),
                                                motion::ease_out,
                                            );
                                            let button = icons::icon_button_sized(
                                                ui,
                                                Icon::Eye { slash },
                                                true,
                                                18.0,
                                            );
                                            button.widget_info(|| {
                                                egui::WidgetInfo::labeled(
                                                    egui::Role::Button,
                                                    true,
                                                    toggle,
                                                )
                                            });
                                            button.on_hover_text(toggle).clicked()
                                        } else {
                                            false
                                        };
                                        if label_clicked || icon_clicked {
                                            actions.push(Action::Connection(
                                                crate::state::ConnectionAction::ToggleExitReveal,
                                            ));
                                        }
                                    });
                                });
                            };
                            let show_delay = |ui: &mut egui::Ui, actions: &mut Vec<Action>| {
                                let reduced = state.config.interface.reduce_motion;
                                metric_cell(ui, &tr!("delay"), |ui| {
                                    ui.horizontal(|ui| {
                                        ui.spacing_mut().item_spacing.x = theme::space::XS;
                                        let (text, color) = match state.tunnel_delay.proxy() {
                                            Some(ProbeOutcome::Works { millis }) => (
                                                tr!("ping-ms", ms = millis.max(1).to_string()),
                                                theme::palette().text,
                                            ),
                                            Some(_) => {
                                                (tr!("ping-no-answer").to_owned(), theme::error())
                                            }
                                            None => (
                                                tr!("ping-pending").to_owned(),
                                                theme::palette().text_dim,
                                            ),
                                        };
                                        let measuring =
                                            matches!(state.tunnel_delay, TunnelDelay::Measuring);
                                        let enabled = !measuring;
                                        let hint = crate::view::settings::delay_mode_hint(
                                            state.config.interface.delay_mode,
                                        );
                                        let fade = widgets::appear_progress(
                                            ui.ctx(),
                                            egui::Id::unique("tunnel_delay_appear"),
                                            (&text, measuring),
                                            reduced,
                                        );
                                        let response = widgets::appear(ui, fade, |ui| {
                                            ui.add(
                                                egui::Label::new(RichText::new(&text).color(color))
                                                    .sense(if enabled {
                                                        egui::Sense::click()
                                                    } else {
                                                        egui::Sense::hover()
                                                    }),
                                            )
                                        })
                                        .on_hover_text(&hint);
                                        let angle = if measuring
                                            && motion::continuous_frames(
                                                motion::WindowView::of(
                                                    ui.ctx(),
                                                    state.window_hidden(),
                                                ),
                                                reduced,
                                            ) {
                                            ui.ctx().request_repaint();
                                            let now = ui.input(|input| input.time);
                                            ((now * std::f64::consts::TAU / 0.9)
                                                % std::f64::consts::TAU)
                                                as f32
                                        } else {
                                            0.0
                                        };
                                        let show_refresh = matches!(
                                            state.tunnel_delay,
                                            TunnelDelay::Done(_) | TunnelDelay::Measuring
                                        );
                                        let refresh = if show_refresh {
                                            icons::refresh_button_spinning(ui, enabled, 18.0, angle)
                                                .on_hover_text(&hint)
                                                .clicked()
                                        } else {
                                            false
                                        };
                                        if response.clicked() || refresh {
                                            actions.push(Action::Connection(
                                                crate::state::ConnectionAction::MeasureDelay,
                                            ));
                                        }
                                    });
                                });
                            };
                            let show_traffic =
                                |ui: &mut egui::Ui,
                                 status: &rosetun_config::Status,
                                 actions: &mut Vec<Action>| {
                                    metric_cell(ui, &tr!("traffic"), |ui| {
                                        let rates = widgets::steady_rates(
                                            ui,
                                            status.traffic.down_bps,
                                            status.traffic.up_bps,
                                        );
                                        if ui
                                            .add(
                                                egui::Label::new(rates)
                                                    .truncate()
                                                    .sense(egui::Sense::click()),
                                            )
                                            .on_hover_text(tr!("traffic-open-hint"))
                                            .on_hover_cursor(egui::CursorIcon::PointingHand)
                                            .clicked()
                                        {
                                            actions.push(Action::Traffic(
                                                crate::state::TrafficAction::OpenTraffic,
                                            ));
                                        }
                                    });
                                };
                            let show_protocol_and_engine = |ui: &mut egui::Ui| {
                                metric_cell(ui, &tr!("protocol"), |ui| {
                                    ui.vertical(|ui| {
                                        ui.spacing_mut().item_spacing.y = theme::space::XXS;
                                        ui.add(egui::Label::new(&protocol).truncate())
                                            .on_hover_text(&protocol);
                                        if visible_status.is_some_and(|status| status.xray) {
                                            let fragmented = visible_status
                                                .is_some_and(|status| status.fragmented);
                                            let label = if fragmented {
                                                tr!("fragment-engine-direct")
                                            } else {
                                                tr!("xray-engine-direct")
                                            };
                                            ui.add(
                                                egui::Label::new(
                                                    RichText::new(label)
                                                        .small()
                                                        .color(theme::palette().text_dim),
                                                )
                                                .truncate(),
                                            )
                                            .on_hover_text(tr!("xray-engine-detail"));
                                        } else {
                                            ui.add(
                                                egui::Label::new(
                                                    RichText::new(engine.as_str())
                                                        .small()
                                                        .color(theme::palette().text_dim),
                                                )
                                                .truncate(),
                                            )
                                            .on_hover_text(i18n::engine_detail(engine.as_str()));
                                        }
                                        if let Some(status) = visible_status {
                                            unfragmented_note(ui, status);
                                        }
                                    });
                                });
                            };

                            ui.vertical(|ui| {
                                ui.spacing_mut().item_spacing.y = theme::space::S;
                                let two_cols = ui.available_width() >= 280.0;
                                // The address counts even while it is hidden, or showing it
                                // would move the whole grid.
                                let address = exit_line(&state.exit, true).0;
                                if let Some(widths) = metric_row_widths(ui, &address, &protocol) {
                                    // The address and the protocol stay put when the other two
                                    // appear on connecting.
                                    ui.horizontal_top(|ui| {
                                        ui.spacing_mut().item_spacing.x = METRIC_GAP;
                                        let mut cell =
                                            |width: f32, show: &mut dyn FnMut(&mut egui::Ui)| {
                                                ui.allocate_ui_with_layout(
                                                    egui::vec2(width, 0.0),
                                                    egui::Layout::top_down(egui::Align::Min),
                                                    |ui| {
                                                        ui.set_width(width);
                                                        show(ui);
                                                    },
                                                );
                                            };
                                        let [ip, protocol, delay, traffic] = widths;
                                        cell(ip, &mut |ui| show_ip(ui, actions));
                                        cell(protocol, &mut |ui| show_protocol_and_engine(ui));
                                        if is_connected {
                                            cell(delay, &mut |ui| show_delay(ui, actions));
                                        } else if traffic_status.is_some() {
                                            cell(delay, &mut |_| {});
                                        }
                                        if let Some(status) = traffic_status {
                                            cell(traffic, &mut |ui| {
                                                show_traffic(ui, status, actions);
                                            });
                                        }
                                    });
                                } else if two_cols {
                                    ui.scope(|ui| {
                                        ui.spacing_mut().item_spacing.x = theme::space::L;
                                        ui.columns(2, |cols| {
                                            show_ip(&mut cols[0], actions);
                                            show_protocol_and_engine(&mut cols[1]);
                                        });
                                        if traffic_status.is_none() {
                                            return;
                                        }
                                        ui.columns(2, |cols| {
                                            if is_connected {
                                                show_delay(&mut cols[0], actions);
                                            }
                                            if let Some(status) = traffic_status {
                                                show_traffic(&mut cols[1], status, actions);
                                            }
                                        });
                                    });
                                } else {
                                    show_ip(ui, actions);
                                    if is_connected {
                                        show_delay(ui, actions);
                                    }
                                    if let Some(status) = traffic_status {
                                        show_traffic(ui, status, actions);
                                    }
                                    show_protocol_and_engine(ui);
                                }
                            });
                        },
                    );
                },
            );
        });
}

const COPIED_FOR: f64 = 2.0;

/// Fragmentation was on when this session started but the server's connection is not split.
fn unfragmented_note(ui: &mut egui::Ui, status: &rosetun_config::Status) {
    if !status.fragment_requested || status.fragmented {
        return;
    }
    let hint = if status.xray_use == Some(XrayUse::Off) {
        tr!("fragment-none-xray-hint")
    } else {
        tr!("fragment-none-hint")
    };
    ui.add(
        egui::Label::new(
            RichText::new(tr!("fragment-engine-none"))
                .small()
                .color(theme::palette().text_dim),
        )
        .sense(egui::Sense::hover()),
    )
    .on_hover_text(hint);
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum FailureAction {
    Check,
    XrayRelease,
    XrayAuto,
    OtherServer,
    ProtectionOff,
}

impl FailureAction {
    fn label(self) -> String {
        match self {
            Self::Check => tr!("check-full"),
            Self::XrayRelease => tr!("xray-open-release"),
            Self::XrayAuto => tr!("xray-auto-connect"),
            Self::OtherServer => tr!("xray-other-server"),
            Self::ProtectionOff => tr!("turn-off-protection"),
        }
    }
}

fn available_failure_actions(state: &State) -> Vec<(FailureAction, bool)> {
    let Some(status) = state.visible_status() else {
        return Vec::new();
    };
    let mut items = Vec::new();
    if let ConnectionState::Failed {
        failure_kind: Some(kind),
        ..
    }
    | ConnectionState::FailedProtected {
        failure_kind: Some(kind),
        ..
    } = &status.state
    {
        if server_check_available(*kind) && state.config.active.is_some() {
            items.push((FailureAction::Check, !state.operations.helper));
        }
        if *kind == FailureKind::XrayStartFailed {
            items.push((FailureAction::XrayRelease, true));
        }
        let reality_off = *kind == FailureKind::ServerRejected
            && status.xray_use.unwrap_or(state.config.settings.xray) == XrayUse::Off
            && state.config.active_node().is_some_and(|(_, node)| {
                matches!(&node.outbound, Outbound::Vless(_))
                    && matches!(&node.stream.tls, TlsMode::Reality(_))
            });
        if reality_off {
            items.push((
                FailureAction::XrayAuto,
                state.can_edit_settings() && !state.operations.helper,
            ));
            items.push((FailureAction::OtherServer, !state.operations.helper));
        }
    }
    if protection_action(status, state.operations.helper) == ProtectionAction::ConfirmDisconnect {
        items.push((FailureAction::ProtectionOff, true));
    }
    items
}

fn failure_actions(ui: &mut egui::Ui, state: &State, actions: &mut Vec<Action>) {
    let items = available_failure_actions(state);
    if items.is_empty() {
        return;
    }
    ui.horizontal_wrapped(|ui| {
        ui.spacing_mut().item_spacing = egui::vec2(theme::space::S, theme::space::S);
        for (item, enabled) in items {
            let response = if item == FailureAction::XrayAuto {
                widgets::button_fill(ui, item.label(), enabled)
            } else {
                widgets::outline_button(ui, item.label(), enabled)
            };
            if response.clicked() {
                match item {
                    FailureAction::Check => {
                        if let Some(selection) = &state.config.active {
                            actions.push(Action::Subscriptions(
                                crate::state::SubscriptionsAction::FullCheckNode(
                                    selection.subscription.clone(),
                                    selection.node.clone(),
                                ),
                            ));
                        }
                    }
                    FailureAction::XrayRelease => {
                        display::open_web_link(
                            ui.ctx(),
                            "https://github.com/eoftgge/rosetun/releases",
                        );
                    }
                    FailureAction::XrayAuto => actions.push(Action::Settings(
                        crate::state::SettingsAction::EnableXrayAutoAndConnect,
                    )),
                    FailureAction::OtherServer => actions.push(Action::Subscriptions(
                        crate::state::SubscriptionsAction::RevealServer,
                    )),
                    FailureAction::ProtectionOff => actions.push(Action::Connection(
                        crate::state::ConnectionAction::RequestProtectionOff,
                    )),
                }
            }
        }
    });
}

fn failure_details(ui: &mut egui::Ui, state: &State, actions: &mut Vec<Action>) {
    let Some(details) = state.failure_details() else {
        return;
    };
    let open = state.failure_details_open;
    ui.horizontal(|ui| {
        if ui
            .link(if open {
                tr!("hide-details")
            } else {
                tr!("details")
            })
            .clicked()
        {
            actions.push(Action::Connection(
                crate::state::ConnectionAction::ToggleFailureDetails,
            ));
        }
        if open {
            let id = egui::Id::unique("failure_details_copied");
            let now = ui.input(|input| input.time);
            let copied = ui
                .data(|data| data.get_temp::<f64>(id))
                .is_some_and(|at| now - at < COPIED_FOR);
            if ui
                .link(if copied { tr!("copied") } else { tr!("copy") })
                .clicked()
            {
                ui.ctx().copy_text(details.clone());
                ui.data_mut(|data| data.insert_temp(id, now));
                ui.ctx()
                    .request_repaint_after(std::time::Duration::from_secs_f64(COPIED_FOR));
            }
        }
    });
    if !open {
        return;
    }
    ui.add(
        egui::Label::new(
            RichText::new(&details)
                .small()
                .color(theme::palette().text_muted),
        )
        .selectable(true)
        .wrap(),
    );
}

/// What the external IP line shows: the value, its colour and the reveal link,
/// if any. A hidden address shows neither its digits nor its length.
fn exit_line(exit: &ExitLookup, revealed: bool) -> (String, Color32, Option<String>) {
    match exit {
        ExitLookup::Known { .. } if !revealed => (
            tr!("ip-hidden").to_owned(),
            theme::palette().text_muted,
            Some(tr!("ip-show")),
        ),
        ExitLookup::Known { route, info } => {
            let address = info.ip.to_string();
            let address = if *route == ExitRoute::Direct {
                format!("{address} {}", tr!("ip-own"))
            } else {
                address
            };
            (address, theme::palette().text, Some(tr!("ip-hide")))
        }
        ExitLookup::Failed(_) => (
            tr!("ip-unknown").to_owned(),
            theme::palette().text_dim,
            None,
        ),
        ExitLookup::None | ExitLookup::Pending(_) => (
            tr!("ip-pending").to_owned(),
            theme::palette().text_dim,
            None,
        ),
    }
}

/// The eye button beside the address.
const METRIC_BUTTON_SPACE: f32 = 18.0 + theme::space::XS;
/// Between two metrics of one row.
const METRIC_GAP: f32 = theme::space::M;

/// The widths of the address, protocol, delay and traffic in one row, or `None` when the address
/// or the protocol would be cut there. The speeds get the room their longest text takes.
fn metric_row_widths(ui: &egui::Ui, address: &str, protocol: &str) -> Option<[f32; 4]> {
    let traffic = widgets::steady_rates_width(ui);
    let column = ((ui.available_width() - 3.0 * METRIC_GAP - traffic) / 3.0).floor();
    let font = egui::TextStyle::Body.resolve(ui.style());
    let width = |value: &str| {
        ui.painter()
            .layout_no_wrap(value.to_owned(), font.clone(), theme::palette().text)
            .size()
            .x
    };
    (width(address) + METRIC_BUTTON_SPACE <= column && width(protocol) <= column)
        .then_some([column, column, column, traffic])
}

/// A compact metric cell: small muted label above its value.
fn metric_cell<R>(ui: &mut egui::Ui, label: &str, value: impl FnOnce(&mut egui::Ui) -> R) -> R {
    ui.vertical(|ui| {
        ui.spacing_mut().item_spacing.y = theme::space::XXS;
        ui.label(
            RichText::new(label)
                .small()
                .color(theme::palette().text_dim),
        );
        value(ui)
    })
    .inner
}

enum ServerCardAction {
    None,
    Reveal,
    Reconnect,
    Cancel,
}

fn compact_pending_reconnect_button(
    ui: &mut egui::Ui,
    label: &str,
    enabled: bool,
) -> egui::Response {
    let sense = if enabled {
        egui::Sense::click()
    } else {
        egui::Sense::hover()
    };
    let (rect, response) = ui.allocate_exact_size(egui::vec2(28.0, 28.0), sense);
    response.widget_info(|| egui::WidgetInfo::labeled(egui::Role::Button, enabled, label));
    if ui.is_rect_visible(rect) {
        let palette = theme::palette();
        let fill = if !enabled {
            palette.border
        } else if response.is_pointer_button_down_on() {
            palette.accent_dark
        } else if response.hovered() {
            palette.accent_bright
        } else {
            palette.accent_base
        };
        let fg = if enabled {
            palette.on_accent
        } else {
            theme::disabled()
        };
        ui.painter().rect_filled(rect, theme::RADIUS_INNER, fill);
        icons::paint(ui.painter(), rect.center(), Icon::Refresh, fg);
    }
    if enabled {
        response.on_hover_cursor(egui::CursorIcon::PointingHand)
    } else {
        response
    }
}

/// Where a listed server comes from: its subscription, or the server it is reached through.
fn server_source(state: &State, subscription: &Subscription) -> String {
    rosetun_core::subscription_via_node(&state.config, subscription).map_or_else(
        || state.text(&subscription.name),
        |via| {
            let (_, stripped) = display::leading_flag(&via.name);
            let raw = if stripped.is_empty() {
                via.name.as_str()
            } else {
                stripped
            };
            tr!("proxy-via-summary", server = state.text(raw))
        },
    )
}

/// The running server as a wide card, or the selected one without a session. When disconnected,
/// shows "Change >" and reveals the server in the sidebar; when connected, shows "Reconnect" on
/// the right, and "Cancel" while connecting, keeping the left side clickable to reveal the server. On narrow
/// cards the right action collapses to an icon so the server name stays readable.
fn server_button(ui: &mut egui::Ui, state: &State) -> ServerCardAction {
    const MIN_SERVER_NAME_WIDTH: f32 = 120.0;
    let connected = state
        .visible_status()
        .is_some_and(|status| matches!(status.state, ConnectionState::Connected));
    let cancellable = state
        .visible_status()
        .is_some_and(|status| status.state.is_transitional());
    let shown = state.shown_server();
    let country = match &state.exit {
        ExitLookup::Known {
            route: ExitRoute::Tunnel,
            info,
        } if connected => info.country.as_deref(),
        _ => None,
    };
    let flag = shown
        .node()
        .and_then(|node| display::leading_flag(&node.name).0);
    let width = ui.available_width();
    let inner_width = (width - 2.0 * (theme::space::M + theme::stroke::HAIRLINE)).max(0.0);
    let badge_size = egui::Vec2::from(theme::country_badge::SERVER_SIZE);
    let badge = country
        .map(|code| (code, true))
        .or_else(|| flag.as_deref().map(|code| (code, false)));
    let badge_reserve = if badge.is_some() {
        badge_size.x + ui.spacing().item_spacing.x
    } else {
        0.0
    };
    let reconnect_label = tr!("reconnect");
    let change_label = tr!("server-change");
    let cancel_label = if state.cancel_in_flight {
        tr!("cancelling")
    } else {
        tr!("cancel-connection")
    };
    let (compact_action, right_reserve) = if connected || cancellable {
        let label = if connected {
            &reconnect_label
        } else {
            &cancel_label
        };
        let measured = ui
            .painter()
            .layout_no_wrap(
                label.clone(),
                theme::font::semibold(theme::font::BODY),
                theme::palette().accent_light,
            )
            .size()
            .x;
        let full_reserve = (measured + 36.0).max(100.0);
        if inner_width - badge_reserve - full_reserve < MIN_SERVER_NAME_WIDTH {
            (true, 36.0)
        } else {
            (false, full_reserve)
        }
    } else {
        let measured = ui
            .painter()
            .layout_no_wrap(
                change_label.clone(),
                egui::FontId::proportional(theme::font::BODY),
                theme::palette().accent_light,
            )
            .size()
            .x;
        let full_reserve = (measured + 16.0).max(80.0);
        if inner_width - badge_reserve - full_reserve < MIN_SERVER_NAME_WIDTH {
            (true, 20.0)
        } else {
            (false, full_reserve)
        }
    };
    let mut action_response: Option<egui::Response> = None;
    let response = egui::Frame::new()
        .fill(theme::palette().input)
        .stroke(egui::Stroke::new(
            theme::stroke::HAIRLINE,
            theme::palette().border_strong,
        ))
        .corner_radius(theme::RADIUS)
        .inner_margin(theme::margin::same(theme::space::M))
        .show(ui, |ui| {
            ui.set_min_width(inner_width);
            ui.horizontal(|ui| {
                let badge_height = badge_size.y;
                let name_font = theme::font::title();
                let block_height =
                    badge_height + 2.0 + ui.text_style_height(&egui::TextStyle::Small);
                if let Some((code, verified)) = badge {
                    let (area, badge_response) = ui.allocate_exact_size(
                        egui::vec2(badge_size.x, block_height),
                        egui::Sense::hover(),
                    );
                    badge_response.on_hover_text(code);
                    widgets::country_badge(
                        ui,
                        egui::Rect::from_center_size(area.center(), badge_size),
                        code,
                        state.config.interface.show_country_flags,
                        verified,
                    );
                }
                let text_width = (ui.available_width() - right_reserve).max(0.0);
                if shown == ShownServer::None {
                    ui.allocate_ui_with_layout(
                        egui::vec2(text_width, block_height),
                        egui::Layout::left_to_right(egui::Align::Center),
                        |ui| {
                            ui.set_width(text_width);
                            ui.set_min_height(block_height);
                            ui.add(
                                egui::Label::new(
                                    RichText::new(tr!("select-server"))
                                        .font(name_font)
                                        .color(theme::palette().text),
                                )
                                .truncate(),
                            );
                        },
                    );
                } else {
                    ui.allocate_ui_with_layout(
                        egui::vec2(text_width, block_height),
                        egui::Layout::top_down(egui::Align::Min),
                        |ui| {
                            ui.set_width(text_width);
                            ui.spacing_mut().item_spacing.y = 0.0;
                            ui.allocate_ui_with_layout(
                                egui::vec2(text_width, badge_height),
                                egui::Layout::left_to_right(egui::Align::Center),
                                |ui| {
                                    ui.set_width(text_width);
                                    ui.set_min_height(badge_height);
                                    let name = shown.node().map_or_else(
                                        || tr!("running-server-unlisted"),
                                        |node| {
                                            display::drop_missing_glyphs(
                                                ui.ctx(),
                                                &name_font,
                                                &state.text(display::leading_flag(&node.name).1),
                                            )
                                        },
                                    );
                                    ui.add(
                                        egui::Label::new(
                                            RichText::new(name)
                                                .font(name_font.clone())
                                                .color(theme::palette().text),
                                        )
                                        .truncate(),
                                    );
                                },
                            );
                            ui.add_space(theme::space::XXS);
                            ui.allocate_ui_with_layout(
                                egui::vec2(
                                    text_width,
                                    ui.text_style_height(&egui::TextStyle::Small),
                                ),
                                egui::Layout::left_to_right(egui::Align::Center),
                                |ui| {
                                    ui.set_width(text_width);
                                    // No node address here: this screen ends up in screenshots.
                                    let detail = match shown {
                                        ShownServer::Listed(subscription, _) => {
                                            server_source(state, subscription)
                                        }
                                        ShownServer::Unlisted(Some(_)) => {
                                            tr!("running-server-unlisted")
                                        }
                                        ShownServer::Unlisted(None) | ShownServer::None => {
                                            String::new()
                                        }
                                    };
                                    ui.add(
                                        egui::Label::new(
                                            RichText::new(detail)
                                                .small()
                                                .color(theme::palette().text_dim),
                                        )
                                        .truncate(),
                                    );
                                },
                            );
                        },
                    );
                }
                ui.with_layout(egui::Layout::right_to_left(egui::Align::Center), |ui| {
                    if connected {
                        let enabled = state.can_reconnect();
                        let pending = state.settings_need_reconnect() || state.has_pending_apply();
                        let button = if compact_action {
                            let tooltip = format!("{reconnect_label}\n{}", tr!("reconnect-hint"));
                            if pending {
                                compact_pending_reconnect_button(ui, &reconnect_label, enabled)
                                    .on_hover_text(tooltip)
                            } else {
                                let resp =
                                    icons::icon_button_sized(ui, Icon::Refresh, enabled, 28.0);
                                resp.widget_info(|| {
                                    egui::WidgetInfo::labeled(
                                        egui::Role::Button,
                                        enabled,
                                        &reconnect_label,
                                    )
                                });
                                resp.on_hover_text(tooltip)
                            }
                        } else if pending {
                            widgets::button_fill_compact(ui, &reconnect_label, enabled)
                                .on_hover_text(tr!("reconnect-hint"))
                        } else {
                            widgets::link_quiet(ui, &reconnect_label, enabled)
                                .on_hover_text(tr!("reconnect-hint"))
                        };
                        action_response = Some(button);
                    } else if cancellable {
                        let enabled = !state.cancel_in_flight;
                        action_response = Some(if compact_action {
                            let button = icons::icon_button_sized(ui, Icon::Close, enabled, 28.0);
                            button.widget_info(|| {
                                egui::WidgetInfo::labeled(
                                    egui::Role::Button,
                                    enabled,
                                    &cancel_label,
                                )
                            });
                            button.on_hover_text(&cancel_label)
                        } else {
                            widgets::outline_button_compact(ui, &cancel_label, enabled)
                        });
                    } else if compact_action {
                        ui.label(
                            RichText::new("›")
                                .font(theme::font::title())
                                .color(theme::palette().accent_light),
                        );
                    } else {
                        ui.label(RichText::new(&change_label).color(theme::palette().accent_light));
                    }
                });
            });
        })
        .response;
    if let Some(button) = action_response {
        if button.clicked() {
            return if connected {
                ServerCardAction::Reconnect
            } else {
                ServerCardAction::Cancel
            };
        }
        let reveal_max_x = (button.rect.left() - theme::space::S).max(response.rect.left());
        let reveal_rect = egui::Rect::from_min_max(
            response.rect.min,
            egui::pos2(reveal_max_x, response.rect.max.y),
        );
        let reveal = ui
            .interact(
                reveal_rect,
                response.id.with("server_button"),
                egui::Sense::click(),
            )
            .on_hover_cursor(egui::CursorIcon::PointingHand);
        if reveal.hovered() {
            ui.painter().rect_stroke(
                response.rect,
                theme::RADIUS,
                egui::Stroke::new(theme::stroke::HAIRLINE, theme::palette().accent_dark),
                egui::StrokeKind::Inside,
            );
        }
        return if reveal.clicked() {
            ServerCardAction::Reveal
        } else {
            ServerCardAction::None
        };
    }
    let response = ui
        .interact(
            response.rect,
            response.id.with("server_button"),
            egui::Sense::click(),
        )
        .on_hover_cursor(egui::CursorIcon::PointingHand);
    if response.hovered() {
        ui.painter().rect_stroke(
            response.rect,
            theme::RADIUS,
            egui::Stroke::new(theme::stroke::HAIRLINE, theme::palette().accent_dark),
            egui::StrokeKind::Inside,
        );
    }
    if response.clicked() {
        ServerCardAction::Reveal
    } else {
        ServerCardAction::None
    }
}

#[cfg(test)]
mod hero_details_tests {
    use super::*;

    fn known(route: ExitRoute) -> ExitLookup {
        ExitLookup::Known {
            route,
            info: rosetun_core::ExitInfo {
                ip: "203.0.113.7".parse().unwrap(),
                country: None,
            },
        }
    }

    #[test]
    fn external_ip_line_covers_routes_and_reveal_states() {
        let cases = [
            (
                known(ExitRoute::Direct),
                false,
                tr!("ip-hidden").to_owned(),
                theme::palette().text_muted,
                Some(tr!("ip-show")),
            ),
            (
                known(ExitRoute::Tunnel),
                false,
                tr!("ip-hidden").to_owned(),
                theme::palette().text_muted,
                Some(tr!("ip-show")),
            ),
            (
                known(ExitRoute::Direct),
                true,
                format!("203.0.113.7 {}", tr!("ip-own")),
                theme::palette().text,
                Some(tr!("ip-hide")),
            ),
            (
                known(ExitRoute::Tunnel),
                true,
                "203.0.113.7".to_owned(),
                theme::palette().text,
                Some(tr!("ip-hide")),
            ),
        ];
        for (exit, revealed, value, color, toggle) in cases {
            assert_eq!(exit_line(&exit, revealed), (value, color, toggle));
        }
        let (hidden, _, _) = exit_line(&known(ExitRoute::Direct), false);
        assert!(!hidden.contains("203"));
        assert!(!hidden.contains(".7"));
    }

    #[test]
    fn external_ip_line_without_an_address_has_no_toggle() {
        for exit in [
            ExitLookup::Failed(ExitRoute::Direct),
            ExitLookup::None,
            ExitLookup::Pending(ExitRoute::Tunnel),
        ] {
            for revealed in [false, true] {
                let expected = if matches!(exit, ExitLookup::Failed(_)) {
                    tr!("ip-unknown")
                } else {
                    tr!("ip-pending")
                };
                assert_eq!(
                    exit_line(&exit, revealed),
                    (expected.to_owned(), theme::palette().text_dim, None)
                );
            }
        }
    }
}
