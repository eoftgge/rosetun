mod update_status_tests {
    use super::super::{State, update_status};
    use crate::i18n::Language;
    use rosetun_core::Release;

    #[test]
    fn status_prioritizes_checking_failure_and_disabled_checks() {
        let mut state = State::default();
        state.config_ready = true;
        assert_eq!(
            update_status(&state, 200, Language::English).0,
            "Not checked yet"
        );
        state.config.interface.last_update_check = Some(80);
        assert_eq!(
            update_status(&state, 200, Language::English).1,
            "Checked 2 minutes ago."
        );
        state.updates.newest_release = Some(Release {
            version: "999.0.0-alpha.4".into(),
            url: "https://example.com/release".into(),
            prerelease: true,
        });
        assert_eq!(
            update_status(&state, 200, Language::English).0,
            "New version available"
        );
        state.config.interface.skipped_version = Some("999.0.0-alpha.4".into());
        assert_eq!(
            update_status(&state, 200, Language::English),
            (
                "Version 999.0.0-alpha.4 skipped".into(),
                "We'll tell you about the next one. Checked 2 minutes ago.".into(),
            )
        );
        state.config.interface.check_updates = false;
        assert_eq!(
            update_status(&state, 200, Language::English).0,
            "Automatic checks are off"
        );
        state.updates.update_check_failed = true;
        assert_eq!(
            update_status(&state, 200, Language::English),
            ("Couldn't check".into(), "You can check manually.".into(),)
        );
        state.updates.update_check_pending = true;
        assert_eq!(update_status(&state, 200, Language::English).0, "Checking…");
    }

    #[test]
    fn russian_status_uses_the_same_age_and_skipped_version() {
        let mut state = State::default();
        state.config_ready = true;
        state.config.interface.last_update_check = Some(80);
        state.config.interface.skipped_version = Some("999.0.0-alpha.4".into());
        state.updates.newest_release = Some(Release {
            version: "999.0.0-alpha.4".into(),
            url: "https://example.com/release".into(),
            prerelease: true,
        });
        assert_eq!(
            update_status(&state, 200, Language::Russian),
            (
                "Версия 999.0.0-alpha.4 пропущена".into(),
                "Напомним, когда выйдет следующая. Проверено 2 минуты назад.".into(),
            )
        );
    }
}

mod lockdown_switch_tests {
    use super::super::*;
    use crate::i18n::Language;
    use crate::worker::WorkerEvent;

    fn state(lockdown: bool) -> State {
        let mut state = State::default();
        state.config_ready = true;
        state.reduce(WorkerEvent::Connection(
            crate::worker::ConnectionEvent::HelperAvailable {
                version: "0.9.0".into(),
                protection: crate::worker::FULL_PROTECTION,
            },
        ));
        state.reduce(WorkerEvent::Connection(
            crate::worker::ConnectionEvent::Status(rosetun_config::Status {
                lockdown,
                ..rosetun_config::Status::default()
            }),
        ));
        state
    }

    /// Draws the Connection section, then clicks the row of the setting titled `title` beside
    /// that title: a click on the title's text itself goes to the selectable label.
    fn click_row(state: &State, title: &str) -> Vec<Action> {
        let ctx = egui::Context::default();
        theme::apply(&ctx);
        let run = |events: Vec<egui::Event>| {
            let mut actions = Vec::new();
            let mut output = ctx.run_ui(
                egui::RawInput {
                    screen_rect: Some(egui::Rect::from_min_size(
                        egui::Pos2::ZERO,
                        egui::vec2(960.0, 640.0),
                    )),
                    events,
                    ..egui::RawInput::default()
                },
                |ctx| {
                    egui::CentralPanel::default().show(ctx, |ui| {
                        connection(ui, state, &mut actions);
                    });
                },
            );
            output.textures_delta.clear();
            let title = output.shapes.iter().find_map(|shape| match &shape.shape {
                egui::Shape::Text(text) if text.galley.text() == title => {
                    let rect = text.galley.rect.translate(text.pos.to_vec2());
                    Some(egui::pos2(rect.right() + 200.0, rect.center().y))
                }
                _ => None,
            });
            (actions, title)
        };
        // The first frame lays the card out before it knows its own size.
        run(Vec::new());
        let pos = run(Vec::new()).1.expect("the switch is drawn");
        let button = |pressed| egui::Event::PointerButton {
            pos,
            button: egui::PointerButton::Primary,
            pressed,
            modifiers: egui::Modifiers::NONE,
        };
        run(vec![egui::Event::PointerMoved(pos), button(true)]);
        run(vec![button(false)]).0
    }

    fn click_lockdown(state: &State) -> Vec<Action> {
        click_row(state, &tr!("lockdown"))
    }

    /// Every text the Connection section draws.
    fn texts(state: &State) -> Vec<String> {
        let ctx = egui::Context::default();
        theme::apply(&ctx);
        let mut shown = Vec::new();
        for _ in 0..2 {
            let mut actions = Vec::new();
            let mut output = ctx.run_ui(
                egui::RawInput {
                    screen_rect: Some(egui::Rect::from_min_size(
                        egui::Pos2::ZERO,
                        egui::vec2(960.0, 640.0),
                    )),
                    ..egui::RawInput::default()
                },
                |ctx| {
                    egui::CentralPanel::default().show(ctx, |ui| {
                        connection(ui, state, &mut actions);
                    });
                },
            );
            output.textures_delta.clear();
            shown = output
                .shapes
                .iter()
                .filter_map(|shape| match &shape.shape {
                    egui::Shape::Text(text) => Some(text.galley.text().to_owned()),
                    _ => None,
                })
                .collect();
        }
        shown
    }

    fn with_protection(protection: Option<rosetun_config::ProtectionCapabilities>) -> State {
        let mut state = state(false);
        state.config.settings.kill_switch = true;
        state.protection = protection;
        state
    }

    #[test]
    fn a_system_without_protection_shows_both_switches_as_unavailable_and_inert() {
        let none = Some(rosetun_config::ProtectionCapabilities::default());
        for language in [Language::English, Language::Russian] {
            i18n::in_language(language, || {
                let state = with_protection(none);
                let shown = texts(&state);
                assert!(
                    shown.contains(&tr!("kill-switch-unavailable")),
                    "{language:?}"
                );
                assert!(shown.contains(&tr!("lockdown-unavailable")), "{language:?}");
                assert!(!shown.contains(&tr!("kill-switch-detail")), "{language:?}");
                assert!(!shown.contains(&tr!("lockdown-detail")), "{language:?}");
                assert!(click_lockdown(&state).is_empty(), "{language:?}");
                assert!(
                    click_row(&state, &tr!("kill-switch")).is_empty(),
                    "{language:?}"
                );
            });
        }
    }

    #[test]
    fn until_the_helper_answers_the_switches_look_and_work_as_before() {
        for protection in [None, Some(crate::worker::FULL_PROTECTION)] {
            let state = with_protection(protection);
            let shown = texts(&state);
            assert!(shown.contains(&tr!("kill-switch-detail")), "{protection:?}");
            assert!(shown.contains(&tr!("lockdown-detail")), "{protection:?}");
            assert!(
                !shown.contains(&tr!("kill-switch-unavailable")),
                "{protection:?}"
            );
            assert!(
                !shown.contains(&tr!("lockdown-unavailable")),
                "{protection:?}"
            );
            assert!(
                matches!(
                    click_row(&state, &tr!("kill-switch")).as_slice(),
                    [Action::Connection(
                        crate::state::ConnectionAction::SetKillSwitch(false)
                    )]
                ),
                "{protection:?}"
            );
            assert!(
                matches!(
                    click_lockdown(&state).as_slice(),
                    [Action::Connection(
                        crate::state::ConnectionAction::RequestLockdown(true)
                    )]
                ),
                "{protection:?}"
            );
        }
    }

    #[test]
    fn the_settings_keep_the_lockdown_switch_and_ask_to_confirm() {
        for (lockdown, expected) in [(false, true), (true, false)] {
            let actions = click_lockdown(&state(lockdown));
            assert!(
                matches!(actions.as_slice(), [Action::Connection(crate::state::ConnectionAction::RequestLockdown(asked))] if *asked == expected),
                "lockdown {lockdown}: {} actions",
                actions.len()
            );
        }
    }
}

mod drop_down_tests {
    use super::super::*;
    use crate::i18n::{self, Language};
    use crate::test_ui::TestScreen;

    fn screen() -> TestScreen {
        TestScreen::new(egui::vec2(960.0, 640.0))
    }

    #[test]
    fn choosing_a_language_asks_for_that_language() {
        i18n::in_language(Language::English, || {
            let mut state = State::default();
            state.config_ready = true;
            let mut actions = Vec::new();
            let mut screen = screen();
            let mut show = |ui: &mut egui::Ui| {
                egui::CentralPanel::default().show(ui, |ui| general(ui, &state, &mut actions));
            };
            screen.click_text(&tr!("language-system"), &mut show);
            screen.click_text(Language::Russian.info().native_name, &mut show);
            assert!(
                actions.iter().any(|action| matches!(
                    action,
                    Action::Settings(crate::state::SettingsAction::SetLanguage(
                        LanguageSetting::Russian
                    ))
                )),
                "{}",
                actions.len()
            );
        });
    }

    #[cfg(any(windows, target_os = "linux"))]
    #[test]
    fn choosing_what_quitting_does_asks_for_that_action() {
        i18n::in_language(Language::English, || {
            let mut state = State::default();
            state.config_ready = true;
            let mut actions = Vec::new();
            let mut screen = screen();
            let mut show = |ui: &mut egui::Ui| {
                egui::CentralPanel::default().show(ui, |ui| desktop(ui, &state, &mut actions));
            };
            screen.click_text(&tr!("quit-action-ask"), &mut show);
            screen.click_text(&tr!("quit-action-keep"), &mut show);
            assert!(actions.iter().any(|action| matches!(
                action,
                Action::Settings(crate::state::SettingsAction::SetOnQuit(
                    QuitAction::KeepConnected
                ))
            )));
        });
    }

    #[cfg(any(windows, target_os = "linux"))]
    #[test]
    fn quit_choices_are_shown_whole() {
        for language in [Language::English, Language::Russian] {
            i18n::in_language(language, || {
                for action in [
                    QuitAction::Ask,
                    QuitAction::Disconnect,
                    QuitAction::KeepConnected,
                ] {
                    let mut state = State::default();
                    state.config_ready = true;
                    state.config.interface.quit_action = action;
                    let show = |ui: &mut egui::Ui| {
                        egui::CentralPanel::default()
                            .show(ui, |ui| desktop(ui, &state, &mut Vec::new()));
                    };
                    let mut screen = screen();
                    screen.settle(show);
                    let closed = crate::test_ui::cut_labels(&screen.paint(Vec::new(), show));
                    let label = quit_action_label(action);
                    let shown = screen.click_text(&label, show);
                    let copies = shown.iter().filter(|(text, _)| *text == label).count();
                    assert_eq!(copies, 2, "the menu is open: {shown:?}");
                    let open = crate::test_ui::cut_labels(&screen.paint(Vec::new(), show));
                    assert_eq!((closed, open), (Vec::new(), Vec::new()));
                }
            });
        }
    }
}

mod fragment_tests {
    use super::super::*;
    use crate::i18n::{self, Language};
    use crate::test_ui::TestScreen;

    fn shown(state: &mut State, actions: &mut Vec<Action>) -> Vec<String> {
        let mut screen = TestScreen::new(egui::vec2(960.0, 900.0));
        screen
            .settle(|ui| {
                egui::CentralPanel::default().show(ui, |ui| advanced(ui, state, actions));
            })
            .into_iter()
            .map(|(text, _)| text)
            .collect()
    }

    fn state(xray: XrayUse, enabled: bool) -> State {
        let mut state = State::default();
        state.config_ready = true;
        state.config.settings.xray = xray;
        state.config.settings.tls_fragment.enabled = enabled;
        let fragment = state.config.settings.tls_fragment;
        state.settings.screen.sync_fragment(&fragment);
        state
    }

    #[test]
    fn the_switch_is_unavailable_with_its_reason_while_xray_is_off_in_both_languages() {
        for language in [Language::English, Language::Russian] {
            i18n::in_language(language, || {
                let mut state = state(XrayUse::Off, false);
                let mut actions = Vec::new();
                let texts = shown(&mut state, &mut actions);
                assert!(texts.contains(&tr!("fragment-needs-xray")));
                assert!(!texts.contains(&tr!("fragment-detail")));

                let mut screen = TestScreen::new(egui::vec2(960.0, 900.0));
                let mut show = |ui: &mut egui::Ui| {
                    egui::CentralPanel::default()
                        .show(ui, |ui| advanced(ui, &mut state, &mut actions));
                };
                screen.click_text(&tr!("fragment-title"), &mut show);
                assert!(!actions.iter().any(|action| matches!(
                    action,
                    Action::Settings(crate::state::SettingsAction::SetTlsFragment(_))
                )));
            });
        }
    }

    #[test]
    fn the_switch_asks_for_fragmentation_and_shows_its_caption_in_both_languages() {
        for language in [Language::English, Language::Russian] {
            i18n::in_language(language, || {
                let mut state = state(XrayUse::Auto, false);
                let mut actions = Vec::new();
                let mut screen = TestScreen::new(egui::vec2(960.0, 900.0));
                let mut show = |ui: &mut egui::Ui| {
                    egui::CentralPanel::default()
                        .show(ui, |ui| advanced(ui, &mut state, &mut actions));
                };
                let texts = screen.click_text(&tr!("fragment-title"), &mut show);
                assert!(
                    texts
                        .iter()
                        .any(|(text, _)| *text == tr!("fragment-detail"))
                );
                assert!(actions.iter().any(|action| matches!(
                    action,
                    Action::Settings(crate::state::SettingsAction::SetTlsFragment(true))
                )));
            });
        }
    }

    #[test]
    fn a_wrong_value_shows_its_caption_and_blocks_saving_in_both_languages() {
        for language in [Language::English, Language::Russian] {
            i18n::in_language(language, || {
                let mut state = state(XrayUse::Auto, true);
                let mut actions = Vec::new();
                let texts = shown(&mut state, &mut actions);
                assert!(texts.contains(&tr!("fragment-packets")));
                assert!(
                    !texts.contains(&tr!("error-fragment-length")),
                    "valid values show no error"
                );

                state.settings.screen.fragment_length = "9999".into();
                let texts = shown(&mut state, &mut actions);
                assert!(texts.contains(&tr!("error-fragment-length")));
                let mut screen = TestScreen::new(egui::vec2(960.0, 900.0));
                let mut show = |ui: &mut egui::Ui| {
                    egui::CentralPanel::default()
                        .show(ui, |ui| advanced(ui, &mut state, &mut actions));
                };
                screen.click_text(&tr!("save"), &mut show);
                assert!(!actions.iter().any(|action| matches!(
                    action,
                    Action::Settings(crate::state::SettingsAction::SaveTlsFragment)
                )));
            });
        }
    }

    #[test]
    fn a_changed_valid_value_can_be_saved() {
        i18n::in_language(Language::English, || {
            let mut state = state(XrayUse::Auto, true);
            state.settings.screen.fragment_length = "100-200".into();
            let mut actions = Vec::new();
            let mut screen = TestScreen::new(egui::vec2(960.0, 900.0));
            let mut show = |ui: &mut egui::Ui| {
                egui::CentralPanel::default().show(ui, |ui| advanced(ui, &mut state, &mut actions));
            };
            screen.click_text(&tr!("save"), &mut show);
            assert!(actions.iter().any(|action| matches!(
                action,
                Action::Settings(crate::state::SettingsAction::SaveTlsFragment)
            )));
        });
    }
}

mod pending_notice_tests {
    use rosetun_config::{
        AppConfig, Node, NodeId, Outbound, Selection, Status, Subscription, SubscriptionId,
        VlessParams,
    };
    use rosetun_ipc::ConnectRequest;

    use super::super::*;
    use crate::i18n::{self, Language};
    use crate::test_ui::{TestScreen, Texts};
    use crate::worker::WorkerEvent;

    const WINDOWS: [(egui::Vec2, f32); 2] = [
        (egui::vec2(960.0, 640.0), 200.0),
        (egui::vec2(1200.0, 780.0), 240.0),
    ];
    const LANGUAGES: [Language; 2] = [Language::English, Language::Russian];

    fn connected(status: ConnectionState) -> State {
        let mut config = AppConfig::default();
        config.subscriptions.push(Subscription {
            id: SubscriptionId::new("1"),
            name: "Provider".into(),
            url: "https://example.com/secret-path".into(),
            nodes: vec![Node {
                id: NodeId::new("node"),
                name: "Test".into(),
                server: "127.0.0.1".into(),
                port: 443,
                outbound: Outbound::Vless(VlessParams {
                    uuid: "00000000-0000-0000-0000-000000000000".into(),
                    flow: None,
                }),
                stream: Default::default(),
                raw: None,
            }],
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
            favorites: Vec::new(),
            via: None,
        });
        config.active = Some(Selection {
            subscription: SubscriptionId::new("1"),
            node: NodeId::new("node"),
        });
        config.settings.allow_lan = true;
        let request = ConnectRequest::from_config(&config).unwrap();
        let mut state = State::default();
        state.config = config;
        state.config_ready = true;
        state.reduce(WorkerEvent::Connection(
            crate::worker::ConnectionEvent::HelperAvailable {
                version: "0.9.0".into(),
                protection: crate::worker::FULL_PROTECTION,
            },
        ));
        state.reduce(WorkerEvent::Connection(
            crate::worker::ConnectionEvent::Connect(Ok(request)),
        ));
        state.reduce(WorkerEvent::Connection(
            crate::worker::ConnectionEvent::Status(Status {
                state: status,
                ..Status::default()
            }),
        ));
        state
    }

    /// Draws the section where the settings screen draws it: beside the navigation, with the
    /// screen's own margins.
    fn page(ui: &mut egui::Ui, nav: f32, content: impl FnOnce(&mut egui::Ui)) {
        egui::Panel::left("nav").exact_size(nav).show(ui, |_| {});
        egui::CentralPanel::default()
            .frame(egui::Frame::new().inner_margin(theme::margin::same(theme::space::XXL)))
            .show(ui, content);
    }

    fn drawn(state: &State, size: egui::Vec2, nav: f32) -> Texts {
        let mut screen = TestScreen::new(size);
        screen.settle(|ui| page(ui, nav, |ui| connection(ui, state, &mut Vec::new())))
    }

    #[test]
    #[cfg(windows)]
    fn server_access_is_grouped_in_advanced_settings() {
        for language in LANGUAGES {
            i18n::in_language(language, || {
                for (size, nav) in WINDOWS {
                    let mut state = connected(ConnectionState::Connected);
                    state.status.lockdown = true;
                    assert!(
                        !drawn(&state, size, nav)
                            .iter()
                            .any(|(text, _)| text == &tr!("server-access"))
                    );
                    for open in [false, true] {
                        state.status.server_ports = if open { vec![8080, 25565] } else { vec![] };
                        let mut screen = TestScreen::new(size);
                        let mut actions = Vec::new();
                        let mut show = |ui: &mut egui::Ui| {
                            page(ui, nav, |ui| advanced(ui, &mut state, &mut actions));
                        };
                        let shown = screen.settle(&mut show);
                        let rect = |title: String| {
                            shown.iter().find(|(text, _)| *text == title).unwrap().1
                        };
                        let access = rect(tr!("server-access"));
                        let ports = rect(tr!("server-ports"));
                        assert!(ports.left() > access.left() && ports.top() > access.bottom());
                        assert!(ports.bottom() < size.y && ports.right() < size.x);
                        screen.click_text(&tr!("server-access"), &mut show);
                        let expected = if open { vec![] } else { vec![25565] };
                        assert!(actions.iter().any(|action| matches!(action,
                            Action::Connection(crate::state::ConnectionAction::SetServerPorts(ports)) if *ports == expected)));
                    }
                }
            });
        }
    }

    #[test]
    fn lockdown_is_indented_inside_the_kill_switch_block() {
        for language in LANGUAGES {
            i18n::in_language(language, || {
                let state = connected(ConnectionState::Disconnected);
                let (size, nav) = WINDOWS[0];
                let shown = drawn(&state, size, nav);
                let rect = |title: String| shown.iter().find(|(text, _)| *text == title).unwrap().1;
                let kill_switch = rect(tr!("kill-switch"));
                let lockdown = rect(tr!("lockdown"));
                assert!((lockdown.left() - kill_switch.left() - theme::space::XL).abs() <= 1.0);
                assert_eq!(rect(tr!("allow-lan")).left(), kill_switch.left());
                assert!(lockdown.top() > kill_switch.bottom());
            });
        }
    }

    #[test]
    fn the_delay_mode_is_chosen_in_the_connection_settings() {
        for language in LANGUAGES {
            i18n::in_language(language, || {
                let mut state = connected(ConnectionState::Connected);
                let (size, nav) = WINDOWS[0];
                let mut actions = Vec::new();
                let mut screen = TestScreen::new(size);
                let mut show = |ui: &mut egui::Ui| {
                    page(ui, nav, |ui| delay_mode(ui, &mut state, &mut actions));
                };
                let shown = screen.settle(&mut show);
                let other = DelayMode::ALL
                    .into_iter()
                    .find(|mode| {
                        *mode
                            != connected(ConnectionState::Connected)
                                .config
                                .interface
                                .delay_mode
                    })
                    .unwrap();
                for mode in DelayMode::ALL {
                    let (_, rect) = shown
                        .iter()
                        .find(|(text, _)| *text == delay_mode_label(mode))
                        .unwrap_or_else(|| panic!("no {mode:?} choice"));
                    assert!(rect.right() <= size.x, "{mode:?}: {rect:?}");
                }
                screen.click_text(&delay_mode_label(other), &mut show);
                assert!(
                    actions.iter().any(
                        |action| matches!(action, Action::Settings(crate::state::SettingsAction::SetDelayMode(mode)) if *mode == other)
                    )
                );
            });
        }
    }

    fn with_note(shown: &Texts) -> Vec<String> {
        let note = tr!("next-connect-note");
        shown
            .iter()
            .filter(|(text, _)| text.contains(&note))
            .map(|(text, _)| text.clone())
            .collect()
    }

    fn top_of(shown: &Texts, title: &str) -> f32 {
        shown
            .iter()
            .find(|(text, _)| text == title)
            .unwrap_or_else(|| panic!("no {title:?} on the screen"))
            .1
            .top()
    }

    /// How high a row with a caption of two lines is at this window size.
    fn two_line_row(size: egui::Vec2, nav: f32) -> f32 {
        let mut height = 0.0;
        let mut screen = TestScreen::new(size);
        screen.settle(|ui| {
            page(ui, nav, |ui| {
                widgets::settings_card(ui, |card| {
                    let mut on = false;
                    height = card
                        .toggle("Title", None, "First line\nSecond line", &mut on, true)
                        .rect
                        .height();
                });
            });
        });
        height
    }

    #[test]
    fn a_row_with_the_note_is_no_higher_than_one_with_a_two_line_caption() {
        for language in LANGUAGES {
            i18n::in_language(language, || {
                for (size, nav) in WINDOWS {
                    let mut state = connected(ConnectionState::Connected);
                    state.config.settings.allow_lan = true;
                    state.config.settings.private_networks = true;
                    state.config.settings.auto_reconnect = false;
                    let limit = two_line_row(size, nav);
                    let shown = drawn(&state, size, nav);
                    let row = |from: String, to: String| {
                        top_of(&shown, &to) - top_of(&shown, &from) - 1.0
                    };
                    let private = row(tr!("private-networks"), tr!("auto-reconnect"));
                    let reconnect = row(tr!("auto-reconnect"), tr!("subscriptions-via-vpn"));
                    assert!(
                        private <= limit,
                        "{language:?} {size:?}: {private} > {limit}"
                    );
                    assert!(
                        reconnect <= limit,
                        "{language:?} {size:?}: {reconnect} > {limit}"
                    );

                    state.config.settings.allow_lan = false;
                    let shown = drawn(&state, size, nav);
                    // No line under this row, and the nested title stands at the top of its own.
                    let lan = top_of(&shown, &tr!("private-networks"))
                        - top_of(&shown, &tr!("allow-lan"))
                        + theme::space::L;
                    assert!(lan <= limit, "{language:?} {size:?}: {lan} > {limit}");
                }
            });
        }
    }

    #[test]
    fn country_display_options_fit_in_both_interface_languages() {
        for language in LANGUAGES {
            i18n::in_language(language, || {
                for (size, _) in WINDOWS {
                    let state = connected(ConnectionState::Disconnected);
                    let mut screen = TestScreen::new(size);
                    let shown = screen.settle(|ui| general(ui, &state, &mut Vec::new()));
                    for label in [
                        tr!("country-markers"),
                        tr!("country-flags"),
                        tr!("country-codes"),
                    ] {
                        let (_, rect) = shown.iter().find(|(text, _)| *text == label).unwrap();
                        assert!(
                            rect.left() >= 0.0 && rect.right() <= size.x,
                            "{label}: {rect:?}"
                        );
                    }
                }
            });
        }
    }

    #[test]
    fn the_xray_cards_centre_their_rings_on_their_text() {
        for language in LANGUAGES {
            i18n::in_language(language, || {
                for size in [egui::vec2(960.0, 640.0), egui::vec2(1200.0, 780.0)] {
                    let state = connected(ConnectionState::Disconnected);
                    let mut screen = TestScreen::new(size);
                    let (texts, circles) =
                        screen.settle_with_circles(|ui| xray(ui, &state, &mut Vec::new()));
                    let rect_of = |wanted: String| {
                        texts
                            .iter()
                            .find(|(text, _)| *text == wanted)
                            .unwrap_or_else(|| panic!("no text {wanted:?}"))
                            .1
                    };
                    let rings = circles
                        .iter()
                        .filter(|(_, radius)| *radius == theme::radio::RING)
                        .collect::<Vec<_>>();
                    let cards = [
                        (tr!("xray-auto"), tr!("xray-auto-detail")),
                        (tr!("xray-off"), tr!("xray-off-detail")),
                        (tr!("xray-always"), tr!("xray-always-detail")),
                    ];
                    assert_eq!(rings.len(), cards.len(), "{language:?} {size:?}");
                    for ((title, detail), (ring, _)) in cards.into_iter().zip(rings) {
                        let title = rect_of(title);
                        let text = title.union(rect_of(detail));
                        let offset = (ring.y - text.center().y).abs();
                        assert!(offset <= 1.0, "{language:?} {size:?}: {offset}");
                        assert!(ring.x < title.left(), "{language:?} {size:?}");
                    }
                }
            });
        }
    }

    #[test]
    fn the_mode_card_shows_the_proxy_settings_only_in_the_proxy_mode() {
        for language in LANGUAGES {
            i18n::in_language(language, || {
                let (size, _) = WINDOWS[0];
                let shown = |state: &mut State| {
                    let mut screen = TestScreen::new(size);
                    screen
                        .settle(|ui| connection_mode(ui, state, &mut Vec::new()))
                        .into_iter()
                        .map(|(text, _)| text)
                        .collect::<Vec<_>>()
                };
                let mut state = connected(ConnectionState::Disconnected);
                let texts = shown(&mut state);
                assert!(texts.contains(&tr!("connection-mode-tun-detail")));
                assert!(!texts.contains(&tr!("share-on-lan")));

                state.config.settings.connection_mode = ConnectionMode::SystemProxy;
                let texts = shown(&mut state);
                assert!(texts.contains(&tr!("connection-mode-proxy-detail")));
                assert!(texts.contains(&tr!("local-proxy-port")));
                assert!(texts.contains(&tr!("share-on-lan")));

                state.config.settings.local_proxy.share_on_lan = true;
                state.system_proxy.lan_address = Some("192.0.2.5".parse().unwrap());
                let address = tr!("share-on-lan-address", address = "192.0.2.5:10808");
                assert!(shown(&mut state).contains(&address));

                state.system_proxy.lan_address = None;
                assert!(shown(&mut state).contains(&tr!("share-on-lan-no-address")));

                state.settings.screen.local_proxy_port = "80".into();
                state.settings.screen.local_proxy_port_dirty = true;
                assert!(shown(&mut state).contains(&tr!("local-proxy-port-invalid")));
            });
        }
    }

    #[test]
    fn the_port_sits_in_a_row_like_the_other_settings() {
        let (size, _) = WINDOWS[0];
        let mut state = connected(ConnectionState::Disconnected);
        state.config.settings.connection_mode = ConnectionMode::SystemProxy;
        let mut screen = TestScreen::new(size);
        let texts = screen.settle(|ui| connection_mode(ui, &mut state, &mut Vec::new()));
        let rect = |wanted: &str| {
            texts
                .iter()
                .find(|(text, _)| text == wanted)
                .map_or_else(|| panic!("{wanted} is not shown"), |(_, rect)| *rect)
        };
        let label = rect(&tr!("local-proxy-port"));
        let value = rect("10808");
        // Level with its title, and in the column of the controls.
        assert!(
            (label.center().y - value.center().y).abs() < 2.0,
            "{label:?} {value:?}"
        );
        assert!(value.left() > size.x / 2.0, "{value:?}");
        // Under the switch between the modes, at the right as well.
        let proxy = rect(&tr!("connection-mode-proxy"));
        assert!(proxy.left() > size.x / 2.0, "{proxy:?}");
        assert!(rect(&tr!("connection-mode")).left() < label.left() + 1.0);
    }

    #[test]
    fn the_proxy_rows_close_as_a_section_does_and_at_once_with_reduced_motion() {
        let (size, _) = WINDOWS[0];
        let texts = |texts: Texts| texts.into_iter().map(|(text, _)| text).collect::<Vec<_>>();
        let share = tr!("share-on-lan");
        for (reduce_motion, stays) in [(false, true), (true, false)] {
            let mut state = connected(ConnectionState::Disconnected);
            state.config.interface.reduce_motion = reduce_motion;
            state.config.settings.connection_mode = ConnectionMode::SystemProxy;
            let mut screen = TestScreen::new(size);
            let shown = screen.settle(|ui| connection_mode(ui, &mut state, &mut Vec::new()));
            assert!(texts(shown).contains(&share));

            state.config.settings.connection_mode = ConnectionMode::Tun;
            let next = screen.run(Vec::new(), |ui| {
                connection_mode(ui, &mut state, &mut Vec::new());
            });
            assert_eq!(texts(next).contains(&share), stays, "{reduce_motion}");

            let mut last = Vec::new();
            for _ in 0..40 {
                last = screen.run(Vec::new(), |ui| {
                    connection_mode(ui, &mut state, &mut Vec::new());
                });
            }
            assert!(!texts(last).contains(&share), "closed in the end");
        }
    }

    #[test]
    fn closing_rows_take_no_input() {
        let (size, _) = WINDOWS[0];
        // Clicks the share row on `mode`, one frame after the settings changed to it.
        let clicked = |mode| {
            let mut state = connected(ConnectionState::Disconnected);
            state.config.settings.connection_mode = ConnectionMode::SystemProxy;
            let mut screen = TestScreen::new(size);
            let shown = screen.settle(|ui| connection_mode(ui, &mut state, &mut Vec::new()));
            let label = tr!("share-on-lan");
            let (_, rect) = shown.iter().find(|(text, _)| *text == label).unwrap();
            // Beside the title, on the row itself.
            let pos = egui::pos2(rect.right() + 200.0, rect.center().y);
            let button = |pressed| egui::Event::PointerButton {
                pos,
                button: egui::PointerButton::Primary,
                pressed,
                modifiers: egui::Modifiers::NONE,
            };
            state.config.settings.connection_mode = mode;
            let mut actions = Vec::new();
            screen.run(vec![egui::Event::PointerMoved(pos), button(true)], |ui| {
                connection_mode(ui, &mut state, &mut actions);
            });
            screen.run(vec![button(false)], |ui| {
                connection_mode(ui, &mut state, &mut actions);
            });
            actions.iter().any(|action| {
                matches!(
                    action,
                    Action::Settings(crate::state::SettingsAction::SetShareOnLan(_))
                )
            })
        };
        assert!(clicked(ConnectionMode::SystemProxy), "the click lands");
        assert!(!clicked(ConnectionMode::Tun));
    }

    #[test]
    fn a_desktop_without_automatic_settings_gets_the_address_to_enter() {
        let saved = LocalProxySettings::default();
        let mut state = connected(ConnectionState::Connected);
        assert_eq!(local_proxy_note(&state, saved), None);
        state.system_proxy.manual = true;
        assert_eq!(
            local_proxy_note(&state, saved),
            Some(tr!("system-proxy-manual", address = "127.0.0.1:10808"))
        );
    }

    #[test]
    fn only_a_port_in_range_can_be_saved() {
        assert_eq!(parse_local_proxy_port(" 20808 "), Some(20808));
        for text in ["", "80", "1023", "65536", "a", "-1"] {
            assert_eq!(parse_local_proxy_port(text), None, "{text:?}");
        }
    }

    #[test]
    fn row_captions_do_not_duplicate_the_next_connect_notice() {
        for language in LANGUAGES {
            i18n::in_language(language, || {
                let (size, nav) = WINDOWS[0];
                let mut state = connected(ConnectionState::Connected);
                state.config.settings.private_networks = true;
                state.config.settings.auto_reconnect = false;
                state.config.settings.allow_lan = false;
                assert_eq!(with_note(&drawn(&state, size, nav)), Vec::<String>::new());
                assert!(state.settings_need_reconnect());
            });
        }
    }

    #[test]
    fn nothing_waits_without_a_connection() {
        let (size, nav) = WINDOWS[0];
        let mut state = connected(ConnectionState::Disconnected);
        state.config.settings.private_networks = true;
        state.config.settings.auto_reconnect = false;
        assert_eq!(with_note(&drawn(&state, size, nav)), Vec::<String>::new());
        assert!(!state.settings_need_reconnect());
    }

    #[test]
    fn the_xray_caption_does_not_duplicate_the_next_connect_notice() {
        let mut state = connected(ConnectionState::Connected);
        state.status.xray_use = Some(state.config.settings.xray);
        let shown = |state: &State| {
            TestScreen::new(egui::vec2(960.0, 900.0))
                .settle(|ui| page(ui, 200.0, |ui| xray(ui, state, &mut Vec::new())))
        };
        assert_eq!(with_note(&shown(&state)), Vec::<String>::new());
        state.config.settings.xray = XrayUse::Off;
        assert_eq!(with_note(&shown(&state)), Vec::<String>::new());
        assert!(state.settings_need_reconnect());
    }

    #[test]
    fn settings_pending_notice_shows_live_apply_or_next_connect() {
        let (size, _) = WINDOWS[0];
        let mut clean = connected(ConnectionState::Connected);
        let mut actions = Vec::new();
        let none = TestScreen::new(size).settle(|ui| {
            settings_pending_notice(ui.ctx(), &clean, &mut actions);
        });
        assert!(
            !none
                .iter()
                .any(|(text, _)| *text == tr!("reconnect-needed"))
        );
        assert!(!none.iter().any(|(text, _)| *text == tr!("next-connect")));
        assert!(
            !none
                .iter()
                .any(|(text, _)| *text == tr!("changes-not-applied"))
        );

        clean.config.settings.allow_lan = false;
        assert!(clean.settings_need_reconnect());
        let shown = TestScreen::new(size).settle(|ui| {
            settings_pending_notice(ui.ctx(), &clean, &mut actions);
        });
        assert!(
            shown
                .iter()
                .any(|(text, _)| *text == tr!("reconnect-needed"))
        );
        assert!(shown.iter().any(|(text, _)| *text == tr!("reconnect")));
        assert!(!shown.iter().any(|(text, _)| *text == tr!("apply-now")));

        clean.status.state = ConnectionState::Connecting;
        let while_connecting = TestScreen::new(size).settle(|ui| {
            settings_pending_notice(ui.ctx(), &clean, &mut actions);
        });
        assert!(
            while_connecting
                .iter()
                .any(|(text, _)| *text == tr!("next-connect"))
        );
        assert!(
            !while_connecting
                .iter()
                .any(|(text, _)| *text == tr!("reconnect"))
        );
    }

    #[test]
    fn invalid_delay_url_does_not_append_next_connect_note() {
        let mut state = connected(ConnectionState::Connected);
        state.settings.screen.delay_url = "https:/".to_owned();
        state.settings.screen.delay_url_dirty = true;
        let shown = TestScreen::new(egui::vec2(960.0, 900.0)).settle(|ui| {
            page(ui, 200.0, |ui| delay_mode(ui, &mut state, &mut Vec::new()));
        });
        assert!(
            shown
                .iter()
                .any(|(text, _)| text.contains(&tr!("delay-url-invalid")))
        );
        assert!(with_note(&shown).is_empty());
    }

    #[test]
    fn list_update_interval_belongs_to_the_automatic_update_switch() {
        for language in LANGUAGES {
            i18n::in_language(language, || {
                for (size, nav) in WINDOWS {
                    for enabled in [false, true] {
                        let mut state = connected(ConnectionState::Disconnected);
                        state.config.interface.auto_update_lists = enabled;
                        state.config.interface.list_auto_update_hours = 24;
                        let mut actions = Vec::new();
                        let mut screen = TestScreen::new(size);
                        let mut show = |ui: &mut egui::Ui| {
                            page(ui, nav, |ui| {
                                egui::ScrollArea::vertical()
                                    .stick_to_bottom(true)
                                    .show(ui, |ui| {
                                        connection(ui, &state, &mut actions);
                                    });
                            });
                        };
                        let shown = screen.settle(&mut show);
                        let rect = |title: String| {
                            shown.iter().find(|(text, _)| *text == title).unwrap().1
                        };
                        let parent = rect(tr!("auto-update-lists"));
                        let child = rect(tr!("list-auto-update-interval"));
                        assert_eq!(child.left() - parent.left(), theme::space::XL);
                        assert!(child.top() > parent.bottom());
                        assert!(child.right() < rect(tr!("list-interval-6h")).left());
                        screen.click_text(&tr!("list-interval-6h"), &mut show);
                        assert_eq!(
                            actions.iter().any(|action| matches!(
                                action,
                                Action::Settings(
                                    crate::state::SettingsAction::SetListAutoUpdateHours(6)
                                )
                            )),
                            enabled
                        );
                    }
                }
            });
        }
    }

    #[test]
    fn private_networks_step_in_under_the_local_network() {
        let (size, nav) = WINDOWS[0];
        let state = connected(ConnectionState::Disconnected);
        let shown = drawn(&state, size, nav);
        let left = |title: String| {
            shown
                .iter()
                .find(|(text, _)| *text == title)
                .expect("the title is drawn")
                .1
                .left()
        };
        assert_eq!(
            left(tr!("private-networks")) - left(tr!("allow-lan")),
            theme::space::XL
        );
    }

    /// Presses the row beside its title: a click on the title's text goes to the selectable label.
    fn click_private_networks(state: &State) -> Vec<Action> {
        let (size, nav) = WINDOWS[0];
        let mut actions = Vec::new();
        let mut screen = TestScreen::new(size);
        let mut show = |ui: &mut egui::Ui| {
            page(ui, nav, |ui| connection(ui, state, &mut actions));
        };
        let title = tr!("private-networks");
        let rect = screen
            .settle(&mut show)
            .into_iter()
            .find(|(text, _)| *text == title)
            .expect("the row stays on the screen")
            .1;
        let pos = egui::pos2(rect.right() + 100.0, rect.center().y);
        let button = |pressed| egui::Event::PointerButton {
            pos,
            button: egui::PointerButton::Primary,
            pressed,
            modifiers: egui::Modifiers::NONE,
        };
        screen.run(
            vec![egui::Event::PointerMoved(pos), button(true)],
            &mut show,
        );
        screen.run(vec![button(false)], &mut show);
        actions
    }

    #[test]
    fn private_networks_are_unavailable_without_the_local_network_and_say_why() {
        for language in LANGUAGES {
            i18n::in_language(language, || {
                let (size, nav) = WINDOWS[0];
                let mut state = connected(ConnectionState::Disconnected);
                assert!(matches!(
                    click_private_networks(&state).as_slice(),
                    [Action::Settings(
                        crate::state::SettingsAction::SetPrivateNetworks(true)
                    )]
                ));

                state.config.settings.allow_lan = false;
                assert!(click_private_networks(&state).is_empty());

                let mut screen = TestScreen::new(size);
                let mut show = |ui: &mut egui::Ui| {
                    page(ui, nav, |ui| connection(ui, &state, &mut Vec::new()));
                };
                let title = tr!("private-networks");
                let rect = screen
                    .settle(&mut show)
                    .into_iter()
                    .find(|(text, _)| *text == title)
                    .expect("the row stays on the screen")
                    .1;
                screen.run(
                    vec![egui::Event::PointerMoved(egui::pos2(
                        rect.right() + 100.0,
                        rect.center().y,
                    ))],
                    &mut show,
                );
                let shown = screen.settle(&mut show);
                assert!(
                    shown
                        .iter()
                        .any(|(text, _)| *text == tr!("private-networks-needs-lan")),
                    "{language:?}: {shown:?}"
                );
            });
        }
    }

    #[test]
    fn service_status_dot_is_centred_on_title() {
        for language in LANGUAGES {
            i18n::in_language(language, || {
                let state = State::default();
                let (size, nav) = WINDOWS[0];
                let mut screen = TestScreen::new(size);
                let (texts, circles) = screen.settle_with_circles(|ui| {
                    page(ui, nav, |ui| service(ui, &state, &mut Vec::new()));
                });
                let label = texts
                    .iter()
                    .find(|(text, _)| *text == tr!("service-label"))
                    .unwrap_or_else(|| panic!("service-label missing in {language:?}"))
                    .1;
                let (dot, _) = circles
                    .iter()
                    .find(|(_, radius)| (*radius - 5.0).abs() < 0.01)
                    .expect("service status dot is painted");
                assert!(dot.x < label.left(), "dot stands left of the title");
                let offset = (dot.y - label.center().y).abs();
                assert!(offset <= 0.5, "{language:?}: dot offset {offset}");
            });
        }
    }

    #[test]
    fn dns_preset_highlight_follows_the_choice_before_the_save_finishes() {
        let mut state = State::default();
        state.config_ready = true;
        state.act(Action::Settings(crate::state::SettingsAction::OpenSettings));
        let mut screen = TestScreen::new(egui::vec2(1200.0, 900.0));
        screen.settle(|ui| {
            page(ui, 240.0, |ui| dns(ui, &mut state, &mut Vec::new()));
        });
        state.act(Action::Settings(
            crate::state::SettingsAction::SelectCustomDns,
        ));
        screen.settle(|ui| {
            page(ui, 240.0, |ui| dns(ui, &mut state, &mut Vec::new()));
        });
        let saved = state.config.settings.dns.clone();
        let job = state.act(Action::Settings(
            crate::state::SettingsAction::SetDnsPreset(DnsPreset::Quad9),
        ));
        assert!(matches!(job, Some(crate::state::Job::Settings(_))));
        assert_eq!(state.config.settings.dns, saved);
        let shapes = screen.paint(Vec::new(), |ui| {
            page(ui, 240.0, |ui| dns(ui, &mut state, &mut Vec::new()));
        });
        let quad9 = shapes
            .iter()
            .find_map(|shape| match shape {
                egui::Shape::Text(text) if text.galley.text() == "Quad9" => {
                    Some(text.galley.rect.translate(text.pos.to_vec2()))
                }
                _ => None,
            })
            .unwrap();
        let selected: Vec<_> = shapes
            .iter()
            .filter_map(|shape| match shape {
                egui::Shape::Rect(rect) if rect.stroke.color == theme::palette().accent_base => {
                    Some(rect.rect)
                }
                _ => None,
            })
            .collect();
        assert_eq!(selected.len(), 1, "{selected:?}");
        assert!(
            selected[0].contains_rect(quad9),
            "{selected:?} vs {quad9:?}"
        );
    }

    #[test]
    fn custom_dns_form_animates_in_both_directions_and_respects_reduced_motion() {
        for reduced in [false, true] {
            let mut state = State::default();
            state.config_ready = true;
            state.config.interface.reduce_motion = reduced;
            state.act(Action::Settings(crate::state::SettingsAction::OpenSettings));
            let mut screen = TestScreen::new(egui::vec2(1200.0, 900.0));
            let frame = |screen: &mut TestScreen, state: &mut State| {
                screen
                    .paint(Vec::new(), |ui| {
                        page(ui, 240.0, |ui| dns(ui, state, &mut Vec::new()));
                    })
                    .iter()
                    .filter_map(|shape| match shape {
                        egui::Shape::Rect(rect) if rect.fill == theme::palette().card => {
                            Some(rect.rect.height())
                        }
                        _ => None,
                    })
                    .fold(0.0_f32, f32::max)
            };
            let closed = frame(&mut screen, &mut state);
            state.act(Action::Settings(
                crate::state::SettingsAction::SelectCustomDns,
            ));
            let opening = frame(&mut screen, &mut state);
            let halfway_open = frame(&mut screen, &mut state);
            let mut open = halfway_open;
            for _ in 0..4 {
                open = frame(&mut screen, &mut state);
            }
            assert!(open > closed);
            if reduced {
                assert_eq!(opening, open);
            } else {
                assert!(
                    halfway_open > closed && halfway_open < open,
                    "{closed} < {halfway_open} < {open}"
                );
            }
            state.act(Action::Settings(
                crate::state::SettingsAction::SetDnsPreset(DnsPreset::Quad9),
            ));
            let closing = frame(&mut screen, &mut state);
            let halfway_closed = frame(&mut screen, &mut state);
            let mut restored = halfway_closed;
            for _ in 0..4 {
                restored = frame(&mut screen, &mut state);
            }
            assert_eq!(restored, closed);
            if reduced {
                assert_eq!(closing, closed);
            } else {
                assert!(
                    halfway_closed > closed && halfway_closed < open,
                    "{closed} < {halfway_closed} < {open}"
                );
            }
        }
    }

    #[test]
    fn dns_choice_cards_share_height_and_center_text_vertically() {
        for language in LANGUAGES {
            i18n::in_language(language, || {
                for &(size, nav) in &[WINDOWS[0], WINDOWS[1], (egui::vec2(760.0, 640.0), 200.0)] {
                    let mut state = State::default();
                    let ctx = egui::Context::default();
                    theme::apply(&ctx);
                    let mut output = egui::FullOutput::default();
                    for _ in 0..3 {
                        output.textures_delta.clear();
                        output = ctx.run_ui(
                            egui::RawInput {
                                screen_rect: Some(egui::Rect::from_min_size(
                                    egui::Pos2::ZERO,
                                    size,
                                )),
                                ..Default::default()
                            },
                            |ctx| {
                                egui::CentralPanel::default().show(ctx, |ui| {
                                    page(ui, nav, |ui| dns(ui, &mut state, &mut Vec::new()));
                                });
                            },
                        );
                    }
                    let mut texts = Vec::new();
                    let mut stroked_rects = Vec::new();
                    for clipped in &output.shapes {
                        match &clipped.shape {
                            egui::Shape::Text(text) => {
                                texts.push((
                                    text.galley.text().to_owned(),
                                    text.galley.rect.translate(text.pos.to_vec2()),
                                ));
                            }
                            egui::Shape::Rect(rect)
                                if rect.fill == egui::Color32::TRANSPARENT
                                    && rect.stroke.width > 0.0 =>
                            {
                                stroked_rects.push(rect.rect);
                            }
                            _ => {}
                        }
                    }
                    let custom_title = tr!("dns-custom");
                    let custom_detail = tr!("dns-custom-detail");
                    let mut heights = Vec::new();
                    for (title, detail) in constants::DNS_PRESETS.into_iter().chain(
                        std::iter::once((custom_title.as_str(), custom_detail.as_str())),
                    ) {
                        let title_rect = texts
                            .iter()
                            .find(|(text, _)| text == title)
                            .unwrap_or_else(|| panic!("{language:?} {size:?}: missing {title:?}"))
                            .1;
                        let detail_rect = texts
                            .iter()
                            .find(|(text, _)| text == detail)
                            .unwrap_or_else(|| panic!("{language:?} {size:?}: missing {detail:?}"))
                            .1;
                        let text_rect = title_rect.union(detail_rect);
                        let card_rect = stroked_rects
                            .iter()
                            .copied()
                            .filter(|rect| rect.contains_rect(text_rect))
                            .min_by(|a, b| a.area().total_cmp(&b.area()))
                            .unwrap_or_else(|| {
                                panic!(
                                    "{language:?} {size:?}: missing card rect for {title:?}; text={text_rect:?}, rects={stroked_rects:?}"
                                )
                            });
                        heights.push(card_rect.height());
                        let top_gap = text_rect.top() - card_rect.top();
                        let bottom_gap = card_rect.bottom() - text_rect.bottom();
                        assert!(
                            (top_gap - bottom_gap).abs() <= 1.0,
                            "{language:?} {size:?} {title:?}: top_gap={top_gap}, bottom_gap={bottom_gap}"
                        );
                    }
                    let min_h = heights.iter().copied().fold(f32::INFINITY, f32::min);
                    let max_h = heights.iter().copied().fold(0.0_f32, f32::max);
                    assert!(
                        (max_h - min_h).abs() <= 0.5,
                        "{language:?} {size:?}: card heights differ: {heights:?}"
                    );
                    output.textures_delta.clear();
                }
            });
        }
    }

    fn about_page(state: &State, size: egui::Vec2, nav: f32) -> (Texts, Vec<Action>) {
        let mut actions = Vec::new();
        let texts = TestScreen::new(size).settle(|ui| {
            page(ui, nav, |ui| about(ui, state, &mut actions));
        });
        (texts, actions)
    }

    #[test]
    fn about_asks_for_sponsors_and_shows_nothing_until_there_is_one() {
        let mut state = State::default();
        state.config_ready = true;
        let (texts, actions) = about_page(&state, WINDOWS[0].0, WINDOWS[0].1);
        assert!(texts.iter().all(|(text, _)| *text != tr!("sponsors-title")));
        assert!(actions.iter().any(|action| matches!(
            action,
            Action::Updates(crate::state::UpdatesAction::LoadSponsors)
        )));
    }

    #[test]
    fn the_longest_sponsor_fits_its_row_in_both_languages() {
        for language in LANGUAGES {
            i18n::in_language(language, || {
                let mut state = State::default();
                let name = "W".repeat(40);
                let text = "Щедрая помощь ".repeat(6)[..]
                    .chars()
                    .take(80)
                    .collect::<String>();
                state.reduce(WorkerEvent::Updates(crate::worker::UpdatesEvent::Sponsors(
                    vec![rosetun_core::Sponsor::for_tests(
                        &name,
                        &text,
                        &text,
                        "https://example.com/",
                        u64::MAX,
                    )],
                )));
                for (size, nav) in WINDOWS {
                    let (texts, _) = about_page(&state, size, nav);
                    let rect = |wanted: &str| {
                        texts
                            .iter()
                            .find(|(text, _)| text == wanted)
                            .unwrap_or_else(|| panic!("{language:?} {size:?}: {wanted} missing"))
                            .1
                    };
                    let open = rect(&tr!("open-link"));
                    assert!(rect(&name).right() <= open.left(), "{language:?} {size:?}");
                    assert!(rect(&text).right() <= open.left(), "{language:?} {size:?}");
                    assert!(open.right() <= size.x - theme::space::XXL);
                    assert!(rect(&tr!("sponsors-title")).top() > rect(&tr!("updates-title")).top());
                }
            });
        }
    }

    #[test]
    fn updates_heading_has_single_margin_before_status_row() {
        for language in LANGUAGES {
            i18n::in_language(language, || {
                let mut state = State::default();
                state.config.interface.last_update_check = Some(now_unix());
                let (status_title, _) = update_status(&state, now_unix(), language);
                let (size, nav) = WINDOWS[0];
                let mut screen = TestScreen::new(size);
                let texts = screen.settle(|ui| {
                    page(ui, nav, |ui| about(ui, &state, &mut Vec::new()));
                });
                let heading = texts
                    .iter()
                    .find(|(text, _)| *text == tr!("updates-title"))
                    .unwrap_or_else(|| panic!("{language:?}: updates-title missing"))
                    .1;
                let status = texts
                    .iter()
                    .find(|(text, _)| *text == status_title)
                    .unwrap_or_else(|| panic!("{language:?}: status {status_title:?} missing"))
                    .1;
                let gap = status.top() - heading.bottom();
                assert!(
                    gap <= theme::space::L + 4.0,
                    "{language:?}: double margin between Updates heading and status row: gap={gap}"
                );
            });
        }
    }
}
