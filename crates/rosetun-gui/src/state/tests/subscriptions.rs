use super::super::subscriptions::{AUTO_UPDATE_CHECK, list_update_due, update_due};
use super::*;

#[test]
fn server_panel_preserves_manual_collapse_and_reveals_the_active_server() {
    let mut state = state_for_auto_connect();
    let id = SubscriptionId::new("1");
    state.reconcile_subscriptions();
    assert!(state.subscriptions.expanded.contains(&id));
    state.act(Action::Subscriptions(SubscriptionsAction::ToggleExpanded(
        id.clone(),
    )));
    state.reconcile_subscriptions();
    assert!(!state.subscriptions.expanded.contains(&id));
    state.subscriptions.search = "missing".into();
    state.subscriptions.collapsed = true;
    state.act(Action::Subscriptions(SubscriptionsAction::RevealServer));
    assert!(state.subscriptions.expanded.contains(&id));
    assert!(!state.subscriptions.collapsed);
    assert!(state.subscriptions.search.is_empty());
}

#[test]
fn favorite_changes_are_immediate_and_coalesce_while_saving() {
    let mut state = state_for_auto_connect();
    let key = (SubscriptionId::new("1"), NodeId::new("node"));
    let toggle = || {
        Action::Subscriptions(SubscriptionsAction::ToggleFavorite(
            key.0.clone(),
            key.1.clone(),
        ))
    };
    let Some(Job::Subscriptions(SubscriptionsJob::SaveFavorites(items))) = state.act(toggle())
    else {
        panic!("favorite must be saved");
    };
    assert!(items.contains(&key));
    assert!(state.subscriptions.favorites.contains(&key));
    assert!(state.act(toggle()).is_none());
    assert!(state.subscriptions.favorites.is_empty());
    // The settings of the first save arrive while the window is already ahead of them.
    state.config.subscriptions[0].favorites = vec![key.1.clone()];
    state.reconcile_subscriptions();
    assert!(state.subscriptions.favorites.is_empty());
    state.reduce(WorkerEvent::Subscriptions(
        crate::worker::SubscriptionsEvent::FavoritesSaved(Some(items)),
    ));
    assert!(state.subscriptions.favorites.is_empty());
    let Some(Job::Subscriptions(SubscriptionsJob::SaveFavorites(latest))) =
        state.take_favorites_save()
    else {
        panic!("save the latest selection after the first write");
    };
    assert!(latest.is_empty());
    assert!(state.take_favorites_save().is_none());
    state.reduce(WorkerEvent::Subscriptions(
        crate::worker::SubscriptionsEvent::FavoritesSaved(None),
    ));
    assert!(state.subscriptions.favorites.contains(&key));
    assert!(state.operation_error.is_some());
    state.act(toggle());
    state.reduce(WorkerEvent::TaskNotStarted);
    assert!(state.subscriptions.favorites.contains(&key));
    assert!(state.take_favorites_save().is_none());
    state.config.subscriptions.clear();
    state.reconcile_subscriptions();
    assert!(state.subscriptions.favorites.is_empty());
    assert!(state.act(toggle()).is_none());
}

#[test]
fn server_search_does_not_change_the_saved_selection() {
    use eframe::egui;
    let mut state = state_for_auto_connect();
    let selected = state.config.active.clone();
    let sub = &mut state.config.subscriptions[0];
    let mut second = sub.nodes[0].clone();
    second.id = NodeId::new("second");
    second.name = "Test second".to_owned();
    sub.nodes.push(second);
    state.subscriptions.search = "TEST".into();
    let mut screen = crate::test_ui::TestScreen::new(egui::vec2(316.0, 640.0));
    let shown = screen.settle(|ui| {
        crate::view::subscriptions::show(ui, &mut state, &mut Vec::new());
    });
    assert!(shown.iter().any(|(text, _)| text == "Test"));
    assert!(shown.iter().any(|(text, _)| text == "Test second"));
    assert_eq!(state.config.subscriptions[0].nodes[0].name, "Test");
    assert_eq!(state.config.active, selected);
}

#[test]
fn server_panel_moves_the_home_content_and_respects_reduced_motion() {
    use eframe::egui;
    for reduced in [false, true] {
        let mut state = state_for_auto_connect();
        state.config.interface.reduce_motion = reduced;
        state.reconcile_subscriptions();
        let mut screen = crate::test_ui::TestScreen::new(egui::vec2(1442.0, 832.0));
        let center = |texts: crate::test_ui::Texts| {
            texts
                .into_iter()
                .find(|(text, _)| *text == tr!("external-ip"))
                .unwrap()
                .1
                .center()
                .x
        };
        let mut draw = |ui: &mut egui::Ui| {
            crate::view::show(ui, &mut state);
        };
        let start = center(screen.settle(&mut draw));
        state.subscriptions.collapsed = true;
        let mut draw = |ui: &mut egui::Ui| {
            crate::view::show(ui, &mut state);
        };
        let first = center(screen.run(Vec::new(), &mut draw));
        let middle = center(screen.run(Vec::new(), &mut draw));
        let end = center(screen.settle(&mut draw));
        assert!((start - end - 260.0).abs() < 2.0, "{start} {end}");
        if reduced {
            assert_eq!(first, end);
        } else {
            assert!(
                [first, middle].iter().any(|&x| start > x && x > end),
                "{start} {first} {middle} {end}"
            );
        }
    }
}

#[test]
fn connection_layout_and_server_search_fit_desktop_windows() {
    use eframe::egui;
    for language in [
        crate::i18n::Language::English,
        crate::i18n::Language::Russian,
    ] {
        crate::i18n::in_language(language, || {
            for size in [
                egui::vec2(960.0, 640.0),
                egui::vec2(960.0, 780.0),
                egui::vec2(1159.0, 795.0),
                egui::vec2(1385.0, 795.0),
                egui::vec2(1385.0, 800.0),
                egui::vec2(1385.0, 848.0),
                egui::vec2(1920.0, 1080.0),
            ] {
                let mut state = state_for_auto_connect();
                state.config.interface.reduce_motion = true;
                state.status.state = ConnectionState::Connected;
                state.status.node = Some(NodeId::new("node"));
                state.status.lockdown = true;
                state.config.rule_sets.push(rule_set("main"));
                state.config.active_rule_set = Some(RuleSetId::new("main"));
                state.status_received = true;
                state.reconcile_subscriptions();
                let mut screen = crate::test_ui::TestScreen::new(size);
                let texts = screen.settle(|ui| {
                    crate::view::show(ui, &mut state);
                });
                let find = |name: String| {
                    texts
                        .iter()
                        .find(|(text, _)| text == &name)
                        .unwrap_or_else(|| panic!("missing {name}: {texts:?}"))
                        .1
                };
                // The header's tabs carry the same words in a wide window.
                let below_header = |name: String| {
                    texts
                        .iter()
                        .filter(|(text, _)| *text == name)
                        .map(|(_, rect)| *rect)
                        .find(|rect| rect.top() > 100.0)
                        .unwrap_or_else(|| panic!("missing {name}: {texts:?}"))
                };
                let traffic = below_header(tr!("traffic"));
                let delay = find(tr!("delay"));
                let ip = find(tr!("external-ip"));
                let protocol = find(tr!("protocol"));
                let protection = find(tr!("protection"));
                let place = format!("{size:?}: {ip:?} {delay:?} {traffic:?} {protocol:?}");
                let row = [ip, protocol, delay, traffic];
                let one_row = row.iter().all(|rect| rect.top() == ip.top());
                assert!(one_row || size.x < 1385.0, "{place}");
                if one_row {
                    assert!(
                        row.windows(2).all(|pair| pair[0].right() < pair[1].left()),
                        "{place}"
                    );
                } else {
                    assert!(
                        ip.right() < protocol.left() && delay.right() < traffic.left(),
                        "{place}"
                    );
                    assert!((ip.left() - delay.left()).abs() <= 1.0, "{place}");
                    assert!((protocol.left() - traffic.left()).abs() <= 1.0, "{place}");
                }
                assert!(protocol.bottom() < protection.top());
                let shapes = screen.paint(Vec::new(), |ui| {
                    crate::view::show(ui, &mut state);
                });
                let banner_allowance = if cfg!(target_os = "macos") {
                    let notice = find(tr!("macos-experimental-build"));
                    let banner = shapes.iter().find_map(|shape| match shape {
                        egui::Shape::Rect(rect)
                            if rect.fill == crate::theme::palette().input
                                && rect.rect.contains(notice.center()) =>
                        {
                            Some(rect.rect)
                        }
                        _ => None,
                    });
                    let hero = shapes.iter().find_map(|shape| match shape {
                        egui::Shape::Rect(rect)
                            if rect.fill == crate::theme::palette().card
                                && rect.rect.contains(ip.center()) =>
                        {
                            Some(rect.rect)
                        }
                        _ => None,
                    });
                    banner
                        .zip(hero)
                        .map_or(0.0, |(banner, hero)| (hero.top() - banner.top()).max(0.0))
                } else {
                    0.0
                };
                for title in [protection, below_header(tr!("rules-title"))] {
                    let card = shapes
                        .iter()
                        .find_map(|shape| match shape {
                            egui::Shape::Rect(rect)
                                if rect.fill == crate::theme::palette().card
                                    && rect.rect.contains(title.center()) =>
                            {
                                Some(rect.rect)
                            }
                            _ => None,
                        })
                        .expect("visible control card");
                    let margin = crate::view::connection_margin(size.y);
                    assert!(
                        card.bottom() <= size.y - margin + banner_allowance,
                        "{language:?} {size:?}: {card:?}"
                    );
                }
                state.subscriptions.search = "no match".into();
                let texts = screen.settle(|ui| {
                    crate::view::show(ui, &mut state);
                });
                assert!(
                    texts
                        .iter()
                        .any(|(text, _)| *text == tr!("no-server-matches"))
                );
            }
        });
    }
}

#[test]
fn reveal_server_opens_the_selected_subscription_and_clears_after_scroll() {
    let mut state = state_for_auto_connect();
    let id = SubscriptionId::new("1");
    let node = NodeId::new("node");
    assert!(
        state
            .act(Action::Subscriptions(SubscriptionsAction::RevealServer))
            .is_none()
    );
    assert!(state.subscriptions.expanded.contains(&id));
    assert_eq!(state.subscriptions.reveal, Some((id, node)));
    assert!(
        state
            .act(Action::Subscriptions(SubscriptionsAction::RevealDone))
            .is_none()
    );
    assert_eq!(state.subscriptions.reveal, None);
}

#[test]
fn reveal_server_clears_a_node_removed_by_a_config_update() {
    let mut state = state_for_auto_connect();
    state.act(Action::Subscriptions(SubscriptionsAction::RevealServer));
    state.reduce(WorkerEvent::Config {
        generation: 1,
        config: AppConfig::default(),
    });
    assert_eq!(state.subscriptions.reveal, None);
}

#[test]
fn reveal_server_without_selection_opens_the_first_subscription() {
    let mut state = state_with_subscriptions();
    assert!(
        state
            .act(Action::Subscriptions(SubscriptionsAction::RevealServer))
            .is_none()
    );
    assert_eq!(state.subscriptions.expanded.len(), 1);
    assert!(
        state
            .subscriptions
            .expanded
            .contains(&SubscriptionId::new("1"))
    );
    assert_eq!(state.subscriptions.reveal, None);
}

#[test]
fn subscription_drops_resolve_gaps_and_reject_no_op_or_missing_ids() {
    for (id, slot, to_index) in [("3", 0, 0), ("1", 3, 2), ("2", 3, 2)] {
        let mut state = state_with_subscriptions();
        assert!(matches!(
            state.act(Action::Subscriptions(SubscriptionsAction::DropSubscription(SubscriptionId::new(id), slot))),
            Some(Job::Subscriptions(SubscriptionsJob::MoveSubscription(moved, to)))
                if moved == SubscriptionId::new(id) && to == to_index
        ));
        assert!(state.operations.moving_subscription);
        state.reduce(WorkerEvent::Subscriptions(
            crate::worker::SubscriptionsEvent::MoveSubscription(Ok(())),
        ));
        assert!(!state.operations.moving_subscription);
    }

    let mut state = state_with_subscriptions();
    let id = SubscriptionId::new("2");
    assert!(
        state
            .act(Action::Subscriptions(
                SubscriptionsAction::DropSubscription(id.clone(), 1)
            ))
            .is_none()
    );
    assert!(
        state
            .act(Action::Subscriptions(
                SubscriptionsAction::DropSubscription(id.clone(), 2)
            ))
            .is_none()
    );
    assert!(
        state
            .act(Action::Subscriptions(
                SubscriptionsAction::DropSubscription(id, 4)
            ))
            .is_none()
    );
    assert!(
        state
            .act(Action::Subscriptions(
                SubscriptionsAction::DropSubscription(SubscriptionId::new("missing"), 0)
            ))
            .is_none()
    );
    assert!(!state.operations.moving_subscription);
}

#[test]
fn subscription_drops_wait_for_other_subscription_operations() {
    let mut state = state_with_subscriptions();
    let drop = || {
        Action::Subscriptions(SubscriptionsAction::DropSubscription(
            SubscriptionId::new("2"),
            0,
        ))
    };
    state.config_ready = false;
    assert!(state.act(drop()).is_none());
    state.config_ready = true;
    state.operations.updating.insert(SubscriptionId::new("3"));
    assert!(state.act(drop()).is_none());
    state.operations.updating.clear();
    state.operations.update_all = true;
    assert!(state.act(drop()).is_none());
    state.operations.update_all = false;
    state.subscriptions.add = Some(AddDialog {
        busy: true,
        ..AddDialog::default()
    });
    assert!(state.act(drop()).is_none());
    state.subscriptions.add = None;
    state.operations.removing = true;
    assert!(state.act(drop()).is_none());
    state.operations.removing = false;
    assert!(matches!(
        state.act(drop()),
        Some(Job::Subscriptions(SubscriptionsJob::MoveSubscription(_, 0)))
    ));
    assert!(state.act(drop()).is_none());
}

#[test]
fn subscription_move_completion_clears_busy_and_reports_errors() {
    let mut state = state_with_subscriptions();
    assert!(
        state
            .act(Action::Subscriptions(
                SubscriptionsAction::DropSubscription(SubscriptionId::new("2"), 0)
            ))
            .is_some()
    );
    state.reduce(WorkerEvent::Subscriptions(
        crate::worker::SubscriptionsEvent::MoveSubscription(Err(
            rosetun_core::MoveSubscriptionError::NotFound,
        )),
    ));
    assert!(!state.operations.moving_subscription);
    assert_eq!(
        state.operation_error.as_deref(),
        Some("subscription does not exist")
    );
    assert!(
        state
            .act(Action::Subscriptions(
                SubscriptionsAction::DropSubscription(SubscriptionId::new("2"), 0)
            ))
            .is_some()
    );
    assert!(state.operation_error.is_none());
    state.reduce(WorkerEvent::Subscriptions(
        crate::worker::SubscriptionsEvent::MoveSubscription(Ok(())),
    ));
    assert!(!state.operations.moving_subscription);
    assert!(state.operation_error.is_none());
}

#[test]
fn update_due_uses_default_and_clamped_provider_intervals() {
    let mut sub = subscription("1");
    let now = 200 * 60 * 60;
    assert!(update_due(&sub, now, None));
    sub.updated_at_unix = Some(now - 11 * 60 * 60);
    assert!(!update_due(&sub, now, None));
    sub.updated_at_unix = Some(now - 12 * 60 * 60);
    assert!(update_due(&sub, now, None));

    sub.update_interval_hours = Some(1);
    sub.updated_at_unix = Some(now - 2 * 60 * 60);
    assert!(update_due(&sub, now, None));
    sub.update_interval_hours = Some(0);
    sub.updated_at_unix = Some(now - 60 * 60);
    assert!(update_due(&sub, now, None));
    sub.update_interval_hours = Some(1000);
    sub.updated_at_unix = Some(now - 167 * 60 * 60);
    assert!(!update_due(&sub, now, None));
    sub.updated_at_unix = Some(now - 168 * 60 * 60);
    assert!(update_due(&sub, now, None));
    assert!(!update_due(&sub, now, Some(now - 10 * 60)));
    assert!(update_due(&sub, now, Some(now - 2 * 60 * 60)));
}

#[test]
fn list_update_due_uses_default_interval_retries_failures_and_skips_files() {
    let now = 200 * 60 * 60;
    let mut list = rosetun_config::List {
        id: ListId::new("1"),
        name: "Example".into(),
        source: ListSource::Url("https://example.com/list".into()),
        format: rosetun_config::ListFormat::Text,
        auto_update: true,
        updated_at: None,
        size: None,
        sha256: None,
        categories: vec![],
    };
    let interval = 12 * 60 * 60;
    assert!(list_update_due(&list, now, None, interval));
    list.auto_update = false;
    assert!(!list_update_due(&list, now, None, interval));
    list.auto_update = true;
    list.updated_at = Some(now - 11 * 60 * 60);
    assert!(!list_update_due(&list, now, None, interval));
    assert!(list_update_due(&list, now, None, 6 * 60 * 60));
    list.updated_at = Some(now - 12 * 60 * 60);
    assert!(list_update_due(&list, now, None, interval));
    assert!(!list_update_due(&list, now, Some(now - 10 * 60), interval));
    assert!(list_update_due(
        &list,
        now,
        Some(now - 2 * 60 * 60),
        interval
    ));
    list.source = ListSource::File {
        original_name: "list.txt".into(),
    };
    assert!(!list_update_due(&list, now, None, interval));
}

#[test]
fn automatic_list_update_runs_only_after_subscriptions_and_once_per_check() {
    let mut state = state_with_subscriptions();
    state.config.lists = vec![rosetun_config::List {
        id: ListId::new("1"),
        name: "Example".into(),
        source: ListSource::Url("https://example.com/list".into()),
        format: rosetun_config::ListFormat::Text,
        auto_update: true,
        updated_at: None,
        size: None,
        sha256: None,
        categories: vec![],
    }];
    let now = 200_000;
    assert!(
        matches!(state.take_auto_update(now), Some(Job::Subscriptions(SubscriptionsJob::Update(id))) if id == SubscriptionId::new("1"))
    );

    let mut state = State {
        config_ready: true,
        config: AppConfig {
            lists: state.config.lists.clone(),
            ..AppConfig::default()
        },
        ..State::default()
    };
    assert!(
        matches!(state.take_auto_update(now), Some(Job::Lists(ListsJob::UpdateList(id))) if id == ListId::new("1"))
    );
    assert!(state.take_auto_update(now).is_none());

    // Turning off global list auto-update skips URL lists even when subscription auto-update is on.
    let mut disabled = State {
        config_ready: true,
        config: AppConfig {
            lists: state.config.lists,
            interface: rosetun_config::InterfaceSettings {
                auto_update_lists: false,
                ..rosetun_config::InterfaceSettings::default()
            },
            ..AppConfig::default()
        },
        ..State::default()
    };
    assert!(disabled.take_auto_update(now).is_none());
}

#[test]
fn shared_auto_update_interval_requires_matching_subscriptions() {
    assert_eq!(shared_auto_update_hours(&[]), None);
    let mut subscriptions = vec![subscription("1"), subscription("2")];
    assert_eq!(shared_auto_update_hours(&subscriptions), Some(12));
    subscriptions[0].update_interval_hours = Some(0);
    assert_eq!(shared_auto_update_hours(&subscriptions[..1]), Some(1));
    subscriptions[0].update_interval_hours = Some(500);
    assert_eq!(shared_auto_update_hours(&subscriptions[..1]), Some(168));
    subscriptions[0].update_interval_hours = Some(12);
    subscriptions[1].update_interval_hours = Some(24);
    assert_eq!(shared_auto_update_hours(&subscriptions), None);
}

#[test]
fn renaming_subscription_validates_and_tracks_the_result() {
    let mut state = state_with_subscriptions();
    let id = SubscriptionId::new("1");
    state.config.subscriptions[0].name = "🇳🇱 Provider".to_owned();
    state.act(Action::Subscriptions(SubscriptionsAction::RequestRename(
        id.clone(),
    )));
    let dialog = state.subscriptions.rename.as_ref().unwrap();
    assert_eq!(dialog.name, "[NL] Provider");
    assert_eq!(dialog.original, dialog.name);
    assert!(dialog.focus);
    assert!(
        state
            .act(Action::Subscriptions(SubscriptionsAction::RequestRename(
                id.clone()
            )))
            .is_none()
    );
    assert_eq!(
        state.subscriptions.rename.as_ref().unwrap().name,
        "[NL] Provider"
    );

    state.subscriptions.rename.as_mut().unwrap().name = "  [NL] Provider  ".to_owned();
    assert!(
        state
            .act(Action::Subscriptions(SubscriptionsAction::SubmitRename))
            .is_none()
    );
    assert!(state.subscriptions.rename.is_none());
    state.act(Action::Subscriptions(SubscriptionsAction::RequestRename(
        id.clone(),
    )));
    state.subscriptions.rename.as_mut().unwrap().name = "   ".to_owned();
    assert!(
        state
            .act(Action::Subscriptions(SubscriptionsAction::SubmitRename))
            .is_none()
    );
    assert!(state.subscriptions.rename.is_some());

    state.subscriptions.rename.as_mut().unwrap().name = "  New name  ".to_owned();
    assert!(matches!(
        state.act(Action::Subscriptions(SubscriptionsAction::SubmitRename)),
        Some(Job::Subscriptions(SubscriptionsJob::RenameSubscription(job_id, name, None))) if job_id == id && name == "New name"
    ));
    assert!(state.operations.renaming);
    assert!(
        state
            .act(Action::Subscriptions(SubscriptionsAction::SubmitRename))
            .is_none()
    );
    state.act(Action::Subscriptions(SubscriptionsAction::CancelRename));
    assert!(state.subscriptions.rename.is_some());
    state.reduce(WorkerEvent::Subscriptions(
        crate::worker::SubscriptionsEvent::RenameSubscription(Err(
            rosetun_core::RenameSubscriptionError::EmptyName,
        )),
    ));
    assert!(!state.operations.renaming);
    assert_eq!(
        state
            .subscriptions
            .rename
            .as_ref()
            .unwrap()
            .error
            .as_deref(),
        Some(tr!("error-subscription-name-empty")).as_deref()
    );
    assert!(
        state
            .act(Action::Subscriptions(SubscriptionsAction::SubmitRename))
            .is_some()
    );
    state.reduce(WorkerEvent::Subscriptions(
        crate::worker::SubscriptionsEvent::RenameSubscription(Ok(())),
    ));
    assert!(state.subscriptions.rename.is_none());
    assert!(!state.operations.renaming);

    // Changing only User-Agent saves even when the name is unchanged, recognizes Happ, and rejects non-ASCII custom UA.
    state.config.subscriptions[0].user_agent = Some("OldClient/1".to_owned());
    state.act(Action::Subscriptions(SubscriptionsAction::RequestRename(
        id.clone(),
    )));
    let draft = &state.subscriptions.rename.as_ref().unwrap().user_agent;
    assert_eq!(draft.choice, UserAgentChoice::Custom);
    assert_eq!(draft.custom, "OldClient/1");

    state
        .subscriptions
        .rename
        .as_mut()
        .unwrap()
        .user_agent
        .custom = "НеASCII/1".to_owned();
    assert!(
        state
            .act(Action::Subscriptions(SubscriptionsAction::SubmitRename))
            .is_none()
    );
    assert_eq!(
        state
            .subscriptions
            .rename
            .as_ref()
            .unwrap()
            .error
            .as_deref(),
        Some(tr!("error-fetch-user-agent")).as_deref()
    );

    state
        .subscriptions
        .rename
        .as_mut()
        .unwrap()
        .user_agent
        .choice = UserAgentChoice::Happ;
    assert!(matches!(
        state.act(Action::Subscriptions(SubscriptionsAction::SubmitRename)),
        Some(Job::Subscriptions(SubscriptionsJob::RenameSubscription(job_id, name, Some(ua))))
            if job_id == id && name == "[NL] Provider" && ua == rosetun_core::HAPP_USER_AGENT
    ));
    state.reduce(WorkerEvent::Subscriptions(
        crate::worker::SubscriptionsEvent::RenameSubscription(Ok(())),
    ));
    assert!(state.subscriptions.rename.is_none());

    // Reopening a subscription with the Happ preset pre-selects Happ; switching to Rosetun resets to None.
    state.config.subscriptions[0].user_agent = Some(rosetun_core::HAPP_USER_AGENT.to_owned());
    state.act(Action::Subscriptions(SubscriptionsAction::RequestRename(
        id.clone(),
    )));
    assert_eq!(
        state
            .subscriptions
            .rename
            .as_ref()
            .unwrap()
            .user_agent
            .choice,
        UserAgentChoice::Happ
    );
    state
        .subscriptions
        .rename
        .as_mut()
        .unwrap()
        .user_agent
        .choice = UserAgentChoice::Rosetun;
    assert!(matches!(
        state.act(Action::Subscriptions(SubscriptionsAction::SubmitRename)),
        Some(Job::Subscriptions(SubscriptionsJob::RenameSubscription(job_id, name, None)))
            if job_id == id && name == "[NL] Provider"
    ));
    state.reduce(WorkerEvent::Subscriptions(
        crate::worker::SubscriptionsEvent::RenameSubscription(Ok(())),
    ));
    assert!(state.subscriptions.rename.is_none());
}

#[test]
fn auto_update_checks_once_per_minute_and_starts_one_due_subscription() {
    let mut state = state_with_subscriptions();
    let now = 200_000;
    assert!(
        matches!(state.take_auto_update(now), Some(Job::Subscriptions(SubscriptionsJob::Update(id))) if id == SubscriptionId::new("1"))
    );
    assert!(state.take_auto_update(now).is_none());
    state.reduce(WorkerEvent::Subscriptions(
        crate::worker::SubscriptionsEvent::Update {
            id: SubscriptionId::new("1"),
            result: Err(UpdateSubscriptionError::NotFound),
        },
    ));
    assert!(
        matches!(state.take_auto_update(now + AUTO_UPDATE_CHECK), Some(Job::Subscriptions(SubscriptionsJob::Update(id))) if id == SubscriptionId::new("2"))
    );
    assert!(
        !state
            .operations
            .updating
            .contains(&SubscriptionId::new("1"))
    );
    assert!(
        state
            .operations
            .updating
            .contains(&SubscriptionId::new("2"))
    );
}

#[test]
fn auto_update_never_starts_a_manual_proxy_but_still_updates_a_subscription() {
    let mut proxy = subscription("1");
    proxy.url = "local-proxy://1".into();
    proxy.name = "SOCKS5".into();
    let mut state = State {
        config_ready: true,
        config: AppConfig {
            subscriptions: vec![proxy.clone(), subscription("2")],
            ..AppConfig::default()
        },
        ..State::default()
    };
    state.config.interface.auto_update_subscriptions = true;
    assert!(!update_due(&proxy, 200_000, None));
    assert!(!update_due(&proxy, u64::MAX, None));

    let mut started = Vec::new();
    // Two hours between the rounds, so every retry delay has passed.
    for round in 0..4_u64 {
        for step in 0..3_u64 {
            let now = 200_000 + round * 2 * 60 * 60 + step * AUTO_UPDATE_CHECK;
            if let Some(job) = state.take_auto_update(now) {
                match job {
                    Job::Subscriptions(SubscriptionsJob::Update(id)) => started.push(id),
                    _ => panic!("only a subscription update was expected"),
                }
            }
        }
        state.operations.updating.clear();
    }
    assert!(!started.is_empty());
    assert!(
        started.iter().all(|id| *id == SubscriptionId::new("2")),
        "{started:?}"
    );
    assert!(state.subscriptions.outcomes.is_empty());
}

#[test]
fn auto_update_waits_for_config_and_update_all() {
    let mut state = state_with_subscriptions();
    state.config_ready = false;
    assert!(state.take_auto_update(1_000).is_none());
    state.config_ready = true;
    state.operations.update_all = true;
    assert!(state.take_auto_update(1_060).is_none());
    state.operations.update_all = false;
    assert!(matches!(
        state.take_auto_update(1_120),
        Some(Job::Subscriptions(SubscriptionsJob::Update(_)))
    ));
}

#[test]
fn auto_update_respects_setting_and_connection_transitions() {
    let mut state = state_with_subscriptions();
    state.config.interface.auto_update_subscriptions = false;
    assert!(state.take_auto_update(1_000).is_none());
    state.config.interface.auto_update_subscriptions = true;
    state.status.state = ConnectionState::Connecting;
    assert!(state.take_auto_update(1_060).is_none());
    state.status.state = ConnectionState::Reconnecting;
    assert!(state.take_auto_update(1_120).is_none());
    state.status.state = ConnectionState::FailedProtected {
        failure_kind: None,
        reason: "failure".into(),
    };
    assert!(state.take_auto_update(1_180).is_none());
    state.status.state = ConnectionState::Connected;
    assert!(matches!(
        state.take_auto_update(1_240),
        Some(Job::Subscriptions(SubscriptionsJob::Update(_)))
    ));
}

fn state_for_ping() -> State {
    let mut state = state_for_auto_connect();
    state.status_received = true;
    state
}

#[test]
fn ping_starts_only_with_tunnel_down_and_marks_nodes_pending() {
    let mut state = state_for_ping();
    let id = SubscriptionId::new("1");
    let node = NodeId::new("node");
    state.status.state = ConnectionState::Connected;
    assert!(
        state
            .act(Action::Subscriptions(SubscriptionsAction::Ping(id.clone())))
            .is_none()
    );
    state.status.state = ConnectionState::Disconnected;
    state.operations.helper = true;
    assert!(
        state
            .act(Action::Subscriptions(SubscriptionsAction::Ping(id.clone())))
            .is_none()
    );
    state.operations.helper = false;
    assert!(
        matches!(state.act(Action::Subscriptions(SubscriptionsAction::Ping(id.clone()))), Some(Job::Subscriptions(SubscriptionsJob::Ping(found))) if found == id)
    );
    assert_eq!(
        state.subscriptions.pings[&(id.clone(), node)],
        PingResult::Pending
    );
    assert!(state.operations.pinging.contains(&id));
    assert!(
        state
            .act(Action::Subscriptions(SubscriptionsAction::Ping(id.clone())))
            .is_none()
    );
    state.reduce(WorkerEvent::Subscriptions(
        crate::worker::SubscriptionsEvent::PingDone(id.clone()),
    ));
    assert!(!state.operations.pinging.contains(&id));
}

#[test]
fn ping_results_finish_missing_answers_and_prune_removed_nodes() {
    let mut state = state_for_ping();
    let mut second = state.config.subscriptions[0].nodes[0].clone();
    second.id = NodeId::new("second");
    state.config.subscriptions[0].nodes.push(second.clone());
    let mut udp = second;
    udp.id = NodeId::new("udp");
    udp.outbound = Outbound::Hysteria2(rosetun_config::Hysteria2Params {
        password: "test-secret".into(),
        obfs_password: None,
        port_ranges: Vec::new(),
        up_mbps: None,
        down_mbps: None,
    });
    state.config.subscriptions[0].nodes.push(udp);
    let id = SubscriptionId::new("1");
    let first = NodeId::new("node");
    let second = NodeId::new("second");
    assert!(matches!(
        state.act(Action::Subscriptions(SubscriptionsAction::Ping(id.clone()))),
        Some(Job::Subscriptions(SubscriptionsJob::Ping(_)))
    ));
    state.reduce(WorkerEvent::Subscriptions(
        crate::worker::SubscriptionsEvent::Ping {
            subscription: id.clone(),
            node: first.clone(),
            result: Ping::Answered(Duration::from_millis(118)),
        },
    ));
    state.reduce(WorkerEvent::Subscriptions(
        crate::worker::SubscriptionsEvent::Ping {
            subscription: id.clone(),
            node: NodeId::new("udp"),
            result: Ping::Unsupported,
        },
    ));
    state.reduce(WorkerEvent::Subscriptions(
        crate::worker::SubscriptionsEvent::PingDone(id.clone()),
    ));
    assert_eq!(
        state.subscriptions.pings[&(id.clone(), first.clone())],
        PingResult::Answered(Duration::from_millis(118))
    );
    assert_eq!(
        state.subscriptions.pings[&(id.clone(), second.clone())],
        PingResult::NoAnswer
    );
    assert_eq!(
        state.subscriptions.pings[&(id.clone(), NodeId::new("udp"))],
        PingResult::Unsupported
    );
    assert_eq!(
        state.best_ping(&state.config.subscriptions[0]),
        Some(Duration::from_millis(118))
    );

    state.config.subscriptions[0]
        .nodes
        .retain(|node| node.id != first);
    state.reduce(WorkerEvent::Config {
        generation: 1,
        config: state.config.clone(),
    });
    assert!(!state.subscriptions.pings.contains_key(&(id, first)));
    assert!(state.best_ping(&state.config.subscriptions[0]).is_none());
}

#[test]
fn ping_waits_for_the_first_status_and_drops_answers_once_connecting() {
    let mut state = state_for_auto_connect();
    let id = SubscriptionId::new("1");
    let node = NodeId::new("node");
    assert!(!state.can_ping());
    state.helper_available = false;
    assert!(!state.can_ping());
    state.helper_error = Some(ClientError::Closed);
    assert!(state.can_ping());

    let mut state = state_for_ping();
    assert!(matches!(
        state.act(Action::Subscriptions(SubscriptionsAction::Ping(id.clone()))),
        Some(Job::Subscriptions(SubscriptionsJob::Ping(_)))
    ));
    state.status.state = ConnectionState::Connecting;
    state.reduce(WorkerEvent::Subscriptions(
        crate::worker::SubscriptionsEvent::Ping {
            subscription: id.clone(),
            node: node.clone(),
            result: Ping::Answered(Duration::from_millis(1)),
        },
    ));
    state.reduce(WorkerEvent::Subscriptions(
        crate::worker::SubscriptionsEvent::PingDone(id.clone()),
    ));
    assert!(!state.subscriptions.pings.contains_key(&(id.clone(), node)));
    assert!(!state.operations.pinging.contains(&id));
}

#[test]
fn single_node_ping_preserves_other_results_and_rejects_busy_checks() {
    let mut state = state_for_ping();
    let id = SubscriptionId::new("1");
    let first = NodeId::new("node");
    let mut other = state.config.subscriptions[0].nodes[0].clone();
    other.id = NodeId::new("second");
    state.config.subscriptions[0].nodes.push(other);
    let second = NodeId::new("second");
    let previous = PingResult::Works(Duration::from_millis(44));
    state
        .subscriptions
        .pings
        .insert((id.clone(), second.clone()), previous);

    assert!(matches!(
        state.act(Action::Subscriptions(SubscriptionsAction::PingNode(id.clone(), first.clone()))),
        Some(Job::Subscriptions(SubscriptionsJob::PingNode(subscription, node))) if subscription == id && node == first
    ));
    assert_eq!(
        state.subscriptions.pings[&(id.clone(), first.clone())],
        PingResult::Pending
    );
    assert_eq!(
        state.subscriptions.pings[&(id.clone(), second.clone())],
        previous
    );
    assert!(
        state
            .act(Action::Subscriptions(SubscriptionsAction::Ping(id.clone())))
            .is_none()
    );
    assert!(
        state
            .act(Action::Subscriptions(SubscriptionsAction::FullCheckNode(
                id.clone(),
                second.clone()
            )))
            .is_none()
    );

    state.reduce(WorkerEvent::Subscriptions(
        crate::worker::SubscriptionsEvent::PingDone(id.clone()),
    ));
    assert_eq!(
        state.subscriptions.pings[&(id.clone(), first.clone())],
        PingResult::NoAnswer
    );
    assert_eq!(
        state.subscriptions.pings[&(id.clone(), second.clone())],
        previous
    );
    assert!(matches!(
        state.act(Action::Subscriptions(SubscriptionsAction::PingNode(
            id.clone(),
            first.clone()
        ))),
        Some(Job::Subscriptions(SubscriptionsJob::PingNode(_, _)))
    ));
    state.reduce(WorkerEvent::Subscriptions(
        crate::worker::SubscriptionsEvent::Ping {
            subscription: id.clone(),
            node: first.clone(),
            result: Ping::Answered(Duration::from_millis(90)),
        },
    ));
    state.reduce(WorkerEvent::Subscriptions(
        crate::worker::SubscriptionsEvent::PingDone(id.clone()),
    ));
    assert_eq!(
        state.subscriptions.pings[&(id.clone(), first)],
        PingResult::Answered(Duration::from_millis(90))
    );
    assert_eq!(state.subscriptions.pings[&(id, second)], previous);
}

#[test]
fn single_node_check_rejects_missing_nodes_and_connected_quick_checks() {
    let mut state = state_for_ping();
    let id = SubscriptionId::new("1");
    let node = NodeId::new("node");
    let missing = NodeId::new("missing");
    assert!(
        state
            .act(Action::Subscriptions(SubscriptionsAction::PingNode(
                id.clone(),
                missing.clone()
            )))
            .is_none()
    );
    assert!(
        state
            .act(Action::Subscriptions(SubscriptionsAction::FullCheckNode(
                id.clone(),
                missing
            )))
            .is_none()
    );
    assert!(state.subscriptions.pings.is_empty());
    assert!(!state.operations.pinging.contains(&id));

    state.status.state = ConnectionState::Connected;
    assert!(
        state
            .act(Action::Subscriptions(SubscriptionsAction::PingNode(
                id.clone(),
                node.clone()
            )))
            .is_none()
    );
    assert!(matches!(
        state.act(Action::Subscriptions(SubscriptionsAction::FullCheckNode(id.clone(), node.clone()))),
        Some(Job::Subscriptions(SubscriptionsJob::FullCheckNode(subscription, selected))) if subscription == id && selected == node
    ));
}

#[test]
fn single_node_full_check_preserves_other_results_and_ignores_removed_node() {
    let mut state = state_for_auto_connect();
    let id = SubscriptionId::new("1");
    let first = NodeId::new("node");
    let mut other = state.config.subscriptions[0].nodes[0].clone();
    other.id = NodeId::new("second");
    state.config.subscriptions[0].nodes.push(other);
    let second = NodeId::new("second");
    let previous = PingResult::Answered(Duration::from_millis(55));
    state
        .subscriptions
        .pings
        .insert((id.clone(), second.clone()), previous);

    assert!(matches!(
        state.act(Action::Subscriptions(SubscriptionsAction::FullCheckNode(
            id.clone(),
            first.clone()
        ))),
        Some(Job::Subscriptions(SubscriptionsJob::FullCheckNode(_, _)))
    ));
    assert_eq!(
        state.subscriptions.pings[&(id.clone(), first.clone())],
        PingResult::Pending
    );
    assert_eq!(
        state.subscriptions.pings[&(id.clone(), second.clone())],
        previous
    );
    state.reduce(WorkerEvent::Subscriptions(
        crate::worker::SubscriptionsEvent::FullCheck {
            subscription: id.clone(),
            result: Err(HelperCommandError::Client(ClientError::Closed)),
        },
    ));
    assert!(
        !state
            .subscriptions
            .pings
            .contains_key(&(id.clone(), first.clone()))
    );
    assert_eq!(
        state.subscriptions.pings[&(id.clone(), second.clone())],
        previous
    );
    assert!(!state.operations.pinging.contains(&id));

    state.act(Action::Subscriptions(SubscriptionsAction::FullCheckNode(
        id.clone(),
        first.clone(),
    )));
    state.reduce(WorkerEvent::Subscriptions(
        crate::worker::SubscriptionsEvent::FullCheck {
            subscription: id.clone(),
            result: Ok(vec![ProbeResult {
                node: first.clone(),
                outcome: ProbeOutcome::Works { millis: 76 },
            }]),
        },
    ));
    assert_eq!(
        state.subscriptions.pings[&(id.clone(), first.clone())],
        PingResult::Works(Duration::from_millis(76))
    );
    assert_eq!(
        state.subscriptions.pings[&(id.clone(), second.clone())],
        previous
    );

    state.act(Action::Subscriptions(SubscriptionsAction::FullCheckNode(
        id.clone(),
        first.clone(),
    )));
    state.config.subscriptions[0]
        .nodes
        .retain(|node| node.id != first);
    state.reduce(WorkerEvent::Config {
        generation: 1,
        config: state.config.clone(),
    });
    state.reduce(WorkerEvent::Subscriptions(
        crate::worker::SubscriptionsEvent::FullCheck {
            subscription: id.clone(),
            result: Ok(vec![ProbeResult {
                node: first.clone(),
                outcome: ProbeOutcome::Fails,
            }]),
        },
    ));
    assert!(!state.subscriptions.pings.contains_key(&(id.clone(), first)));
    assert_eq!(state.subscriptions.pings[&(id.clone(), second)], previous);
    assert!(!state.operations.pinging.contains(&id));
}

#[test]
fn full_check_runs_while_connected_and_maps_outcomes() {
    let mut state = state_for_auto_connect();
    let id = SubscriptionId::new("1");
    let mut second = state.config.subscriptions[0].nodes[0].clone();
    second.id = NodeId::new("second");
    state.config.subscriptions[0].nodes.push(second);
    state.status.state = ConnectionState::Connected;
    assert!(!state.can_ping());
    assert!(state.can_full_check());
    assert!(matches!(
        state.act(Action::Subscriptions(SubscriptionsAction::FullCheck(
            id.clone()
        ))),
        Some(Job::Subscriptions(SubscriptionsJob::FullCheck(_)))
    ));
    assert_eq!(
        state.subscriptions.pings[&(id.clone(), NodeId::new("node"))],
        PingResult::Pending
    );
    assert_eq!(
        state.subscriptions.pings[&(id.clone(), NodeId::new("second"))],
        PingResult::Pending
    );
    assert!(
        state
            .act(Action::Subscriptions(SubscriptionsAction::FullCheck(
                id.clone()
            )))
            .is_none()
    );
    state.reduce(WorkerEvent::Subscriptions(
        crate::worker::SubscriptionsEvent::FullCheck {
            subscription: id.clone(),
            result: Ok(vec![
                ProbeResult {
                    node: NodeId::new("node"),
                    outcome: ProbeOutcome::Works { millis: 85 },
                },
                ProbeResult {
                    node: NodeId::new("second"),
                    outcome: ProbeOutcome::Fails,
                },
                ProbeResult {
                    node: NodeId::new("removed"),
                    outcome: ProbeOutcome::Unresolved,
                },
            ]),
        },
    ));
    assert_eq!(
        state.subscriptions.pings[&(id.clone(), NodeId::new("node"))],
        PingResult::Works(Duration::from_millis(85))
    );
    assert_eq!(
        state.subscriptions.pings[&(id.clone(), NodeId::new("second"))],
        PingResult::Fails
    );
    assert!(
        !state
            .subscriptions
            .pings
            .contains_key(&(id.clone(), NodeId::new("removed")))
    );
    assert!(!state.operations.pinging.contains(&id));
}

#[test]
fn full_check_clears_missing_results_and_pending_on_error() {
    let mut state = state_for_auto_connect();
    let id = SubscriptionId::new("1");
    let mut second = state.config.subscriptions[0].nodes[0].clone();
    second.id = NodeId::new("second");
    state.config.subscriptions[0].nodes.push(second);
    state.act(Action::Subscriptions(SubscriptionsAction::FullCheck(
        id.clone(),
    )));
    state.reduce(WorkerEvent::Subscriptions(
        crate::worker::SubscriptionsEvent::FullCheck {
            subscription: id.clone(),
            result: Ok(vec![ProbeResult {
                node: NodeId::new("node"),
                outcome: ProbeOutcome::Unresolved,
            }]),
        },
    ));
    assert_eq!(
        state.subscriptions.pings[&(id.clone(), NodeId::new("node"))],
        PingResult::Unresolved
    );
    assert!(
        !state
            .subscriptions
            .pings
            .contains_key(&(id.clone(), NodeId::new("second")))
    );
    state.act(Action::Subscriptions(SubscriptionsAction::FullCheck(
        id.clone(),
    )));
    state.reduce(WorkerEvent::Subscriptions(
        crate::worker::SubscriptionsEvent::FullCheck {
            subscription: id.clone(),
            result: Err(HelperCommandError::Client(ClientError::Helper(
                HelperError::new(ErrorCode::Busy, ""),
            ))),
        },
    ));
    assert!(
        !state
            .subscriptions
            .pings
            .contains_key(&(id.clone(), NodeId::new("node")))
    );
    assert!(!state.operations.pinging.contains(&id));
    assert_eq!(
        state.operation_error.as_deref(),
        Some(tr!("full-check-busy")).as_deref()
    );

    state.act(Action::Subscriptions(SubscriptionsAction::FullCheck(
        id.clone(),
    )));
    state.reduce(WorkerEvent::Subscriptions(
        crate::worker::SubscriptionsEvent::FullCheck {
            subscription: id.clone(),
            result: Err(HelperCommandError::Client(ClientError::Closed)),
        },
    ));
    assert_eq!(
        state.operation_error.as_deref(),
        Some(
            errors::helper_command(
                crate::i18n::language(),
                &HelperCommandError::Client(ClientError::Closed)
            )
            .as_str()
        )
    );
    assert!(
        !state
            .subscriptions
            .pings
            .contains_key(&(id, NodeId::new("second")))
    );
}

#[test]
fn best_ping_ignores_unanswered_nodes_and_chooses_smallest_answer() {
    let mut state = state_for_auto_connect();
    let id = SubscriptionId::new("1");
    let mut second = state.config.subscriptions[0].nodes[0].clone();
    second.id = NodeId::new("second");
    state.config.subscriptions[0].nodes.push(second);
    assert!(state.best_ping(&state.config.subscriptions[0]).is_none());
    state.subscriptions.pings.insert(
        (id.clone(), NodeId::new("node")),
        PingResult::Answered(Duration::from_millis(118)),
    );
    state.subscriptions.pings.insert(
        (id.clone(), NodeId::new("second")),
        PingResult::Works(Duration::from_millis(40)),
    );
    assert_eq!(
        state.best_ping(&state.config.subscriptions[0]),
        Some(Duration::from_millis(40))
    );
    state
        .subscriptions
        .pings
        .insert((id, NodeId::new("second")), PingResult::Fails);
    assert_eq!(
        state.best_ping(&state.config.subscriptions[0]),
        Some(Duration::from_millis(118))
    );
}

#[test]
fn update_all_associates_outcomes_with_subscription_ids() {
    let mut state = State::default();
    state.operations.update_all = true;
    state.reduce(WorkerEvent::Subscriptions(
        crate::worker::SubscriptionsEvent::UpdateAll {
            subscriptions: Ok(vec![
                (
                    SubscriptionId::new("2"),
                    Err(UpdateSubscriptionError::NotFound),
                ),
                (SubscriptionId::new("1"), Ok((subscription("1"), report()))),
            ]),
            lists: Ok(Vec::new()),
        },
    ));
    assert!(!state.operations.update_all);
    assert!(matches!(
        state.subscriptions.outcomes[&SubscriptionId::new("1")],
        UpdateOutcome::Success(_)
    ));
    assert!(matches!(
        state.subscriptions.outcomes[&SubscriptionId::new("2")],
        UpdateOutcome::Error(_)
    ));
    state.operations.update_all = true;
    state.reduce(WorkerEvent::Subscriptions(
        crate::worker::SubscriptionsEvent::UpdateAll {
            subscriptions: Err(StoreError::NoConfigDir),
            lists: Ok(Vec::new()),
        },
    ));
    assert!(!state.operations.update_all);
    assert!(state.operation_error.is_some());
}

#[test]
fn provider_announcement_in_translated_error_redacts_subscription_url() {
    let url = "https://sub.example.com/private-token";
    let mut subscription = subscription("1");
    subscription.url = url.into();
    let config = AppConfig {
        subscriptions: vec![subscription],
        ..AppConfig::default()
    };
    let error = UpdateSubscriptionError::Fetch {
        source: FetchError::Parse(ParseError::DeviceLimit {
            max_devices_reached: true,
            not_supported: false,
            announce: Some(format!("see {url}")),
        }),
        message: "CLI only".into(),
    };
    let text = redact(
        &config,
        &errors::update_subscription(crate::i18n::Language::Russian, &error),
    );
    assert!(!text.contains("private-token"));
    assert!(text.contains("https://sub.example.com/…"));
}

#[test]
fn add_failure_keeps_inputs_and_success_closes_and_expands() {
    let mut state = State::default();
    state.act(Action::Subscriptions(SubscriptionsAction::OpenAdd));
    state.subscriptions.add.as_mut().unwrap().url = "https://example.com/sub".into();
    assert!(matches!(
        state.act(Action::Subscriptions(SubscriptionsAction::SubmitAdd)),
        Some(Job::Subscriptions(SubscriptionsJob::Add { .. }))
    ));
    assert!(
        state
            .act(Action::Subscriptions(SubscriptionsAction::CancelAdd))
            .is_none()
    );
    assert!(state.subscriptions.add.is_some());
    state.reduce(WorkerEvent::Subscriptions(
        crate::worker::SubscriptionsEvent::Add(Err(AddFromUrlError::MissingHost)),
    ));
    let dialog = state.subscriptions.add.as_ref().unwrap();
    assert_eq!(dialog.url, "https://example.com/sub");
    assert!(!dialog.busy);
    assert!(dialog.error.is_some());
    state.reduce(WorkerEvent::Subscriptions(
        crate::worker::SubscriptionsEvent::Add(Ok((subscription("1"), report()))),
    ));
    assert!(state.subscriptions.add.is_none());
    assert!(
        state
            .subscriptions
            .expanded
            .contains(&SubscriptionId::new("1"))
    );
}

#[test]
fn add_dialog_validates_and_forwards_user_agent() {
    let mut state = State::default();
    state.act(Action::Subscriptions(SubscriptionsAction::OpenAdd));
    let dialog = state.subscriptions.add.as_mut().unwrap();
    dialog.url = "https://example.com/sub".into();
    dialog.user_agent.choice = UserAgentChoice::Custom;
    dialog.user_agent.custom = "НеASCII/1".into();
    assert!(
        state
            .act(Action::Subscriptions(SubscriptionsAction::SubmitAdd))
            .is_none()
    );
    assert!(matches!(
        state.subscriptions.add.as_ref().unwrap().error,
        Some(AddFromUrlError::Fetch {
            source: FetchError::InvalidUserAgent,
            ..
        })
    ));

    state.subscriptions.add.as_mut().unwrap().user_agent.custom = "  CustomClient/2  ".into();
    assert!(matches!(
        state.act(Action::Subscriptions(SubscriptionsAction::SubmitAdd)),
        Some(Job::Subscriptions(SubscriptionsJob::Add { options, .. })) if options.user_agent.as_deref() == Some("CustomClient/2")
    ));

    let mut state = State::default();
    state.act(Action::Subscriptions(SubscriptionsAction::OpenAdd));
    let dialog = state.subscriptions.add.as_mut().unwrap();
    dialog.url = "https://example.com/sub".into();
    dialog.user_agent.choice = UserAgentChoice::Happ;
    assert!(matches!(
        state.act(Action::Subscriptions(SubscriptionsAction::SubmitAdd)),
        Some(Job::Subscriptions(SubscriptionsJob::Add { options, .. }))
            if options.user_agent.as_deref() == Some(rosetun_core::HAPP_USER_AGENT)
    ));
}

#[test]
fn individual_update_and_remove_failures_clear_their_flags() {
    let mut state = State::default();
    let id = SubscriptionId::new("1");
    assert!(matches!(
        state.act(Action::Subscriptions(SubscriptionsAction::Update(
            id.clone()
        ))),
        Some(Job::Subscriptions(SubscriptionsJob::Update(_)))
    ));
    assert!(
        state
            .act(Action::Subscriptions(SubscriptionsAction::Update(
                id.clone()
            )))
            .is_none()
    );
    state.reduce(WorkerEvent::Subscriptions(
        crate::worker::SubscriptionsEvent::Update {
            id: id.clone(),
            result: Err(UpdateSubscriptionError::NotFound),
        },
    ));
    assert!(!state.subscription_busy(&id));
    state.act(Action::Subscriptions(SubscriptionsAction::RequestRemove(
        id.clone(),
    )));
    assert!(matches!(
        state.act(Action::Subscriptions(SubscriptionsAction::ConfirmRemove)),
        Some(Job::Subscriptions(SubscriptionsJob::Remove(_)))
    ));
    state.reduce(WorkerEvent::Subscriptions(
        crate::worker::SubscriptionsEvent::Remove {
            id,
            result: Err(RemoveSubscriptionError::SubscriptionNotFound),
        },
    ));
    assert!(!state.operations.removing);
    assert!(state.subscriptions.remove.as_ref().unwrap().error.is_some());
}

#[test]
fn provider_controlled_labels_cannot_echo_subscription_urls() {
    let mut state = State::default();
    state.config.subscriptions.push(subscription("1"));
    assert_eq!(
        state.text("🇩🇪 https://example.com/secret-path\nnext"),
        "[DE] https://example.com/…\nnext"
    );
}

fn open_link(state: &mut State, link: &str) -> Option<Job> {
    state.act(Action::Subscriptions(SubscriptionsAction::OpenLink(
        OpenedLink(link.to_owned()),
    )))
}

#[test]
fn an_opened_link_fills_the_add_dialog_and_adds_nothing() {
    let mut state = state_with_subscriptions();
    assert!(
        open_link(
            &mut state,
            "rosetun://add/https://other.example.com/sub#Example"
        )
        .is_none()
    );

    let dialog = state.subscriptions.add.as_ref().unwrap();
    assert_eq!(dialog.url, "https://other.example.com/sub");
    assert_eq!(dialog.name, "Example");
    assert_eq!(dialog.from_link.as_deref(), Some("other.example.com"));
    assert!(!dialog.link_error && !dialog.busy);
    assert_eq!(state.config.subscriptions.len(), 3);
}

#[test]
fn a_link_to_an_added_subscription_only_shows_it() {
    let mut state = state_with_subscriptions();
    state.screen = Screen::Settings;

    assert!(open_link(&mut state, "rosetun://add/https://example.com/secret-path").is_none());
    let id = SubscriptionId::new("1");
    assert!(state.subscriptions.add.is_none());
    assert_eq!(state.screen, Screen::Connection);
    assert!(state.subscriptions.expanded.contains(&id));
    assert_eq!(state.subscriptions.reveal_card, Some(id));
    state.act(Action::Subscriptions(SubscriptionsAction::RevealDone));
    assert_eq!(state.subscriptions.reveal_card, None);
}

#[test]
fn an_opened_link_does_not_replace_an_open_add_dialog() {
    let mut state = state_with_subscriptions();
    state.act(Action::Subscriptions(SubscriptionsAction::OpenAdd));
    state.subscriptions.add.as_mut().unwrap().url = "typed.example.com/sub".into();

    assert!(
        open_link(
            &mut state,
            "rosetun://add/https://other.example.com/sub#Example"
        )
        .is_none()
    );
    let dialog = state.subscriptions.add.as_ref().unwrap();
    assert_eq!(dialog.url, "typed.example.com/sub");
    assert!(dialog.name.is_empty() && dialog.from_link.is_none());
}

#[test]
fn a_bad_link_opens_an_empty_dialog_with_an_error() {
    for link in ["rosetun://connect/x", "rosetun://add/", ""] {
        let mut state = state_with_subscriptions();
        assert!(open_link(&mut state, link).is_none(), "{link}");

        let dialog = state.subscriptions.add.as_ref().unwrap();
        assert!(dialog.link_error, "{link}");
        assert!(
            dialog.url.is_empty() && dialog.from_link.is_none(),
            "{link}"
        );
    }
}

#[test]
fn a_link_opened_before_the_settings_load_waits_for_them() {
    let mut state = State::default();
    assert!(open_link(&mut state, "rosetun://add/https://other.example.com/sub").is_none());
    assert!(state.subscriptions.add.is_none());

    state.reduce(WorkerEvent::Config {
        generation: 1,
        config: AppConfig::default(),
    });
    assert_eq!(
        state.subscriptions.add.as_ref().unwrap().url,
        "https://other.example.com/sub"
    );
}
#[test]
fn manual_proxy_submission_and_edit_keep_the_credentials() {
    let mut state = State {
        config_ready: true,
        ..Default::default()
    };
    let node = rosetun_core::parse_proxy_uri(
        "https://fixture-user:fixture-password@proxy.example.com:443#Example",
    )
    .unwrap();
    let mut dialog = AddDialog {
        proxy_tab: true,
        ..AddDialog::default()
    };
    dialog.set_proxy(node.clone());
    state.subscriptions.add = Some(dialog);
    let Some(Job::Subscriptions(SubscriptionsJob::SaveProxy(None, submitted, None))) =
        state.act(Action::Subscriptions(SubscriptionsAction::SubmitAdd))
    else {
        panic!("expected proxy save")
    };
    assert_eq!(*submitted, node);
    assert!(state.subscriptions.add.as_ref().unwrap().busy);
    state.subscriptions.add = None;
    let mut subscription = subscription("1");
    subscription.url = "local-proxy://1".into();
    subscription.nodes = vec![node.clone()];
    state.config.subscriptions.push(subscription);
    state.act(Action::Subscriptions(SubscriptionsAction::RequestRename(
        SubscriptionId::new("1"),
    )));
    let dialog = state.subscriptions.add.as_ref().unwrap();
    assert_eq!(dialog.proxy.as_ref(), Some(&node));
    assert_eq!(dialog.editing_proxy, Some(SubscriptionId::new("1")));
}

#[test]
fn import_tabs_keep_independent_drafts_and_submit_the_selected_kind() {
    let mut state = State {
        config_ready: true,
        ..Default::default()
    };
    let mut dialog = AddDialog {
        url: "https://example.com/subscription".into(),
        name: "Subscription draft".into(),
        ..Default::default()
    };
    assert!(dialog.select_proxy_tab(true));
    dialog.set_proxy(
        rosetun_core::parse_proxy_uri(
            "https://fixture-user:fixture-password@proxy.example.com:443#Proxy",
        )
        .unwrap(),
    );
    dialog.proxy_uri = "socks5://192.0.2.1:1080".into();
    let saved_proxy = dialog.proxy.clone();
    assert!(dialog.select_proxy_tab(false));
    assert_eq!(dialog.url, "https://example.com/subscription");
    assert_eq!(dialog.name, "Subscription draft");
    assert_eq!(dialog.proxy, saved_proxy);
    assert_eq!(dialog.proxy_uri, "socks5://192.0.2.1:1080");
    state.subscriptions.add = Some(dialog);
    assert!(matches!(
        state.act(Action::Subscriptions(SubscriptionsAction::SubmitAdd)),
        Some(Job::Subscriptions(SubscriptionsJob::Add { .. }))
    ));
    let dialog = state.subscriptions.add.as_mut().unwrap();
    assert!(!dialog.select_proxy_tab(true));
    dialog.busy = false;
    assert!(dialog.select_proxy_tab(true));
    assert_eq!(dialog.proxy, saved_proxy);
    assert!(matches!(
        state.act(Action::Subscriptions(SubscriptionsAction::SubmitAdd)),
        Some(Job::Subscriptions(SubscriptionsJob::SaveProxy(
            None,
            _,
            None
        )))
    ));
}

fn proxy_dialog_state(uri: &str) -> State {
    let mut state = State {
        config_ready: true,
        ..Default::default()
    };
    let mut dialog = AddDialog {
        proxy_tab: true,
        ..AddDialog::default()
    };
    dialog.set_proxy(rosetun_core::parse_proxy_uri(uri).unwrap());
    state.subscriptions.add = Some(dialog);
    state
}

#[test]
fn the_proxy_port_must_be_plain_digits_from_1_to_65535() {
    for (text, valid) in [
        ("", false),
        ("0", false),
        ("65536", false),
        ("80a", false),
        (" 8080 ", false),
        ("-1", false),
        ("+80", false),
        ("1", true),
        ("65535", true),
        ("8080", true),
    ] {
        let mut state = proxy_dialog_state("http://192.0.2.10:3128");
        state.subscriptions.add.as_mut().unwrap().proxy_port = text.into();
        assert_eq!(
            state.subscriptions.add.as_ref().unwrap().proxy_ready(),
            valid,
            "ready with {text:?}"
        );
        let job = state.act(Action::Subscriptions(SubscriptionsAction::SubmitAdd));
        let dialog = state.subscriptions.add.as_ref().unwrap();
        if valid {
            let Some(Job::Subscriptions(SubscriptionsJob::SaveProxy(None, node, None))) = job
            else {
                panic!("a port of {text:?} should save");
            };
            assert_eq!(node.port.to_string(), text);
            assert!(dialog.busy);
        } else {
            assert!(job.is_none(), "a port of {text:?} must not save");
            assert!(!dialog.busy);
            assert!(matches!(dialog.error, Some(AddFromUrlError::Proxy)));
        }
    }
}

#[test]
fn a_bad_port_draft_leaves_the_last_good_port_in_the_node() {
    let mut state = proxy_dialog_state("http://192.0.2.10:3128");
    let dialog = state.subscriptions.add.as_mut().unwrap();
    dialog.proxy_port = "70000".into();
    assert!(!dialog.proxy_ready());
    assert_eq!(dialog.proxy.as_ref().unwrap().port, 3128);
}

#[test]
fn filling_from_a_link_sets_protocol_server_port_login_and_the_port_draft() {
    for (uri, server, port, user, tls, socks) in [
        (
            "socks5://fixture-user:fixture-password@192.0.2.10:1080",
            "192.0.2.10",
            1080,
            "fixture-user",
            false,
            true,
        ),
        (
            "https://fixture-user:fixture-password@proxy.example.com:8443",
            "proxy.example.com",
            8443,
            "fixture-user",
            true,
            false,
        ),
        (
            "socks5://fixture-user:fixture-password@[2001:db8::1]:1081",
            "2001:db8::1",
            1081,
            "fixture-user",
            false,
            true,
        ),
    ] {
        let mut dialog = AddDialog::default();
        assert!(dialog.select_proxy_tab(true));
        dialog.proxy_uri = format!("  {uri} ");
        dialog.error = Some(AddFromUrlError::Proxy);
        dialog.fill_from_proxy_uri();
        let node = dialog.proxy.as_ref().unwrap();
        assert_eq!(node.server, server);
        assert_eq!(node.port, port);
        assert_eq!(dialog.proxy_port, port.to_string());
        assert_eq!(
            matches!(node.stream.tls, rosetun_config::TlsMode::Tls(_)),
            tls
        );
        assert_eq!(matches!(node.outbound, Outbound::Socks5(_)), socks);
        let (Outbound::Http(credentials) | Outbound::Socks5(credentials)) = &node.outbound else {
            panic!("a proxy keeps a proxy outbound");
        };
        assert_eq!(credentials.username, user);
        assert_eq!(credentials.password, "fixture-password");
        assert!(dialog.proxy_uri.is_empty());
        assert!(dialog.error.is_none());
        assert!(dialog.proxy_ready());
    }
}

#[test]
fn filling_from_a_link_keeps_the_name_typed_unless_the_link_names_one() {
    let mut dialog = AddDialog::default();
    assert!(dialog.select_proxy_tab(true));
    dialog.proxy.as_mut().unwrap().name = "Office".into();
    dialog.proxy_uri = "socks5://192.0.2.10:1080".into();
    dialog.fill_from_proxy_uri();
    assert_eq!(dialog.proxy.as_ref().unwrap().name, "Office");
    dialog.proxy_uri = "socks5://192.0.2.10:1080#Backup".into();
    dialog.fill_from_proxy_uri();
    assert_eq!(dialog.proxy.as_ref().unwrap().name, "Backup");
}

#[test]
fn a_bad_link_shows_an_error_and_touches_no_field() {
    for uri in [
        "socks5://192.0.2.10",
        "ftp://192.0.2.10:21",
        "not a link",
        "http://:80",
    ] {
        let mut dialog = AddDialog::default();
        assert!(dialog.select_proxy_tab(true));
        dialog.proxy.as_mut().unwrap().server = "198.51.100.7".into();
        dialog.proxy.as_mut().unwrap().name = "Office".into();
        dialog.proxy_port = "9999".into();
        dialog.proxy_uri = uri.into();
        let before = dialog.proxy.clone();
        dialog.fill_from_proxy_uri();
        assert!(
            matches!(dialog.error, Some(AddFromUrlError::Proxy)),
            "{uri}"
        );
        assert_eq!(dialog.proxy, before, "{uri}");
        assert_eq!(dialog.proxy_port, "9999", "{uri}");
        assert_eq!(dialog.proxy_uri, uri, "the link stays to be corrected");
    }
}

#[test]
fn editing_a_manual_proxy_fills_every_field_and_keeps_its_id_and_selection() {
    let mut state = State {
        config_ready: true,
        ..Default::default()
    };
    let node = rosetun_core::parse_proxy_uri(
        "https://fixture-user:fixture-password@proxy.example.com:8443#Example",
    )
    .unwrap();
    let mut proxy = subscription("7");
    proxy.url = "local-proxy://7".into();
    proxy.name = "Example".into();
    proxy.nodes = vec![node.clone()];
    state.config.subscriptions.push(proxy);
    state.config.active = Some(Selection {
        subscription: SubscriptionId::new("7"),
        node: node.id.clone(),
    });
    state.act(Action::Subscriptions(SubscriptionsAction::RequestRename(
        SubscriptionId::new("7"),
    )));
    let dialog = state.subscriptions.add.as_ref().unwrap();
    assert!(dialog.proxy_tab);
    assert_eq!(dialog.editing_proxy, Some(SubscriptionId::new("7")));
    assert_eq!(dialog.proxy.as_ref(), Some(&node));
    assert_eq!(dialog.proxy_port, "8443");
    assert!(dialog.proxy_ready());
    let Some(Job::Subscriptions(SubscriptionsJob::SaveProxy(Some(id), saved, None))) =
        state.act(Action::Subscriptions(SubscriptionsAction::SubmitAdd))
    else {
        panic!("expected the edit to save");
    };
    assert_eq!(id, SubscriptionId::new("7"));
    assert_eq!(saved.id, node.id);
    assert_eq!(
        state
            .config
            .active
            .as_ref()
            .map(|selection| &selection.node),
        Some(&node.id)
    );
}

#[test]
fn a_new_proxy_form_starts_with_the_default_port_in_its_draft() {
    let mut dialog = AddDialog::default();
    assert!(dialog.select_proxy_tab(true));
    assert_eq!(dialog.proxy_port, "8080");
    assert_eq!(dialog.proxy.as_ref().unwrap().port, 8080);
    assert!(!dialog.proxy_ready(), "the server is still empty");
}
