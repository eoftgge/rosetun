use super::*;

impl WorkerDispatcher {
    pub(crate) fn save_favorites(&self, items: rosetun_core::Favorites) {
        self.spawn_complete("rosetun-favorites", move |store| {
            let saved = rosetun_core::set_favorites(store, &items)
                .ok()
                .map(|()| items);
            WorkerEvent::Subscriptions(SubscriptionsEvent::FavoritesSaved(saved))
        });
    }

    pub(crate) fn save_proxy(
        &self,
        id: Option<SubscriptionId>,
        node: Node,
        via: Option<rosetun_config::Selection>,
    ) {
        self.spawn_complete("rosetun-save-proxy", move |store| {
            let result = rosetun_core::save_proxy(store, id.as_ref(), node).and_then(
                |(mut saved, report)| {
                    if let Err(error) =
                        rosetun_core::set_subscription_via(store, &saved.id, via.clone())
                    {
                        tracing::warn!(%error, "could not save proxy first hop");
                        return Err(rosetun_core::AddFromUrlError::Proxy);
                    }
                    saved.via = via;
                    Ok((saved, report))
                },
            );
            WorkerEvent::Subscriptions(SubscriptionsEvent::Add(result))
        });
    }

    pub(crate) fn import_config(&self, body: String, name: Option<String>, default_name: String) {
        self.spawn_complete("rosetun-import-config", move |store| {
            let result = rosetun_core::import_local_subscription(
                store,
                body.as_bytes(),
                name,
                &default_name,
            );
            log_subscription("import", &result);
            WorkerEvent::Subscriptions(SubscriptionsEvent::Add(result))
        });
    }

    pub(crate) fn pick_config_file(&self) {
        let title = tr!("import-pick-file-title");
        let filter_name = tr!("import-file-filter");
        self.spawn_complete("rosetun-pick-config", move |_| {
            const LIMIT: u64 = 4 * 1024 * 1024;
            let filter = crate::file_dialog::Filter {
                name: &filter_name,
                extensions: &["json", "conf", "txt"],
            };
            let picked = match crate::file_dialog::pick_file(&title, Some(filter)) {
                Ok(Some(path)) => path,
                Ok(None) => {
                    return WorkerEvent::Subscriptions(SubscriptionsEvent::ConfigFilePicked(Ok(
                        None,
                    )));
                }
                Err(_) => {
                    return WorkerEvent::Subscriptions(SubscriptionsEvent::ConfigFilePicked(Err(
                        RulesTransferError::FileDialogUnavailable,
                    )));
                }
            };
            let file_name = picked
                .file_stem()
                .and_then(|s| s.to_str())
                .unwrap_or_default()
                .to_owned();
            let result = fs::metadata(&picked)
                .ok()
                .filter(|meta| meta.len() <= LIMIT)
                .and_then(|_| fs::read_to_string(&picked).ok())
                .map(|content| Some((file_name, content)))
                .ok_or(RulesTransferError::Io);
            WorkerEvent::Subscriptions(SubscriptionsEvent::ConfigFilePicked(result))
        });
    }
    pub(crate) fn select_node(&self, subscription: SubscriptionId, node: NodeId) {
        self.spawn_complete("rosetun-select-node", move |store| {
            WorkerEvent::Connection(ConnectionEvent::SelectNode(select_node(
                store,
                &subscription,
                &node,
            )))
        });
    }

    pub(crate) fn add(&self, input: String, options: AddOptions) {
        self.spawn_complete("rosetun-add", move |store| {
            let result = prepare_subscription(store, &input, options).and_then(|prepared| {
                add_prepared_subscription(store, prepared, Timeouts::default())
            });
            log_subscription("add", &result);
            WorkerEvent::Subscriptions(SubscriptionsEvent::Add(result))
        });
    }

    pub(crate) fn update(&self, id: SubscriptionId) {
        self.spawn_complete("rosetun-update", move |store| {
            let result = update_subscription(store, &id, Timeouts::default());
            log_subscription("update", &result);
            WorkerEvent::Subscriptions(SubscriptionsEvent::Update { id, result })
        });
    }

    pub(crate) fn update_list(&self, id: ListId) {
        self.spawn_complete("rosetun-update-list", move |store| {
            let result = update_list(store, &id, None, Timeouts::default());
            if let Err(error) = &result {
                log_list_error("update", error);
            }
            WorkerEvent::Lists(ListsEvent::UpdateList {
                id,
                result,
                manual: false,
            })
        });
    }

    pub(crate) fn ping(&self, id: SubscriptionId, node: Option<NodeId>) {
        self.spawn_task("rosetun-ping", move |publisher| {
            let subscription = publisher.store.load().ok().and_then(|config| {
                config
                    .subscriptions
                    .into_iter()
                    .find(|subscription| subscription.id == id)
            });
            if let Some(subscription) = subscription {
                let nodes = check_nodes(&subscription, node.as_ref());
                let (tcp_nodes, unsupported) = ping_targets(&nodes);
                for node in unsupported {
                    emit(
                        &publisher.tx,
                        &publisher.repaint,
                        WorkerEvent::Subscriptions(SubscriptionsEvent::Ping {
                            subscription: id.clone(),
                            node: node.id.clone(),
                            result: Ping::Unsupported,
                        }),
                    );
                }
                let targets: Vec<_> = tcp_nodes
                    .iter()
                    .map(|node| (node.server.clone(), node.port))
                    .collect();
                if !targets.is_empty() {
                    ping_all(&targets, PING_PARALLEL, PING_TIMEOUT, |index, result| {
                        emit(
                            &publisher.tx,
                            &publisher.repaint,
                            WorkerEvent::Subscriptions(SubscriptionsEvent::Ping {
                                subscription: id.clone(),
                                node: tcp_nodes[index].id.clone(),
                                result,
                            }),
                        );
                    });
                }
            }
            emit(
                &publisher.tx,
                &publisher.repaint,
                WorkerEvent::Subscriptions(SubscriptionsEvent::PingDone(id)),
            );
        });
    }

    pub(crate) fn full_check(&self, id: SubscriptionId, node: Option<NodeId>) {
        self.spawn_complete("rosetun-full-check", move |store| {
            let result = store
                .load()
                .map_err(HelperCommandError::Store)
                .and_then(|config| {
                    let Some(subscription) = config.subscriptions.iter().find(|sub| sub.id == id)
                    else {
                        return Ok(Vec::new());
                    };
                    let nodes = check_nodes(subscription, node.as_ref())
                        .into_iter()
                        .take(MAX_PROBE_NODES)
                        .cloned()
                        .collect();
                    let via = rosetun_core::subscription_via_node(&config, subscription).cloned();
                    let request = ProbeRequest {
                        nodes,
                        via,
                        settings: config.settings.clone(),
                        url: config.interface.delay_url.clone(),
                    };
                    if request.nodes.is_empty() {
                        return Ok(Vec::new());
                    }
                    with_helper(|client| client.probe_nodes(request))
                });
            WorkerEvent::Subscriptions(SubscriptionsEvent::FullCheck {
                subscription: id,
                result,
            })
        });
    }

    pub(crate) fn update_all(&self) {
        self.spawn_complete("rosetun-update-all", move |store| {
            let result = update_all(store, Timeouts::default());
            match &result {
                Ok(results) => {
                    for (_, outcome) in results {
                        log_subscription("update all", outcome);
                    }
                }
                Err(error) => log_subscription_error("update all", error),
            }

            let list_result = update_all_lists(store, Timeouts::default());
            match &list_result {
                Ok(results) => {
                    for (_, outcome) in results {
                        if let Err(error) = outcome {
                            log_list_error("update all", error);
                        }
                    }
                }
                Err(error) => log_list_error("update all", error),
            }

            WorkerEvent::Subscriptions(SubscriptionsEvent::UpdateAll {
                subscriptions: result,
                lists: list_result,
            })
        });
    }

    pub(crate) fn remove(&self, id: SubscriptionId) {
        self.spawn_complete("rosetun-remove", move |store| {
            let result = remove_subscription(store, &id);
            if let Err(error) = &result {
                log_subscription_error("remove", error);
            }
            WorkerEvent::Subscriptions(SubscriptionsEvent::Remove { id, result })
        });
    }

    pub(crate) fn rename_subscription(
        &self,
        id: SubscriptionId,
        name: String,
        user_agent: Option<String>,
    ) {
        self.spawn_complete("rosetun-rename-subscription", move |store| {
            let result = update_subscription_settings(store, &id, &name, user_agent.as_deref());
            if let Err(error) = &result {
                log_subscription_error("rename", error);
            }
            WorkerEvent::Subscriptions(SubscriptionsEvent::RenameSubscription(result))
        });
    }

    pub(crate) fn move_subscription(&self, id: SubscriptionId, to_index: usize) {
        self.spawn_complete("rosetun-move-subscription", move |store| {
            let result = move_subscription(store, &id, to_index);
            if let Err(error) = &result {
                log_subscription_error("move", error);
            }
            WorkerEvent::Subscriptions(SubscriptionsEvent::MoveSubscription(result))
        });
    }

    pub(crate) fn answer_options(
        &self,
        id: SubscriptionId,
        names: Vec<String>,
        choice: rosetun_config::OptionChoice,
    ) {
        self.spawn_complete("rosetun-answer-options", move |store| {
            let result = rosetun_core::answer_unknown_options(store, &id, &names, choice);
            if let Err(error) = &result {
                log_subscription_error("answer options", error);
            }
            WorkerEvent::Subscriptions(SubscriptionsEvent::AnswerOptions(result.map(|_| ())))
        });
    }

    pub(crate) fn return_servers(&self, id: SubscriptionId, names: Vec<String>) {
        self.spawn_complete("rosetun-return-servers", move |store| {
            // The servers are gone from the settings, so only a new fetch brings them back.
            let result = rosetun_core::answer_unknown_options(
                store,
                &id,
                &names,
                rosetun_config::OptionChoice::Keep,
            )
            .map_err(|error| match error {
                rosetun_core::AnswerOptionsError::Store(error) => error.into(),
                rosetun_core::AnswerOptionsError::NotFound
                | rosetun_core::AnswerOptionsError::UnknownName => {
                    rosetun_core::UpdateSubscriptionError::NotFound
                }
            })
            .and_then(|_| update_subscription(store, &id, Timeouts::default()));
            log_subscription("update", &result);
            WorkerEvent::Subscriptions(SubscriptionsEvent::Update { id, result })
        });
    }
}

fn check_nodes<'a>(subscription: &'a Subscription, selected: Option<&NodeId>) -> Vec<&'a Node> {
    subscription
        .nodes
        .iter()
        .filter(|node| selected.is_none_or(|id| &node.id == id))
        .collect()
}

fn ping_targets<'a>(nodes: &[&'a Node]) -> (Vec<&'a Node>, Vec<&'a Node>) {
    nodes.iter().copied().partition(|node| {
        !matches!(
            &node.outbound,
            rosetun_config::Outbound::Hysteria2(_)
                | rosetun_config::Outbound::Tuic(_)
                | rosetun_config::Outbound::WireGuard(_)
        )
    })
}

fn log_subscription(
    operation: &str,
    result: &Result<(Subscription, rosetun_core::UpdateReport), impl std::fmt::Display>,
) {
    match result {
        Ok((_, report)) => {
            // The lines hold counts, reasons and names of options, never their values.
            for line in rosetun_core::skipped_lines(&report.skipped, &report.unsupported_protocols)
            {
                tracing::info!(operation, "subscription records left out: {line}");
            }
        }
        Err(error) => log_subscription_error(operation, error),
    }
}

fn log_subscription_error(operation: &str, error: &impl std::fmt::Display) {
    let message = without_urls(&error.to_string());
    tracing::warn!(operation, error = %message, "subscription operation failed");
}

pub(super) fn log_list_error(operation: &str, error: &impl std::fmt::Display) {
    let message = without_urls(&error.to_string());
    tracing::warn!(operation, error = %message, "list operation failed");
}

fn without_urls(message: &str) -> String {
    message
        .split_whitespace()
        .map(|word| if word.contains("://") { "[URL]" } else { word })
        .collect::<Vec<_>>()
        .join(" ")
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn check_nodes_selects_one_node_or_all_and_skips_removed_nodes() {
        let first = Node {
            id: NodeId::new("first"),
            name: "First".into(),
            server: "127.0.0.1".into(),
            port: 443,
            outbound: rosetun_config::Outbound::Vless(rosetun_config::VlessParams {
                uuid: "00000000-0000-0000-0000-000000000000".into(),
                flow: None,
            }),
            stream: Default::default(),
            raw: None,
        };
        let mut second = first.clone();
        second.id = NodeId::new("second");
        let subscription = Subscription {
            id: SubscriptionId::new("test"),
            name: "Test".into(),
            url: "https://example.com/sub".into(),
            nodes: vec![first, second],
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
        };
        assert_eq!(check_nodes(&subscription, None).len(), 2);
        assert_eq!(
            check_nodes(&subscription, Some(&NodeId::new("second")))[0].id,
            NodeId::new("second")
        );
        assert!(check_nodes(&subscription, Some(&NodeId::new("removed"))).is_empty());
    }

    #[test]
    fn hysteria2_is_excluded_from_tcp_ping_without_dropping_vless() {
        let tcp = Node {
            id: NodeId::new("tcp"),
            name: "TCP".into(),
            server: "192.0.2.1".into(),
            port: 443,
            outbound: rosetun_config::Outbound::Vless(rosetun_config::VlessParams {
                uuid: "11111111-1111-1111-1111-111111111111".into(),
                flow: None,
            }),
            stream: Default::default(),
            raw: None,
        };
        let mut udp = tcp.clone();
        udp.id = NodeId::new("udp");
        udp.outbound = rosetun_config::Outbound::Hysteria2(rosetun_config::Hysteria2Params {
            password: "test-secret".into(),
            obfs_password: None,
            port_ranges: Vec::new(),
            up_mbps: None,
            down_mbps: None,
        });
        let mut tuic = tcp.clone();
        tuic.id = NodeId::new("tuic");
        tuic.outbound = rosetun_config::Outbound::Tuic(rosetun_config::TuicParams {
            uuid: "11111111-1111-4111-8111-111111111111".into(),
            password: "test-secret".into(),
            congestion_control: None,
            udp_relay_mode: None,
            zero_rtt_handshake: false,
            heartbeat: None,
            disable_sni: false,
        });
        let mut anytls = tcp.clone();
        anytls.id = NodeId::new("anytls");
        anytls.outbound = rosetun_config::Outbound::AnyTls(rosetun_config::AnyTlsParams {
            password: "test-secret".into(),
            idle_session_check_interval: None,
            idle_session_timeout: None,
            min_idle_session: None,
        });
        let mut wireguard = tcp.clone();
        wireguard.id = NodeId::new("wireguard");
        wireguard.outbound = rosetun_config::Outbound::WireGuard(rosetun_config::WireGuardParams {
            private_key: "AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA=".into(),
            public_key: "AQEBAQEBAQEBAQEBAQEBAQEBAQEBAQEBAQEBAQEBAQE=".into(),
            pre_shared_key: None,
            address: vec!["10.0.0.2/32".into()],
            mtu: None,
            reserved: None,
            persistent_keepalive: None,
        });
        let (targets, unsupported) = ping_targets(&[&udp, &tuic, &wireguard, &tcp, &anytls]);
        assert_eq!(targets.len(), 2);
        assert_eq!(targets[0].id, tcp.id);
        assert_eq!(targets[1].id, anytls.id);
        assert_eq!(unsupported.len(), 3);
        assert_eq!(unsupported[0].id, udp.id);
        assert_eq!(unsupported[1].id, tuic.id);
        assert_eq!(unsupported[2].id, wireguard.id);
    }

    #[test]
    fn subscription_errors_do_not_log_urls_or_tokens() {
        assert_eq!(
            without_urls(
                "request failed for happ://add/https://example.com/sub?token=secret: timeout"
            ),
            "request failed for [URL] timeout"
        );
        assert_eq!(
            without_urls("subscription does not exist"),
            "subscription does not exist"
        );
    }
}
