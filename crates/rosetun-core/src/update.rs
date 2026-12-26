use std::cmp::Reverse;
use std::collections::{BTreeMap, BTreeSet};

use rosetun_config::{AppConfig, NodeId, OptionChoice, SubscriptionId, UnknownOption};
use rosetun_subscription::{HappRouting, Parsed, SkipReason, Skipped, protocol_display_name};

#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct UnsupportedProtocolCounts {
    /// Known unsupported protocols sorted by count descending, then name ascending.
    pub protocols: Vec<(String, usize)>,
    /// Unsupported protocol entries whose scheme was absent or unrecognised.
    pub other: usize,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct UpdateReport {
    pub added: usize,
    pub removed: usize,
    pub retained: usize,
    pub selection_cleared: bool,
    pub skipped: BTreeMap<SkipReason, usize>,
    pub unsupported_protocols: UnsupportedProtocolCounts,
    pub notices: Vec<String>,
    pub routing: Option<Box<HappRouting>>,
}

pub fn group_skipped(skipped: &[Skipped]) -> BTreeMap<SkipReason, usize> {
    let mut grouped = BTreeMap::new();
    for entry in skipped {
        *grouped.entry(entry.reason.clone()).or_default() += 1;
    }
    grouped
}

pub fn group_unsupported_protocols(skipped: &[Skipped]) -> UnsupportedProtocolCounts {
    let mut named: BTreeMap<&'static str, usize> = BTreeMap::new();
    let mut other = 0;
    for entry in skipped {
        if entry.reason != SkipReason::UnsupportedProtocol {
            continue;
        }
        match entry.scheme.as_deref().and_then(protocol_display_name) {
            Some(name) => *named.entry(name).or_default() += 1,
            None => other += 1,
        }
    }
    let mut protocols: Vec<(String, usize)> = named
        .into_iter()
        .map(|(name, count)| (name.to_owned(), count))
        .collect();
    protocols.sort_by(|left, right| {
        Reverse(left.1)
            .cmp(&Reverse(right.1))
            .then(left.0.cmp(&right.0))
    });
    UnsupportedProtocolCounts { protocols, other }
}

pub(crate) fn apply_update(
    config: &mut AppConfig,
    id: &SubscriptionId,
    mut parsed: Parsed,
    now_unix: u64,
) -> UpdateReport {
    let subscription = config
        .subscriptions
        .iter_mut()
        .find(|subscription| &subscription.id == id)
        .expect("apply_update requires an existing subscription");

    subscription.unknown_options = merge_unknown_options(
        std::mem::take(&mut subscription.unknown_options),
        parsed.unknown_options,
    );
    let left_out = left_out_nodes(&subscription.unknown_options);
    parsed.nodes.retain(|node| !left_out.contains(&node.id));

    let previous_ids: BTreeSet<_> = subscription
        .nodes
        .iter()
        .map(|node| node.id.as_str())
        .collect();
    let next_ids: BTreeSet<_> = parsed.nodes.iter().map(|node| node.id.as_str()).collect();

    let added = next_ids.difference(&previous_ids).count();
    let removed = previous_ids.difference(&next_ids).count();
    let retained = previous_ids.intersection(&next_ids).count();

    let selection_cleared = config.active.as_ref().is_some_and(|selection| {
        &selection.subscription == id && !next_ids.contains(selection.node.as_str())
    });

    let report = UpdateReport {
        added,
        removed,
        retained,
        selection_cleared,
        skipped: group_skipped(&parsed.skipped),
        unsupported_protocols: group_unsupported_protocols(&parsed.skipped),
        notices: parsed.meta.notices.clone(),
        routing: parsed.meta.routing.map(Box::new),
    };

    subscription.nodes = parsed.nodes;
    subscription.info = parsed.meta.info;
    subscription.update_interval_hours = parsed.meta.update_interval_hours;
    subscription.support_url = parsed.meta.support_url;
    subscription.web_page_url = parsed.meta.web_page_url;
    subscription.announce = parsed.meta.announce;
    subscription.notices = parsed.meta.notices;
    subscription.updated_at_unix = Some(now_unix);

    drop_missing_node_references(config, id);
    report
}

/// Bounds what a provider can add to the settings file.
const MAX_UNKNOWN_OPTIONS: usize = 64;

/// Keeps the answers, also for options that are gone for now, and adds the new
/// options unanswered.
fn merge_unknown_options(
    previous: Vec<UnknownOption>,
    mut found: BTreeMap<String, Vec<NodeId>>,
) -> Vec<UnknownOption> {
    let mut merged: Vec<UnknownOption> = previous
        .into_iter()
        .filter_map(|option| {
            let nodes = found.remove(&option.name).unwrap_or_default();
            (option.choice != OptionChoice::Ask || !nodes.is_empty())
                .then_some(UnknownOption { nodes, ..option })
        })
        .collect();
    merged.extend(found.into_iter().map(|(name, nodes)| UnknownOption {
        name,
        choice: OptionChoice::Ask,
        nodes,
    }));
    merged.truncate(MAX_UNKNOWN_OPTIONS);
    merged
}

/// Servers with at least one option the user refused.
pub fn left_out_nodes(options: &[UnknownOption]) -> BTreeSet<NodeId> {
    option_nodes(options, OptionChoice::Skip)
}

/// Servers with at least one option answered this way.
pub fn option_nodes(options: &[UnknownOption], choice: OptionChoice) -> BTreeSet<NodeId> {
    options
        .iter()
        .filter(|option| option.choice == choice)
        .flat_map(|option| option.nodes.iter().cloned())
        .collect()
}

/// Clears the selection and the proxy hops that name a server the subscription
/// no longer has.
pub(crate) fn drop_missing_node_references(config: &mut AppConfig, id: &SubscriptionId) {
    let kept_nodes: BTreeSet<String> = config
        .subscriptions
        .iter()
        .find(|sub| &sub.id == id)
        .map(|sub| {
            sub.nodes
                .iter()
                .map(|node| node.id.as_str().to_owned())
                .collect()
        })
        .unwrap_or_default();
    for other in &mut config.subscriptions {
        if other
            .via
            .as_ref()
            .is_some_and(|via| &via.subscription == id && !kept_nodes.contains(via.node.as_str()))
        {
            other.via = None;
        }
    }
    if config.active.as_ref().is_some_and(|selection| {
        &selection.subscription == id && !kept_nodes.contains(selection.node.as_str())
    }) {
        config.active = None;
    }
}

#[cfg(test)]
mod tests {
    use rosetun_config::{
        Node, NodeId, Outbound, Selection, StreamSettings, Subscription, SubscriptionInfo,
        TrojanParams,
    };
    use rosetun_subscription::{Format, SkipReason, SubscriptionMeta};

    use super::*;
    use crate::{CommitUpdateError, Store, StoreError, commit_subscription_update};

    static NEXT_DIRECTORY: std::sync::atomic::AtomicU64 = std::sync::atomic::AtomicU64::new(0);

    #[derive(Debug)]
    struct TestDirectory(std::path::PathBuf);

    impl TestDirectory {
        fn new() -> Self {
            loop {
                let sequence = NEXT_DIRECTORY.fetch_add(1, std::sync::atomic::Ordering::Relaxed);
                let path = std::env::temp_dir()
                    .join(format!("rosetun-update-{}-{sequence}", std::process::id()));

                match std::fs::create_dir(&path) {
                    Ok(()) => return Self(path),
                    Err(error) if error.kind() == std::io::ErrorKind::AlreadyExists => {}
                    Err(error) => panic!("could not create test directory: {error}"),
                }
            }
        }

        fn store(&self) -> Store {
            Store::at(self.0.join("config.json"))
        }
    }

    impl Drop for TestDirectory {
        fn drop(&mut self) {
            let _ = std::fs::remove_dir_all(&self.0);
        }
    }

    fn initialize(store: &Store, initial: AppConfig) {
        store
            .modify(|current| {
                *current = initial;
                Ok::<_, StoreError>(())
            })
            .unwrap();
    }

    #[test]
    fn update_all_reports_subscription_removed_during_previous_fetch() {
        let directory = TestDirectory::new();
        let store = directory.store();
        let other_store = Store::at(store.path().to_path_buf());

        let mut initial = config(None);
        let mut second = initial.subscriptions[0].clone();
        second.id = SubscriptionId::new("2");
        second.url = "https://other.example.com/subscription".to_owned();
        initial.subscriptions.push(second);
        initialize(&store, initial);

        let mut fetched_ids = Vec::new();
        let results = crate::subscriptions::update_all_with(
            &store,
            crate::Timeouts::default(),
            |subscription, _| {
                fetched_ids.push(subscription.id.clone());
                assert_eq!(subscription.id, SubscriptionId::new("1"));

                crate::remove_subscription(&other_store, &SubscriptionId::new("2")).unwrap();
                Ok(parsed())
            },
        )
        .unwrap();

        assert_eq!(fetched_ids, vec![SubscriptionId::new("1")]);
        assert_eq!(results.len(), 2);
        assert_eq!(results[0].0, SubscriptionId::new("1"));
        assert!(results[0].1.is_ok());
        assert_eq!(results[1].0, SubscriptionId::new("2"));
        assert!(matches!(
            &results[1].1,
            Err(crate::UpdateSubscriptionError::NotFound)
        ));

        let saved = store.load().unwrap();
        assert_eq!(saved.subscriptions.len(), 1);
        assert_eq!(saved.subscriptions[0].id, SubscriptionId::new("1"));
        assert_eq!(saved.subscriptions[0].nodes, parsed().nodes);
        assert!(saved.subscriptions[0].updated_at_unix.is_some());
    }

    #[test]
    fn update_all_returns_replacement_subscription_after_id_reuse() {
        let directory = TestDirectory::new();
        let store = directory.store();
        let other_store = Store::at(store.path().to_path_buf());
        let replacement_url = "https://other.example.com/new-private-token?key=new-secret";

        let mut initial = config(None);
        let mut second = initial.subscriptions[0].clone();
        second.id = SubscriptionId::new("2");
        second.url = "https://other.example.com/old-private-token?key=old-secret".to_owned();
        let mut replacement = second.clone();
        replacement.name = "Replacement name".to_owned();
        replacement.url = replacement_url.to_owned();
        initial.subscriptions.push(second);
        initialize(&store, initial);

        let mut fetched_ids = Vec::new();
        let results = crate::subscriptions::update_all_with(
            &store,
            crate::Timeouts::default(),
            |subscription, _| {
                fetched_ids.push(subscription.id.clone());
                if subscription.id == SubscriptionId::new("1") {
                    crate::remove_subscription(&other_store, &SubscriptionId::new("2")).unwrap();
                    let (added, _) =
                        crate::add_subscription(&other_store, replacement.clone(), parsed(), 20)
                            .unwrap();
                    assert_eq!(added.id, SubscriptionId::new("2"));
                    Ok(parsed())
                } else {
                    assert_eq!(subscription.id, SubscriptionId::new("2"));
                    assert_eq!(subscription.url, replacement_url);
                    let mut response = parsed();
                    response.meta.notices = vec![format!("Visit {replacement_url}")];
                    Ok(response)
                }
            },
        )
        .unwrap();

        assert_eq!(
            fetched_ids,
            vec![SubscriptionId::new("1"), SubscriptionId::new("2")]
        );
        assert_eq!(results.len(), 2);
        assert_eq!(results[1].0, SubscriptionId::new("2"));
        let (subscription, report) = results[1].1.as_ref().unwrap();
        assert_eq!(subscription.name, "Replacement name");
        assert_eq!(subscription.url, replacement_url);
        assert_eq!(*subscription, store.load().unwrap().subscriptions[1]);
        let notice = &report.notices[0];
        assert_eq!(notice, &format!("Visit {replacement_url}"));
        let safe_notice = crate::provider_text(notice, &subscription.url);
        assert!(!safe_notice.contains("/new-private-token"));
        assert!(!safe_notice.contains("new-secret"));
    }

    #[test]
    fn commit_preserves_selection_and_preferences_changed_during_fetch() {
        let directory = TestDirectory::new();
        let store = directory.store();
        initialize(&store, config(Some("remove")));
        let requested = store.load().unwrap().subscriptions[0].clone();

        store
            .modify(|current| {
                current.active.as_mut().unwrap().node = NodeId::new("keep");
                current.subscriptions[0].name = "Renamed locally".to_owned();
                current.subscriptions[0].auto_update = true;
                Ok::<_, StoreError>(())
            })
            .unwrap();
        let before = store.load().unwrap();

        let (subscription, report) =
            commit_subscription_update(&store, &requested, parsed(), 42).unwrap();
        let saved = store.load().unwrap();

        assert_eq!(subscription, saved.subscriptions[0]);
        assert_eq!(saved.active, before.active);
        assert_eq!(saved.rule_sets, before.rule_sets);
        assert_eq!(saved.active_rule_set, before.active_rule_set);
        assert_eq!(saved.subscriptions[0].name, "Renamed locally");
        assert!(saved.subscriptions[0].auto_update);
        assert_eq!(saved.subscriptions[0].updated_at_unix, Some(42));
        assert!(!report.selection_cleared);
        assert_eq!(report.added, 1);
        assert_eq!(report.removed, 1);
        assert_eq!(report.retained, 1);
    }

    #[test]
    fn commit_rejects_subscription_removed_during_fetch() {
        let directory = TestDirectory::new();
        let store = directory.store();
        initialize(&store, config(None));
        let requested = store.load().unwrap().subscriptions[0].clone();

        store
            .modify(|current| {
                current.subscriptions.clear();
                Ok::<_, StoreError>(())
            })
            .unwrap();
        let before = std::fs::read(store.path()).unwrap();

        let result = commit_subscription_update(&store, &requested, parsed(), 42);

        assert!(matches!(
            result,
            Err(CommitUpdateError::SubscriptionNotFound)
        ));
        assert_eq!(std::fs::read(store.path()).unwrap(), before);
    }

    #[test]
    fn commit_rejects_request_settings_changed_during_fetch() {
        for field in 0..3 {
            let directory = TestDirectory::new();
            let store = directory.store();
            initialize(&store, config(None));
            let requested = store.load().unwrap().subscriptions[0].clone();

            store
                .modify(|current| {
                    let subscription = &mut current.subscriptions[0];
                    match field {
                        0 => {
                            subscription.url = "https://other.example.com/subscription".to_owned();
                        }
                        1 => subscription.user_agent = Some("OtherClient/1".to_owned()),
                        2 => subscription.send_hwid = !subscription.send_hwid,
                        _ => unreachable!(),
                    }
                    Ok::<_, StoreError>(())
                })
                .unwrap();
            let before = std::fs::read(store.path()).unwrap();

            let result = commit_subscription_update(&store, &requested, parsed(), 42);

            assert!(matches!(
                result,
                Err(CommitUpdateError::RequestSettingsChanged)
            ));
            assert_eq!(std::fs::read(store.path()).unwrap(), before);
        }
    }

    #[test]
    fn commit_save_failure_preserves_existing_configuration() {
        let directory = TestDirectory::new();
        let store = directory.store();
        initialize(&store, config(Some("remove")));
        let requested = store.load().unwrap().subscriptions[0].clone();
        let before = std::fs::read(store.path()).unwrap();
        store.fail_next_save_for_test();

        let result = commit_subscription_update(&store, &requested, parsed(), 42);

        assert!(matches!(
            result,
            Err(CommitUpdateError::Store(StoreError::Io { .. }))
        ));
        assert_eq!(std::fs::read(store.path()).unwrap(), before);
    }

    fn node(id: &str) -> Node {
        Node {
            id: NodeId::new(id),
            name: format!("Node {id}"),
            server: "node.example.com".to_owned(),
            port: 443,
            outbound: Outbound::Trojan(TrojanParams {
                password: "test-secret".to_owned(),
            }),
            stream: StreamSettings::default(),
            raw: None,
        }
    }

    fn config(selected: Option<&str>) -> AppConfig {
        let id = SubscriptionId::new("1");
        AppConfig {
            subscriptions: vec![Subscription {
                id: id.clone(),
                name: "Chosen name".to_owned(),
                url: "https://sub.example.com/private?token=secret".to_owned(),
                nodes: vec![node("keep"), node("remove")],
                auto_update: false,
                updated_at_unix: Some(1),
                user_agent: Some("CustomClient/1".to_owned()),
                send_hwid: false,
                hwid_scope: rosetun_config::HwidScope::Machine,
                info: None,
                update_interval_hours: None,
                support_url: None,
                web_page_url: None,
                announce: None,
                notices: vec!["Old notice".to_owned()],
                unknown_options: Vec::new(),
                favorites: Vec::new(),
                via: None,
            }],
            active: selected.map(|node_id| Selection {
                subscription: id,
                node: NodeId::new(node_id),
            }),
            ..AppConfig::default()
        }
    }

    fn parsed() -> Parsed {
        Parsed {
            format: Format::Links { base64: false },
            nodes: vec![node("keep"), node("add")],
            skipped: vec![
                Skipped {
                    index: 1,
                    scheme: None,
                    reason: SkipReason::ServiceRecord,
                },
                Skipped {
                    index: 2,
                    scheme: None,
                    reason: SkipReason::ServiceRecord,
                },
                Skipped {
                    index: 3,
                    scheme: Some("vless".to_owned()),
                    reason: SkipReason::UnsupportedFlow,
                },
            ],
            unknown_options: BTreeMap::new(),
            meta: SubscriptionMeta {
                title: Some("New provider title".to_owned()),
                info: Some(SubscriptionInfo {
                    upload: 10,
                    download: 20,
                    total: Some(100),
                    expire_unix: Some(200),
                }),
                update_interval_hours: Some(12),
                support_url: Some("https://support.example.com/".to_owned()),
                web_page_url: Some("https://panel.example.com/".to_owned()),
                announce: Some("New announcement".to_owned()),
                notices: vec!["New notice".to_owned()],
                routing: None,
            },
        }
    }

    #[test]
    fn retained_node_preserves_selection() {
        let mut config = config(Some("keep"));
        let selection = config.active.clone();

        let report = apply_update(&mut config, &SubscriptionId::new("1"), parsed(), 42);

        assert_eq!(config.active, selection);
        assert!(!report.selection_cleared);
        assert_eq!(report.added, 1);
        assert_eq!(report.removed, 1);
        assert_eq!(report.retained, 1);
        config.validate().unwrap();
    }

    #[test]
    fn removed_node_clears_selection() {
        let mut config = config(Some("remove"));

        let report = apply_update(&mut config, &SubscriptionId::new("1"), parsed(), 42);

        assert!(report.selection_cleared);
        assert!(config.active.is_none());
        config.validate().unwrap();
    }

    #[test]
    fn update_replaces_metadata_without_changing_local_preferences() {
        let mut config = config(None);
        let original_url = config.subscriptions[0].url.clone();

        let report = apply_update(&mut config, &SubscriptionId::new("1"), parsed(), 42);
        let subscription = &config.subscriptions[0];

        assert_eq!(subscription.name, "Chosen name");
        assert_eq!(subscription.url, original_url);
        assert_eq!(subscription.user_agent.as_deref(), Some("CustomClient/1"));
        assert!(!subscription.send_hwid);
        assert!(!subscription.auto_update);
        assert_eq!(subscription.updated_at_unix, Some(42));
        assert_eq!(
            subscription.info,
            Some(SubscriptionInfo {
                upload: 10,
                download: 20,
                total: Some(100),
                expire_unix: Some(200),
            })
        );
        assert_eq!(subscription.update_interval_hours, Some(12));
        assert_eq!(
            subscription.support_url.as_deref(),
            Some("https://support.example.com/")
        );
        assert_eq!(
            subscription.web_page_url.as_deref(),
            Some("https://panel.example.com/")
        );
        assert_eq!(subscription.announce.as_deref(), Some("New announcement"));
        assert_eq!(subscription.notices, ["New notice"]);
        assert_eq!(report.notices, ["New notice"]);
        assert_eq!(report.skipped.get(&SkipReason::ServiceRecord), Some(&2));
        assert_eq!(report.skipped.get(&SkipReason::UnsupportedFlow), Some(&1));
    }

    fn parsed_with_unknown(options: &[(&str, &[&str])]) -> Parsed {
        let mut parsed = parsed();
        parsed.unknown_options = options
            .iter()
            .map(|(name, nodes)| {
                let nodes = nodes.iter().map(|id| NodeId::new(*id)).collect();
                ((*name).to_owned(), nodes)
            })
            .collect();
        parsed
    }

    fn node_ids(config: &AppConfig) -> Vec<&str> {
        config.subscriptions[0]
            .nodes
            .iter()
            .map(|node| node.id.as_str())
            .collect()
    }

    #[test]
    fn a_refused_option_keeps_its_servers_out_of_every_later_update() {
        let directory = TestDirectory::new();
        let store = directory.store();
        initialize(&store, config(Some("keep")));
        let id = SubscriptionId::new("1");
        let requested = store.load().unwrap().subscriptions[0].clone();
        let update = |options: &[(&str, &[&str])]| {
            commit_subscription_update(&store, &requested, parsed_with_unknown(options), 42)
                .unwrap()
                .1
        };

        // Until the user answers, the servers stay.
        update(&[("new", &["keep"]), ("other", &["add"])]);
        let saved = store.load().unwrap();
        assert_eq!(node_ids(&saved), ["keep", "add"]);
        assert!(saved.active.is_some());
        assert_eq!(saved.subscriptions[0].unknown_options.len(), 2);

        let removed =
            crate::answer_unknown_options(&store, &id, &["new".to_owned()], OptionChoice::Skip)
                .unwrap();
        assert_eq!(removed, 1);
        let saved = store.load().unwrap();
        assert_eq!(node_ids(&saved), ["add"]);
        assert!(saved.active.is_none());
        let options = &saved.subscriptions[0].unknown_options;
        assert_eq!(left_out_nodes(options), [NodeId::new("keep")].into());

        let report = update(&[("new", &["keep"]), ("other", &["add"])]);
        assert_eq!((report.added, report.removed, report.retained), (0, 0, 1));
        assert_eq!(node_ids(&store.load().unwrap()), ["add"]);

        // The answer outlives an update without the option; an unanswered one does not.
        update(&[]);
        let saved = store.load().unwrap();
        assert_eq!(node_ids(&saved), ["keep", "add"]);
        assert_eq!(
            saved.subscriptions[0].unknown_options,
            [UnknownOption {
                name: "new".to_owned(),
                choice: OptionChoice::Skip,
                nodes: Vec::new(),
            }]
        );
        update(&[("new", &["keep"])]);
        assert_eq!(node_ids(&store.load().unwrap()), ["add"]);

        // Taking the answer back returns the server with the next update.
        crate::answer_unknown_options(&store, &id, &["new".to_owned()], OptionChoice::Keep)
            .unwrap();
        update(&[("new", &["keep"])]);
        let saved = store.load().unwrap();
        assert_eq!(node_ids(&saved), ["keep", "add"]);
        assert!(left_out_nodes(&saved.subscriptions[0].unknown_options).is_empty());
    }

    #[test]
    fn an_accepted_option_does_not_accept_the_next_one() {
        let options = |names: &[&str]| -> BTreeMap<String, Vec<NodeId>> {
            names
                .iter()
                .map(|name| ((*name).to_owned(), vec![NodeId::new("keep")]))
                .collect()
        };
        let mut merged = merge_unknown_options(Vec::new(), options(&["first"]));
        merged[0].choice = OptionChoice::Keep;
        let merged = merge_unknown_options(merged, options(&["first", "second"]));
        let choices: Vec<_> = merged.iter().map(|option| option.choice).collect();
        assert_eq!(choices, [OptionChoice::Keep, OptionChoice::Ask]);

        let many: Vec<String> = (0..200).map(|index| format!("new{index}")).collect();
        let many: Vec<&str> = many.iter().map(String::as_str).collect();
        let merged = merge_unknown_options(merged, options(&many));
        assert_eq!(merged.len(), MAX_UNKNOWN_OPTIONS);
        // The cut falls on new options, never on an answer.
        assert_eq!(merged[0].choice, OptionChoice::Keep);
    }

    #[test]
    fn missing_metadata_clears_previous_metadata() {
        let mut config = config(None);
        apply_update(&mut config, &SubscriptionId::new("1"), parsed(), 42);

        let next = Parsed {
            format: Format::Links { base64: false },
            nodes: vec![node("keep")],
            skipped: Vec::new(),
            unknown_options: BTreeMap::new(),
            meta: SubscriptionMeta::default(),
        };
        apply_update(&mut config, &SubscriptionId::new("1"), next, 43);

        let subscription = &config.subscriptions[0];
        assert!(subscription.info.is_none());
        assert!(subscription.update_interval_hours.is_none());
        assert!(subscription.support_url.is_none());
        assert!(subscription.web_page_url.is_none());
        assert!(subscription.announce.is_none());
        assert!(subscription.notices.is_empty());
        assert_eq!(subscription.updated_at_unix, Some(43));
    }

    #[test]
    fn selection_from_another_subscription_is_untouched() {
        let mut config = config(None);
        let mut other = config.subscriptions[0].clone();
        other.id = SubscriptionId::new("2");
        config.subscriptions.push(other);
        config.active = Some(Selection {
            subscription: SubscriptionId::new("2"),
            node: NodeId::new("remove"),
        });
        let selection = config.active.clone();

        let report = apply_update(&mut config, &SubscriptionId::new("1"), parsed(), 42);

        assert_eq!(config.active, selection);
        assert!(!report.selection_cleared);
        config.validate().unwrap();
    }

    #[test]
    fn group_unsupported_protocols_counts_known_schemes_and_other() {
        let skipped = vec![
            Skipped {
                index: 1,
                scheme: Some("wireguard".to_owned()),
                reason: SkipReason::UnsupportedProtocol,
            },
            Skipped {
                index: 2,
                scheme: Some("tuic".to_owned()),
                reason: SkipReason::UnsupportedProtocol,
            },
            Skipped {
                index: 3,
                scheme: Some("tuic".to_owned()),
                reason: SkipReason::UnsupportedProtocol,
            },
            Skipped {
                index: 4,
                scheme: None,
                reason: SkipReason::UnsupportedProtocol,
            },
            Skipped {
                index: 5,
                scheme: Some("happ".to_owned()),
                reason: SkipReason::ClientSettings,
            },
        ];
        let counts = group_unsupported_protocols(&skipped);
        assert_eq!(
            counts.protocols,
            vec![("TUIC".to_owned(), 2), ("WireGuard".to_owned(), 1)]
        );
        assert_eq!(counts.other, 1);
    }
}
