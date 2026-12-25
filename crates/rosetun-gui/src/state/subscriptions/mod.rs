use std::collections::{BTreeMap, BTreeSet, HashMap};
use std::fmt;
use std::ops::RangeInclusive;

use rosetun_config::{
    ConnectionState, List, ListId, ListSource, NodeId, Subscription, SubscriptionId,
};
use rosetun_core::{AddFromUrlError, AddOptions, UpdateReport, UpdateSubscriptionError};

use super::{Job, Screen, State, SubscriptionsAction};
use crate::errors;
use crate::reorder::drop_target;
use crate::worker::SubscriptionsEvent;

mod checks;
mod qr;

pub(crate) use checks::PingResult;
#[cfg(test)]
pub(in crate::state) use qr::SCREEN_CLIP_TIMEOUT;
pub(crate) use qr::{QrImport, QrSource, QrStage};

/// Default refresh interval when the provider names none.
const AUTO_UPDATE_HOURS: u64 = 12;
/// Provider intervals outside this range are clamped.
const AUTO_UPDATE_RANGE: RangeInclusive<u64> = 1..=168;
/// A failed automatic update is retried after this long.
const AUTO_UPDATE_RETRY: u64 = 60 * 60;
/// How often the schedule is checked.
pub(in crate::state) const AUTO_UPDATE_CHECK: u64 = 60;

/// Hours between automatic updates of one subscription.
fn auto_update_hours(subscription: &Subscription) -> u64 {
    subscription
        .update_interval_hours
        .map_or(AUTO_UPDATE_HOURS, |hours| {
            hours.clamp(*AUTO_UPDATE_RANGE.start(), *AUTO_UPDATE_RANGE.end())
        })
}

/// The interval the panel footer names: one value when every fetched subscription
/// shares it. A manual proxy has nothing to fetch and takes no part.
pub(crate) fn shared_auto_update_hours(subscriptions: &[Subscription]) -> Option<u64> {
    let mut fetched = subscriptions
        .iter()
        .filter(|subscription| !rosetun_core::is_local_subscription(subscription));
    let first = auto_update_hours(fetched.next()?);
    fetched
        .all(|subscription| auto_update_hours(subscription) == first)
        .then_some(first)
}

/// Whether one subscription is due, in Unix seconds. A local proxy or import never is.
pub(in crate::state) fn update_due(
    subscription: &Subscription,
    now: u64,
    last_attempt: Option<u64>,
) -> bool {
    if rosetun_core::is_local_subscription(subscription) {
        return false;
    }
    let hours = auto_update_hours(subscription);
    subscription
        .updated_at_unix
        .is_none_or(|updated| now.saturating_sub(updated) >= hours * 60 * 60)
        && last_attempt.is_none_or(|attempt| now.saturating_sub(attempt) >= AUTO_UPDATE_RETRY)
}

pub(in crate::state) fn list_update_due(
    list: &List,
    now: u64,
    last_attempt: Option<u64>,
    interval_secs: u64,
) -> bool {
    list.auto_update
        && matches!(&list.source, ListSource::Url(_))
        && list
            .updated_at
            .is_none_or(|updated| now.saturating_sub(updated) >= interval_secs)
        && last_attempt.is_none_or(|attempt| now.saturating_sub(attempt) >= AUTO_UPDATE_RETRY)
}

/// A `rosetun://` link as the system handed it over, before any check. It is
/// as secret as the subscription, so `Debug` never shows it.
pub(crate) struct OpenedLink(pub(crate) String);

impl fmt::Debug for OpenedLink {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter.write_str("OpenedLink(..)")
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub(crate) enum UserAgentChoice {
    #[default]
    Rosetun,
    Happ,
    Custom,
}

#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub(crate) struct UserAgentDraft {
    pub(crate) choice: UserAgentChoice,
    pub(crate) custom: String,
}

impl UserAgentDraft {
    pub(crate) fn from_saved(saved: Option<&str>) -> Self {
        match saved.map(str::trim).filter(|value| !value.is_empty()) {
            None => Self::default(),
            Some(value) if value == rosetun_core::HAPP_USER_AGENT => Self {
                choice: UserAgentChoice::Happ,
                custom: String::new(),
            },
            Some(value) => Self {
                choice: UserAgentChoice::Custom,
                custom: value.to_owned(),
            },
        }
    }

    pub(crate) fn effective_value(&self) -> Option<String> {
        match self.choice {
            UserAgentChoice::Rosetun => None,
            UserAgentChoice::Happ => Some(rosetun_core::HAPP_USER_AGENT.to_owned()),
            UserAgentChoice::Custom => {
                let trimmed = self.custom.trim();
                (!trimmed.is_empty()).then(|| trimmed.to_owned())
            }
        }
    }

    pub(crate) fn is_valid(&self) -> bool {
        match self.choice {
            UserAgentChoice::Rosetun | UserAgentChoice::Happ => true,
            UserAgentChoice::Custom => optional_user_agent_valid(&self.custom),
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub(crate) enum ImportTab {
    Subscription,
    Config,
    Proxy,
}

pub(crate) struct AddDialog {
    pub(crate) proxy_tab: bool,
    pub(crate) config_tab: bool,
    pub(crate) config_text: String,
    pub(crate) config_file_name: Option<String>,
    pub(crate) picking_config_file: bool,
    pub(crate) config_file_error: Option<crate::worker::RulesTransferError>,
    pub(crate) proxy_uri: String,
    pub(crate) proxy: Option<rosetun_config::Node>,
    /// The port as typed. Only digits that make 1 to 65535 count; the node takes the
    /// number when the dialog saves.
    pub(crate) proxy_port: String,
    pub(crate) proxy_via: Option<rosetun_config::Selection>,
    pub(crate) editing_proxy: Option<SubscriptionId>,
    pub(crate) url: String,
    pub(crate) name: String,
    pub(crate) user_agent: UserAgentDraft,
    pub(crate) send_hwid: bool,
    pub(crate) busy: bool,
    pub(crate) error: Option<AddFromUrlError>,
    pub(crate) focus_url: bool,
    pub(crate) qr: QrImport,
    /// The provider's host when a `rosetun://` link opened the dialog.
    pub(crate) from_link: Option<String>,
    /// A `rosetun://` link opened the dialog but held no subscription link.
    pub(crate) link_error: bool,
}

impl Default for AddDialog {
    fn default() -> Self {
        Self {
            proxy_tab: false,
            config_tab: false,
            config_text: String::new(),
            config_file_name: None,
            picking_config_file: false,
            config_file_error: None,
            proxy_uri: String::new(),
            proxy: None,
            proxy_port: String::new(),
            proxy_via: None,
            editing_proxy: None,
            url: String::new(),
            name: String::new(),
            user_agent: UserAgentDraft::default(),
            send_hwid: true,
            busy: false,
            error: None,
            focus_url: true,
            qr: QrImport::default(),
            from_link: None,
            link_error: false,
        }
    }
}

pub(crate) fn optional_user_agent_valid(text: &str) -> bool {
    let trimmed = text.trim();
    trimmed.is_empty()
        || (trimmed.len() <= rosetun_core::SUBSCRIPTION_USER_AGENT_LIMIT
            && rosetun_core::is_valid_user_agent(trimmed))
}

/// A port typed in the proxy form: digits only, 1 to 65535.
pub(crate) fn parse_proxy_port(text: &str) -> Option<u16> {
    if text.is_empty() || !text.bytes().all(|byte| byte.is_ascii_digit()) {
        return None;
    }
    text.parse::<u16>().ok().filter(|port| *port != 0)
}

impl AddDialog {
    pub(crate) fn user_agent_valid(&self) -> bool {
        self.user_agent.is_valid()
    }

    pub(crate) fn import_tab(&self) -> ImportTab {
        if self.proxy_tab {
            ImportTab::Proxy
        } else if self.config_tab {
            ImportTab::Config
        } else {
            ImportTab::Subscription
        }
    }

    pub(crate) fn select_import_tab(&mut self, tab: ImportTab) -> bool {
        if self.busy
            || self.qr.busy()
            || self.picking_config_file
            || self.editing_proxy.is_some()
            || self.import_tab() == tab
        {
            return false;
        }
        if tab == ImportTab::Proxy && self.proxy.is_none() {
            self.set_proxy(rosetun_config::Node {
                id: NodeId::new("pending"),
                name: String::new(),
                server: String::new(),
                port: 8080,
                outbound: rosetun_config::Outbound::Http(Default::default()),
                stream: Default::default(),
                raw: None,
            });
        }
        self.proxy_tab = tab == ImportTab::Proxy;
        self.config_tab = tab == ImportTab::Config;
        self.error = None;
        self.config_file_error = None;
        true
    }

    #[cfg_attr(
        not(test),
        expect(dead_code, reason = "kept for existing proxy tab unit tests")
    )]
    pub(crate) fn select_proxy_tab(&mut self, proxy: bool) -> bool {
        self.select_import_tab(if proxy {
            ImportTab::Proxy
        } else {
            ImportTab::Subscription
        })
    }

    /// Puts a server in the proxy form, port draft included.
    pub(crate) fn set_proxy(&mut self, node: rosetun_config::Node) {
        self.proxy_port = node.port.to_string();
        self.proxy = Some(node);
    }

    pub(crate) fn proxy_port_value(&self) -> Option<u16> {
        parse_proxy_port(&self.proxy_port)
    }

    /// Whether the form may be saved: a valid port draft and a server `validate_proxy` accepts.
    pub(crate) fn proxy_ready(&self) -> bool {
        self.proxy_port_value().is_some_and(|port| {
            self.proxy.as_ref().is_some_and(|node| {
                let mut node = node.clone();
                node.port = port;
                node.validate_proxy().is_ok()
            })
        })
    }

    /// Fills the form from the link in `proxy_uri`. A link that does not parse leaves every
    /// field as it was and sets the error.
    pub(crate) fn fill_from_proxy_uri(&mut self) {
        let Ok(mut imported) = rosetun_core::parse_proxy_uri(self.proxy_uri.trim()) else {
            self.error = Some(AddFromUrlError::Proxy);
            return;
        };
        if let Some(current) = &self.proxy {
            // Without a fragment the parser names the node after its scheme: keep what was typed.
            if imported.name == rosetun_core::node_protocol(&imported) {
                imported.name.clone_from(&current.name);
            }
        }
        self.set_proxy(imported);
        self.proxy_uri.clear();
        self.error = None;
    }
}

pub(crate) struct RemoveDialog {
    pub(crate) id: SubscriptionId,
    pub(crate) error: Option<String>,
}

pub(crate) struct RenameDialog {
    pub(crate) id: SubscriptionId,
    /// The name as the dialog first showed it: submitting it unchanged saves nothing.
    pub(crate) original: String,
    pub(crate) name: String,
    /// The saved `User-Agent` as the dialog first showed it (`None` means default).
    pub(crate) original_user_agent: Option<String>,
    pub(crate) user_agent: UserAgentDraft,
    pub(crate) error: Option<String>,
    pub(crate) focus: bool,
}

impl RenameDialog {
    pub(crate) fn user_agent_valid(&self) -> bool {
        self.user_agent.is_valid()
    }
}

pub(crate) enum UpdateOutcome {
    Success(UpdateReport),
    Error(UpdateSubscriptionError),
}

#[derive(Default)]
pub(crate) struct SubscriptionsState {
    pub(crate) favorites: crate::favorites::Favorites,
    pub(crate) favorites_unavailable: bool,
    favorites_before_save: Option<crate::favorites::Favorites>,
    favorites_dirty: bool,
    pub(crate) search: String,
    pub(crate) search_open: bool,
    pub(crate) search_focus: bool,
    pub(crate) collapsed: bool,
    initialized: bool,
    next_auto_update_check: u64,
    auto_update_attempts: HashMap<SubscriptionId, u64>,
    list_auto_update_attempts: HashMap<ListId, u64>,
    pub(crate) expanded: BTreeSet<SubscriptionId>,
    pub(crate) reveal: Option<(SubscriptionId, NodeId)>,
    /// A subscription card to scroll to, for a link to a subscription already added.
    pub(crate) reveal_card: Option<SubscriptionId>,
    /// A link opened before the settings loaded, applied once they do.
    pending_link: Option<OpenedLink>,
    pub(crate) outcomes: BTreeMap<SubscriptionId, UpdateOutcome>,
    pub(crate) pings: HashMap<(SubscriptionId, NodeId), PingResult>,
    pub(crate) add: Option<AddDialog>,
    /// Numbers each QR read, so an answer for a cancelled or closed one is dropped.
    qr_request: u64,
    pub(crate) remove: Option<RemoveDialog>,
    pub(crate) rename: Option<RenameDialog>,
}

impl State {
    pub(in crate::state) fn auto_update_due(&self) -> Option<u64> {
        (self.config_ready
            && (self.config.interface.auto_update_subscriptions
                || self.config.interface.auto_update_lists))
            .then_some(self.subscriptions.next_auto_update_check)
    }

    /// Starts at most one due subscription or list on each schedule check.
    pub(crate) fn take_auto_update(&mut self, now: u64) -> Option<Job> {
        if now < self.subscriptions.next_auto_update_check {
            return None;
        }
        self.subscriptions.next_auto_update_check = now.saturating_add(AUTO_UPDATE_CHECK);
        if !self.config_ready
            || (!self.config.interface.auto_update_subscriptions
                && !self.config.interface.auto_update_lists)
            || self.operations.update_all
            || !self.operations.updating_lists.is_empty()
            || self.operations.helper
            || matches!(
                self.status.state,
                ConnectionState::Connecting
                    | ConnectionState::Reconnecting
                    | ConnectionState::FailedProtected { .. }
            )
        {
            return None;
        }
        if self.config.interface.auto_update_subscriptions
            && let Some(id) = self
                .config
                .subscriptions
                .iter()
                .find(|subscription| {
                    !self.subscription_busy(&subscription.id)
                        && update_due(
                            subscription,
                            now,
                            self.subscriptions
                                .auto_update_attempts
                                .get(&subscription.id)
                                .copied(),
                        )
                })
                .map(|subscription| subscription.id.clone())
        {
            self.subscriptions
                .auto_update_attempts
                .insert(id.clone(), now);
            self.operations.updating.insert(id.clone());
            self.subscriptions.outcomes.remove(&id);
            return Some(Job::Subscriptions(crate::state::SubscriptionsJob::Update(
                id,
            )));
        }

        if !self.config.interface.auto_update_lists {
            return None;
        }
        let interval_secs = self.config.interface.list_auto_update_interval_secs();
        let id = self
            .config
            .lists
            .iter()
            .find(|list| {
                !self.operations.updating_lists.contains(&list.id)
                    && list_update_due(
                        list,
                        now,
                        self.subscriptions
                            .list_auto_update_attempts
                            .get(&list.id)
                            .copied(),
                        interval_secs,
                    )
            })?
            .id
            .clone();
        self.subscriptions
            .list_auto_update_attempts
            .insert(id.clone(), now);
        self.operations.updating_lists.insert(id.clone());
        Some(Job::Lists(crate::state::ListsJob::UpdateList(id)))
    }

    pub(crate) fn subscription_busy(&self, id: &SubscriptionId) -> bool {
        self.operations.update_all
            || self.operations.updating.contains(id)
            || (self.operations.removing
                && self
                    .subscriptions
                    .remove
                    .as_ref()
                    .is_some_and(|dialog| &dialog.id == id))
    }

    pub(crate) fn can_answer_options(&self, id: &SubscriptionId) -> bool {
        self.config_ready && !self.operations.answering_options && !self.subscription_busy(id)
    }

    pub(crate) fn can_reorder_subscriptions(&self) -> bool {
        self.config_ready
            && !self.operations.update_all
            && self.operations.updating.is_empty()
            && self.operations.updating_lists.is_empty()
            && !self
                .subscriptions
                .add
                .as_ref()
                .is_some_and(|dialog| dialog.busy)
            && !self.operations.removing
            && !self.operations.moving_subscription
    }

    pub(crate) fn take_favorites_save(&mut self) -> Option<Job> {
        let panel = &mut self.subscriptions;
        if !std::mem::take(&mut panel.favorites_dirty) {
            return None;
        }
        Some(Job::Subscriptions(
            crate::state::SubscriptionsJob::SaveFavorites(panel.favorites.clone()),
        ))
    }

    pub(super) fn reconcile_subscriptions(&mut self) {
        if !self.subscriptions.initialized && !self.config.subscriptions.is_empty() {
            self.subscriptions.initialized = true;
            if let [only] = self.config.subscriptions.as_slice() {
                self.subscriptions.expanded.insert(only.id.clone());
            }
        }
        if !self.subscriptions.favorites.is_empty() {
            let nodes: BTreeSet<_> = self
                .config
                .subscriptions
                .iter()
                .flat_map(|sub| sub.nodes.iter().map(move |node| (&sub.id, &node.id)))
                .collect();
            self.subscriptions
                .favorites
                .retain(|(id, node)| nodes.contains(&(id, node)));
        }
        self.subscriptions
            .expanded
            .retain(|id| self.config.subscriptions.iter().any(|sub| &sub.id == id));
        if self
            .subscriptions
            .reveal
            .as_ref()
            .is_some_and(|(id, node)| {
                !self
                    .config
                    .subscriptions
                    .iter()
                    .any(|sub| &sub.id == id && sub.node(node).is_some())
            })
        {
            self.subscriptions.reveal = None;
        }
        self.subscriptions
            .outcomes
            .retain(|id, _| self.config.subscriptions.iter().any(|sub| &sub.id == id));
        self.subscriptions
            .auto_update_attempts
            .retain(|id, _| self.config.subscriptions.iter().any(|sub| &sub.id == id));
        self.subscriptions
            .list_auto_update_attempts
            .retain(|id, _| self.config.lists.iter().any(|list| &list.id == id));
        self.operations
            .updating_lists
            .retain(|id| self.config.lists.iter().any(|list| &list.id == id));
        self.subscriptions.pings.retain(|(id, node), _| {
            self.config
                .subscriptions
                .iter()
                .any(|sub| &sub.id == id && sub.node(node).is_some())
        });
        self.refresh_cached_request();
        self.operations
            .pinging
            .retain(|id| self.config.subscriptions.iter().any(|sub| &sub.id == id));
    }

    fn update_result(
        &mut self,
        id: SubscriptionId,
        result: Result<(Subscription, UpdateReport), UpdateSubscriptionError>,
    ) {
        let outcome = match result {
            Ok((subscription, report)) => {
                if let Some(routing) = report.routing.as_deref().cloned() {
                    self.lists.pending_happ_routing =
                        Some((self.text(&subscription.name), routing));
                }
                UpdateOutcome::Success(report)
            }
            Err(error) => UpdateOutcome::Error(error),
        };
        self.subscriptions.outcomes.insert(id, outcome);
    }

    pub(super) fn reduce_subscriptions(&mut self, event: SubscriptionsEvent) {
        match event {
            SubscriptionsEvent::ConfigFilePicked(result) => {
                if let Some(dialog) = &mut self.subscriptions.add {
                    dialog.picking_config_file = false;
                    match result {
                        Ok(Some((file_name, text))) => {
                            dialog.config_text = text;
                            dialog.config_file_name =
                                (!file_name.is_empty()).then_some(file_name.clone());
                            if dialog.name.trim().is_empty() && !file_name.is_empty() {
                                dialog.name = file_name;
                            }
                            dialog.config_file_error = None;
                            dialog.error = None;
                        }
                        Ok(None) => {}
                        Err(error) => {
                            dialog.config_file_error = Some(error);
                        }
                    }
                }
            }
            SubscriptionsEvent::FavoritesSaved(saved) => {
                let panel = &mut self.subscriptions;
                if let Some(before) = panel.favorites_before_save.take() {
                    if let Some(items) = saved {
                        if items != panel.favorites {
                            panel.favorites_before_save = Some(items);
                            panel.favorites_dirty = true;
                        }
                    } else {
                        panel.favorites = before;
                        self.reconcile_subscriptions();
                        self.operation_error = Some(tr!("favorites-error"));
                    }
                }
            }
            SubscriptionsEvent::Add(result) => match result {
                Ok((subscription, report)) => {
                    if let Some(routing) = report.routing.as_deref().cloned() {
                        self.lists.pending_happ_routing =
                            Some((self.text(&subscription.name), routing));
                    }
                    self.subscriptions.expanded.insert(subscription.id.clone());
                    self.subscriptions
                        .outcomes
                        .insert(subscription.id, UpdateOutcome::Success(report));
                    self.subscriptions.add = None;
                }
                Err(error) => {
                    if let Some(dialog) = &mut self.subscriptions.add {
                        dialog.busy = false;
                        dialog.error = Some(error);
                    }
                }
            },
            SubscriptionsEvent::Update { id, result } => {
                self.operations.updating.remove(&id);
                self.update_result(id, result);
            }
            SubscriptionsEvent::Ping {
                subscription,
                node,
                result,
            } => self.reduce_ping(subscription, node, result),
            SubscriptionsEvent::PingDone(subscription) => self.reduce_ping_done(&subscription),
            SubscriptionsEvent::FullCheck {
                subscription,
                result,
            } => self.reduce_full_check(&subscription, result),
            SubscriptionsEvent::Qr { request, result } => self.reduce_qr(request, result),
            SubscriptionsEvent::QrScreenClip { request, sequence } => {
                self.reduce_qr_screen_clip(request, sequence);
            }
            SubscriptionsEvent::UpdateAll {
                subscriptions,
                lists,
            } => {
                self.operations.update_all = false;
                match subscriptions {
                    Ok(results) => {
                        for (id, result) in results {
                            self.update_result(id, result);
                        }
                    }
                    Err(error) => {
                        self.operation_error =
                            Some(self.text(&errors::store(crate::i18n::language(), &error)));
                    }
                }
                match lists {
                    Ok(results) => {
                        for (id, result) in results {
                            let outcome = match result {
                                Ok(_) => super::lists::ListOutcome::Updated {
                                    applies_later: self.session.session_request.is_some()
                                        && matches!(self.status.state, ConnectionState::Connected)
                                        && self.active_rules_use_list(&id),
                                },
                                Err(error) => super::lists::ListOutcome::Failed(error),
                            };
                            self.lists.outcomes.insert(id, outcome);
                        }
                    }
                    Err(error) => {
                        self.lists.error =
                            Some(self.text(&errors::store(crate::i18n::language(), &error)));
                    }
                }
            }
            SubscriptionsEvent::Remove { id, result } => {
                self.operations.removing = false;
                match result {
                    Ok(()) => {
                        self.subscriptions.expanded.remove(&id);
                        self.subscriptions.outcomes.remove(&id);
                        self.subscriptions.remove = None;
                    }
                    Err(error) => {
                        let message = self.text(&errors::remove_subscription(
                            crate::i18n::language(),
                            &error,
                        ));
                        if let Some(dialog) = &mut self.subscriptions.remove {
                            dialog.error = Some(message);
                        }
                    }
                }
            }
            SubscriptionsEvent::RenameSubscription(result) => {
                self.operations.renaming = false;
                match result {
                    Ok(()) => self.subscriptions.rename = None,
                    Err(error) => {
                        let message = self.text(&errors::rename_subscription(
                            crate::i18n::language(),
                            &error,
                        ));
                        if let Some(dialog) = &mut self.subscriptions.rename {
                            dialog.error = Some(message);
                        } else {
                            self.operation_error = Some(message);
                        }
                    }
                }
            }
            SubscriptionsEvent::MoveSubscription(result) => {
                self.operations.moving_subscription = false;
                self.operation_error = result.err().map(|error| {
                    self.text(&errors::move_subscription(crate::i18n::language(), &error))
                });
            }
            SubscriptionsEvent::AnswerOptions(result) => {
                self.operations.answering_options = false;
                self.operation_error = result.err().map(|error| {
                    self.text(&errors::answer_options(crate::i18n::language(), &error))
                });
            }
        }
    }

    pub(super) fn act_subscriptions(&mut self, action: SubscriptionsAction) -> Option<Job> {
        match action {
            SubscriptionsAction::RevealServer => {
                self.subscriptions.collapsed = false;
                self.subscriptions.search.clear();
                self.subscriptions.reveal = None;
                if let Some((subscription, node)) = self.config.active_node() {
                    let id = subscription.id.clone();
                    self.subscriptions.expanded.insert(id.clone());
                    self.subscriptions.reveal = Some((id, node.id.clone()));
                } else if let Some(subscription) = self.config.subscriptions.first() {
                    self.subscriptions.expanded.insert(subscription.id.clone());
                }
            }
            SubscriptionsAction::RevealDone => {
                self.subscriptions.reveal = None;
                self.subscriptions.reveal_card = None;
            }
            #[cfg(any(windows, target_os = "linux", test))]
            SubscriptionsAction::OpenLink(link) => {
                return self.open_link(link);
            }
            SubscriptionsAction::ToggleFavorite(id, node) => {
                if self.config_ready
                    && !self.subscriptions.favorites_unavailable
                    && self
                        .config
                        .subscriptions
                        .iter()
                        .any(|sub| sub.id == id && sub.node(&node).is_some())
                {
                    let panel = &mut self.subscriptions;
                    if panel.favorites_before_save.is_none() {
                        panel.favorites_before_save = Some(panel.favorites.clone());
                        panel.favorites_dirty = true;
                    }
                    let key = (id, node);
                    if !panel.favorites.remove(&key) {
                        panel.favorites.insert(key);
                    }
                    return self.take_favorites_save();
                }
            }
            SubscriptionsAction::ToggleExpanded(id) => {
                if !self.subscriptions.expanded.remove(&id) {
                    self.subscriptions.expanded.insert(id);
                }
            }
            SubscriptionsAction::DropSubscription(id, slot) => {
                if self.can_reorder_subscriptions()
                    && let Some(from) = self
                        .config
                        .subscriptions
                        .iter()
                        .position(|subscription| subscription.id == id)
                    && let Some(to) = drop_target(from, slot, self.config.subscriptions.len())
                {
                    self.operations.moving_subscription = true;
                    self.operation_error = None;
                    return Some(Job::Subscriptions(
                        crate::state::SubscriptionsJob::MoveSubscription(id, to),
                    ));
                }
            }
            SubscriptionsAction::OpenAdd => {
                if self.subscriptions.add.is_none() {
                    self.subscriptions.add = Some(AddDialog::default());
                }
            }
            SubscriptionsAction::CancelAdd => {
                if self
                    .subscriptions
                    .add
                    .as_ref()
                    .is_some_and(|dialog| !dialog.busy)
                {
                    self.subscriptions.add = None;
                }
            }
            SubscriptionsAction::PickConfigFile => {
                if let Some(dialog) = &mut self.subscriptions.add
                    && !dialog.busy
                    && !dialog.picking_config_file
                    && dialog.config_tab
                {
                    dialog.picking_config_file = true;
                    dialog.config_file_error = None;
                    return Some(Job::Subscriptions(
                        crate::state::SubscriptionsJob::PickConfigFile,
                    ));
                }
            }
            SubscriptionsAction::SubmitAdd => {
                if let Some(dialog) = &mut self.subscriptions.add
                    && !dialog.busy
                    && !dialog.qr.busy()
                    && !dialog.picking_config_file
                {
                    if dialog.config_tab {
                        if dialog.config_text.trim().is_empty() {
                            return None;
                        }
                        dialog.busy = true;
                        dialog.error = None;
                        dialog.config_file_error = None;
                        let name =
                            (!dialog.name.trim().is_empty()).then(|| dialog.name.trim().to_owned());
                        return Some(Job::Subscriptions(
                            crate::state::SubscriptionsJob::ImportConfig {
                                body: dialog.config_text.clone(),
                                name,
                                default_name: tr!("import-tab-config"),
                            },
                        ));
                    }
                    if dialog.proxy_tab {
                        let port = dialog.proxy_port_value();
                        let Some(node) = &mut dialog.proxy else {
                            return None;
                        };
                        let Some(port) = port else {
                            dialog.error = Some(AddFromUrlError::Proxy);
                            return None;
                        };
                        node.port = port;
                        if node.validate_proxy().is_err() {
                            dialog.error = Some(AddFromUrlError::Proxy);
                            return None;
                        }
                        dialog.busy = true;
                        let via = if node.server.parse::<std::net::IpAddr>().is_ok() {
                            dialog.proxy_via.clone()
                        } else {
                            None
                        };
                        return Some(Job::Subscriptions(
                            crate::state::SubscriptionsJob::SaveProxy(
                                dialog.editing_proxy.clone(),
                                Box::new(node.clone()),
                                via,
                            ),
                        ));
                    }
                    if !dialog.user_agent_valid() {
                        dialog.error = Some(AddFromUrlError::Fetch {
                            source: rosetun_core::FetchError::InvalidUserAgent,
                            message: String::new(),
                        });
                        return None;
                    }
                    if let Some((routing, activate)) =
                        rosetun_core::parse_happ_routing_uri(&dialog.url)
                    {
                        let fallback_name = if dialog.name.trim().is_empty() {
                            "Happ".to_owned()
                        } else {
                            dialog.name.trim().to_owned()
                        };
                        self.subscriptions.add = None;
                        self.lists.importing_happ_routing = true;
                        self.operation_error = None;
                        return Some(Job::Lists(crate::state::ListsJob::ImportHappRouting {
                            routing: Box::new(routing),
                            fallback_name,
                            activate,
                        }));
                    }
                    match rosetun_core::normalize_subscription_url(&dialog.url) {
                        Ok(input) => {
                            dialog.busy = true;
                            dialog.error = None;
                            let name = (!dialog.name.trim().is_empty())
                                .then(|| dialog.name.trim().to_owned());
                            let user_agent = dialog.user_agent.effective_value();
                            return Some(Job::Subscriptions(crate::state::SubscriptionsJob::Add {
                                input,
                                options: AddOptions {
                                    name,
                                    user_agent,
                                    send_hwid: dialog.send_hwid,
                                },
                            }));
                        }
                        Err(error) => dialog.error = Some(AddFromUrlError::Url(error)),
                    }
                }
            }
            SubscriptionsAction::Update(id) => {
                if self.config.subscriptions.iter().any(|subscription| {
                    subscription.id == id && rosetun_core::is_local_proxy(subscription)
                }) {
                    return self.act_subscriptions(SubscriptionsAction::RequestRename(id));
                }
                if !self.subscription_busy(&id) {
                    self.operations.updating.insert(id.clone());
                    self.subscriptions.outcomes.remove(&id);
                    return Some(Job::Subscriptions(crate::state::SubscriptionsJob::Update(
                        id,
                    )));
                }
            }
            SubscriptionsAction::Ping(id) => {
                return self.start_check(id, None, false);
            }
            SubscriptionsAction::PingNode(id, node) => {
                return self.start_check(id, Some(node), false);
            }
            SubscriptionsAction::FullCheck(id) => {
                return self.start_check(id, None, true);
            }
            SubscriptionsAction::FullCheckNode(id, node) => {
                return self.start_check(id, Some(node), true);
            }
            SubscriptionsAction::UpdateAll => {
                if self.config_ready
                    && (!self.config.subscriptions.is_empty()
                        || self
                            .config
                            .lists
                            .iter()
                            .any(|list| matches!(&list.source, ListSource::Url(_))))
                    && !self.operations.update_all
                    && self.operations.updating.is_empty()
                    && self.operations.updating_lists.is_empty()
                    && !self.operations.removing
                {
                    self.operations.update_all = true;
                    self.subscriptions.outcomes.clear();
                    return Some(Job::Subscriptions(
                        crate::state::SubscriptionsJob::UpdateAll,
                    ));
                }
            }
            SubscriptionsAction::RequestRemove(id) => {
                if !self.subscription_busy(&id) && !self.operations.removing {
                    self.subscriptions.remove = Some(RemoveDialog { id, error: None });
                }
            }
            SubscriptionsAction::CancelRemove => {
                if !self.operations.removing {
                    self.subscriptions.remove = None;
                }
            }
            SubscriptionsAction::ConfirmRemove => {
                if let Some(dialog) = &mut self.subscriptions.remove
                    && !self.operations.removing
                    && !self.operations.update_all
                    && !self.operations.updating.contains(&dialog.id)
                {
                    self.operations.removing = true;
                    dialog.error = None;
                    return Some(Job::Subscriptions(crate::state::SubscriptionsJob::Remove(
                        dialog.id.clone(),
                    )));
                }
            }
            SubscriptionsAction::RequestRename(id) => {
                if self.config_ready
                    && self.subscriptions.add.is_none()
                    && let Some(subscription) =
                        self.config.subscriptions.iter().find(|subscription| {
                            subscription.id == id && rosetun_core::is_local_proxy(subscription)
                        })
                    && let Some(node) = subscription.nodes.first()
                {
                    let mut dialog = AddDialog {
                        proxy_tab: true,
                        proxy_via: subscription.via.clone(),
                        editing_proxy: Some(id),
                        ..AddDialog::default()
                    };
                    dialog.set_proxy(node.clone());
                    self.subscriptions.add = Some(dialog);
                    return None;
                }
                if self.config_ready
                    && self.subscriptions.rename.is_none()
                    && self.subscriptions.remove.is_none()
                    && !self.operations.renaming
                    && let Some(subscription) =
                        self.config.subscriptions.iter().find(|sub| sub.id == id)
                {
                    let original = self.text(&subscription.name);
                    let user_agent = UserAgentDraft::from_saved(subscription.user_agent.as_deref());
                    let original_user_agent = user_agent.effective_value();
                    self.subscriptions.rename = Some(RenameDialog {
                        id,
                        name: original.clone(),
                        original,
                        original_user_agent,
                        user_agent,
                        error: None,
                        focus: true,
                    });
                }
            }
            SubscriptionsAction::CancelRename => {
                if !self.operations.renaming {
                    self.subscriptions.rename = None;
                }
            }
            SubscriptionsAction::SubmitRename => {
                if let Some(dialog) = &mut self.subscriptions.rename
                    && !self.operations.renaming
                {
                    let name = dialog.name.trim();
                    if !name.is_empty() {
                        if dialog.user_agent_valid() {
                            let user_agent = dialog.user_agent.effective_value();
                            if name == dialog.original.trim()
                                && user_agent == dialog.original_user_agent
                            {
                                self.subscriptions.rename = None;
                            } else {
                                self.operations.renaming = true;
                                dialog.error = None;
                                return Some(Job::Subscriptions(
                                    crate::state::SubscriptionsJob::RenameSubscription(
                                        dialog.id.clone(),
                                        name.to_owned(),
                                        user_agent,
                                    ),
                                ));
                            }
                        } else {
                            dialog.error = Some(errors::rename_subscription(
                                crate::i18n::language(),
                                &rosetun_core::RenameSubscriptionError::InvalidUserAgent,
                            ));
                        }
                    }
                }
            }
            SubscriptionsAction::DismissOutcome(id) => {
                self.subscriptions.outcomes.remove(&id);
            }
            SubscriptionsAction::AnswerOptions(id, names, choice) => {
                if self.can_answer_options(&id) {
                    self.operations.answering_options = true;
                    return Some(Job::Subscriptions(
                        crate::state::SubscriptionsJob::AnswerOptions(id, names, choice),
                    ));
                }
            }
            SubscriptionsAction::ReturnServers(id, names) => {
                if self.can_answer_options(&id) {
                    self.operations.updating.insert(id.clone());
                    self.subscriptions.outcomes.remove(&id);
                    return Some(Job::Subscriptions(
                        crate::state::SubscriptionsJob::ReturnServers(id, names),
                    ));
                }
            }
            SubscriptionsAction::ReadQr(source) => return self.read_qr(source),
            SubscriptionsAction::CancelQr => self.cancel_qr(),
            SubscriptionsAction::ChooseQrLink(index) => self.choose_qr_link(index),
        }
        None
    }

    /// Any web page can open a `rosetun://` link, so it only fills the add
    /// dialog: nothing is fetched or added until the user confirms.
    fn open_link(&mut self, link: OpenedLink) -> Option<Job> {
        if !self.config_ready {
            self.subscriptions.pending_link = Some(link);
            return None;
        }
        // A page must not replace what the user is typing.
        if self.subscriptions.add.is_some() {
            return None;
        }
        if let Some((routing, _)) = rosetun_core::parse_happ_routing_uri(&link.0) {
            self.lists.pending_happ_routing = Some(("Happ".to_owned(), routing));
            self.lists.tab = super::lists::RulesTab::Rules;
            return self.show_screen(Screen::Rules);
        }
        let Ok(opened) = rosetun_core::parse_open_link(&link.0) else {
            self.subscriptions.add = Some(AddDialog {
                link_error: true,
                ..AddDialog::default()
            });
            return None;
        };
        if let Some(existing) = self
            .config
            .subscriptions
            .iter()
            .find(|existing| existing.url == opened.url)
        {
            let id = existing.id.clone();
            self.subscriptions.collapsed = false;
            self.subscriptions.search.clear();
            self.subscriptions.expanded.insert(id.clone());
            self.subscriptions.reveal_card = Some(id);
            return self.show_screen(Screen::Connection);
        }
        let host = url::Url::parse(&opened.url)
            .ok()
            .and_then(|url| url.host_str().map(str::to_owned));
        self.subscriptions.add = Some(AddDialog {
            url: opened.url,
            name: opened.name.unwrap_or_default(),
            from_link: host,
            ..AddDialog::default()
        });
        None
    }

    pub(super) fn apply_pending_link(&mut self) {
        if let Some(link) = self.subscriptions.pending_link.take() {
            let _ = self.open_link(link);
        }
    }
}
