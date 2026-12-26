use rosetun_config::{Subscription, SubscriptionId};
use rosetun_subscription::Parsed;

use crate::update::apply_update;
use crate::{FetchError, Store, StoreError, SubscriptionUrlError, Timeouts, UpdateReport};

#[derive(Debug, Clone)]
pub struct AddOptions {
    pub name: Option<String>,
    pub user_agent: Option<String>,
    pub send_hwid: bool,
}

impl Default for AddOptions {
    fn default() -> Self {
        Self {
            name: None,
            user_agent: None,
            send_hwid: true,
        }
    }
}

pub struct PreparedSubscription {
    template: Subscription,
    name: Option<String>,
    plain_http: bool,
}

impl std::fmt::Debug for PreparedSubscription {
    fn fmt(&self, formatter: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        formatter
            .debug_struct("PreparedSubscription")
            .field("url", &crate::redacted_subscription_url(&self.template.url))
            .field("plain_http", &self.plain_http)
            .finish_non_exhaustive()
    }
}

impl PreparedSubscription {
    pub fn uses_plain_http(&self) -> bool {
        self.plain_http
    }
}

#[derive(Debug, thiserror::Error)]
pub enum AddFromUrlError {
    #[error("invalid proxy configuration")]
    Proxy,
    #[error("{0}")]
    Url(SubscriptionUrlError),
    #[error(transparent)]
    Store(#[from] StoreError),
    #[error("already added as {}", crate::terminal_text(.0.as_str()))]
    AlreadyExists(SubscriptionId),
    #[error("invalid subscription URL")]
    InvalidUrl(#[source] url::ParseError),
    #[error("subscription URL requires a host")]
    MissingHost,
    #[error("{message}")]
    Fetch {
        #[source]
        source: FetchError,
        message: String,
    },
    #[error("system clock is before the Unix epoch")]
    Clock(#[from] std::time::SystemTimeError),
    #[error(transparent)]
    Commit(#[from] AddSubscriptionError),
}

pub fn prepare_subscription(
    store: &Store,
    input: &str,
    options: AddOptions,
) -> Result<PreparedSubscription, AddFromUrlError> {
    let url = crate::normalize_subscription_url(input).map_err(AddFromUrlError::Url)?;
    let config = store.load()?;
    if let Some(existing) = config.subscriptions.iter().find(|sub| sub.url == url) {
        return Err(AddFromUrlError::AlreadyExists(existing.id.clone()));
    }
    let parsed_url = url::Url::parse(&url).map_err(AddFromUrlError::InvalidUrl)?;
    let host = parsed_url.host_str().ok_or(AddFromUrlError::MissingHost)?;
    let plain_http = parsed_url.scheme() == "http";
    let template = Subscription {
        id: SubscriptionId::new("pending"),
        name: host.to_owned(),
        url,
        nodes: Vec::new(),
        auto_update: false,
        updated_at_unix: None,
        user_agent: options.user_agent,
        send_hwid: options.send_hwid,
        hwid_scope: rosetun_config::HwidScope::Provider,
        info: None,
        update_interval_hours: None,
        support_url: None,
        web_page_url: None,
        announce: None,
        notices: Vec::new(),
        unknown_options: Vec::new(),
        favorites: Vec::new(),
        via: None,
    };
    Ok(PreparedSubscription {
        template,
        name: options.name,
        plain_http,
    })
}

pub fn add_prepared_subscription(
    store: &Store,
    prepared: PreparedSubscription,
    timeouts: Timeouts,
) -> Result<(Subscription, UpdateReport), AddFromUrlError> {
    let via_vpn = store.load()?.interface.subscriptions_via_vpn;
    add_prepared_subscription_with(store, prepared, timeouts, |subscription, timeouts| {
        crate::fetch::fetch_via_vpn(subscription, timeouts, via_vpn)
    })
}

pub(crate) fn add_prepared_subscription_with(
    store: &Store,
    prepared: PreparedSubscription,
    timeouts: Timeouts,
    mut fetch_subscription: impl FnMut(&Subscription, Timeouts) -> Result<Parsed, FetchError>,
) -> Result<(Subscription, UpdateReport), AddFromUrlError> {
    let mut template = prepared.template;
    let parsed = fetch_subscription(&template, timeouts).map_err(|source| {
        let message = crate::fetch_error_message(&source, &template.url);
        AddFromUrlError::Fetch { source, message }
    })?;
    // The parser already applies profile-title and Content-Disposition priority.
    template.name = prepared
        .name
        .or_else(|| parsed.meta.title.clone())
        .unwrap_or(template.name);
    let now_unix = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)?
        .as_secs();
    add_subscription(store, template, parsed, now_unix).map_err(Into::into)
}

#[derive(Debug, thiserror::Error)]
pub enum UpdateSubscriptionError {
    #[error(transparent)]
    Store(#[from] StoreError),
    #[error("subscription does not exist")]
    NotFound,
    #[error("{message}")]
    Fetch {
        #[source]
        source: FetchError,
        message: String,
    },
    #[error(
        "subscription request settings changed while the update was being fetched; retry the update"
    )]
    RequestSettingsChanged,
    #[error("system clock is before the Unix epoch")]
    Clock(#[from] std::time::SystemTimeError),
}

impl From<CommitUpdateError> for UpdateSubscriptionError {
    fn from(error: CommitUpdateError) -> Self {
        match error {
            CommitUpdateError::Store(error) => Self::Store(error),
            CommitUpdateError::SubscriptionNotFound => Self::NotFound,
            CommitUpdateError::RequestSettingsChanged => Self::RequestSettingsChanged,
        }
    }
}

pub fn update_subscription(
    store: &Store,
    id: &SubscriptionId,
    timeouts: Timeouts,
) -> Result<(Subscription, UpdateReport), UpdateSubscriptionError> {
    let via_vpn = store.load()?.interface.subscriptions_via_vpn;
    update_subscription_with(store, id, timeouts, &mut |subscription, timeouts| {
        crate::fetch::fetch_via_vpn(subscription, timeouts, via_vpn)
    })
}

fn update_subscription_with(
    store: &Store,
    id: &SubscriptionId,
    timeouts: Timeouts,
    fetch_subscription: &mut impl FnMut(&Subscription, Timeouts) -> Result<Parsed, FetchError>,
) -> Result<(Subscription, UpdateReport), UpdateSubscriptionError> {
    let config = store.load()?;
    let requested = config
        .subscriptions
        .iter()
        .find(|subscription| &subscription.id == id)
        .ok_or(UpdateSubscriptionError::NotFound)?;

    if is_local_subscription(requested) {
        return Err(UpdateSubscriptionError::NotFound);
    }

    let parsed = fetch_subscription(requested, timeouts).map_err(|source| {
        let message = crate::fetch_error_message(&source, &requested.url);
        UpdateSubscriptionError::Fetch { source, message }
    })?;
    let now_unix = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)?
        .as_secs();

    commit_subscription_update(store, requested, parsed, now_unix).map_err(Into::into)
}

pub type SubscriptionUpdateResult = (
    SubscriptionId,
    Result<(Subscription, UpdateReport), UpdateSubscriptionError>,
);

pub fn update_all(
    store: &Store,
    timeouts: Timeouts,
) -> Result<Vec<SubscriptionUpdateResult>, StoreError> {
    let via_vpn = store.load()?.interface.subscriptions_via_vpn;
    update_all_with(store, timeouts, |subscription, timeouts| {
        crate::fetch::fetch_via_vpn(subscription, timeouts, via_vpn)
    })
}

pub(crate) fn update_all_with(
    store: &Store,
    timeouts: Timeouts,
    mut fetch_subscription: impl FnMut(&Subscription, Timeouts) -> Result<Parsed, FetchError>,
) -> Result<Vec<SubscriptionUpdateResult>, StoreError> {
    let ids: Vec<_> = store
        .load()?
        .subscriptions
        .into_iter()
        .filter(|subscription| !is_local_subscription(subscription))
        .map(|subscription| subscription.id)
        .collect();

    Ok(ids
        .into_iter()
        .map(|id| {
            let result = update_subscription_with(store, &id, timeouts, &mut fetch_subscription);
            (id, result)
        })
        .collect())
}

#[derive(Debug, thiserror::Error)]
pub enum CommitUpdateError {
    #[error(transparent)]
    Store(#[from] StoreError),
    #[error("subscription does not exist")]
    SubscriptionNotFound,
    #[error(
        "subscription request settings changed while the update was being fetched; retry the update"
    )]
    RequestSettingsChanged,
}

/// Commits a response fetched using `requested` against the current configuration.
/// Local preferences and selections are taken from the current file.
pub fn commit_subscription_update(
    store: &Store,
    requested: &Subscription,
    parsed: Parsed,
    now_unix: u64,
) -> Result<(Subscription, UpdateReport), CommitUpdateError> {
    store.modify(|config| {
        let index = config
            .subscriptions
            .iter()
            .position(|subscription| subscription.id == requested.id)
            .ok_or(CommitUpdateError::SubscriptionNotFound)?;
        let current = &config.subscriptions[index];

        if current.url != requested.url
            || current.user_agent != requested.user_agent
            || current.send_hwid != requested.send_hwid
            || current.hwid_scope != requested.hwid_scope
        {
            return Err(CommitUpdateError::RequestSettingsChanged);
        }

        let report = apply_update(config, &requested.id, parsed, now_unix);
        Ok((config.subscriptions[index].clone(), report))
    })
}

#[derive(Debug, thiserror::Error)]
pub enum RemoveSubscriptionError {
    #[error(transparent)]
    Store(#[from] StoreError),
    #[error("subscription does not exist")]
    SubscriptionNotFound,
}

/// Removes a subscription and clears its active selection without changing rules.
pub fn remove_subscription(
    store: &Store,
    id: &SubscriptionId,
) -> Result<(), RemoveSubscriptionError> {
    store.modify(|config| {
        let index = config
            .subscriptions
            .iter()
            .position(|subscription| &subscription.id == id)
            .ok_or(RemoveSubscriptionError::SubscriptionNotFound)?;

        config.subscriptions.remove(index);

        if config
            .active
            .as_ref()
            .is_some_and(|selection| &selection.subscription == id)
        {
            config.active = None;
        }
        for subscription in &mut config.subscriptions {
            if subscription
                .via
                .as_ref()
                .is_some_and(|via| &via.subscription == id)
            {
                subscription.via = None;
            }
        }

        Ok(())
    })
}

#[derive(Debug, thiserror::Error)]
pub enum AnswerOptionsError {
    #[error(transparent)]
    Store(#[from] StoreError),
    #[error("subscription does not exist")]
    NotFound,
    #[error("no server of the subscription has such an unknown option")]
    UnknownName,
}

/// Saves the user's decision about unknown server options by name and returns how
/// many servers it removed. Accepted servers come back with the next update.
pub fn answer_unknown_options(
    store: &Store,
    id: &SubscriptionId,
    names: &[String],
    choice: rosetun_config::OptionChoice,
) -> Result<usize, AnswerOptionsError> {
    store.modify(|config| {
        let subscription = config
            .subscriptions
            .iter_mut()
            .find(|subscription| &subscription.id == id)
            .ok_or(AnswerOptionsError::NotFound)?;
        for name in names {
            subscription
                .unknown_options
                .iter_mut()
                .find(|option| &option.name == name)
                .ok_or(AnswerOptionsError::UnknownName)?
                .choice = choice;
        }
        let left_out = crate::left_out_nodes(&subscription.unknown_options);
        let before = subscription.nodes.len();
        subscription
            .nodes
            .retain(|node| !left_out.contains(&node.id));
        let removed = before - subscription.nodes.len();
        crate::update::drop_missing_node_references(config, id);
        Ok(removed)
    })
}

#[derive(Debug, thiserror::Error)]
pub enum MoveSubscriptionError {
    #[error(transparent)]
    Store(#[from] StoreError),
    #[error("subscription does not exist")]
    NotFound,
}

pub fn move_subscription(
    store: &Store,
    id: &SubscriptionId,
    to_index: usize,
) -> Result<(), MoveSubscriptionError> {
    store.modify(|config| {
        let index = config
            .subscriptions
            .iter()
            .position(|subscription| &subscription.id == id)
            .ok_or(MoveSubscriptionError::NotFound)?;
        let subscription = config.subscriptions.remove(index);
        config
            .subscriptions
            .insert(to_index.min(config.subscriptions.len()), subscription);
        Ok(())
    })
}

#[derive(Debug, thiserror::Error)]
pub enum RenameSubscriptionError {
    #[error(transparent)]
    Store(#[from] StoreError),
    #[error("subscription does not exist")]
    NotFound,
    #[error("subscription name must not be empty")]
    EmptyName,
    #[error("User-Agent must contain printable ASCII characters")]
    InvalidUserAgent,
}

/// Longest name kept, in characters: the same limit as a provider title.
pub const SUBSCRIPTION_NAME_LIMIT: usize = 128;

/// Longest custom `User-Agent` kept, in ASCII bytes.
pub const SUBSCRIPTION_USER_AGENT_LIMIT: usize = 256;

pub fn rename_subscription(
    store: &Store,
    id: &SubscriptionId,
    name: &str,
) -> Result<(), RenameSubscriptionError> {
    store.modify(|config| {
        let subscription = config
            .subscriptions
            .iter_mut()
            .find(|subscription| &subscription.id == id)
            .ok_or(RenameSubscriptionError::NotFound)?;
        let name = name.trim();
        if name.is_empty() {
            return Err(RenameSubscriptionError::EmptyName);
        }
        subscription.name = name
            .chars()
            .take(SUBSCRIPTION_NAME_LIMIT)
            .collect::<String>()
            .trim_end()
            .to_owned();
        Ok(())
    })
}

pub fn update_subscription_settings(
    store: &Store,
    id: &SubscriptionId,
    name: &str,
    user_agent: Option<&str>,
) -> Result<(), RenameSubscriptionError> {
    let normalized_ua = match user_agent.map(str::trim).filter(|value| !value.is_empty()) {
        Some(value)
            if value.len() <= SUBSCRIPTION_USER_AGENT_LIMIT
                && crate::is_valid_user_agent(value) =>
        {
            Some(value.to_owned())
        }
        Some(_) => return Err(RenameSubscriptionError::InvalidUserAgent),
        None => None,
    };

    store.modify(|config| {
        let subscription = config
            .subscriptions
            .iter_mut()
            .find(|subscription| &subscription.id == id)
            .ok_or(RenameSubscriptionError::NotFound)?;
        let name = name.trim();
        if name.is_empty() {
            return Err(RenameSubscriptionError::EmptyName);
        }
        subscription.name = name
            .chars()
            .take(SUBSCRIPTION_NAME_LIMIT)
            .collect::<String>()
            .trim_end()
            .to_owned();
        if !is_local_subscription(subscription) {
            subscription.user_agent = normalized_ua.clone();
        }
        Ok(())
    })
}

#[derive(Debug, thiserror::Error)]
pub enum AddSubscriptionError {
    #[error(transparent)]
    Store(#[from] StoreError),
    #[error("subscription URL is already added")]
    AlreadyExists,
    #[error("no subscription IDs are available")]
    IdExhausted,
}

pub fn add_subscription(
    store: &Store,
    mut template: Subscription,
    parsed: Parsed,
    now_unix: u64,
) -> Result<(Subscription, UpdateReport), AddSubscriptionError> {
    store.modify(|config| {
        if config
            .subscriptions
            .iter()
            .any(|existing| existing.url == template.url)
        {
            return Err(AddSubscriptionError::AlreadyExists);
        }

        let occupied: std::collections::BTreeSet<_> = config
            .subscriptions
            .iter()
            .map(|subscription| subscription.id.as_str())
            .collect();

        let mut candidate = 1_u64;
        let id = loop {
            let value = candidate.to_string();
            if !occupied.contains(value.as_str()) {
                break SubscriptionId::new(value);
            }
            candidate = candidate
                .checked_add(1)
                .ok_or(AddSubscriptionError::IdExhausted)?;
        };

        template.id = id.clone();
        template.nodes.clear();

        let index = config.subscriptions.len();
        config.subscriptions.push(template);

        let report = apply_update(config, &id, parsed, now_unix);
        Ok((config.subscriptions[index].clone(), report))
    })
}

pub fn is_local_proxy(subscription: &Subscription) -> bool {
    subscription.url == format!("local-proxy://{}", subscription.id.as_str())
}

pub fn is_local_import(subscription: &Subscription) -> bool {
    subscription.url == format!("local-import://{}", subscription.id.as_str())
}

pub fn is_local_subscription(subscription: &Subscription) -> bool {
    is_local_proxy(subscription) || is_local_import(subscription)
}

const MAX_LOCAL_IMPORT_BYTES: usize = 4 * 1024 * 1024;

/// Imports a local configuration (Xray JSON, sing-box JSON, WireGuard `.conf`,
/// base64, or share-link list) into the subscription store without a fetchable URL.
pub fn import_local_subscription(
    store: &Store,
    body: &[u8],
    name: Option<String>,
    default_name: &str,
) -> Result<(Subscription, UpdateReport), AddFromUrlError> {
    if body.len() > MAX_LOCAL_IMPORT_BYTES {
        let source = FetchError::ResponseTooLarge;
        let message = source.to_string();
        return Err(AddFromUrlError::Fetch { source, message });
    }
    let parsed = rosetun_subscription::parse(body, &|_| None).map_err(|err| {
        let source = FetchError::Parse(err);
        let message = source.to_string();
        AddFromUrlError::Fetch { source, message }
    })?;
    let now_unix = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)?
        .as_secs();
    let title = name
        .map(|value| value.trim().to_owned())
        .filter(|value| !value.is_empty())
        .or_else(|| {
            parsed
                .meta
                .title
                .as_deref()
                .map(str::trim)
                .filter(|value| !value.is_empty())
                .map(str::to_owned)
        })
        .or_else(|| {
            (parsed.nodes.len() == 1)
                .then(|| parsed.nodes[0].name.trim())
                .filter(|value| !value.is_empty())
                .map(str::to_owned)
        })
        .unwrap_or_else(|| default_name.to_owned());

    store
        .modify(|config| {
            let occupied: std::collections::BTreeSet<_> = config
                .subscriptions
                .iter()
                .map(|subscription| subscription.id.as_str())
                .collect();
            let mut candidate = 1_u64;
            let id = loop {
                let value = candidate.to_string();
                if !occupied.contains(value.as_str()) {
                    break SubscriptionId::new(value);
                }
                candidate = candidate
                    .checked_add(1)
                    .ok_or(AddSubscriptionError::IdExhausted)?;
            };
            let template = Subscription {
                url: format!("local-import://{}", id.as_str()),
                id: id.clone(),
                name: title,
                nodes: Vec::new(),
                auto_update: false,
                updated_at_unix: None,
                user_agent: None,
                send_hwid: false,
                hwid_scope: rosetun_config::HwidScope::Provider,
                info: None,
                update_interval_hours: None,
                support_url: None,
                web_page_url: None,
                announce: None,
                notices: Vec::new(),
                unknown_options: Vec::new(),
                favorites: Vec::new(),
                via: None,
            };
            let index = config.subscriptions.len();
            config.subscriptions.push(template);
            let report = apply_update(config, &id, parsed, now_unix);
            Ok((config.subscriptions[index].clone(), report))
        })
        .map_err(AddFromUrlError::Commit)
}

/// Saves a manual proxy in the existing subscription/node store without a fetchable URL.
pub fn save_proxy(
    store: &Store,
    id: Option<&SubscriptionId>,
    mut node: rosetun_config::Node,
) -> Result<(Subscription, UpdateReport), AddFromUrlError> {
    if !matches!(
        node.outbound,
        rosetun_config::Outbound::Http(_) | rosetun_config::Outbound::Socks5(_)
    ) || node.validate_proxy().is_err()
    {
        return Err(AddFromUrlError::Proxy);
    }
    node.raw = None;
    if node.name.trim().is_empty() {
        node.name = crate::node_protocol(&node).to_ascii_uppercase();
    }
    store.modify(|config| {
        let report = UpdateReport {
            added: usize::from(id.is_none()),
            removed: 0,
            retained: usize::from(id.is_some()),
            selection_cleared: false,
            skipped: Default::default(),
            unsupported_protocols: Default::default(),
            notices: Vec::new(),
            routing: None,
        };
        if let Some(id) = id {
            let subscription = config
                .subscriptions
                .iter_mut()
                .find(|subscription| &subscription.id == id && is_local_proxy(subscription))
                .ok_or(AddFromUrlError::Proxy)?;
            let previous = subscription.nodes.first().ok_or(AddFromUrlError::Proxy)?;
            node.id = previous.id.clone();
            subscription.name = node.name.clone();
            if node.server.parse::<std::net::IpAddr>().is_err() {
                subscription.via = None;
            }
            subscription.nodes = vec![node.clone()];
            return Ok((subscription.clone(), report));
        }
        let mut candidate = 1_u64;
        while config
            .subscriptions
            .iter()
            .any(|subscription| subscription.id.as_str() == candidate.to_string())
        {
            candidate = candidate.checked_add(1).ok_or(AddFromUrlError::Proxy)?;
        }
        let id = SubscriptionId::new(candidate.to_string());
        node.id = rosetun_config::NodeId::new("proxy");
        let subscription = Subscription {
            url: format!("local-proxy://{}", id.as_str()),
            id,
            name: node.name.clone(),
            nodes: vec![node.clone()],
            auto_update: false,
            updated_at_unix: None,
            user_agent: None,
            send_hwid: false,
            hwid_scope: rosetun_config::HwidScope::Provider,
            info: None,
            update_interval_hours: None,
            support_url: None,
            web_page_url: None,
            announce: None,
            notices: Vec::new(),
            unknown_options: Vec::new(),
            favorites: Vec::new(),
            via: None,
        };
        config.subscriptions.push(subscription.clone());
        Ok((subscription, report))
    })
}

#[derive(Debug, thiserror::Error)]
pub enum SetSubscriptionViaError {
    #[error(transparent)]
    Store(#[from] StoreError),
    #[error("subscription does not exist")]
    NotFound,
    #[error(
        "only a local HTTP or SOCKS5 proxy with a literal IP address can chain through another server"
    )]
    NotChainable,
    #[error("selected first-hop server is unavailable or cannot be chained")]
    InvalidTarget,
}

/// Sets or clears the first-hop server (`via`) for a local HTTP/SOCKS5 proxy subscription.
pub fn set_subscription_via(
    store: &Store,
    id: &SubscriptionId,
    via: Option<rosetun_config::Selection>,
) -> Result<(), SetSubscriptionViaError> {
    store.modify(|config| {
        let Some(index) = config
            .subscriptions
            .iter()
            .position(|subscription| &subscription.id == id)
        else {
            return Err(SetSubscriptionViaError::NotFound);
        };
        if let Some(target) = &via {
            let sub = &config.subscriptions[index];
            let Some(node) = sub.nodes.first() else {
                return Err(SetSubscriptionViaError::NotChainable);
            };
            let chainable = is_local_proxy(sub)
                && matches!(
                    node.outbound,
                    rosetun_config::Outbound::Http(_) | rosetun_config::Outbound::Socks5(_)
                )
                && node.server.parse::<std::net::IpAddr>().is_ok();
            if !chainable {
                return Err(SetSubscriptionViaError::NotChainable);
            }
            if &target.subscription == id {
                return Err(SetSubscriptionViaError::InvalidTarget);
            }
            let Some(parent) = config
                .subscriptions
                .iter()
                .find(|candidate| candidate.id == target.subscription)
            else {
                return Err(SetSubscriptionViaError::InvalidTarget);
            };
            if parent.via.is_some() {
                return Err(SetSubscriptionViaError::InvalidTarget);
            }
            let Some(parent_node) = parent
                .nodes
                .iter()
                .find(|candidate| candidate.id == target.node)
            else {
                return Err(SetSubscriptionViaError::InvalidTarget);
            };
            if matches!(
                parent_node.outbound,
                rosetun_config::Outbound::Unknown { .. }
            ) {
                return Err(SetSubscriptionViaError::InvalidTarget);
            }
        }
        config.subscriptions[index].via = via;
        Ok(())
    })
}

/// Resolves the first-hop node configured on `subscription.via`, if present.
pub fn subscription_via_node<'a>(
    config: &'a rosetun_config::AppConfig,
    subscription: &Subscription,
) -> Option<&'a rosetun_config::Node> {
    let target = subscription.via.as_ref()?;
    let parent = config
        .subscriptions
        .iter()
        .find(|candidate| candidate.id == target.subscription)?;
    parent.nodes.iter().find(|node| node.id == target.node)
}

#[cfg(test)]
mod tests;
