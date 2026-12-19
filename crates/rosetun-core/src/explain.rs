//! Which rule of the running session routes a connection.
//!
//! The answer is worked out from the rules the engine received, in the order
//! the sing-box renderer emits them: the rules of
//! [`ConnectRequest::effective_rule_set`] (temporary rules first), the local
//! network when it is allowed, then the default. Conditions match as sing-box
//! 1.14 matches them. A connection is the user's browsing history: nothing
//! here logs or keeps one, and no `Debug` shows a destination.

use std::collections::{HashMap, HashSet};
use std::fmt;
use std::net::IpAddr;

use regex_automata::meta::Regex;
use rosetun_config::{
    ConnectionRoute, DomainMatch, ExitId, LINK_LOCAL_V4, LINK_LOCAL_V6, ListId, LiveConnection,
    ProcessMatch, Rule, RuleId, RuleMatcher, RuleSet, RuleTarget, list_tag,
};
use rosetun_ipc::ConnectRequest;
use serde_json::Value;

use crate::lists::{Chosen, choose_payload};
use crate::{ListPayload, PayloadFormat, Store, StoreError};

/// What is known about one connection.
#[derive(Clone, Copy)]
pub struct Destination<'a> {
    /// The site name, when the engine saw one.
    pub domain: Option<&'a str>,
    pub ip: Option<IpAddr>,
    pub dst_port: Option<u16>,
    pub network: Option<rosetun_config::ConnectionNetwork>,
    /// The program's full path.
    pub process: Option<&'a str>,
}

impl fmt::Debug for Destination<'_> {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("Destination")
            .field("domain", &self.domain.is_some())
            .field("ip", &self.ip.is_some())
            .field("process", &self.process.is_some())
            .finish()
    }
}

impl<'a> Destination<'a> {
    pub fn of(connection: &'a LiveConnection) -> Self {
        let process = connection.process.as_deref();
        match connection.host.parse::<IpAddr>() {
            Ok(ip) => Self {
                domain: None,
                ip: Some(ip),
                dst_port: Some(connection.port),
                network: Some(connection.network),
                process,
            },
            Err(_) => Self {
                domain: Some(&connection.host),
                ip: connection.ip.as_deref().and_then(|ip| ip.parse().ok()),
                dst_port: Some(connection.port),
                network: Some(connection.network),
                process,
            },
        }
    }
}

/// Where the rules send a connection.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum ExplainedRoute {
    Proxy,
    Direct,
    Block,
    Exit(ExitId),
}

impl ExplainedRoute {
    fn of(target: RuleTarget, exit: Option<&ExitId>) -> Self {
        match (target, exit) {
            (RuleTarget::Proxy, _) => Self::Proxy,
            (RuleTarget::Direct, _) => Self::Direct,
            (RuleTarget::Exit, Some(exit)) => Self::Exit(exit.clone()),
            (RuleTarget::Block | RuleTarget::Exit, _) => Self::Block,
        }
    }

    /// A blocked connection never reaches the engine's list.
    pub fn agrees_with(&self, route: &ConnectionRoute) -> bool {
        match (self, route) {
            (Self::Proxy, ConnectionRoute::Proxy) | (Self::Direct, ConnectionRoute::Direct) => true,
            (Self::Exit(explained), ConnectionRoute::Exit(taken)) => explained == taken,
            _ => false,
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Reason {
    /// A rule the session received: one of its temporary rules or a rule of
    /// its set (by the set's rule id).
    Rule {
        id: RuleId,
        temporary: bool,
        source: RuleSource,
    },
    /// The computer's own network goes direct: "Local network" is on.
    LocalNetwork,
    /// A private network behind the router goes direct: "Private networks
    /// behind the router" is on.
    PrivateNetwork,
    /// No rule matched.
    Default,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum RuleSource {
    /// The rule's own condition.
    Condition(RuleMatcher),
    /// One of the conditions a group rule stands for.
    Group { name: String, matcher: RuleMatcher },
    List {
        list: ListId,
        category: Option<String>,
    },
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Explanation {
    Routed {
        reason: Reason,
        route: ExplainedRoute,
    },
    /// The rule's list cannot be read here (an uploaded `.srs`), so all that
    /// is known is that no rule before it matched.
    Unverifiable { rule: RuleId, temporary: bool },
}

/// The session's list contents, by the tag the engine got them under.
#[derive(Default)]
pub struct SessionLists {
    contents: HashMap<String, ListContent>,
}

impl fmt::Debug for SessionLists {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("SessionLists")
            .field("lists", &self.contents.len())
            .finish()
    }
}

enum ListContent {
    Rules(Vec<SourceRule>),
    Unreadable,
    /// The list could not be prepared, so the engine never got the rule.
    LeftOut,
}

impl SessionLists {
    /// The payload the engine got for a list rule; `None` when the rule was
    /// left out of the request.
    pub fn insert(&mut self, list: &ListId, category: Option<&str>, payload: Option<&ListPayload>) {
        let content = match payload {
            None => ListContent::LeftOut,
            Some(payload) => match payload.format {
                PayloadFormat::Binary => ListContent::Unreadable,
                PayloadFormat::Source => {
                    parse_source(&payload.bytes).map_or(ListContent::Unreadable, ListContent::Rules)
                }
            },
        };
        self.contents.insert(list_tag(list, category), content);
    }

    fn contains(&self, list: &ListId, category: Option<&str>) -> bool {
        self.contents.contains_key(&list_tag(list, category))
    }

    /// What a readable list's rules look at besides the site name.
    pub(crate) fn needs(&self, list: &ListId, category: Option<&str>) -> ListNeeds {
        match self.contents.get(&list_tag(list, category)) {
            Some(ListContent::Rules(rules)) => ListNeeds {
                address: rules
                    .iter()
                    .any(|rule| rule.cidrs.iter().any(|cidr| cidr.reaches_public())),
                path: rules
                    .iter()
                    .any(|rule| rule.paths.is_some() || !rule.path_regexes.is_empty()),
            },
            _ => ListNeeds::default(),
        }
    }
}

/// What a list's rules need that a name alone does not give.
#[derive(Debug, Default, Clone, Copy)]
pub(crate) struct ListNeeds {
    /// An address a public site could have.
    pub(crate) address: bool,
    /// A program's full path.
    pub(crate) path: bool,
}

/// Reads the lists of the session's list rules as connecting prepares them.
/// A list that cannot be read is unreadable, not an error.
pub fn read_session_lists(
    store: &Store,
    request: &ConnectRequest,
) -> Result<SessionLists, StoreError> {
    let config = store.load()?;
    let mut lists = SessionLists::default();
    for rule in request.effective_rule_set().enabled() {
        let RuleMatcher::List { list, category } = &rule.matcher else {
            continue;
        };
        let category = category.as_deref();
        if lists.contains(list, category) {
            continue;
        }
        match choose_payload(store, &config, list, category) {
            Ok(Chosen { payload, .. }) => lists.insert(list, category, payload.as_ref()),
            Err(_) => {
                lists
                    .contents
                    .insert(list_tag(list, category), ListContent::Unreadable);
            }
        }
    }
    Ok(lists)
}

/// Which rule routes `destination` in the session `request` started.
pub fn explain(
    request: &ConnectRequest,
    lists: &SessionLists,
    destination: &Destination<'_>,
) -> Explanation {
    let domain = destination.domain.map(str::to_lowercase);
    let target = Target {
        domain: domain.as_deref(),
        ip: destination.ip,
        process: destination.process,
        dst_port: destination.dst_port,
        network: destination.network,
    };
    // The engine sends the computer's own segment direct before the user's
    // rules. Its connected networks are known to the service only, but their
    // traffic never enters the tunnel, so it never shows up here.
    if request.settings.allow_lan && destination.ip.is_some_and(is_link_local) {
        return Explanation::Routed {
            reason: Reason::LocalNetwork,
            route: ExplainedRoute::Direct,
        };
    }
    let rules = request.effective_rule_set();
    for (temporary, rule) in consulted(request, &rules) {
        let source = match &rule.matcher {
            RuleMatcher::Group { .. } => continue,
            RuleMatcher::List { list, category } => {
                match lists.contents.get(&list_tag(list, category.as_deref())) {
                    Some(ListContent::LeftOut) => continue,
                    Some(ListContent::Rules(set)) => {
                        if !set.iter().any(|item| item.matches(&target)) {
                            continue;
                        }
                        RuleSource::List {
                            list: list.clone(),
                            category: category.clone(),
                        }
                    }
                    Some(ListContent::Unreadable) | None => {
                        return Explanation::Unverifiable {
                            rule: rule.id.clone(),
                            temporary,
                        };
                    }
                }
            }
            matcher => {
                if !matches_rule(matcher, &target) {
                    continue;
                }
                match request
                    .rule_groups
                    .iter()
                    .find(|(id, _)| *id == rule.id)
                    .filter(|_| !temporary)
                {
                    Some((_, name)) => RuleSource::Group {
                        name: name.clone(),
                        matcher: matcher.clone(),
                    },
                    None => RuleSource::Condition(matcher.clone()),
                }
            }
        };
        return Explanation::Routed {
            reason: Reason::Rule {
                id: rule.id.clone(),
                temporary,
                source,
            },
            route: ExplainedRoute::of(rule.target, rule.exit.as_ref()),
        };
    }
    if request.settings.allow_lan
        && request.settings.private_networks
        && destination.ip.is_some_and(is_private)
    {
        return Explanation::Routed {
            reason: Reason::PrivateNetwork,
            route: ExplainedRoute::Direct,
        };
    }
    Explanation::Routed {
        reason: Reason::Default,
        route: ExplainedRoute::of(rules.default_target, None),
    }
}

/// The rules the engine consults, in its order, each with whether it is one
/// of the session's temporary rules. `rules` is the request's
/// [`ConnectRequest::effective_rule_set`].
pub(crate) fn consulted<'a>(
    request: &'a ConnectRequest,
    rules: &'a RuleSet,
) -> impl Iterator<Item = (bool, &'a Rule)> {
    let temporary_count = request.temporary_rules.len();
    rules
        .rules
        .iter()
        .enumerate()
        .filter(|(_, rule)| rule.enabled)
        .filter(|(_, rule)| {
            // The renderer refuses an exit rule without its exit and the
            // service never starts the session.
            rule.target != RuleTarget::Exit
                || rule
                    .exit
                    .as_ref()
                    .is_some_and(|exit| request.extra_nodes.iter().any(|extra| extra.exit == *exit))
        })
        .map(move |(index, rule)| (index < temporary_count, rule))
}

/// [`explain`] for a connection the engine carries, or `None` when the rules
/// give another route than the one the engine took: then the explanation is
/// not trusted.
pub fn explain_connection(
    request: &ConnectRequest,
    lists: &SessionLists,
    connection: &LiveConnection,
) -> Option<Explanation> {
    let explanation = explain(request, lists, &Destination::of(connection));
    match &explanation {
        Explanation::Routed { route, .. } if !route.agrees_with(&connection.route) => None,
        _ => Some(explanation),
    }
}

struct Target<'a> {
    /// In lower case: sing-box lowers the name before matching.
    domain: Option<&'a str>,
    ip: Option<IpAddr>,
    process: Option<&'a str>,
    dst_port: Option<u16>,
    network: Option<rosetun_config::ConnectionNetwork>,
}

fn matches_rule(matcher: &RuleMatcher, target: &Target<'_>) -> bool {
    match matcher {
        RuleMatcher::Domain(DomainMatch::Exact(domain)) => target.domain == Some(domain.as_str()),
        RuleMatcher::Domain(DomainMatch::Suffix(suffix)) => target
            .domain
            .is_some_and(|domain| has_suffix(domain, suffix)),
        RuleMatcher::Domain(DomainMatch::Keyword(keyword)) => target
            .domain
            .is_some_and(|domain| domain.contains(keyword.as_str())),
        RuleMatcher::Process(ProcessMatch::Name(name)) => target
            .process
            .is_some_and(|path| ends_with_program(path, name)),
        RuleMatcher::Process(ProcessMatch::Path(path)) => {
            target.process == Some(path.to_string_lossy().as_ref())
        }
        RuleMatcher::Domain(DomainMatch::Regex(s)) => target
            .domain
            .is_some_and(|d| rosetun_config::compile_rule_regex(s).is_some_and(|r| r.is_match(d))),
        RuleMatcher::Process(ProcessMatch::PathRegex(s)) => target
            .process
            .is_some_and(|p| rosetun_config::compile_rule_regex(s).is_some_and(|r| r.is_match(p))),
        RuleMatcher::Process(ProcessMatch::Dir(dir)) => target.process.is_some_and(|p| {
            rosetun_config::ProcessDirectory::new(dir).is_some_and(|d| d.matches(p))
        }),
        RuleMatcher::Port {
            network,
            start,
            end,
        } => {
            network.matches(target.network)
                && target
                    .dst_port
                    .is_some_and(|p| (*start..=*end).contains(&p))
        }
        RuleMatcher::IpCidr(cidr) => Cidr::parse(cidr)
            .zip(target.ip)
            .is_some_and(|(cidr, ip)| cidr.contains(ip)),
        RuleMatcher::List { .. } | RuleMatcher::Group { .. } => false,
    }
}

/// sing-box `domain_suffix`: the domain itself and its subdomains, or only
/// subdomains when the suffix starts with a dot.
fn has_suffix(domain: &str, suffix: &str) -> bool {
    if suffix.starts_with('.') {
        domain.ends_with(suffix)
    } else {
        domain == suffix
            || domain
                .strip_suffix(suffix)
                .is_some_and(|rest| rest.ends_with('.'))
    }
}

/// The renderer's `(?:^|[\\/])<name>$` for a rule by program name, without regard to letter
/// case on Windows only, as there.
fn ends_with_program(path: &str, name: &str) -> bool {
    let (path, name) = if cfg!(windows) {
        (path.to_lowercase(), name.to_lowercase())
    } else {
        (path.to_owned(), name.to_owned())
    };
    path.strip_suffix(&name)
        .is_some_and(|rest| rest.is_empty() || rest.ends_with(['\\', '/']))
}

/// The link-local networks the engine sends direct with "Local network" on.
pub(crate) fn is_link_local(ip: IpAddr) -> bool {
    let ip = ip.to_canonical();
    LINK_LOCAL_V4
        .iter()
        .chain(&LINK_LOCAL_V6)
        .any(|network| network.contains(ip))
}

/// sing-box `ip_is_private`: not a public address in sing's
/// `network.IsPublicAddr`.
pub(crate) fn is_private(ip: IpAddr) -> bool {
    match ip.to_canonical() {
        IpAddr::V4(ip) => {
            ip.is_private()
                || ip.is_loopback()
                || ip.is_multicast()
                || ip.is_link_local()
                || ip.is_unspecified()
        }
        IpAddr::V6(ip) => {
            ip.is_unique_local()
                || ip.is_loopback()
                || ip.is_multicast()
                || ip.is_unicast_link_local()
                || ip.is_unspecified()
        }
    }
}

#[derive(Clone, Copy)]
pub(crate) struct Cidr {
    network: IpAddr,
    prefix: u8,
}

impl Cidr {
    pub(crate) fn parse(text: &str) -> Option<Self> {
        let (network, prefix) = match text.split_once('/') {
            Some((ip, prefix)) => (ip.parse::<IpAddr>().ok()?, prefix.parse().ok()?),
            None => {
                let ip = text.parse::<IpAddr>().ok()?;
                (ip, if ip.is_ipv4() { 32 } else { 128 })
            }
        };
        let bits = if network.is_ipv4() { 32 } else { 128 };
        (prefix <= bits).then_some(Self { network, prefix })
    }

    /// Whether the block holds an address a public site could have.
    pub(crate) fn reaches_public(self) -> bool {
        let last = match self.network {
            IpAddr::V4(network) => {
                let host = u32::MAX.checked_shr(u32::from(self.prefix)).unwrap_or(0);
                IpAddr::V4((u32::from(network) | host).into())
            }
            IpAddr::V6(network) => {
                let host = u128::MAX.checked_shr(u32::from(self.prefix)).unwrap_or(0);
                IpAddr::V6((u128::from(network) | host).into())
            }
        };
        !(is_private(self.network) && is_private(last))
    }

    fn contains(self, ip: IpAddr) -> bool {
        match (self.network, ip) {
            (IpAddr::V4(network), IpAddr::V4(ip)) => {
                let mask = u32::MAX
                    .checked_shl(32 - u32::from(self.prefix))
                    .unwrap_or(0);
                u32::from(network) & mask == u32::from(ip) & mask
            }
            (IpAddr::V6(network), IpAddr::V6(ip)) => {
                let mask = u128::MAX
                    .checked_shl(128 - u32::from(self.prefix))
                    .unwrap_or(0);
                u128::from(network) & mask == u128::from(ip) & mask
            }
            _ => false,
        }
    }
}

/// One rule of a sing-box source list. The address conditions match if any
/// one does; `process_name` and `process_path`, when present, must match too.
#[derive(Default)]
struct SourceRule {
    domains: HashSet<String>,
    suffixes: Vec<String>,
    keywords: Vec<String>,
    regexes: Vec<Regex>,
    cidrs: Vec<Cidr>,
    names: Option<HashSet<String>>,
    paths: Option<HashSet<String>>,
    ports: Vec<(u16, u16)>,
    networks: Vec<rosetun_config::ConnectionNetwork>,
    unknown_network: bool,
    invert: bool,
    path_regexes: Vec<Regex>,
}

impl SourceRule {
    fn has_address(&self) -> bool {
        !self.domains.is_empty()
            || !self.suffixes.is_empty()
            || !self.keywords.is_empty()
            || !self.regexes.is_empty()
            || !self.cidrs.is_empty()
    }

    fn has_any_condition(&self) -> bool {
        self.has_address()
            || self.names.is_some()
            || self.paths.is_some()
            || !self.path_regexes.is_empty()
            || !self.ports.is_empty()
            || !self.networks.is_empty()
    }

    fn matches(&self, target: &Target<'_>) -> bool {
        if !self.has_any_condition() || self.unknown_network {
            return false;
        }
        if (!self.ports.is_empty() && target.dst_port.is_none())
            || (!self.networks.is_empty() && target.network.is_none())
        {
            return false;
        }
        self.invert != self.matches_conditions(target)
    }

    fn matches_conditions(&self, target: &Target<'_>) -> bool {
        if !self.ports.is_empty()
            && !self
                .ports
                .iter()
                .any(|&(a, b)| target.dst_port.is_some_and(|p| (a..=b).contains(&p)))
        {
            return false;
        }
        if !self.networks.is_empty() && !target.network.is_some_and(|n| self.networks.contains(&n))
        {
            return false;
        }
        if !self.path_regexes.is_empty()
            && !target
                .process
                .is_some_and(|p| self.path_regexes.iter().any(|r| r.is_match(p)))
        {
            return false;
        }
        let address = !self.has_address()
            || target.domain.is_some_and(|domain| {
                self.domains.contains(domain)
                    || self
                        .suffixes
                        .iter()
                        .any(|suffix| has_suffix(domain, suffix))
                    || self.keywords.iter().any(|keyword| domain.contains(keyword))
                    || self.regexes.iter().any(|regex| regex.is_match(domain))
            })
            || target
                .ip
                .is_some_and(|ip| self.cidrs.iter().any(|cidr| cidr.contains(ip)));
        let base = target
            .process
            .map(|path| path.rsplit(['\\', '/']).next().unwrap_or(path));
        address
            && self
                .names
                .as_ref()
                .is_none_or(|names| base.is_some_and(|base| names.contains(base)))
            && self
                .paths
                .as_ref()
                .is_none_or(|paths| target.process.is_some_and(|path| paths.contains(path)))
    }
}

/// `None` for anything but the conditions this module knows: the list is
/// then unreadable rather than half understood.
fn parse_source(bytes: &[u8]) -> Option<Vec<SourceRule>> {
    let root: Value = serde_json::from_slice(bytes).ok()?;
    root.get("rules")?
        .as_array()?
        .iter()
        .map(|rule| {
            let mut parsed = SourceRule::default();
            for (key, values) in rule.as_object()? {
                if key == "invert" {
                    parsed.invert = values.as_bool()?;
                    continue;
                }
                if key == "type" && values == "default" {
                    continue;
                }
                let items = values
                    .as_array()
                    .map_or_else(|| std::slice::from_ref(values), Vec::as_slice);
                if items.is_empty() && matches!(key.as_str(), "port" | "port_range" | "network") {
                    continue;
                }
                if items.is_empty() {
                    return None;
                }
                if key == "port" {
                    for item in items {
                        let p = u16::try_from(item.as_u64()?).ok()?;
                        if p == 0 {
                            return None;
                        }
                        parsed.ports.push((p, p));
                    }
                    continue;
                }
                let values = items
                    .iter()
                    .map(|value| value.as_str().map(str::to_owned))
                    .collect::<Option<Vec<_>>>()?;
                match key.as_str() {
                    "network" => {
                        parsed.networks.extend(
                            values
                                .iter()
                                .filter_map(|s| rosetun_config::list_network(s)),
                        );
                        parsed.unknown_network = parsed.networks.is_empty();
                    }
                    "port_range" => {
                        for s in values {
                            parsed.ports.push(rosetun_config::parse_port_range(&s)?);
                        }
                    }
                    "process_path_regex" => {
                        for s in values {
                            parsed
                                .path_regexes
                                .push(rosetun_config::compile_list_regex(&s)?);
                        }
                    }
                    "domain" => parsed.domains.extend(values),
                    "domain_suffix" => parsed.suffixes.extend(values),
                    "domain_keyword" => parsed.keywords.extend(values),
                    "domain_regex" => {
                        for value in values {
                            parsed
                                .regexes
                                .push(rosetun_config::compile_list_regex(&value)?);
                        }
                    }
                    "ip_cidr" => {
                        for value in values {
                            parsed.cidrs.push(Cidr::parse(&value)?);
                        }
                    }
                    "process_name" => parsed.names.get_or_insert_default().extend(values),
                    "process_path" => parsed.paths.get_or_insert_default().extend(values),
                    _ => return None,
                }
            }
            Some(parsed)
        })
        .collect()
}

#[cfg(test)]
mod tests;
