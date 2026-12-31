#![forbid(unsafe_code)]

mod exit;
mod hash;
mod ids;
mod list;
mod list_validation;
mod node;
mod prefix;
mod report;
mod rule;
mod rule_input;
pub mod rule_match;
pub mod rules_exchange;

pub use rule_input::{IpCidrError, RuleInputError, parse_domain_input, parse_ip_cidr};
mod runtime;
mod settings;
mod subscription;
mod uploaded_list;

pub use exit::{CountryCode, Exit, ExitTarget, resolve_exits};
pub use hash::digest_hex;
pub use ids::{ExitId, ListId, NodeId, RuleId, RuleSetId, SubscriptionId};
pub use list::{List, ListCategoryError, ListFormat, ListSource};
pub use list_validation::{
    ListValidationError, MAX_UPLOADED_LIST_BYTES, MAX_UPLOADED_LIST_ENTRIES, normalize_source,
    validate_srs,
};
pub use node::{
    AnyTlsParams, BalancerMember, BalancerReserve, BalancerStrategy, BurstObservatory, FinalMask,
    HeaderCustomItem, HeaderCustomPacket, HeaderCustomPacketType, HeaderCustomTcp, HelloSplit,
    Hysteria2Params, LeastLoadSettings, MAX_BALANCER_MEMBERS, MAX_BALANCER_RESERVES,
    MAX_FINALMASK_ITEMS, MAX_FINALMASK_LAYERS, MAX_FINALMASK_PAYLOAD, MAX_FINALMASK_STEPS, Node,
    Outbound, ProxyCredentials, RealityParams, ShadowsocksParams, StandardObservatory,
    StreamSettings, TcpFinalMask, TlsMode, TlsParams, Transport, TrojanParams,
    TuicCongestionControl, TuicParams, TuicUdpRelayMode, VlessParams, VmessParams,
    WIREGUARD_MTU_MAX, WIREGUARD_MTU_MIN, WireGuardParams, XhttpExtra, XhttpMode, XhttpRange,
    XhttpXmux, XrayBalancer, XrayObservatory, fragments_tls, is_valid_duration, is_valid_uuid,
    is_valid_wireguard_address, is_valid_wireguard_key, node_country, uses_xray,
};
pub use prefix::{IpPrefix, LINK_LOCAL_V4, LINK_LOCAL_V6, is_private_address};
pub use report::{
    hide_public_addresses, ip_literals, is_public_ip, redact_log_credentials, redact_report_text,
};
pub use rule::{
    DomainMatch, FlowPriority, MAX_GROUP_ITEMS, PortNetwork, ProcessDirectory, ProcessMatch,
    RULE_GROUP_NAME_LIMIT, Rule, RuleMatcher, RuleSet, RuleTarget, RuleTemplate,
    compile_list_regex, compile_rule_regex, list_network, parse_port_range, valid_directory,
    windows_rule_path,
};
pub use runtime::{
    ConnectStage, ConnectionNetwork, ConnectionRoute, ConnectionState, FailureKind,
    InstalledProtection, LiveConnection, ProtectionCapabilities, ProtectionShortfall,
    ProtectionShortfallCode, ProtectionState, RequestedProtection, Status, Traffic,
};
pub use settings::{
    ConnectionMode, DnsSettings, EngineKind, FragmentError, FragmentPackets, FragmentRange,
    LocalProxySettings, LogLevel, Settings, TlsFragment, TunSettings, XrayUse,
};
pub use subscription::{
    HwidScope, OptionChoice, Selection, Subscription, SubscriptionInfo, UnknownOption,
};
pub use uploaded_list::{ListRef, UploadedListFormat, list_tag};

use serde::{Deserialize, Serialize};
use serde_json::{Map, Value};

/// Bump for every serialized format change, including defaulted fields older releases drop on save.
/// Add a Value migration and a new fixture; never edit fixtures of released formats.
pub const CONFIG_VERSION: u32 = 18;

pub const EXIT_TRACE_IP: &str = "1.1.1.1";
pub const EXIT_TRACE_PORT: u16 = 443;

pub fn is_sensitive_log_target(target: &str) -> bool {
    ["ureq", "ureq_proto", "rustls", "rustls_platform_verifier"]
        .iter()
        .any(|prefix| {
            target == *prefix
                || target
                    .strip_prefix(prefix)
                    .is_some_and(|suffix| suffix.starts_with("::"))
        })
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Default, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum LanguageSetting {
    #[default]
    System,
    English,
    Russian,
}

impl LanguageSetting {
    pub fn language(self) -> Option<rosetun_i18n::Language> {
        match self {
            Self::System => None,
            Self::English => Some(rosetun_i18n::Language::English),
            Self::Russian => Some(rosetun_i18n::Language::Russian),
        }
    }

    pub fn from_language(language: rosetun_i18n::Language) -> Self {
        match language {
            rosetun_i18n::Language::English => Self::English,
            rosetun_i18n::Language::Russian => Self::Russian,
        }
    }

    /// Resolves this setting to an active language, falling back to English.
    pub fn resolve(self, system: Option<rosetun_i18n::Language>) -> rosetun_i18n::Language {
        match self {
            Self::System => system,
            chosen => chosen.language(),
        }
        .unwrap_or(rosetun_i18n::Language::English)
    }
}

/// A ready colour scheme of the client: the accent and the surfaces tinted to match.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Default, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum AccentPreset {
    #[default]
    Rose,
    RoseGarden,
    RosePine,
    RosePineDawn,
    CatppuccinMocha,
    TokyoNight,
    Kanagawa,
    Everforest,
    PureBlack,
    OneLight,
}

impl AccentPreset {
    /// In the order the settings show them.
    pub const ALL: [Self; 10] = [
        Self::Rose,
        Self::RoseGarden,
        Self::RosePine,
        Self::RosePineDawn,
        Self::CatppuccinMocha,
        Self::TokyoNight,
        Self::Kanagawa,
        Self::Everforest,
        Self::PureBlack,
        Self::OneLight,
    ];
}

/// What quitting the client does with a running tunnel.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum QuitAction {
    #[default]
    Ask,
    Disconnect,
    KeepConnected,
}

/// How the delay of the tunnel and of each exit is measured.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum DelayMode {
    /// A new connection for every check, so its setup and encryption count too.
    Full,
    /// The second request on a connection that is already open.
    #[default]
    Repeated,
}

impl DelayMode {
    pub const ALL: [Self; 2] = [Self::Full, Self::Repeated];

    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Full => "full",
            Self::Repeated => "repeated",
        }
    }
}

impl std::str::FromStr for DelayMode {
    type Err = UnknownDelayMode;

    fn from_str(value: &str) -> Result<Self, Self::Err> {
        Self::ALL
            .into_iter()
            .find(|mode| mode.as_str() == value)
            .ok_or(UnknownDelayMode)
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, thiserror::Error)]
#[error("unknown delay mode")]
pub struct UnknownDelayMode;

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct InterfaceSettings {
    /// Window scale in percent; see `rosetun_core::INTERFACE_SCALES`.
    #[serde(default = "default_scale_percent")]
    pub scale_percent: u16,
    /// The close button hides the window to the tray instead of quitting.
    #[serde(default = "default_close_to_tray")]
    pub close_to_tray: bool,
    /// The client connects once at start when the tunnel is disconnected.
    #[serde(default)]
    pub connect_on_start: bool,
    /// Subscriptions are refreshed in the background when they get old.
    #[serde(default = "default_true")]
    pub auto_update_subscriptions: bool,
    /// Format 14: URL-backed rule lists are refreshed in the background when they get old.
    #[serde(default = "default_true", skip_serializing_if = "is_true")]
    pub auto_update_lists: bool,
    /// Format 15: hours between background auto-updates of URL-backed rule lists.
    #[serde(
        default = "default_list_auto_update_hours",
        skip_serializing_if = "is_default_list_auto_update_hours"
    )]
    pub list_auto_update_hours: u32,
    /// Format 9: connected subscription requests use the main VPN outbound.
    #[serde(default = "default_true")]
    pub subscriptions_via_vpn: bool,
    #[serde(default = "default_true")]
    pub check_updates: bool,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub skipped_version: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub last_update_check: Option<u64>,
    /// Format 7 field: the version (without `v`) the last successful check
    /// found, so the offer survives a restart.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub newest_release: Option<String>,
    #[serde(default)]
    pub language: LanguageSetting,
    #[serde(default)]
    pub reduce_motion: bool,
    #[serde(default = "default_true")]
    pub show_country_flags: bool,
    /// Format 7 field; a preset this release does not know reads as rose.
    #[serde(default, deserialize_with = "known_accent")]
    pub accent: AccentPreset,
    /// Format 7 field: the servers chosen last, newest first. An entry may
    /// name a server a subscription update has since removed.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub recent_servers: Vec<Selection>,
    /// Format 7 field: the tray says when the tunnel drops or comes back.
    #[serde(default = "default_true")]
    pub notifications: bool,
    /// Legacy format 7 field preserved for older clients that sent update notifications.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub announced_update: Option<String>,
    /// Format 7 field; an action this release does not know reads as ask.
    #[serde(default, deserialize_with = "known_quit_action")]
    pub quit_action: QuitAction,
    /// Format 9 field: how the main screen measures the delay; a mode this
    /// release does not know reads as repeated.
    #[serde(default, deserialize_with = "known_delay_mode")]
    pub delay_mode: DelayMode,
    /// Format 15 field: optional custom HTTPS URL for delay probes; `None`
    /// races the built-in Cloudflare and Google endpoints.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub delay_url: Option<String>,
    /// Format 17 field: the user connects by hand after a restart and does not
    /// want to hear that Lockdown keeps the internet closed until then.
    #[serde(default, skip_serializing_if = "std::ops::Not::not")]
    pub startup_reminder_hidden: bool,
}

pub const MAX_DELAY_URL_LEN: usize = 256;

/// Validates an optional custom HTTPS delay probe URL. Empty or whitespace-only
/// input resets to `None` (built-in defaults).
pub fn validate_delay_url(raw: &str) -> Result<Option<String>, &'static str> {
    let trimmed = raw.trim();
    if trimmed.is_empty() {
        return Ok(None);
    }
    if trimmed.len() > MAX_DELAY_URL_LEN {
        return Err("URL is too long");
    }
    if trimmed
        .bytes()
        .any(|byte| byte.is_ascii_control() || byte.is_ascii_whitespace())
    {
        return Err("URL must not contain spaces or control characters");
    }
    let Some(rest) = trimmed.strip_prefix("https://") else {
        return Err("URL must start with https://");
    };
    let authority = rest.split(['/', '?', '#']).next().unwrap_or("");
    if authority.is_empty() || authority.contains('@') {
        return Err("URL must contain a valid host");
    }
    let host = if let Some(bracketed) = authority.strip_prefix('[') {
        let Some((ipv6, after)) = bracketed.split_once(']') else {
            return Err("URL has an unclosed IPv6 host");
        };
        if !after.is_empty() && !after.starts_with(':') {
            return Err("URL has an invalid host");
        }
        ipv6
    } else {
        authority.split(':').next().unwrap_or("")
    };
    if host.is_empty() {
        return Err("URL must contain a host");
    }
    Ok(Some(trimmed.to_owned()))
}

fn known_accent<'de, D>(deserializer: D) -> Result<AccentPreset, D::Error>
where
    D: serde::Deserializer<'de>,
{
    let value = Value::deserialize(deserializer)?;
    Ok(AccentPreset::deserialize(value).unwrap_or_default())
}

fn known_quit_action<'de, D>(deserializer: D) -> Result<QuitAction, D::Error>
where
    D: serde::Deserializer<'de>,
{
    let value = Value::deserialize(deserializer)?;
    Ok(QuitAction::deserialize(value).unwrap_or_default())
}

fn known_delay_mode<'de, D>(deserializer: D) -> Result<DelayMode, D::Error>
where
    D: serde::Deserializer<'de>,
{
    let value = Value::deserialize(deserializer)?;
    Ok(DelayMode::deserialize(value).unwrap_or_default())
}

pub const LIST_AUTO_UPDATE_HOURS_MIN: u32 = 1;
pub const LIST_AUTO_UPDATE_HOURS_MAX: u32 = 168;
pub const DEFAULT_LIST_AUTO_UPDATE_HOURS: u32 = 24;

fn default_list_auto_update_hours() -> u32 {
    DEFAULT_LIST_AUTO_UPDATE_HOURS
}

fn is_default_list_auto_update_hours(value: &u32) -> bool {
    *value == DEFAULT_LIST_AUTO_UPDATE_HOURS
}

impl InterfaceSettings {
    /// Clamped background auto-update interval for URL-backed rule lists, in seconds.
    pub fn list_auto_update_interval_secs(&self) -> u64 {
        u64::from(
            self.list_auto_update_hours
                .clamp(LIST_AUTO_UPDATE_HOURS_MIN, LIST_AUTO_UPDATE_HOURS_MAX),
        ) * 3600
    }
}

fn default_scale_percent() -> u16 {
    100
}

fn default_close_to_tray() -> bool {
    true
}

impl Default for InterfaceSettings {
    fn default() -> Self {
        Self {
            scale_percent: default_scale_percent(),
            close_to_tray: default_close_to_tray(),
            connect_on_start: false,
            auto_update_subscriptions: true,
            auto_update_lists: true,
            list_auto_update_hours: DEFAULT_LIST_AUTO_UPDATE_HOURS,
            subscriptions_via_vpn: true,
            check_updates: true,
            skipped_version: None,
            last_update_check: None,
            newest_release: None,
            language: LanguageSetting::System,
            reduce_motion: false,
            show_country_flags: true,
            accent: AccentPreset::Rose,
            recent_servers: Vec::new(),
            notifications: true,
            announced_update: None,
            quit_action: QuitAction::Ask,
            delay_mode: DelayMode::Repeated,
            delay_url: None,
            startup_reminder_hidden: false,
        }
    }
}

pub(crate) fn default_true() -> bool {
    true
}

pub(crate) fn is_true(value: &bool) -> bool {
    *value
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct AppConfig {
    #[serde(default = "default_config_version")]
    pub version: u32,
    #[serde(default)]
    pub settings: Settings,
    #[serde(default)]
    pub interface: InterfaceSettings,
    #[serde(default)]
    pub subscriptions: Vec<Subscription>,
    #[serde(default)]
    pub lists: Vec<List>,
    #[serde(default)]
    pub exits: Vec<Exit>,
    #[serde(default)]
    pub rule_sets: Vec<RuleSet>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub active: Option<Selection>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub active_rule_set: Option<RuleSetId>,
}

fn default_config_version() -> u32 {
    1
}

impl Default for AppConfig {
    fn default() -> Self {
        Self {
            version: CONFIG_VERSION,
            settings: Settings::default(),
            interface: InterfaceSettings::default(),
            subscriptions: Vec::new(),
            lists: Vec::new(),
            exits: Vec::new(),
            rule_sets: Vec::new(),
            active: None,
            active_rule_set: None,
        }
    }
}

impl AppConfig {
    pub fn active_node(&self) -> Option<(&Subscription, &Node)> {
        self.node_at(self.active.as_ref()?)
    }

    /// The node a selection names, if its subscription still has it.
    pub fn node_at(&self, selection: &Selection) -> Option<(&Subscription, &Node)> {
        let subscription = self
            .subscriptions
            .iter()
            .find(|item| item.id == selection.subscription)?;
        let node = subscription.node(&selection.node)?;
        Some((subscription, node))
    }

    pub fn active_rules(&self) -> Option<&RuleSet> {
        let id = self.active_rule_set.as_ref()?;
        self.rule_sets.iter().find(|set| &set.id == id)
    }
}

#[derive(Debug, thiserror::Error)]
pub enum ConfigError {
    #[error("invalid external proxy configuration")]
    InvalidProxy,
    #[error("invalid TLS fragmentation settings")]
    InvalidFragment,
    #[error("the local proxy port is outside the allowed range")]
    InvalidLocalProxyPort,
    #[error(
        "configuration version {found} is not supported (expected to be no higher than {expected})"
    )]
    UnsupportedVersion { found: u32, expected: u32 },
    #[error("selected node {node} is not in subscription {subscription}")]
    DanglingSelection {
        subscription: SubscriptionId,
        node: NodeId,
    },
    #[error("selected rule set {0} does not exist")]
    DanglingRuleSet(RuleSetId),
    #[error("a list ID is not safe for a file name or is duplicated")]
    InvalidListId,
    #[error("list metadata or categories are invalid")]
    InvalidListMetadata,
    #[error("a rule refers to a missing list")]
    MissingList,
    #[error("a rule has an invalid list category")]
    InvalidListCategory,
    #[error("an exit ID is empty or duplicated")]
    InvalidExitId,
    #[error("invalid exit dependency: missing, cyclic or longer than two nodes")]
    InvalidExitDependency,
    #[error("a rule has an invalid exit reference")]
    InvalidRuleExit,
    #[error("a rule group has an invalid name or items")]
    InvalidRuleGroup,
    #[error("invalid rule condition")]
    InvalidRuleCondition,
}

#[derive(Debug, thiserror::Error)]
pub enum FormatError {
    #[error("invalid JSON at line {}, column {}", .0.line(), .0.column())]
    Json(#[source] serde_json::Error),
    #[error("unexpected value in the configuration")]
    UnexpectedValue,
    #[error(transparent)]
    Config(#[from] ConfigError),
}

pub fn from_json(bytes: &[u8]) -> Result<(AppConfig, Option<u32>), FormatError> {
    let mut value: Value = serde_json::from_slice(bytes).map_err(FormatError::Json)?;
    let config = value.as_object_mut().ok_or(FormatError::UnexpectedValue)?;
    let original_version = match config.get("version") {
        None => 1,
        Some(version) => version
            .as_u64()
            .and_then(|version| u32::try_from(version).ok())
            .filter(|version| *version > 0)
            .ok_or(FormatError::UnexpectedValue)?,
    };
    if original_version > CONFIG_VERSION {
        return Err(ConfigError::UnsupportedVersion {
            found: original_version,
            expected: CONFIG_VERSION,
        }
        .into());
    }

    let mut version = original_version;
    while version < CONFIG_VERSION {
        match version {
            1 => migrate_1_to_2(config),
            2 => migrate_2_to_3(config),
            3 => migrate_3_to_4(config),
            4 => migrate_4_to_5(config),
            5 => migrate_5_to_6(config),
            6 => migrate_6_to_7(config),
            7 => migrate_7_to_8(config),
            8 => migrate_8_to_9(config),
            9 => migrate_9_to_10(config),
            10 => migrate_10_to_11(config),
            11 => migrate_11_to_12(config),
            12 => migrate_12_to_13(config),
            13 => migrate_13_to_14(config),
            14 => migrate_14_to_15(config),
            15 => migrate_15_to_16(config),
            16 => migrate_16_to_17(config),
            17 => migrate_17_to_18(config),
            _ => return Err(FormatError::UnexpectedValue),
        }
        version += 1;
        config.insert("version".to_owned(), Value::from(version));
    }

    let config: AppConfig =
        serde_json::from_value(value).map_err(|_| FormatError::UnexpectedValue)?;
    config.validate()?;
    Ok((
        config,
        (original_version < CONFIG_VERSION).then_some(original_version),
    ))
}

fn migrate_1_to_2(_config: &mut Map<String, Value>) {
    // New fields are supplied by serde defaults; updating the version prevents older writers from dropping them.
}

fn migrate_2_to_3(config: &mut Map<String, Value>) {
    config.insert("lists".to_owned(), Value::Array(Vec::new()));
}

fn migrate_3_to_4(config: &mut Map<String, Value>) {
    if let Some(settings) = config.get_mut("settings").and_then(Value::as_object_mut) {
        if settings.get("engine").and_then(Value::as_str) == Some("xray") {
            settings.insert("engine".to_owned(), Value::from("sing-box"));
        }
        settings.insert("xray".to_owned(), Value::from("auto"));
    }
}

fn migrate_4_to_5(config: &mut Map<String, Value>) {
    config.insert("exits".to_owned(), Value::Array(Vec::new()));
}

fn migrate_5_to_6(_config: &mut Map<String, Value>) {
    // Format 6 adds the XHTTP transport; an older release would drop such nodes on save.
}

fn migrate_6_to_7(config: &mut Map<String, Value>) {
    // Subscriptions added before format 7 keep the machine-wide device ID, or the
    // provider's panel would count the computer as a new device.
    let Some(subscriptions) = config
        .get_mut("subscriptions")
        .and_then(Value::as_array_mut)
    else {
        return;
    };
    for subscription in subscriptions.iter_mut().filter_map(Value::as_object_mut) {
        subscription.insert("hwid_scope".to_owned(), Value::from("machine"));
    }
}

fn migrate_7_to_8(_config: &mut Map<String, Value>) {
    // Format 8 adds external proxy outbounds; older writers must refuse this file.
}

fn migrate_8_to_9(_config: &mut Map<String, Value>) {
    // Missing dependencies retain the standalone path, and a missing
    // `interface.delay_mode` reads as the default.
}

fn migrate_9_to_10(_config: &mut Map<String, Value>) {
    // Format 10 adds the country flag preference (serde default) and TUIC / AnyTLS outbounds;
    // older writers must refuse this file.
}

fn migrate_10_to_11(_config: &mut Map<String, Value>) {
    // Format 11 adds WireGuard outbounds; older writers must refuse this file.
}

fn migrate_11_to_12(config: &mut Map<String, Value>) {
    let language = config
        .get("interface")
        .and_then(Value::as_object)
        .and_then(|interface| interface.get("language"))
        .and_then(Value::as_str)
        .and_then(rosetun_i18n::Language::from_setting_key)
        .unwrap_or(rosetun_i18n::Language::English);
    let Some(rule_sets) = config.get_mut("rule_sets").and_then(Value::as_array_mut) else {
        return;
    };
    for set in rule_sets {
        let Some(rules) = set
            .as_object_mut()
            .and_then(|set| set.get_mut("rules"))
            .and_then(Value::as_array_mut)
        else {
            continue;
        };
        for rule in rules {
            let Some(matcher) = rule
                .as_object_mut()
                .and_then(|rule| rule.get_mut("matcher"))
            else {
                continue;
            };
            let Some(key) = matcher
                .as_object()
                .and_then(|obj| obj.get("template"))
                .and_then(Value::as_str)
            else {
                continue;
            };
            if let Some(template) = RuleTemplate::from_key(key) {
                let group = template.to_group(template.default_name(language));
                if let Ok(encoded) = serde_json::to_value(group) {
                    *matcher = encoded;
                }
            }
        }
    }
}

fn migrate_12_to_13(_config: &mut Map<String, Value>) {
    // Format 13 adds Xray balancer outbounds, stream finalmask, and TLS session resumption;
    // older writers must refuse this file.
}

fn migrate_13_to_14(config: &mut Map<String, Value>) {
    if let Some(tun) = config
        .get_mut("settings")
        .and_then(|settings| settings.get_mut("tun"))
        .and_then(Value::as_object_mut)
    {
        // The old format treated this field as unknown. Its contents cannot
        // select a backend during an upgrade.
        tun.remove("backend");
    }
}

fn migrate_14_to_15(config: &mut Map<String, Value>) {
    let Some(accent_mut) = config
        .get_mut("interface")
        .and_then(|interface| interface.get_mut("accent"))
    else {
        return;
    };

    let migrated = match accent_mut.as_str().unwrap_or_default() {
        "rose" => "rose",
        "rose_garden" => "rose_garden",
        "graphite" | "rose_pine" => "rose_pine",
        "lilac" | "catppuccin_mocha" => "catppuccin_mocha",
        "teal" | "tokyo_night" => "tokyo_night",
        "cocoa" | "amber" | "kanagawa" => "kanagawa",
        "everforest" | "dracula" => "everforest",
        "black" | "pure_black" => "pure_black",
        "white" | "one_light" => "one_light",
        "rose_pine_dawn" => "rose_pine_dawn",
        _ => "rose",
    };

    *accent_mut = Value::String(migrated.into());
}

fn migrate_15_to_16(_config: &mut Map<String, Value>) {
    // New `via` field on subscriptions defaults to `None`; bumping the version stops older
    // releases from silently dropping it on save.
}

fn migrate_16_to_17(_config: &mut Map<String, Value>) {
    // `startup_reminder_hidden` and `favorites` have defaults; bumping the version stops older
    // releases from silently dropping them on save. The store reads the favorites of 0.10 from
    // their own file.
}

fn migrate_17_to_18(_config: &mut Map<String, Value>) {
    // Certificate checks, ECH, the TLS hello split and reserve balancer groups have defaults;
    // bumping the version stops older releases from dropping a server's checks on save.
}

impl AppConfig {
    pub fn validate(&self) -> Result<(), ConfigError> {
        for node in self
            .subscriptions
            .iter()
            .flat_map(|subscription| &subscription.nodes)
        {
            node.validate_proxy()
                .map_err(|_| ConfigError::InvalidProxy)?;
        }
        self.settings
            .tls_fragment
            .validate()
            .map_err(|_| ConfigError::InvalidFragment)?;
        if !LocalProxySettings::port_is_valid(self.settings.local_proxy.port) {
            return Err(ConfigError::InvalidLocalProxyPort);
        }
        if self.version > CONFIG_VERSION {
            return Err(ConfigError::UnsupportedVersion {
                found: self.version,
                expected: CONFIG_VERSION,
            });
        }
        if let Some(selection) = &self.active
            && self.active_node().is_none()
        {
            return Err(ConfigError::DanglingSelection {
                subscription: selection.subscription.clone(),
                node: selection.node.clone(),
            });
        }
        if let Some(id) = &self.active_rule_set
            && self.active_rules().is_none()
        {
            return Err(ConfigError::DanglingRuleSet(id.clone()));
        }
        let mut ids = std::collections::HashSet::new();
        for list in &self.lists {
            let id = list.id.as_str();
            if id.is_empty()
                || id.len() > 20
                || !id.bytes().all(|byte| byte.is_ascii_digit())
                || !ids.insert(id)
            {
                return Err(ConfigError::InvalidListId);
            }
            if matches!(&list.source, ListSource::File { original_name } if original_name.is_empty() || original_name == "." || original_name == ".." || original_name.contains(['/', '\\']))
                || list.size.is_some() != list.sha256.is_some()
                || list.sha256.as_ref().is_some_and(|digest| {
                    digest.len() != 64
                        || !digest
                            .bytes()
                            .all(|byte| byte.is_ascii_digit() || (b'a'..=b'f').contains(&byte))
                })
                || list.format.has_categories() == list.categories.is_empty()
            {
                return Err(ConfigError::InvalidListMetadata);
            }
            let mut categories = std::collections::HashSet::new();
            for category in &list.categories {
                if category.is_empty()
                    || !category.bytes().all(|byte| {
                        byte.is_ascii_lowercase()
                            || byte.is_ascii_digit()
                            || matches!(byte, b'-' | b'_' | b'.' | b'!')
                    })
                    || !categories.insert(category)
                {
                    return Err(ConfigError::InvalidListMetadata);
                }
            }
        }
        let mut exit_ids = std::collections::HashSet::new();
        for exit in &self.exits {
            if exit.id.as_str().is_empty() || !exit_ids.insert(&exit.id) {
                return Err(ConfigError::InvalidExitId);
            }
        }
        for exit in &self.exits {
            if let Some(via) = &exit.via {
                let parent = self.exits.iter().find(|entry| &entry.id == via);
                if via == &exit.id || parent.is_none_or(|entry| entry.via.is_some()) {
                    return Err(ConfigError::InvalidExitDependency);
                }
            }
        }
        for subscription in &self.subscriptions {
            if let Some(via) = &subscription.via {
                let parent = self
                    .subscriptions
                    .iter()
                    .find(|entry| entry.id == via.subscription);
                if via.subscription == subscription.id
                    || parent
                        .is_none_or(|entry| entry.via.is_some() || entry.node(&via.node).is_none())
                {
                    return Err(ConfigError::InvalidExitDependency);
                }
            }
        }
        if self
            .rule_sets
            .iter()
            .any(|set| set.default_target == RuleTarget::Exit)
        {
            return Err(ConfigError::InvalidRuleExit);
        }
        for rule in self.rule_sets.iter().flat_map(|set| &set.rules) {
            match (rule.target, &rule.exit) {
                (RuleTarget::Exit, Some(id)) if exit_ids.contains(id) => {}
                (RuleTarget::Proxy | RuleTarget::Direct | RuleTarget::Block, None) => {}
                _ => return Err(ConfigError::InvalidRuleExit),
            }
            self.validate_rule_matcher(&rule.matcher)?;
        }
        Ok(())
    }

    fn validate_rule_matcher(&self, matcher: &RuleMatcher) -> Result<(), ConfigError> {
        match matcher {
            RuleMatcher::List { list, category } => {
                let entry = self
                    .lists
                    .iter()
                    .find(|entry| &entry.id == list)
                    .ok_or(ConfigError::MissingList)?;
                match entry.validate_category(category.as_deref()) {
                    Ok(()) | Err(ListCategoryError::Unknown) => Ok(()),
                    Err(_) => Err(ConfigError::InvalidListCategory),
                }
            }
            RuleMatcher::Group { name, items } => {
                let trimmed = name.trim();
                if trimmed.is_empty()
                    || trimmed.chars().count() > RULE_GROUP_NAME_LIMIT
                    || name.chars().any(char::is_control)
                    || items.is_empty()
                    || items.len() > MAX_GROUP_ITEMS
                {
                    return Err(ConfigError::InvalidRuleGroup);
                }
                for item in items {
                    if matches!(item, RuleMatcher::Group { .. }) {
                        return Err(ConfigError::InvalidRuleGroup);
                    }
                    self.validate_rule_matcher(item)?;
                }
                Ok(())
            }
            RuleMatcher::Domain(DomainMatch::Regex(s))
            | RuleMatcher::Process(ProcessMatch::PathRegex(s)) => compile_rule_regex(s)
                .map(|_| ())
                .ok_or(ConfigError::InvalidRuleCondition),
            RuleMatcher::Process(ProcessMatch::Dir(dir)) if !valid_directory(dir) => {
                Err(ConfigError::InvalidRuleCondition)
            }
            RuleMatcher::Port { start, end, .. } => {
                if *start > 0 && start <= end {
                    Ok(())
                } else {
                    Err(ConfigError::InvalidRuleCondition)
                }
            }
            RuleMatcher::Domain(_) | RuleMatcher::Process(_) | RuleMatcher::IpCidr(_) => Ok(()),
        }
    }
}

#[cfg(test)]
mod tests {
    use super::{AppConfig, InterfaceSettings, LanguageSetting, is_sensitive_log_target};

    #[test]
    fn sensitive_log_targets_match_only_exact_names_and_submodules() {
        for target in ["ureq", "ureq_proto", "rustls", "rustls_platform_verifier"] {
            assert!(is_sensitive_log_target(target));
            assert!(is_sensitive_log_target(&format!("{target}::run")));
            assert!(is_sensitive_log_target(&format!("{target}::run::request")));
            assert!(!is_sensitive_log_target(&format!("{target}x")));
            assert!(!is_sensitive_log_target(&format!("{target}_other")));
        }

        for target in ["", "rosetun", "other::ureq", "ureqx::run"] {
            assert!(!is_sensitive_log_target(target));
        }
    }

    #[test]
    fn old_configuration_without_interface_uses_default_scale() {
        let config: AppConfig =
            serde_json::from_str(r#"{"version":1,"settings":{}}"#).expect("old configuration");
        assert_eq!(config.interface, InterfaceSettings::default());
        assert_eq!(config.interface.scale_percent, 100);

        let interface: InterfaceSettings =
            serde_json::from_str("{}").expect("interface without scale");
        assert_eq!(interface.scale_percent, 100);
        assert!(interface.close_to_tray);
        assert!(!interface.connect_on_start);
        assert!(!config.interface.connect_on_start);
        assert!(interface.auto_update_subscriptions);
        assert!(config.interface.auto_update_subscriptions);
        assert!(interface.check_updates);
        assert!(config.interface.check_updates);
        assert_eq!(interface.skipped_version, None);
        assert_eq!(config.interface.skipped_version, None);
        assert_eq!(interface.last_update_check, None);
        assert_eq!(config.interface.last_update_check, None);
        assert_eq!(interface.newest_release, None);
        let saved = serde_json::to_value(&interface).unwrap();
        assert!(saved.get("skipped_version").is_none());
        assert!(saved.get("last_update_check").is_none());
        assert!(saved.get("newest_release").is_none());
        assert!(saved.get("announced_update").is_none());
    }

    #[test]
    fn old_interface_without_language_defaults_to_system() {
        let config: AppConfig =
            serde_json::from_str(r#"{"interface":{"scale_percent":125,"close_to_tray":false}}"#)
                .expect("configuration without language setting");
        assert_eq!(config.interface.language, LanguageSetting::System);
        assert_eq!(config.interface.scale_percent, 125);
        assert!(!config.interface.close_to_tray);
    }

    #[test]
    fn old_interface_with_only_scale_defaults_to_close_to_tray() {
        let config: AppConfig = serde_json::from_str(r#"{"interface":{"scale_percent":125}}"#)
            .expect("configuration without close-to-tray setting");
        assert_eq!(config.interface.scale_percent, 125);
        assert!(config.interface.close_to_tray);
    }
}
