use std::path::PathBuf;

use serde::{Deserialize, Serialize};

use crate::{ExitId, ListId, RuleId, RuleSetId};

/// Maximum number of characters in a rule group's name.
pub const RULE_GROUP_NAME_LIMIT: usize = 64;
/// Maximum number of conditions inside a single rule group.
pub const MAX_GROUP_ITEMS: usize = 256;

/// Traffic scheduling priority applied to flows matched by a rule.
#[derive(
    Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Default, Serialize, Deserialize,
)]
#[serde(rename_all = "snake_case")]
pub enum FlowPriority {
    High = 0,
    #[default]
    Normal = 1,
    Low = 2,
}

impl FlowPriority {
    pub const fn is_normal(&self) -> bool {
        matches!(self, Self::Normal)
    }

    pub const fn index(self) -> usize {
        self as usize
    }
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct Rule {
    pub id: RuleId,
    #[serde(default = "crate::default_true")]
    pub enabled: bool,
    pub matcher: RuleMatcher,
    pub target: RuleTarget,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub exit: Option<ExitId>,
    #[serde(default, skip_serializing_if = "FlowPriority::is_normal")]
    pub priority: FlowPriority,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum RuleMatcher {
    Domain(DomainMatch),
    Process(ProcessMatch),
    IpCidr(String),
    Port {
        network: PortNetwork,
        start: u16,
        end: u16,
    },
    List {
        list: ListId,
        category: Option<String>,
    },
    /// A named group of plain rules. Clients expand it in place before
    /// connecting; an engine never sees one.
    Group {
        name: String,
        items: Vec<RuleMatcher>,
    },
}

/// Built-in preset catalog used to create editable rule groups.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum RuleTemplate {
    RussianSites,
    Messengers,
    Youtube,
    Torrents,
    AiServices,
    Claude,
    Gemini,
    ChatGpt,
    Social,
    Streaming,
    Gaming,
}

impl RuleTemplate {
    pub const ALL: [Self; 11] = [
        Self::RussianSites,
        Self::Messengers,
        Self::Youtube,
        Self::Torrents,
        Self::AiServices,
        Self::Claude,
        Self::Gemini,
        Self::ChatGpt,
        Self::Social,
        Self::Streaming,
        Self::Gaming,
    ];

    /// Compact starter presets shown on an empty rule set.
    pub const STARTER: [Self; 4] = [
        Self::RussianSites,
        Self::Messengers,
        Self::Youtube,
        Self::Torrents,
    ];

    /// Stable key for logs, migrations, and exchange compatibility.
    pub fn key(self) -> &'static str {
        match self {
            Self::RussianSites => "russian_sites",
            Self::Messengers => "messengers",
            Self::Youtube => "youtube",
            Self::Torrents => "torrents",
            Self::AiServices => "ai_services",
            Self::Claude => "claude",
            Self::Gemini => "gemini",
            Self::ChatGpt => "chatgpt",
            Self::Social => "social",
            Self::Streaming => "streaming",
            Self::Gaming => "gaming",
        }
    }

    pub fn from_key(key: &str) -> Option<Self> {
        Self::ALL.into_iter().find(|preset| preset.key() == key)
    }

    /// Fluent message key for the preset's display name.
    pub fn name_key(self) -> &'static str {
        match self {
            Self::RussianSites => "russian-sites-name",
            Self::Messengers => "messengers-name",
            Self::Youtube => "youtube-name",
            Self::Torrents => "torrents-name",
            Self::AiServices => "ai-services-name",
            Self::Claude => "claude-name",
            Self::Gemini => "gemini-name",
            Self::ChatGpt => "chatgpt-name",
            Self::Social => "social-name",
            Self::Streaming => "streaming-name",
            Self::Gaming => "gaming-name",
        }
    }

    /// Fluent message key for the preset's short description.
    pub fn description_key(self) -> &'static str {
        match self {
            Self::RussianSites => "russian-sites-description",
            Self::Messengers => "messengers-description",
            Self::Youtube => "youtube-description",
            Self::Torrents => "torrents-description",
            Self::AiServices => "ai-services-description",
            Self::Claude => "claude-description",
            Self::Gemini => "gemini-description",
            Self::ChatGpt => "chatgpt-description",
            Self::Social => "social-description",
            Self::Streaming => "streaming-description",
            Self::Gaming => "gaming-description",
        }
    }

    /// Localized group name used when migrating or importing a legacy template.
    pub fn default_name(self, language: rosetun_i18n::Language) -> String {
        rosetun_i18n::tr_plain(language, self.name_key())
    }

    pub fn default_target(self) -> RuleTarget {
        match self {
            Self::RussianSites | Self::Torrents | Self::Gaming => RuleTarget::Direct,
            Self::Messengers
            | Self::Youtube
            | Self::AiServices
            | Self::Claude
            | Self::Gemini
            | Self::ChatGpt
            | Self::Social
            | Self::Streaming => RuleTarget::Proxy,
        }
    }

    /// Builds an editable group matcher initialized with this preset's conditions.
    pub fn to_group(self, name: impl Into<String>) -> RuleMatcher {
        RuleMatcher::Group {
            name: name.into(),
            items: self.matchers(),
        }
    }

    /// The plain matchers the preset supplies when creating a rule group.
    pub fn matchers(self) -> Vec<RuleMatcher> {
        let (processes, suffixes, exacts, regexes): (&[&str], &[&str], &[&str], &[&str]) =
            match self {
                Self::RussianSites => (
                    &[],
                    &[
                        "ru",
                        "su",
                        "xn--p1ai",
                        "vk.com",
                        "vk.me",
                        "userapi.com",
                        "vkuser.net",
                        "mycdn.me",
                        "yandex.com",
                        "yandex.net",
                        "yastatic.net",
                    ],
                    &[],
                    &[],
                ),
                Self::Messengers => {
                    let processes: &[&str] = if cfg!(windows) {
                        &[
                            "Telegram.exe",
                            "Discord.exe",
                            "DiscordPTB.exe",
                            "DiscordCanary.exe",
                            // Current WhatsApp for Windows uses WhatsApp.Root.exe; older releases use
                            // WhatsApp.exe. Its shared msedgewebview2.exe processes cannot be listed:
                            // doing so would route every WebView2 app through the VPN. The domains
                            // below catch the traffic those processes carry instead.
                            "WhatsApp.exe",
                            "WhatsApp.Root.exe",
                        ]
                    } else {
                        &[
                            "Telegram",
                            "telegram-desktop",
                            "Discord",
                            "DiscordPTB",
                            "DiscordCanary",
                        ]
                    };
                    (
                        processes,
                        &[
                            "telegram.org",
                            "t.me",
                            "telegram.me",
                            "telesco.pe",
                            "tdesktop.com",
                            "telegra.ph",
                            "discord.com",
                            "discord.gg",
                            "discordapp.com",
                            "discordapp.net",
                            "discord.media",
                            "whatsapp.com",
                            "whatsapp.net",
                            "wa.me",
                        ],
                        &[],
                        &[],
                    )
                }
                Self::Youtube => (
                    &[],
                    &[
                        "youtube.com",
                        "youtu.be",
                        "googlevideo.com",
                        "ytimg.com",
                        "ggpht.com",
                        "youtube-nocookie.com",
                        "youtubei.googleapis.com",
                    ],
                    &[],
                    &[],
                ),
                Self::Torrents => {
                    let processes: &[&str] = if cfg!(windows) {
                        &[
                            "qbittorrent.exe",
                            "utorrent.exe",
                            "bittorrent.exe",
                            "transmission-qt.exe",
                            "tixati.exe",
                            "deluge.exe",
                            "biglybt.exe",
                        ]
                    } else {
                        &[
                            "qbittorrent",
                            "qbittorrent-nox",
                            "transmission-gtk",
                            "transmission-qt",
                            "transmission-daemon",
                            "deluge",
                            "deluged",
                            "ktorrent",
                            "rtorrent",
                        ]
                    };
                    (processes, &[], &[], &[])
                }
                Self::AiServices => (
                    &[],
                    &[
                        "openai.com",
                        "chatgpt.com",
                        "oaistatic.com",
                        "oaiusercontent.com",
                        "claude.ai",
                        "anthropic.com",
                        "gemini.google.com",
                        "aistudio.google.com",
                        "perplexity.ai",
                        "copilot.microsoft.com",
                        "githubcopilot.com",
                    ],
                    &[],
                    &[],
                ),
                Self::Claude => {
                    let processes: &[&str] = if cfg!(windows) {
                        // Process matching is case-insensitive on Windows, so Claude.exe covers claude.exe too.
                        &["Claude.exe"]
                    } else {
                        &["Claude", "claude", "claude-desktop"]
                    };
                    (
                        processes,
                        &[
                            "ant.dev",
                            "anthropic.com",
                            "anthropic.team",
                            "antspace.dev",
                            "chatbotclaude.com",
                            "clau.de",
                            "claude.ai",
                            "claude.app",
                            "claude.com",
                            "claude.dev",
                            "claude.new",
                            "claude.site",
                            "claudeacademy.com",
                            "claudemcpclient.com",
                            "claudemcpcontent.com",
                            "claudepages.dev",
                            "claudestudio.com",
                            "claudeusercontent.com",
                        ],
                        &["servd-anthropic-website.b-cdn.net"],
                        &[],
                    )
                }
                Self::Gemini => {
                    let processes: &[&str] = if cfg!(windows) {
                        &["Gemini.exe", "GeminiAppLauncher.exe", "GeminiConnector.exe"]
                    } else {
                        &["Gemini", "gemini"]
                    };
                    // Keep only Gemini-specific hosts; broad google.com or googleapis.com suffixes
                    // would pull unrelated Google services into the rule.
                    (
                        processes,
                        &[
                            "deepmind.com",
                            "deepmind.google",
                            "gemma.ai",
                            "ai.dev",
                            "ai.google.dev",
                            "ai.studio",
                            "aistudio.google.com",
                            "generativeai.google",
                            "makersuite.google.com",
                            "bard.google.com",
                            "gemini.google",
                            "gemini.google.com",
                            "gemini.gstatic.com",
                            "g.ai",
                            "antigravity-unleash.goog",
                            "antigravity.google",
                            "antigravity.google.com",
                            "jules.google",
                            "jules.google.com",
                            "notebook.google",
                            "notebook.google.com",
                            "notebooklm.google",
                            "notebooklm.google.com",
                            "flow.google",
                            "flow.google.com",
                            "labs.google",
                            "labs.google.com",
                            "opal.google",
                            "opal.google.com",
                            "stitch.withgoogle.com",
                        ],
                        &[
                            "alkalicore-pa.clients.google.com",
                            "alkalicore-pa.clients6.google.com",
                            "alkalimakersuite-pa.clients.google.com",
                            "alkalimakersuite-pa.clients6.google.com",
                            "alkalimakersuiteapplets.pa.clients.google.com",
                            "alkalimakersuiteapplets.pa.clients6.google.com",
                            "webchannel-alkalimakersuite-pa.clients.google.com",
                            "webchannel-alkalimakersuite-pa.clients6.google.com",
                            "geller-pa.googleapis.com",
                            "geminiweb-pa.clients.google.com",
                            "geminiweb-pa.clients6.google.com",
                            "generativelanguage.googleapis.com",
                            "proactivebackend-pa.googleapis.com",
                            "robinfrontend-pa.googleapis.com",
                            "appsgenaiserver-pa.clients.google.com",
                            "appsgenaiserver-pa.clients6.google.com",
                            "appsgenaiserver-pa.googleapis.com",
                            "cloudaicompanion.googleapis.com",
                            "cloudcode-pa.googleapis.com",
                            "daily-cloudcode-pa.googleapis.com",
                            "aicode.clients.google.com",
                            "aicode.clients6.google.com",
                            "aicode.googleapis.com",
                            "aida.googleapis.com",
                            "antigravity-pa.googleapis.com",
                            "antigravity.googleapis.com",
                            "antigravity.static.usercontent.goog",
                            "labstailwind.pa.googleapis.com",
                            "notebooklm-pa.googleapis.com",
                            "notebooklm.googleapis.com",
                            "aisandbox-pa.googleapis.com",
                        ],
                        &[],
                    )
                }
                Self::ChatGpt => {
                    let processes: &[&str] = if cfg!(windows) {
                        &["ChatGPT.exe", "codex.exe"]
                    } else {
                        &["ChatGPT", "chatgpt", "codex"]
                    };
                    (
                        processes,
                        &[
                            "chat.com",
                            "chatgpt.com",
                            "chatgpt.site",
                            "crixet.com",
                            "oaistatic.com",
                            "oaistatsig.com",
                            "oaiusercontent.com",
                            "openai.com",
                            "openai.org",
                            "openaifoundation.org",
                            "openaimerge.com",
                            "searchgpt.com",
                            "sora.com",
                            "openai.com.cdn.cloudflare.net",
                            "chatgpt.livekit.cloud",
                            "host.livekit.cloud",
                            "turn.livekit.cloud",
                        ],
                        &[
                            "openaiapi-site.azureedge.net",
                            "openaiassets.blob.core.windows.net",
                            "openaicom-api-bdcpf8c6d2e9atf6.z01.azurefd.net",
                            "openaicom.imgix.net",
                            "openaicomproductionae4b.blob.core.windows.net",
                            "production-openaicom-storage.azureedge.net",
                        ],
                        &[r"^chatgpt-async-webps-prod-\S+-\d+\.webpubsub\.azure\.com$"],
                    )
                }
                Self::Social => (
                    &[],
                    &[
                        "instagram.com",
                        "cdninstagram.com",
                        "x.com",
                        "twitter.com",
                        "twimg.com",
                        "t.co",
                        "facebook.com",
                        "fbcdn.net",
                        "linkedin.com",
                        "reddit.com",
                        "redd.it",
                        "redditmedia.com",
                    ],
                    &[],
                    &[],
                ),
                Self::Streaming => (
                    &[],
                    &[
                        "spotify.com",
                        "scdn.co",
                        "netflix.com",
                        "nflxvideo.net",
                        "twitch.tv",
                        "ttvnw.net",
                        "jtvnw.net",
                        "soundcloud.com",
                    ],
                    &[],
                    &[],
                ),
                Self::Gaming => {
                    let processes: &[&str] = if cfg!(windows) {
                        &[
                            "steam.exe",
                            "EpicGamesLauncher.exe",
                            "Battle.net.exe",
                            "RiotClientServices.exe",
                            "EADesktop.exe",
                            "upc.exe",
                        ]
                    } else {
                        &["steam", "heroic", "lutris", "bottles"]
                    };
                    (processes, &[], &[], &[])
                }
            };
        processes
            .iter()
            .map(|name| RuleMatcher::Process(ProcessMatch::Name((*name).to_owned())))
            .chain(
                suffixes
                    .iter()
                    .map(|domain| RuleMatcher::Domain(DomainMatch::Suffix((*domain).to_owned()))),
            )
            .chain(
                exacts
                    .iter()
                    .map(|domain| RuleMatcher::Domain(DomainMatch::Exact((*domain).to_owned()))),
            )
            .chain(
                regexes
                    .iter()
                    .map(|pattern| RuleMatcher::Domain(DomainMatch::Regex((*pattern).to_owned()))),
            )
            .collect()
    }
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum DomainMatch {
    Exact(String),
    Suffix(String),
    Keyword(String),
    Regex(String),
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum ProcessMatch {
    Name(String),
    Path(PathBuf),
    Dir(PathBuf),
    PathRegex(String),
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum PortNetwork {
    Any,
    Tcp,
    Udp,
}

pub fn parse_port_range(value: &str) -> Option<(u16, u16)> {
    let (a, b) = value.split_once([':', '-'])?;
    let start = if a.is_empty() { 1 } else { a.parse().ok()? };
    let end = if b.is_empty() {
        u16::MAX
    } else {
        b.parse().ok()?
    };
    (start > 0 && start <= end && !(a.is_empty() && b.is_empty())).then_some((start, end))
}

impl PortNetwork {
    pub fn matches(self, network: Option<crate::ConnectionNetwork>) -> bool {
        use crate::ConnectionNetwork;
        matches!(
            (self, network),
            (Self::Any, _)
                | (Self::Tcp, Some(ConnectionNetwork::Tcp))
                | (Self::Udp, Some(ConnectionNetwork::Udp))
        )
    }
}

pub fn compile_rule_regex(pattern: &str) -> Option<regex_automata::meta::Regex> {
    if pattern.is_empty() || pattern.chars().any(char::is_control) {
        return None;
    }
    compile_list_regex(pattern)
}

pub fn compile_list_regex(pattern: &str) -> Option<regex_automata::meta::Regex> {
    use regex_automata::meta::{Config, Regex};
    const LIMIT: usize = 2 * 1024 * 1024;
    if pattern.len() > 4096 {
        return None;
    }
    Regex::builder()
        .configure(
            Config::new()
                .nfa_size_limit(Some(LIMIT))
                .dfa_size_limit(Some(LIMIT)),
        )
        .build(pattern)
        .ok()
}

pub fn valid_directory(path: &std::path::Path) -> bool {
    if path
        .components()
        .any(|part| part == std::path::Component::ParentDir)
    {
        return false;
    }
    path.to_str().is_some_and(|s| {
        // Imported Windows paths can be validated on Unix.
        if !s.starts_with('/') && s.split(['/', '\\']).any(|part| part == "..") {
            return false;
        }
        let b = s.as_bytes();
        !s.chars().any(char::is_control)
            && (s.starts_with('/')
                || s.starts_with("\\\\")
                || (b.len() >= 3
                    && b[0].is_ascii_alphabetic()
                    && b[1] == b':'
                    && matches!(b[2], b'/' | b'\\')))
    })
}

pub fn windows_rule_path(path: &std::path::Path) -> PathBuf {
    path.to_string_lossy()
        .replace('/', "\\")
        .to_lowercase()
        .into()
}

pub struct ProcessDirectory(PathBuf);

impl std::fmt::Debug for ProcessDirectory {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("ProcessDirectory").finish_non_exhaustive()
    }
}

impl ProcessDirectory {
    pub fn new(dir: &std::path::Path) -> Option<Self> {
        if !valid_directory(dir) {
            return None;
        }
        Some(Self(if cfg!(windows) {
            windows_rule_path(dir)
        } else {
            dir.to_owned()
        }))
    }

    pub fn matches(&self, process: &str) -> bool {
        let path = std::path::Path::new(process);
        if !self.0.is_absolute()
            || !path.is_absolute()
            || path
                .components()
                .any(|part| part == std::path::Component::ParentDir)
        {
            return false;
        }
        let Some(parent) = path.parent() else {
            return false;
        };
        if cfg!(windows) {
            std::path::Path::new(&parent.to_string_lossy().to_lowercase()).starts_with(&self.0)
        } else {
            parent.starts_with(&self.0)
        }
    }
}

pub fn list_network(value: &str) -> Option<crate::ConnectionNetwork> {
    if value.eq_ignore_ascii_case("tcp") {
        Some(crate::ConnectionNetwork::Tcp)
    } else if value.eq_ignore_ascii_case("udp") {
        Some(crate::ConnectionNetwork::Udp)
    } else {
        None
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Default, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum RuleTarget {
    #[default]
    Proxy,
    Direct,
    Block,
    Exit,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct RuleSet {
    pub id: RuleSetId,
    pub name: String,
    #[serde(default)]
    pub rules: Vec<Rule>,
    #[serde(default)]
    pub default_target: RuleTarget,
}

impl RuleSet {
    pub fn new(id: RuleSetId, name: impl Into<String>, default_target: RuleTarget) -> Self {
        Self {
            id,
            name: name.into(),
            rules: Vec::new(),
            default_target,
        }
    }

    pub fn enabled(&self) -> impl Iterator<Item = &Rule> {
        self.rules.iter().filter(|rule| rule.enabled)
    }

    /// The same rules with every group replaced, in place, by its plain
    /// matchers, plus which group name each expanded rule id came from. Each
    /// expanded rule keeps the group rule's id, enabled flag and target, so an
    /// engine refusing one names the group.
    pub fn expand_groups(&self) -> (RuleSet, Vec<(RuleId, String)>) {
        let mut expanded = self.clone();
        let mut origins = Vec::new();
        expanded.rules = self
            .rules
            .iter()
            .flat_map(|rule| match &rule.matcher {
                RuleMatcher::Group { name, items } => {
                    origins.push((rule.id.clone(), name.clone()));
                    items
                        .iter()
                        .filter(|matcher| !matches!(matcher, RuleMatcher::Group { .. }))
                        .map(|matcher| Rule {
                            matcher: matcher.clone(),
                            ..rule.clone()
                        })
                        .collect()
                }
                _ => vec![rule.clone()],
            })
            .collect();
        (expanded, origins)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn directory_rules_reject_parent_components() {
        for path in ["/opt/../apps", r"C:\Games\..\Other", "C:/Games/.."] {
            assert!(!valid_directory(std::path::Path::new(path)));
        }
        assert!(valid_directory(std::path::Path::new("/opt/app..dir")));
    }

    #[test]
    fn groups_expand_in_place_with_original_rule_metadata() {
        let mut set = RuleSet::new(RuleSetId::new("set"), "Test", RuleTarget::Proxy);
        let before = Rule {
            id: RuleId::new("a"),
            enabled: true,
            matcher: RuleMatcher::Domain(DomainMatch::Exact("a.example".into())),
            target: RuleTarget::Block,
            exit: None,
            priority: FlowPriority::Normal,
        };
        let group = Rule {
            id: RuleId::new("group"),
            enabled: false,
            matcher: RuleTemplate::Torrents.to_group("Torrents"),
            target: RuleTarget::Exit,
            exit: Some(ExitId::new("selected")),
            priority: FlowPriority::Low,
        };
        let after = Rule {
            id: RuleId::new("b"),
            enabled: true,
            matcher: RuleMatcher::Process(ProcessMatch::Name("b.exe".into())),
            target: RuleTarget::Direct,
            exit: None,
            priority: FlowPriority::High,
        };
        set.rules = vec![before.clone(), group.clone(), after.clone()];
        let expanded = set.expand_groups().0;
        assert_eq!(expanded.id, set.id);
        assert_eq!(expanded.name, set.name);
        assert_eq!(expanded.default_target, set.default_target);
        let conditions = RuleTemplate::Torrents.matchers().len();
        assert_eq!(expanded.rules.len(), conditions + 2);
        assert_eq!(expanded.rules.first(), Some(&before));
        assert_eq!(expanded.rules.last(), Some(&after));
        for (rule, matcher) in expanded.rules[1..=conditions]
            .iter()
            .zip(RuleTemplate::Torrents.matchers())
        {
            assert_eq!(rule.id, group.id);
            assert!(!rule.enabled);
            assert_eq!(rule.target, RuleTarget::Exit);
            assert_eq!(rule.exit, group.exit);
            assert_eq!(rule.priority, FlowPriority::Low);
            assert_eq!(rule.matcher, matcher);
        }
        assert_eq!(set.rules[1], group);
        assert_eq!(
            set.expand_groups().1,
            [(group.id.clone(), "Torrents".to_owned())]
        );
    }

    #[test]
    fn rule_set_without_groups_is_unchanged() {
        let mut set = RuleSet::new(RuleSetId::new("set"), "Test", RuleTarget::Direct);
        set.rules.push(Rule {
            id: RuleId::new("plain"),
            enabled: false,
            matcher: RuleMatcher::IpCidr("10.0.0.0/8".into()),
            target: RuleTarget::Block,
            exit: None,
            priority: FlowPriority::Normal,
        });
        assert_eq!(set.expand_groups().0, set);
    }

    #[test]
    fn preset_matchers_are_distinct() {
        for preset in RuleTemplate::ALL {
            let matchers = preset.matchers();
            assert!(!matchers.is_empty(), "{}", preset.key());
            for (index, matcher) in matchers.iter().enumerate() {
                assert!(
                    !matchers[..index].contains(matcher),
                    "duplicate in {}: {matcher:?}",
                    preset.key()
                );
            }
        }
    }

    #[test]
    fn preset_keys_and_group_serde_round_trip() {
        for preset in RuleTemplate::ALL {
            assert_eq!(RuleTemplate::from_key(preset.key()), Some(preset));
            for info in &rosetun_i18n::LANGUAGES {
                assert!(!preset.default_name(info.language).is_empty());
            }
        }
        let matcher = RuleMatcher::Group {
            name: "Video".into(),
            items: vec![
                RuleMatcher::Domain(DomainMatch::Suffix("youtube.com".into())),
                RuleMatcher::Domain(DomainMatch::Suffix("youtu.be".into())),
            ],
        };
        let encoded = serde_json::to_value(&matcher).unwrap();
        assert_eq!(
            encoded,
            serde_json::json!({
                "group": {
                    "name": "Video",
                    "items": [
                        { "domain": { "suffix": "youtube.com" } },
                        { "domain": { "suffix": "youtu.be" } }
                    ]
                }
            })
        );
        assert_eq!(
            serde_json::from_value::<RuleMatcher>(encoded).unwrap(),
            matcher
        );
    }
}
