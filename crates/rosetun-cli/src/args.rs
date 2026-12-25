//! The command tree. Session commands are verbs; everything else is an object
//! and an action. Saved settings live under `settings`, protection under
//! `policy`. Earlier spellings are rewritten in `legacy`, not declared here.
//!
//! Nothing here implements `Debug`: arguments can hold a subscription's token.

use std::path::PathBuf;

use clap::builder::NonEmptyStringValueParser;
use clap::{Args, Parser, Subcommand, ValueEnum};
use rosetun_config::{CountryCode, DelayMode, FlowPriority, RuleTarget};
use rosetun_core::LanAccess;

use crate::condition::{Condition, Destination, parse_condition, parse_destination};
use crate::policy::LOCKDOWN_HELP;

const AFTER_HELP: &str = "\
Without a command, rosetun prints the status.
Changes are saved at once. `apply` brings servers, rules, lists and DNS into the
running session; `reconnect` also takes the mode, protection and local network.
Only the desktop app manages the system proxy preferences.";

const CONDITION_HELP: &str = "\
Conditions:
  domain:example.com        the site and its subdomains
  exact:example.com         that name alone
  regex:^ads\\.              a regular expression over the name
  ip:192.0.2.0/24           an address or subnet
  port:443, tcp:443, udp:1000-2000
  process:app.exe           also a full path, dir:<folder> or regex:<expression>
  list:<list-id>[:<category>]
Destinations: proxy, direct, block, exit:<exit-id>";

#[derive(Parser)]
#[command(name = "rosetun", version, about = "Rosetun VPN client", after_help = AFTER_HELP)]
pub(crate) struct Cli {
    #[command(subcommand)]
    pub(crate) command: Option<Command>,
}

#[derive(Subcommand)]
pub(crate) enum Command {
    /// Show the connection, its protection and traffic
    Status {
        /// Print the service's answer as JSON
        #[arg(long)]
        json: bool,
    },
    /// Connect through the selected server
    Connect(RequestFile),
    /// Bring saved changes into the running session
    Apply(RequestFile),
    /// Turn the tunnel off
    Disconnect,
    /// Connect again with the saved settings
    Reconnect {
        /// Repeat the running session instead
        #[arg(long)]
        current: bool,
    },
    /// Measure the delay of the tunnel and of each exit
    Delay {
        /// Instead of the saved delay-mode
        #[arg(long)]
        mode: Option<DelayArg>,
    },
    /// The tunnel's connections, for the account that connected it
    #[command(subcommand)]
    Connection(ConnectionCommand),
    /// Subscriptions, local configurations and proxies
    #[command(subcommand)]
    Sub(SubCommand),
    /// Servers of the subscriptions
    #[command(subcommand)]
    Node(NodeCommand),
    /// Rules of a rule set (the active one without --set)
    #[command(subcommand)]
    Rule(RuleCommand),
    /// Rule sets
    #[command(subcommand)]
    Ruleset(RulesetCommand),
    /// Site and address lists for rules
    #[command(subcommand)]
    List(ListCommand),
    /// Exits: other servers that rules can send traffic through
    #[command(subcommand)]
    Exit(ExitCommand),
    /// Saved settings
    #[command(subcommand)]
    Settings(SettingsCommand),
    /// Lockdown, the kill switch and a closed network
    #[command(subcommand)]
    Policy(PolicyCommand),
    /// Shut the service down
    Stop,
    /// Print a completion script
    Completions { shell: clap_complete::Shell },
}

#[derive(Args)]
pub(crate) struct RequestFile {
    /// Send this request (JSON) instead of the saved configuration
    #[arg(long, value_name = "FILE")]
    pub(crate) request: Option<PathBuf>,
}

#[derive(Subcommand)]
pub(crate) enum ConnectionCommand {
    /// List active and recent connections
    List,
    /// End a connection by its ID: the 8 characters shown, or the full one
    Close { id: String },
}

#[derive(Subcommand)]
pub(crate) enum SubCommand {
    /// List subscriptions
    List,
    /// Add a subscription, a proxy link or a rosetun:// link
    Add {
        #[arg(value_parser = NonEmptyStringValueParser::new())]
        url: String,
        #[arg(long, value_parser = NonEmptyStringValueParser::new())]
        name: Option<String>,
        #[arg(long, value_parser = NonEmptyStringValueParser::new())]
        user_agent: Option<String>,
        /// Do not send the device identifier to the provider
        #[arg(long)]
        no_hwid: bool,
    },
    /// Import a local configuration; `-` reads standard input
    Import {
        #[arg(value_name = "FILE|-")]
        path: PathBuf,
        #[arg(long, value_parser = NonEmptyStringValueParser::new())]
        name: Option<String>,
    },
    /// Update one subscription, or all of them
    Update {
        #[arg(value_parser = NonEmptyStringValueParser::new())]
        id: Option<String>,
    },
    /// Rename a subscription
    Rename { id: String, name: String },
    /// Connect a local proxy through another server
    Via {
        id: String,
        #[arg(requires = "node", required_unless_present = "none")]
        subscription: Option<String>,
        node: Option<String>,
        /// Connect to the proxy directly again
        #[arg(long, conflicts_with = "subscription")]
        none: bool,
    },
    /// Show server options Rosetun does not know, and decide about their servers
    Options {
        id: String,
        /// Option names; all of them by default
        #[arg(value_name = "NAME")]
        names: Vec<String>,
        /// Import the servers without these options
        #[arg(long, conflicts_with = "skip")]
        keep: bool,
        /// Leave the servers out, now and in later updates
        #[arg(long)]
        skip: bool,
    },
    /// Remove a subscription and its servers
    Remove { id: String },
}

impl SubCommand {
    pub(crate) fn uses_network(&self) -> bool {
        matches!(self, Self::Add { .. } | Self::Update { .. })
    }
}

#[derive(Subcommand)]
pub(crate) enum NodeCommand {
    /// List servers; `*` marks the selected one
    List {
        #[arg(value_parser = NonEmptyStringValueParser::new())]
        subscription: Option<String>,
    },
    /// Select the server for the next connect or apply
    Select { subscription: String, node: String },
    /// Check a server end to end (the selected one without IDs)
    Check {
        #[arg(requires = "node", conflicts_with = "request")]
        subscription: Option<String>,
        node: Option<String>,
        /// Check the server of this request (JSON)
        #[arg(long, value_name = "FILE")]
        request: Option<PathBuf>,
    },
}

#[derive(Args)]
pub(crate) struct SetArg {
    /// Rule set ID; the active set by default
    #[arg(long, value_name = "ID")]
    pub(crate) set: Option<String>,
}

#[derive(Subcommand)]
pub(crate) enum RuleCommand {
    /// List rules in the order they are checked
    List {
        #[command(flatten)]
        set: SetArg,
    },
    /// Add a rule at the top of the set
    #[command(after_help = CONDITION_HELP)]
    Add {
        #[arg(value_parser = parse_condition)]
        condition: Condition,
        #[arg(long, value_name = "DESTINATION", value_parser = parse_destination)]
        to: Destination,
        #[command(flatten)]
        set: SetArg,
        #[arg(long, value_enum, default_value_t)]
        priority: Priority,
    },
    /// Remove a rule
    Remove {
        id: String,
        #[command(flatten)]
        set: SetArg,
    },
    /// Turn a rule on
    Enable {
        id: String,
        #[command(flatten)]
        set: SetArg,
    },
    /// Turn a rule off, keeping it in the set
    Disable {
        id: String,
        #[command(flatten)]
        set: SetArg,
    },
    /// Move a rule to a position, counted from 1
    Move {
        id: String,
        #[arg(value_parser = clap::value_parser!(u32).range(1..))]
        position: u32,
        #[command(flatten)]
        set: SetArg,
    },
    /// Say where the rules in use send a site, address or program
    Test {
        #[arg(value_name = "ADDRESS|PROGRAM")]
        input: String,
    },
    /// Add rules from a file to the active set
    Import {
        /// Replace the rules of the set
        #[arg(long)]
        replace: bool,
        /// Do not ask
        #[arg(long)]
        yes: bool,
        #[arg(value_name = "FILE|-")]
        path: PathBuf,
    },
    /// Write the active set's rules to a file or standard output
    Export {
        #[arg(long, value_name = "ID,...", value_delimiter = ',', num_args = 1,
              value_parser = NonEmptyStringValueParser::new())]
        selected_ids: Option<Vec<String>>,
        /// Include the addresses lists are downloaded from
        #[arg(long)]
        with_list_urls: bool,
        #[arg(value_name = "FILE|-", default_value = "-")]
        path: PathBuf,
    },
    /// Rules of the running session alone
    #[command(subcommand)]
    Temporary(TemporaryCommand),
}

#[derive(Subcommand)]
pub(crate) enum TemporaryCommand {
    /// List the session's temporary rules
    List {
        /// Without IDs, as the earlier `temporary` command printed them
        #[arg(long, hide = true)]
        plain: bool,
    },
    /// Add a rule until the session ends
    #[command(after_help = CONDITION_HELP)]
    Add {
        #[arg(value_parser = parse_condition)]
        condition: Condition,
        #[arg(long, value_name = "DESTINATION", value_parser = parse_destination)]
        to: Destination,
        #[arg(long, value_enum, default_value_t)]
        priority: Priority,
    },
    /// Remove a temporary rule
    Remove { id: String },
    /// Save a temporary rule in the active set
    Keep { id: String },
}

#[derive(Subcommand)]
pub(crate) enum RulesetCommand {
    /// List rule sets; `*` marks the active one
    List,
    /// Select the set for the next connect or apply
    Select {
        #[arg(required_unless_present = "none")]
        id: Option<String>,
        /// Use no set: everything goes through the VPN
        #[arg(long, conflicts_with = "id")]
        none: bool,
    },
    /// Create an empty set
    Create { name: String },
    /// Rename a set
    Rename { id: String, name: String },
    /// Remove a set and its rules
    Remove {
        id: String,
        /// Do not ask
        #[arg(long)]
        yes: bool,
    },
    /// Choose where traffic without a rule goes
    Default { id: String, to: DefaultTarget },
}

#[derive(Subcommand)]
pub(crate) enum ListCommand {
    /// List the lists
    List,
    /// Add a list from an address or a file
    Add {
        #[arg(value_name = "URL|FILE", value_parser = NonEmptyStringValueParser::new())]
        source: String,
        #[arg(long, value_parser = NonEmptyStringValueParser::new())]
        name: String,
    },
    /// Update one list, or all that have an address
    Update {
        id: Option<String>,
        /// New contents for a list added from a file
        #[arg(long, value_name = "FILE", requires = "id")]
        file: Option<PathBuf>,
    },
    /// Rename a list
    Rename { id: String, name: String },
    /// Remove a list no rule uses
    Remove { id: String },
}

#[derive(Args)]
pub(crate) struct ExitTargetArgs {
    /// Any server of this country (ISO code, such as NL)
    #[arg(long, value_name = "CODE", value_parser = parse_country, conflicts_with = "node")]
    pub(crate) country: Option<CountryCode>,
    /// This server
    #[arg(long, num_args = 2, value_names = ["SUBSCRIPTION", "NODE"])]
    pub(crate) node: Option<Vec<String>>,
    /// A country to use once the server is gone from the subscription
    #[arg(long, value_name = "CODE", value_parser = parse_country, requires = "node",
          conflicts_with = "country")]
    pub(crate) fallback: Option<CountryCode>,
}

#[derive(Subcommand)]
pub(crate) enum ExitCommand {
    /// List exits and the server each one uses now
    List,
    /// Add an exit
    #[command(group = clap::ArgGroup::new("target").required(true).args(["country", "node"]))]
    Add {
        #[command(flatten)]
        target: ExitTargetArgs,
        #[arg(long, value_parser = NonEmptyStringValueParser::new())]
        name: Option<String>,
        /// Reach it through another exit
        #[arg(long, value_name = "EXIT")]
        via: Option<String>,
    },
    /// Change where an exit goes
    #[command(group = clap::ArgGroup::new("change").required(true).multiple(true)
        .args(["country", "node", "via", "no_via"]))]
    Change {
        id: String,
        #[command(flatten)]
        target: ExitTargetArgs,
        /// Reach it through another exit
        #[arg(long, value_name = "EXIT", conflicts_with = "no_via")]
        via: Option<String>,
        /// Reach it directly
        #[arg(long)]
        no_via: bool,
    },
    /// Rename an exit
    Rename { id: String, name: String },
    /// Remove an exit; its rules block from then on
    Remove {
        id: String,
        /// Do not ask
        #[arg(long)]
        yes: bool,
    },
}

#[derive(Subcommand)]
pub(crate) enum SettingsCommand {
    /// Show all settings, or one
    Show {
        key: Option<Key>,
        #[arg(long)]
        json: bool,
    },
    /// Change a setting
    #[command(after_help = crate::settings::VALUES_HELP)]
    Set {
        key: Key,
        #[arg(required = true, num_args = 1..=4)]
        value: Vec<String>,
        /// Do not ask
        #[arg(long)]
        yes: bool,
    },
    /// Put all settings back to defaults; servers and rules stay
    Reset {
        /// Do not ask
        #[arg(long)]
        yes: bool,
    },
    /// Show where the configuration is and whether it is valid
    Path,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, ValueEnum)]
pub(crate) enum Key {
    Mode,
    KillSwitch,
    Lan,
    Dns,
    Xray,
    TlsFragment,
    #[value(name = "proxy.port")]
    ProxyPort,
    #[value(name = "proxy.share")]
    ProxyShare,
    AutoReconnect,
    SubscriptionsViaVpn,
    #[value(name = "auto-update.subscriptions")]
    AutoUpdateSubscriptions,
    #[value(name = "auto-update.lists")]
    AutoUpdateLists,
    DelayMode,
    DelayUrl,
}

impl Key {
    pub(crate) fn name(self) -> String {
        self.to_possible_value()
            .map(|value| value.get_name().to_owned())
            .unwrap_or_default()
    }
}

#[derive(Subcommand)]
pub(crate) enum PolicyCommand {
    /// Block all traffic outside the tunnel, also while disconnected and after a restart
    #[command(after_help = LOCKDOWN_HELP)]
    Lockdown {
        #[arg(value_enum, default_value_t)]
        state: Toggle,
        /// Local network access under Lockdown; the saved setting by default
        #[arg(long)]
        lan: Option<LanArg>,
        /// Leave the saved local network setting as it is
        #[arg(long, requires = "lan")]
        no_save: bool,
    },
    /// Block traffic outside the tunnel while connected; takes effect on reconnect
    KillSwitch {
        #[arg(value_enum, default_value_t)]
        state: Toggle,
        /// Also save the local network access
        #[arg(long)]
        lan: Option<LanArg>,
        /// Do not ask
        #[arg(long)]
        yes: bool,
    },
    /// Give virtual machines the tunnel under Lockdown (Windows, this connection)
    VirtualNetworks { state: Toggle },
    /// Let connections from the internet reach TCP ports under Lockdown (Windows, IPv4, this
    /// connection)
    ServerPorts {
        /// Such as 25565,8080, or off
        #[arg(value_name = "PORTS|off", value_parser = parse_ports)]
        ports: ServerPorts,
    },
    /// Open the network held closed after an update or a service failure
    Open,
    /// Remove Lockdown and leftover protection without the service
    #[command(after_help = LOCKDOWN_HELP)]
    Reset,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Default, ValueEnum)]
pub(crate) enum Toggle {
    #[default]
    On,
    Off,
}

impl From<Toggle> for bool {
    fn from(toggle: Toggle) -> Self {
        toggle == Toggle::On
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, ValueEnum)]
pub(crate) enum LanArg {
    Off,
    On,
    Private,
}

impl From<LanArg> for LanAccess {
    fn from(lan: LanArg) -> Self {
        match lan {
            LanArg::Off => Self::Off,
            LanArg::On => Self::On,
            LanArg::Private => Self::Private,
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, ValueEnum)]
pub(crate) enum DelayArg {
    Full,
    Repeated,
}

impl From<DelayArg> for DelayMode {
    fn from(mode: DelayArg) -> Self {
        match mode {
            DelayArg::Full => Self::Full,
            DelayArg::Repeated => Self::Repeated,
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Default, ValueEnum)]
pub(crate) enum Priority {
    High,
    #[default]
    Normal,
    Low,
}

impl From<Priority> for FlowPriority {
    fn from(priority: Priority) -> Self {
        match priority {
            Priority::High => Self::High,
            Priority::Normal => Self::Normal,
            Priority::Low => Self::Low,
        }
    }
}

/// What the app offers for traffic without a rule.
#[derive(Debug, Clone, Copy, PartialEq, Eq, ValueEnum)]
pub(crate) enum DefaultTarget {
    Proxy,
    Direct,
}

impl From<DefaultTarget> for RuleTarget {
    fn from(target: DefaultTarget) -> Self {
        match target {
            DefaultTarget::Proxy => Self::Proxy,
            DefaultTarget::Direct => Self::Direct,
        }
    }
}

/// A type of its own: clap reads a bare `Vec` as an argument given many times.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) struct ServerPorts(pub(crate) Vec<u16>);

fn parse_ports(value: &str) -> Result<ServerPorts, String> {
    if value == "off" {
        return Ok(ServerPorts(Vec::new()));
    }
    rosetun_ipc::parse_server_ports(value)
        .map(ServerPorts)
        .ok_or_else(|| {
            "expected 1–16 distinct TCP ports (1024–65535), separated by commas".to_owned()
        })
}

fn parse_country(value: &str) -> Result<CountryCode, String> {
    CountryCode::parse(&value.to_ascii_uppercase())
        .ok_or_else(|| "expected a two-letter country code, such as NL".to_owned())
}

#[cfg(test)]
mod tests;
