//! What a session has carried: totals, live connections and their routes.

use rosetun_config::ConnectionNetwork;

/// Bytes the data plane has carried since it started, split between VPN
/// (`Proxy` / `Exit`) and `Direct` routes.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub struct TrafficTotals {
    pub up: u64,
    pub down: u64,
    pub direct_up: u64,
    pub direct_down: u64,
}

/// Where a connection was routed.
#[derive(Debug, Clone, PartialEq, Eq, Hash)]
pub enum FlowRoute {
    Proxy,
    Direct,
    /// An extra node's outbound, by its tag.
    Exit(String),
    Other,
}

/// Longest connection id accepted for closing a connection.
pub const MAX_CONNECTION_ID_CHARS: usize = 64;

/// Whether `id` may name a connection to close.
pub fn valid_connection_id(id: &str) -> bool {
    !id.is_empty() && id.chars().count() <= MAX_CONNECTION_ID_CHARS
}

/// One connection the data plane carries now. Its `Debug` shows no destination or
/// program: the list is the user's browsing history.
#[derive(Clone, PartialEq, Eq)]
pub struct ConnectionInfo {
    /// The table's own identifier, stable for the connection's lifetime.
    pub id: String,
    pub start_unix_ms: u64,
    pub process: Option<String>,
    pub host: String,
    /// The destination address when `host` is a name.
    pub ip: Option<String>,
    pub port: u16,
    pub network: ConnectionNetwork,
    pub route: FlowRoute,
    pub upload: u64,
    pub download: u64,
}

impl std::fmt::Debug for ConnectionInfo {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("ConnectionInfo")
            .field("network", &self.network)
            .field("upload", &self.upload)
            .field("download", &self.download)
            .finish_non_exhaustive()
    }
}

/// One poll of the statistics.
#[derive(Clone, PartialEq, Eq, Default)]
pub struct TrafficSample {
    pub totals: TrafficTotals,
    /// Present only when the poll asked for connections.
    pub connections: Option<Vec<ConnectionInfo>>,
}

impl std::fmt::Debug for TrafficSample {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("TrafficSample")
            .field("totals", &self.totals)
            .field("connections", &self.connections.as_ref().map(Vec::len))
            .finish()
    }
}

pub trait TrafficProbe: Send + std::fmt::Debug {
    /// Reads the totals and, with `connections`, the connections carried
    /// now; without it the connection list is not built at all.
    fn sample(&mut self, connections: bool) -> TrafficSample;
}
