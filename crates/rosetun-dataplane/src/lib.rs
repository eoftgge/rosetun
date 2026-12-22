//! Rosetun's own data plane: rule engine, sniffer, DNS, connection table and
//! the local mixed proxy that routes each flow to `direct`, `block` or an
//! engine's authenticated loopback SOCKS5 entry.
//!
//! Everything runs on blocking worker threads; there is no async runtime.
//! No type here shows a destination, host, address, program path or
//! credential in `Debug` or in a log line.

#![deny(unsafe_code)]

pub mod conntable;
pub mod dataplane;
mod delay;
pub mod dns;
pub mod net;
#[expect(
    unsafe_code,
    reason = "polling requires registered sources to be deleted before drop, enforced by RAII wrappers"
)]
mod poller;
pub(crate) mod priority;
pub mod proxy;
pub mod rules;
pub mod sniff;
#[cfg(windows)]
#[expect(
    unsafe_code,
    reason = "socket readiness without timing out Windows TCP I/O"
)]
mod socket_ready;
#[cfg_attr(
    windows,
    expect(
        unsafe_code,
        reason = "raise dataplane thread priority on Windows to reduce packet jitter"
    )
)]
mod thread_priority;
mod traffic;
pub mod tun;
mod udp_buffers;

pub use dataplane::{
    Dataplane, DataplaneConfig, DataplaneError, ExitUpstream, LocalProxyListen, NativeTunnel,
    OutboundEndpoints, UpstreamProxy, load_list_files,
};
pub use delay::{DelayAccount, DelayInbound, PROXY_TAG, SUBSCRIPTION_PROXY_USER};
pub use traffic::{
    ConnectionInfo, FlowRoute, MAX_CONNECTION_ID_CHARS, TrafficProbe, TrafficSample, TrafficTotals,
    valid_connection_id,
};
