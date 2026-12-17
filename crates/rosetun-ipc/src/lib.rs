#![deny(unsafe_code)]

mod client;
mod codec;
mod protocol;
pub mod transport;

pub use client::{ClientError, HelperClient};
pub use codec::{CodecError, MAX_FRAME_BYTES, read_frame, write_frame};

pub use protocol::{
    ConnectRequest, ConnectRequestError, ErrorCode, Event, ExitContext, ExitDelay, ExitOutcome,
    ExtraNode, Frame, HelperError, ListFormat, ListRef, MAX_ACTIVE_CONNECTIONS,
    MAX_CLOSED_CONNECTIONS, MAX_CONNECTION_HOST_CHARS, MAX_CONNECTION_PROCESS_CHARS,
    MAX_EXTRA_NODES, MAX_LIST_CHUNK_BYTES, MAX_LIST_PAYLOAD_BYTES, MAX_PROBE_NODES,
    MAX_TEMPORARY_RULES, PROTOCOL_VERSION, ProbeOutcome, ProbeRequest, ProbeResult, Request,
    Response, SessionExit, SessionInputs, SubscriptionProxy, TunnelDelays,
    is_tunnel_address_in_use_reason,
};
pub use transport::{Connection, Listener, connect, default_endpoint};

pub const SERVICE_NAME: &str = "Rosetun";

/// An empty list revokes every temporary server permit.
pub fn valid_server_ports(ports: &[u16]) -> bool {
    ports.len() <= 16
        && ports.iter().all(|&port| port >= 1024)
        && ports.windows(2).all(|pair| pair[0] < pair[1])
}

pub fn parse_server_ports(value: &str) -> Option<Vec<u16>> {
    let mut ports = Vec::new();
    for item in value.split(',') {
        let item = item.trim();
        if ports.len() == 16 || !item.bytes().all(|b| b.is_ascii_digit()) {
            return None;
        }
        ports.push(item.parse().ok()?);
    }
    ports.sort_unstable();
    valid_server_ports(&ports).then_some(ports)
}

#[cfg(test)]
mod tests {
    use super::{parse_server_ports, valid_server_ports};

    #[test]
    fn server_ports_are_explicit_bounded_and_unique() {
        assert!(valid_server_ports(&[]));
        assert_eq!(
            parse_server_ports("25565, 1024,65535"),
            Some(vec![1024, 25565, 65535])
        );
        for value in [
            "",
            "0",
            "53",
            "1023",
            "65536",
            "25565,",
            "25565,25565",
            "1024-2048",
            "*",
            "+25565",
        ] {
            assert_eq!(parse_server_ports(value), None);
        }
        assert!(!valid_server_ports(&(1024..1041).collect::<Vec<_>>()));
        assert!(!valid_server_ports(&[25565, 8080]));
    }
}
