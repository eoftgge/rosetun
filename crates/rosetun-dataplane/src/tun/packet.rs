use std::fmt;
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr, SocketAddr};

const IPV4_HEADER: usize = 20;
const IPV6_HEADER: usize = 40;
const UDP_HEADER: usize = 8;
const TCP_HEADER: usize = 20;

/// Maximum byte length of a synthetic TCP RST packet (IPv6 header + TCP header).
pub(crate) const MAX_TCP_RST_PACKET: usize = IPV6_HEADER + TCP_HEADER;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Transport {
    Tcp,
    Udp,
}

impl Transport {
    fn number(self) -> u8 {
        match self {
            Self::Tcp => 6,
            Self::Udp => 17,
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, thiserror::Error)]
pub enum PacketError {
    #[error("invalid IP or transport header")]
    Malformed,
    #[error("invalid IP or transport checksum")]
    Checksum,
    #[error("fragmented IP packet")]
    Fragment,
    #[error("unsupported IP header")]
    Unsupported,
    #[error("packet exceeds the tunnel MTU")]
    Mtu,
    #[error("addresses have different families")]
    AddressFamily,
}

/// An IP packet with a complete TCP segment or UDP datagram.
pub struct Packet<'a> {
    bytes: &'a [u8],
    source: SocketAddr,
    destination: SocketAddr,
    offset: usize,
    transport: Transport,
}

impl fmt::Debug for Packet<'_> {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("Packet")
            .field("length", &self.bytes.len())
            .field("transport", &self.transport)
            .finish_non_exhaustive()
    }
}

impl<'a> Packet<'a> {
    pub fn parse(bytes: &'a [u8]) -> Result<Self, PacketError> {
        let (source, destination, offset, length, protocol) =
            match bytes.first().map(|byte| byte >> 4) {
                Some(4) => ipv4(bytes)?,
                Some(6) => ipv6(bytes)?,
                _ => return Err(PacketError::Malformed),
            };
        let payload = &bytes[offset..length];
        let transport = match protocol {
            6 if payload.len() >= TCP_HEADER => {
                let header_length = usize::from(payload[12] >> 4) * 4;
                if !(TCP_HEADER..=payload.len()).contains(&header_length) {
                    return Err(PacketError::Malformed);
                }
                Transport::Tcp
            }
            17 if payload.len() >= UDP_HEADER => {
                if usize::from(read_u16(payload, 4)) != payload.len() {
                    return Err(PacketError::Malformed);
                }
                Transport::Udp
            }
            6 | 17 => return Err(PacketError::Malformed),
            _ => return Err(PacketError::Unsupported),
        };
        let udp_checksum = transport == Transport::Udp && read_u16(payload, 6) == 0;
        if udp_checksum && source.is_ipv6()
            || !udp_checksum && transport_checksum(source, destination, protocol, payload) != 0
        {
            return Err(PacketError::Checksum);
        }
        let source = SocketAddr::new(source, read_u16(payload, 0));
        let destination = SocketAddr::new(destination, read_u16(payload, 2));
        if source.port() == 0 || destination.port() == 0 {
            return Err(PacketError::Malformed);
        }
        Ok(Self {
            bytes: &bytes[..length],
            source,
            destination,
            offset,
            transport,
        })
    }

    pub fn source(&self) -> SocketAddr {
        self.source
    }

    pub fn destination(&self) -> SocketAddr {
        self.destination
    }

    pub fn transport(&self) -> Transport {
        self.transport
    }

    pub(crate) fn len(&self) -> usize {
        self.bytes.len()
    }

    pub(crate) fn header_offset(&self) -> usize {
        self.offset
    }

    pub fn udp_payload(&self) -> Option<&'a [u8]> {
        (self.transport == Transport::Udp).then(|| &self.bytes[self.offset + UDP_HEADER..])
    }

    pub fn tcp_starts_connection(&self) -> bool {
        self.transport == Transport::Tcp && self.bytes[self.offset + 13] & 0x17 == 0x02
    }

    pub fn tcp_is_rst(&self) -> bool {
        self.transport == Transport::Tcp && self.bytes[self.offset + 13] & 0x04 != 0
    }

    pub fn tcp_is_fin(&self) -> bool {
        self.transport == Transport::Tcp && self.bytes[self.offset + 13] & 0x01 != 0
    }

    /// Changes addresses and ports while preserving TCP sequence numbers, options and flags.
    pub fn rewrite(
        &self,
        source: SocketAddr,
        destination: SocketAddr,
    ) -> Result<Vec<u8>, PacketError> {
        let mut result = self.bytes.to_vec();
        rewrite_endpoints_in_place(
            &mut result,
            self.offset,
            self.transport,
            self.source,
            self.destination,
            source,
            destination,
        )?;
        Ok(result)
    }
}

/// Rewrites IP/transport endpoints in place using RFC 1624 incremental checksum
/// updates for TCP (O(1) instead of scanning the whole payload).
pub(crate) fn rewrite_endpoints_in_place(
    packet: &mut [u8],
    offset: usize,
    transport: Transport,
    old_source: SocketAddr,
    old_destination: SocketAddr,
    source: SocketAddr,
    destination: SocketAddr,
) -> Result<(), PacketError> {
    if source.is_ipv4() != old_source.is_ipv4()
        || destination.is_ipv4() != old_destination.is_ipv4()
    {
        return Err(PacketError::AddressFamily);
    }
    if transport == Transport::Tcp {
        update_tcp_endpoints_incremental(
            packet,
            offset,
            old_source,
            old_destination,
            source,
            destination,
        );
    } else {
        set_endpoints(packet, offset, transport, source, destination);
    }
    Ok(())
}

type IpHeader = (IpAddr, IpAddr, usize, usize, u8);

fn ipv4(bytes: &[u8]) -> Result<IpHeader, PacketError> {
    if bytes.len() < IPV4_HEADER {
        return Err(PacketError::Malformed);
    }
    let offset = usize::from(bytes[0] & 0xf) * 4;
    let length = usize::from(read_u16(bytes, 2));
    if offset < IPV4_HEADER || offset > length || length > bytes.len() || bytes[8] == 0 {
        return Err(PacketError::Malformed);
    }
    if read_u16(bytes, 6) & 0x3fff != 0 {
        return Err(PacketError::Fragment);
    }
    if checksum(word_sum(&bytes[..offset])) != 0 {
        return Err(PacketError::Checksum);
    }
    // IP options can change where the packet is delivered. A transparent rewrite
    // cannot safely preserve source-routing options.
    if offset != IPV4_HEADER {
        return Err(PacketError::Unsupported);
    }
    let source = Ipv4Addr::new(bytes[12], bytes[13], bytes[14], bytes[15]);
    let destination = Ipv4Addr::new(bytes[16], bytes[17], bytes[18], bytes[19]);
    Ok((source.into(), destination.into(), offset, length, bytes[9]))
}

fn ipv6(bytes: &[u8]) -> Result<IpHeader, PacketError> {
    if bytes.len() < IPV6_HEADER || bytes[7] == 0 {
        return Err(PacketError::Malformed);
    }
    let length = IPV6_HEADER + usize::from(read_u16(bytes, 4));
    let packet = bytes.get(..length).ok_or(PacketError::Malformed)?;
    let source =
        Ipv6Addr::from(<[u8; 16]>::try_from(&packet[8..24]).map_err(|_| PacketError::Malformed)?);
    let destination =
        Ipv6Addr::from(<[u8; 16]>::try_from(&packet[24..40]).map_err(|_| PacketError::Malformed)?);
    let mut protocol = packet[6];
    let mut offset = IPV6_HEADER;
    // The only extensions accepted here do not alter the transport endpoints.
    for _ in 0..8 {
        match protocol {
            0 | 60 => {
                if protocol == 0 && offset != IPV6_HEADER {
                    return Err(PacketError::Malformed);
                }
                let header = packet
                    .get(offset..offset + 2)
                    .ok_or(PacketError::Malformed)?;
                protocol = header[0];
                offset += (usize::from(header[1]) + 1) * 8;
                if offset > length {
                    return Err(PacketError::Malformed);
                }
            }
            44 => return Err(PacketError::Fragment),
            _ => return Ok((source.into(), destination.into(), offset, length, protocol)),
        }
    }
    Err(PacketError::Unsupported)
}

/// Encodes a complete UDP response. A datagram is either emitted intact or
/// rejected. Truncating it would turn an oversized response into valid data.
pub fn udp_reply(
    source: SocketAddr,
    destination: SocketAddr,
    payload: &[u8],
    mtu: usize,
) -> Result<Vec<u8>, PacketError> {
    let mut packet = Vec::new();
    udp_reply_into(source, destination, payload, mtu, &mut packet)?;
    Ok(packet)
}

pub(super) const UDP_HEADROOM: usize = IPV6_HEADER + UDP_HEADER;

/// Encodes a complete UDP response into a reusable buffer without allocating
/// once `out` has sufficient capacity.
pub(crate) fn udp_reply_into(
    source: SocketAddr,
    destination: SocketAddr,
    payload: &[u8],
    mtu: usize,
    out: &mut Vec<u8>,
) -> Result<(), PacketError> {
    let header = udp_header_len(source, destination, payload.len(), mtu)?;
    out.resize(header, 0);
    out.extend_from_slice(payload);
    set_udp_headers(out, header, source, destination);
    Ok(())
}

/// Prepend headers in the reserved space, overwriting any SOCKS5 envelope.
pub(super) fn udp_reply_in_place(
    source: SocketAddr,
    destination: SocketAddr,
    frame: &mut [u8],
    payload_len: usize,
    mtu: usize,
) -> Result<&[u8], PacketError> {
    let header = udp_header_len(source, destination, payload_len, mtu)?;
    let start = frame
        .len()
        .checked_sub(header + payload_len)
        .ok_or(PacketError::Malformed)?;
    let packet = &mut frame[start..];
    set_udp_headers(packet, header, source, destination);
    Ok(packet)
}

fn udp_header_len(
    source: SocketAddr,
    destination: SocketAddr,
    payload_len: usize,
    mtu: usize,
) -> Result<usize, PacketError> {
    if source.is_ipv4() != destination.is_ipv4() {
        return Err(PacketError::AddressFamily);
    }
    let offset = if source.is_ipv4() {
        IPV4_HEADER
    } else {
        IPV6_HEADER
    };
    let header = offset + UDP_HEADER;
    if payload_len.saturating_add(header) > mtu.min(usize::from(u16::MAX)) {
        return Err(PacketError::Mtu);
    }
    Ok(header)
}

fn set_udp_headers(out: &mut [u8], header: usize, source: SocketAddr, destination: SocketAddr) {
    let offset = header - UDP_HEADER;
    let length = out.len();
    out[..header].fill(0);
    if source.is_ipv4() {
        out[0] = 0x45;
        out[2..4].copy_from_slice(&(length as u16).to_be_bytes());
        out[6] = 0x40;
        out[8] = 64;
        out[9] = Transport::Udp.number();
    } else {
        out[0] = 0x60;
        out[4..6].copy_from_slice(&((length - offset) as u16).to_be_bytes());
        out[6] = Transport::Udp.number();
        out[7] = 64;
    }
    out[offset + 4..offset + 6].copy_from_slice(&((length - offset) as u16).to_be_bytes());
    set_endpoints(out, offset, Transport::Udp, source, destination);
}

/// Builds a synthetic TCP RST reply for an orphaned non-SYN client segment
/// (RFC 9293 §3.5.3) into a fixed stack buffer with no heap allocation.
pub(crate) fn tcp_rst_reply(
    incoming: &[u8],
    offset: usize,
    client: SocketAddr,
    remote: SocketAddr,
    out: &mut [u8; MAX_TCP_RST_PACKET],
) -> Result<usize, PacketError> {
    if client.is_ipv4() != remote.is_ipv4() {
        return Err(PacketError::AddressFamily);
    }
    let segment = incoming.get(offset..).ok_or(PacketError::Malformed)?;
    if segment.len() < TCP_HEADER {
        return Err(PacketError::Malformed);
    }
    let tcp_header_len = usize::from(segment[12] >> 4) * 4;
    if !(TCP_HEADER..=segment.len()).contains(&tcp_header_len) {
        return Err(PacketError::Malformed);
    }
    let flags = segment[13];
    let seq = u32::from_be_bytes([segment[4], segment[5], segment[6], segment[7]]);
    let ack = u32::from_be_bytes([segment[8], segment[9], segment[10], segment[11]]);
    let payload_len = (segment.len() - tcp_header_len) as u32;

    let (rst_flags, rst_seq, rst_ack) = if flags & 0x10 != 0 {
        // Incoming ACK set: send RST with SEQ = SEG.ACK so established sockets reset immediately.
        (0x04u8, ack, 0u32)
    } else {
        // Incoming ACK unset: send RST|ACK with ACK = SEG.SEQ + SEG.LEN.
        let seg_len = payload_len
            .wrapping_add(u32::from(flags & 0x02 != 0))
            .wrapping_add(u32::from(flags & 0x01 != 0));
        (0x14u8, 0u32, seq.wrapping_add(seg_len))
    };

    let ip_offset = if client.is_ipv4() {
        IPV4_HEADER
    } else {
        IPV6_HEADER
    };
    let length = ip_offset + TCP_HEADER;
    out[..length].fill(0);
    if client.is_ipv4() {
        out[0] = 0x45;
        out[2..4].copy_from_slice(&(length as u16).to_be_bytes());
        out[6] = 0x40;
        out[8] = 64;
        out[9] = Transport::Tcp.number();
    } else {
        out[0] = 0x60;
        out[4..6].copy_from_slice(&(TCP_HEADER as u16).to_be_bytes());
        out[6] = Transport::Tcp.number();
        out[7] = 64;
    }
    let reply = &mut out[ip_offset..length];
    reply[4..8].copy_from_slice(&rst_seq.to_be_bytes());
    reply[8..12].copy_from_slice(&rst_ack.to_be_bytes());
    reply[12] = 0x50; // 20-byte TCP header
    reply[13] = rst_flags;
    set_endpoints(
        &mut out[..length],
        ip_offset,
        Transport::Tcp,
        remote,
        client,
    );
    Ok(length)
}

fn update_tcp_endpoints_incremental(
    packet: &mut [u8],
    offset: usize,
    old_source: SocketAddr,
    old_destination: SocketAddr,
    source: SocketAddr,
    destination: SocketAddr,
) {
    let old_ip = ip_word_sum(old_source.ip()) + ip_word_sum(old_destination.ip());
    let new_ip = ip_word_sum(source.ip()) + ip_word_sum(destination.ip());
    match (source.ip(), destination.ip()) {
        (IpAddr::V4(src), IpAddr::V4(dst)) => {
            packet[12..16].copy_from_slice(&src.octets());
            packet[16..20].copy_from_slice(&dst.octets());
            let old_hc = read_u16(packet, 10);
            let new_hc = incremental_checksum(old_hc, fold(old_ip), fold(new_ip));
            packet[10..12].copy_from_slice(&new_hc.to_be_bytes());
        }
        (IpAddr::V6(src), IpAddr::V6(dst)) => {
            packet[8..24].copy_from_slice(&src.octets());
            packet[24..40].copy_from_slice(&dst.octets());
        }
        _ => unreachable!("packet addresses have a common family"),
    }
    let segment = &mut packet[offset..];
    segment[..2].copy_from_slice(&source.port().to_be_bytes());
    segment[2..4].copy_from_slice(&destination.port().to_be_bytes());
    let old_tcp = fold(old_ip + u32::from(old_source.port()) + u32::from(old_destination.port()));
    let new_tcp = fold(new_ip + u32::from(source.port()) + u32::from(destination.port()));
    let old_hc = read_u16(segment, 16);
    let new_hc = incremental_checksum(old_hc, old_tcp, new_tcp);
    segment[16..18].copy_from_slice(&new_hc.to_be_bytes());
}

fn ip_word_sum(ip: IpAddr) -> u32 {
    match ip {
        IpAddr::V4(ip) => word_sum(&ip.octets()),
        IpAddr::V6(ip) => word_sum(&ip.octets()),
    }
}

fn incremental_checksum(old_hc: u16, old_words: u16, new_words: u16) -> u16 {
    checksum(u32::from(!old_hc) + u32::from(!old_words) + u32::from(new_words))
}

fn set_endpoints(
    packet: &mut [u8],
    offset: usize,
    transport: Transport,
    source: SocketAddr,
    destination: SocketAddr,
) {
    match (source.ip(), destination.ip()) {
        (IpAddr::V4(source), IpAddr::V4(destination)) => {
            packet[12..16].copy_from_slice(&source.octets());
            packet[16..20].copy_from_slice(&destination.octets());
            packet[10..12].fill(0);
            let sum = checksum(word_sum(&packet[..offset]));
            packet[10..12].copy_from_slice(&sum.to_be_bytes());
        }
        (IpAddr::V6(source), IpAddr::V6(destination)) => {
            packet[8..24].copy_from_slice(&source.octets());
            packet[24..40].copy_from_slice(&destination.octets());
        }
        _ => unreachable!("packet addresses have a common family"),
    }
    let transport_offset = if transport == Transport::Tcp { 16 } else { 6 };
    let segment = &mut packet[offset..];
    segment[..2].copy_from_slice(&source.port().to_be_bytes());
    segment[2..4].copy_from_slice(&destination.port().to_be_bytes());
    segment[transport_offset..transport_offset + 2].fill(0);
    let mut sum = transport_checksum(source.ip(), destination.ip(), transport.number(), segment);
    if transport == Transport::Udp && sum == 0 {
        sum = u16::MAX;
    }
    segment[transport_offset..transport_offset + 2].copy_from_slice(&sum.to_be_bytes());
}

fn transport_checksum(source: IpAddr, destination: IpAddr, protocol: u8, segment: &[u8]) -> u16 {
    let addresses = match (source, destination) {
        (IpAddr::V4(source), IpAddr::V4(destination)) => {
            word_sum(&source.octets()) + word_sum(&destination.octets())
        }
        (IpAddr::V6(source), IpAddr::V6(destination)) => {
            word_sum(&source.octets()) + word_sum(&destination.octets())
        }
        _ => unreachable!("the IP header provides a common address family"),
    };
    checksum(addresses + u32::from(protocol) + segment.len() as u32 + word_sum(segment))
}

fn read_u16(bytes: &[u8], offset: usize) -> u16 {
    u16::from_be_bytes([bytes[offset], bytes[offset + 1]])
}

fn word_sum(bytes: &[u8]) -> u32 {
    if bytes.len() >= 64 {
        // A 32-bit word has the same one's-complement sum as its two halves.
        // Accumulate in host order and swap only the folded sum.
        let (chunks, tail) = bytes.as_chunks::<4>();
        let wide = chunks
            .iter()
            .map(|word| u64::from(u32::from_ne_bytes(*word)))
            .sum::<u64>();
        let sum = (wide & 0xffff_ffff) + (wide >> 32);
        let sum = (sum & 0xffff) + (sum >> 16);
        return u32::from(u16::from_be(fold(sum as u32))) + short_sum(tail);
    }
    short_sum(bytes)
}

fn short_sum(bytes: &[u8]) -> u32 {
    let (pairs, remainder) = bytes.as_chunks::<2>();
    let words = pairs
        .iter()
        .map(|pair| u32::from(u16::from_be_bytes(*pair)))
        .sum::<u32>();
    words + remainder.first().map_or(0, |byte| u32::from(*byte) << 8)
}

fn fold(mut sum: u32) -> u16 {
    while sum >> 16 != 0 {
        sum = (sum & 0xffff) + (sum >> 16);
    }
    sum as u16
}

fn checksum(sum: u32) -> u16 {
    !fold(sum)
}

#[cfg(test)]
pub(super) fn tcp_test_packet(source: SocketAddr, destination: SocketAddr, flags: u8) -> Vec<u8> {
    let mut packet = udp_reply(source, destination, &[0; TCP_HEADER - UDP_HEADER], 1500)
        .expect("the test generates same-family addresses");
    let offset = if source.is_ipv4() {
        packet[9] = Transport::Tcp.number();
        IPV4_HEADER
    } else {
        packet[6] = Transport::Tcp.number();
        IPV6_HEADER
    };
    packet[offset..].fill(0);
    packet[offset + 12] = 5 << 4;
    packet[offset + 13] = flags;
    set_endpoints(&mut packet, offset, Transport::Tcp, source, destination);
    packet
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn wide_checksum_matches_network_order_pairs() {
        let mut bytes: Vec<_> = (0..=u16::MAX)
            .map(|i| (i.wrapping_mul(197) ^ (i >> 8)) as u8)
            .collect();
        for fill in [None, Some(0xff), Some(0)] {
            if let Some(value) = fill {
                bytes.fill(value);
            }
            for length in (0..=257).chain(1479..=1501).chain(65528..=65535) {
                let slice = &bytes[1..=length];
                assert_eq!(
                    fold(word_sum(slice)),
                    fold(short_sum(slice)),
                    "length {length}"
                );
            }
        }
    }

    #[test]
    fn in_place_udp_preserves_payload_and_clears_old_headers() {
        for (src, dst, header) in [
            ("192.0.2.1:1234", "198.51.100.1:443", 28),
            ("[2001:db8::1]:1234", "[2001:db8::2]:443", 48),
        ] {
            let src = src.parse().unwrap();
            let dst = dst.parse().unwrap();
            for extra in [0, 10, 22] {
                for len in [0, 1, 63, 1500 - header] {
                    let mut frame = vec![0xff; UDP_HEADROOM + extra + len];
                    let payload = &mut frame[UDP_HEADROOM + extra..];
                    payload.fill(42);
                    let original = payload.as_ptr();
                    let packet = udp_reply_in_place(src, dst, &mut frame, len, 1500).unwrap();
                    assert_eq!(packet.len(), header + len);
                    let parsed = Packet::parse(packet).unwrap();
                    assert_eq!(parsed.source(), src);
                    assert_eq!(parsed.destination(), dst);
                    let data = parsed.udp_payload().unwrap();
                    assert_eq!(data.as_ptr(), original);
                    assert_eq!(data, vec![42; len]);
                }
            }
            let mut frame = vec![0xff; 1600];
            assert!(matches!(
                udp_reply_in_place(src, dst, &mut frame, 1501 - header, 1500),
                Err(PacketError::Mtu)
            ));
            assert!(udp_reply_in_place(src, dst, &mut frame[..header - 1], 0, 1500).is_err());
        }
    }

    #[test]
    fn udp_packets_roundtrip_for_both_families() {
        for (source, destination) in [
            ("192.0.2.1:53", "198.51.100.2:12345"),
            ("[2001:db8::1]:53", "[2001:db8::2]:12345"),
        ] {
            let source = source.parse().unwrap();
            let destination = destination.parse().unwrap();
            let mut bytes = udp_reply(source, destination, b"query", 1500).unwrap();
            let packet = Packet::parse(&bytes).unwrap();
            assert_eq!(packet.source(), source);
            assert_eq!(packet.destination(), destination);
            assert_eq!(packet.udp_payload(), Some(&b"query"[..]));
            *bytes.last_mut().unwrap() ^= 1;
            assert_eq!(Packet::parse(&bytes).unwrap_err(), PacketError::Checksum);
        }
    }

    #[test]
    fn oversized_datagrams_are_refused_instead_of_truncated() {
        let source = "[2001:db8::1]:53".parse().unwrap();
        let destination = "[2001:db8::2]:10050".parse().unwrap();
        assert_eq!(
            udp_reply(source, destination, &[0; 1233], 1280),
            Err(PacketError::Mtu)
        );
    }

    #[test]
    fn incremental_tcp_rewrite_matches_full_checksum_recomputation() {
        for (old_src, old_dst, new_src, new_dst) in [
            (
                "192.0.2.1:25000",
                "198.51.100.1:443",
                "192.0.2.2:49152",
                "192.0.2.1:45000",
            ),
            (
                "[2001:db8::1]:25000",
                "[2001:db8:1::1]:443",
                "[2001:db8::2]:49152",
                "[2001:db8::1]:45000",
            ),
        ] {
            let old_src = old_src.parse().unwrap();
            let old_dst = old_dst.parse().unwrap();
            let new_src = new_src.parse().unwrap();
            let new_dst = new_dst.parse().unwrap();
            let original = tcp_test_packet(old_src, old_dst, 0x18);
            let parsed = Packet::parse(&original).unwrap();
            let mut full = original.clone();
            set_endpoints(
                &mut full,
                parsed.header_offset(),
                Transport::Tcp,
                new_src,
                new_dst,
            );
            let incremental = parsed.rewrite(new_src, new_dst).unwrap();
            assert_eq!(incremental, full);
            let reparsed = Packet::parse(&incremental).unwrap();
            assert_eq!(reparsed.source(), new_src);
            assert_eq!(reparsed.destination(), new_dst);
        }
    }

    #[test]
    fn tcp_rst_reply_builds_valid_rfc_rst_for_ipv4_and_ipv6() {
        for (client, remote) in [
            ("172.19.0.1:41000", "198.51.100.10:443"),
            ("[fd00:1::1]:41000", "[2001:db8::10]:443"),
        ] {
            let client: SocketAddr = client.parse().unwrap();
            let remote: SocketAddr = remote.parse().unwrap();

            // 1. Incoming ACK segment (established socket after tunnel restart):
            //    reply must be RST (0x04) with SEQ = incoming ACK, ACK = 0.
            let mut incoming_ack = tcp_test_packet(client, remote, 0x10);
            let offset = Packet::parse(&incoming_ack).unwrap().header_offset();
            incoming_ack[offset + 4..offset + 8].copy_from_slice(&1000u32.to_be_bytes());
            incoming_ack[offset + 8..offset + 12].copy_from_slice(&5555u32.to_be_bytes());
            set_endpoints(&mut incoming_ack, offset, Transport::Tcp, client, remote);

            let mut out = [0u8; MAX_TCP_RST_PACKET];
            let len = tcp_rst_reply(&incoming_ack, offset, client, remote, &mut out).unwrap();
            let reply = Packet::parse(&out[..len]).unwrap();
            assert_eq!(reply.source(), remote);
            assert_eq!(reply.destination(), client);
            assert!(reply.tcp_is_rst());
            let r_off = reply.header_offset();
            assert_eq!(out[r_off + 13], 0x04);
            assert_eq!(
                u32::from_be_bytes(out[r_off + 4..r_off + 8].try_into().unwrap()),
                5555
            );
            assert_eq!(
                u32::from_be_bytes(out[r_off + 8..r_off + 12].try_into().unwrap()),
                0
            );

            // 2. Incoming FIN without ACK:
            //    reply must be RST|ACK (0x14) with SEQ = 0, ACK = incoming SEQ + 1.
            let mut incoming_fin = tcp_test_packet(client, remote, 0x01);
            incoming_fin[offset + 4..offset + 8].copy_from_slice(&2000u32.to_be_bytes());
            set_endpoints(&mut incoming_fin, offset, Transport::Tcp, client, remote);

            let len = tcp_rst_reply(&incoming_fin, offset, client, remote, &mut out).unwrap();
            let reply = Packet::parse(&out[..len]).unwrap();
            assert_eq!(reply.source(), remote);
            assert_eq!(reply.destination(), client);
            assert!(reply.tcp_is_rst());
            let r_off = reply.header_offset();
            assert_eq!(out[r_off + 13], 0x14);
            assert_eq!(
                u32::from_be_bytes(out[r_off + 4..r_off + 8].try_into().unwrap()),
                0
            );
            assert_eq!(
                u32::from_be_bytes(out[r_off + 8..r_off + 12].try_into().unwrap()),
                2001
            );
        }
    }
}
