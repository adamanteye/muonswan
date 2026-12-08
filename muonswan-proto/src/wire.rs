use std::num::NonZeroU16;

use super::{
    DontFragment, Encapsulation, Endpoints, Mode, PacketError, TunnelOptions, esp,
    ip::{self, DUMMY, ESP, Packet, UDP},
    sa::State,
};

const UDP_LEN: usize = 8;

pub enum UdpPayload {
    Esp { offset: usize },
    Ike { offset: usize },
    Keepalive,
}

pub fn udp_payload(
    ip: Packet,
    bytes: &[u8],
) -> Result<(NonZeroU16, UdpPayload), PacketError> {
    let udp = &bytes[ip.upper.offset..];
    // the bound UDP protocol needs a complete header before demultiplexing.
    let header = udp.first_chunk::<UDP_LEN>().ok_or(PacketError::MalformedTransport)?;
    let len = usize::from(u16::from_be_bytes([header[4], header[5]]));
    // RFC 768 length excludes bytes beyond the UDP datagram from ESP and IKE.
    if len != udp.len() {
        return Err(PacketError::MalformedTransport);
    }
    let checksum = u16::from_be_bytes([header[6], header[7]]);
    // IPv4 can omit the checksum. IPv6 requires it for this UDP encapsulation.
    if checksum == 0 && matches!(ip.endpoints, Endpoints::V6(..))
        || checksum != 0 && udp_checksum(ip.endpoints, udp) != 0
    {
        return Err(PacketError::MalformedTransport);
    }
    // the UDP source must identify a usable peer for ESP or IKE.
    let source = NonZeroU16::new(u16::from_be_bytes([header[0], header[1]]))
        .ok_or(PacketError::MalformedTransport)?;
    let offset = ip.upper.offset + UDP_LEN;
    let kind = match &bytes[offset..] {
        // RFC 3948 distinguishes keepalive and IKE from ESP by their payload prefix.
        [0xff] => UdpPayload::Keepalive,
        [0, 0, 0, 0, ..] => UdpPayload::Ike { offset: offset + 4 },
        _ => UdpPayload::Esp { offset },
    };
    Ok((source, kind))
}

pub fn protect(
    bytes: &mut Vec<u8>,
    ip: Packet,
    sa: &mut State,
) -> Result<usize, PacketError> {
    let config = sa.config;
    let endpoints = config.template.endpoints;
    let (start, prefix_len, next) = match config.template.mode {
        Mode::Transport => {
            // transport protection must use the original packet's IP endpoints.
            if ip.endpoints != endpoints {
                return Err(PacketError::Protection);
            }
            // RFC 4303 reserves next header 59 in ESP for dummy packets.
            if ip.transport.protocol == DUMMY {
                return Err(PacketError::MalformedEsp);
            }
            (ip.transport.offset, ip.transport.offset, ip.transport.protocol)
        }
        Mode::Tunnel => (0, endpoints.header_len(), ip.endpoints.next_header()),
    };
    let (offset, protocol) = match config.encapsulation {
        Encapsulation::Native => (prefix_len, ESP),
        Encapsulation::Udp { .. } => (prefix_len + UDP_LEN, UDP),
    };
    let mut payload_len = bytes.len() - start;
    if config.template.mode == Mode::Tunnel {
        payload_len = payload_len.max(usize::from(config.tunnel.tfc_padding));
    }
    let wire_len = offset + esp::sealed_len(payload_len);
    let length_field = match endpoints {
        Endpoints::V4(..) => wire_len,
        Endpoints::V6(..) => wire_len - endpoints.header_len(),
    };
    // refuse excessive lengths before resizing and writing a truncated header field.
    let length_field =
        u16::try_from(length_field).map_err(|_| PacketError::PacketTooLarge)?;
    let sequence = sa.next_sequence()?;
    let mut class = 0;
    if config.tunnel.dscp_out {
        class |= ip.traffic_class & 0xfc;
    }
    if config.tunnel.ecn {
        class |= ip.traffic_class & 3;
    }
    let df = match config.tunnel.dont_fragment {
        DontFragment::Set => true,
        DontFragment::Clear => false,
        DontFragment::Copy => match ip.endpoints {
            Endpoints::V4(..) => bytes[6] & 0x40 != 0,
            Endpoints::V6(..) => true,
        },
    };
    bytes.resize(wire_len, 0);
    bytes.copy_within(start..ip.len, offset + esp::HEADER_LEN);
    match config.template.mode {
        Mode::Transport => bytes[ip.transport.field] = protocol,
        Mode::Tunnel => write_tunnel_header(bytes, endpoints, class, protocol, df),
    }
    rewrite_length(bytes, endpoints, length_field);
    sa.key.seal(
        &mut bytes[offset..],
        payload_len,
        next,
        config.spi,
        config.sequence,
        sequence,
    )?;
    if let Encapsulation::Udp { source, destination } = config.encapsulation {
        let udp = &mut bytes[prefix_len..];
        let len = udp.len() as u16;
        udp[..2].copy_from_slice(&source.get().to_be_bytes());
        udp[2..4].copy_from_slice(&destination.get().to_be_bytes());
        udp[4..6].copy_from_slice(&len.to_be_bytes());
        udp[6..8].fill(0);
        let checksum = match udp_checksum(endpoints, udp) {
            0 => u16::MAX,
            checksum => checksum,
        };
        udp[6..8].copy_from_slice(&checksum.to_be_bytes());
    }
    Ok(payload_len)
}

pub fn restore(
    bytes: &mut Vec<u8>,
    outer: Packet,
    mode: Mode,
    options: TunnelOptions,
    offset: usize,
    len: usize,
    next: u8,
) -> Result<Packet, PacketError> {
    match mode {
        Mode::Transport => {
            bytes.truncate(offset + len);
            bytes[outer.upper.field] = next;
            let len = match outer.endpoints {
                Endpoints::V4(..) => bytes.len(),
                Endpoints::V6(..) => bytes.len() - outer.endpoints.header_len(),
            };
            rewrite_length(bytes, outer.endpoints, len as u16);
            let ip = Packet::parse(bytes)?;
            // routing and hop-by-hop headers belong to the unencrypted part of transport ESP.
            if ip.transport.offset > offset {
                return Err(PacketError::MalformedEsp);
            }
            Ok(ip)
        }
        Mode::Tunnel => {
            let inner = Packet::parse_prefix(&bytes[offset..offset + len])?;
            // the authenticated ESP next-header value must agree with the inner IP version.
            if inner.endpoints.next_header() != next {
                return Err(PacketError::MalformedEsp);
            }
            // the inner IP length describes the payload before optional TFC padding.
            bytes.copy_within(offset..offset + inner.len, 0);
            bytes.truncate(inner.len);
            decapsulate_class(bytes, inner, outer, options)?;
            Ok(inner)
        }
    }
}

fn write_tunnel_header(
    bytes: &mut [u8],
    endpoints: Endpoints,
    class: u8,
    protocol: u8,
    df: bool,
) {
    const HOP_LIMIT: u8 = 64;
    let header = &mut bytes[..endpoints.header_len()];
    header.fill(0);
    match endpoints {
        Endpoints::V4(source, destination) => {
            header[0] = 0x45;
            header[1] = class;
            header[6] = u8::from(df) << 6;
            header[8] = HOP_LIMIT;
            header[9] = protocol;
            header[12..16].copy_from_slice(&source.octets());
            header[16..20].copy_from_slice(&destination.octets());
        }
        Endpoints::V6(source, destination) => {
            header[0] = 0x60 | (class >> 4);
            header[1] = class << 4;
            header[6] = protocol;
            header[7] = HOP_LIMIT;
            header[8..24].copy_from_slice(&source.octets());
            header[24..40].copy_from_slice(&destination.octets());
        }
    }
}

fn rewrite_length(bytes: &mut [u8], endpoints: Endpoints, len: u16) {
    match endpoints {
        Endpoints::V4(..) => {
            bytes[2..4].copy_from_slice(&len.to_be_bytes());
            ip::update_v4_checksum(bytes);
        }
        Endpoints::V6(..) => bytes[4..6].copy_from_slice(&len.to_be_bytes()),
    }
}

fn udp_checksum(endpoints: Endpoints, udp: &[u8]) -> u16 {
    let addresses = match endpoints {
        Endpoints::V4(source, destination) => {
            u32::from(!ip::checksum(&source.octets(), 0))
                + u32::from(!ip::checksum(&destination.octets(), 0))
        }
        Endpoints::V6(source, destination) => {
            u32::from(!ip::checksum(&source.octets(), 0))
                + u32::from(!ip::checksum(&destination.octets(), 0))
        }
    };
    ip::checksum(udp, addresses + u32::from(UDP) + udp.len() as u32)
}

fn decapsulate_class(
    bytes: &mut [u8],
    inner: Packet,
    outer: Packet,
    options: TunnelOptions,
) -> Result<(), PacketError> {
    const NOT_ECT: u8 = 0;
    const ECT1: u8 = 1;
    const ECT0: u8 = 2;
    const CE: u8 = 3;
    let incoming = inner.traffic_class & 3;
    // RFC 6040 propagates congestion only to a congestion-capable inner flow.
    let ecn = if options.ecn {
        match (incoming, outer.traffic_class & 3) {
            (NOT_ECT, CE) => return Err(PacketError::Ecn),
            (ECT0 | ECT1, CE) => CE,
            (ECT0, ECT1) => ECT1,
            _ => incoming,
        }
    } else {
        incoming
    };
    let dscp = if options.dscp_in { outer.traffic_class } else { inner.traffic_class };
    let class = (dscp & 0xfc) | ecn;
    if class != inner.traffic_class {
        match inner.endpoints {
            Endpoints::V4(..) => {
                bytes[1] = class;
                ip::update_v4_checksum(bytes);
            }
            Endpoints::V6(..) => {
                bytes[0] = 0x60 | (class >> 4);
                bytes[1] = (bytes[1] & 15) | (class << 4);
            }
        }
    }
    Ok(())
}
