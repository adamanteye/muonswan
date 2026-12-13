use std::net::{IpAddr, Ipv4Addr, Ipv6Addr};

use super::PacketError;

pub const ESP: u8 = 50;
pub const UDP: u8 = 17;
pub const DUMMY: u8 = 59;

/// the source and destination of an IP packet, in wire order.
#[derive(Clone, Copy, Debug, Eq, Hash, Ord, PartialEq, PartialOrd)]
pub enum Endpoints {
    /// two IPv4 addresses.
    V4(Ipv4Addr, Ipv4Addr),
    /// two IPv6 addresses.
    V6(Ipv6Addr, Ipv6Addr),
}

impl Endpoints {
    /// the source address.
    pub fn source(self) -> IpAddr {
        match self {
            Self::V4(source, _) => source.into(),
            Self::V6(source, _) => source.into(),
        }
    }

    /// the destination address.
    pub fn destination(self) -> IpAddr {
        match self {
            Self::V4(_, destination) => destination.into(),
            Self::V6(_, destination) => destination.into(),
        }
    }

    pub(super) fn header_len(self) -> usize {
        match self {
            Self::V4(..) => 20,
            Self::V6(..) => 40,
        }
    }

    pub(super) fn next_header(self) -> u8 {
        match self {
            Self::V4(..) => 4,
            Self::V6(..) => 41,
        }
    }
}

#[derive(Clone, Copy)]
pub struct Header {
    pub protocol: u8,
    pub offset: usize,
    pub field: usize,
}

#[derive(Clone, Copy)]
pub struct Packet {
    pub endpoints: Endpoints,
    /// true when upper-layer selectors cannot be read without reassembly.
    pub fragmented: bool,
    pub upper: Header,
    pub transport: Header,
    pub traffic_class: u8,
    pub len: usize,
}

impl Packet {
    pub fn parse(bytes: &[u8]) -> Result<Self, PacketError> {
        let ip = Self::parse_prefix(bytes)?;
        // only authenticated tunnel payloads can defer reassembly to the host.
        if ip.fragmented {
            return Err(PacketError::Fragment);
        }
        // packet boundaries must agree with the IP header to prevent a second interpretation.
        if ip.len != bytes.len() {
            return Err(PacketError::MalformedIp);
        }
        Ok(ip)
    }

    /// parse an inner packet, allowing ESP padding and IP fragments.
    pub fn parse_prefix(bytes: &[u8]) -> Result<Self, PacketError> {
        match bytes.first().map(|byte| byte >> 4) {
            Some(4) => Self::parse_v4(bytes),
            Some(6) => Self::parse_v6(bytes),
            // the version selects the header layout used by every subsequent read.
            _ => Err(PacketError::MalformedIp),
        }
    }

    fn parse_v4(bytes: &[u8]) -> Result<Self, PacketError> {
        // validate the fixed header before reading its length fields.
        let fixed = bytes.first_chunk::<20>().ok_or(PacketError::MalformedIp)?;
        let header_len = usize::from(fixed[0] & 0x0f) * 4;
        let len = usize::from(u16::from_be_bytes([fixed[2], fixed[3]]));
        // the declared header must fit within the declared datagram and the input buffer.
        if !(20..=len).contains(&header_len) || len > bytes.len() {
            return Err(PacketError::MalformedIp);
        }
        // RFC 791 requires a valid header checksum before accepting the datagram.
        if checksum(&bytes[..header_len], 0) != 0 {
            return Err(PacketError::MalformedIp);
        }
        // either a nonzero offset or the more-fragments flag marks a fragment.
        let fragmented = u16::from_be_bytes([fixed[6], fixed[7]]) & 0x3fff != 0;
        let source = Ipv4Addr::new(fixed[12], fixed[13], fixed[14], fixed[15]);
        let destination = Ipv4Addr::new(fixed[16], fixed[17], fixed[18], fixed[19]);
        let upper = Header { protocol: fixed[9], offset: header_len, field: 9 };
        Ok(Self {
            endpoints: Endpoints::V4(source, destination),
            fragmented,
            upper,
            transport: upper,
            traffic_class: fixed[1],
            len,
        })
    }

    fn parse_v6(bytes: &[u8]) -> Result<Self, PacketError> {
        // validate the fixed header and exclude bytes outside the declared payload.
        let fixed = bytes.first_chunk::<40>().ok_or(PacketError::MalformedIp)?;
        let len = 40 + usize::from(u16::from_be_bytes([fixed[4], fixed[5]]));
        let bytes = bytes.get(..len).ok_or(PacketError::MalformedIp)?;
        let mut upper = Header { protocol: fixed[6], offset: 40, field: 6 };
        let mut fragmented = false;
        let mut final_options = None;
        loop {
            match upper.protocol {
                0 => {
                    // RFC 8200 permits a hop-by-hop header only directly after the base header.
                    if upper.offset != 40 {
                        return Err(PacketError::MalformedIp);
                    }
                }
                43 => final_options = None,
                60 => {
                    final_options.get_or_insert(upper);
                }
                44 => {
                    // RFC 6946 permits an atomic fragment to be processed as a whole datagram.
                    // stop at a real fragment since its payload may start mid-header.
                    let fragment = bytes[upper.offset..]
                        .first_chunk::<8>()
                        .ok_or(PacketError::MalformedIp)?;
                    if u16::from_be_bytes([fragment[2], fragment[3]]) & 0xfff9 != 0 {
                        fragmented = true;
                        break;
                    }
                    final_options = None;
                    upper = Header {
                        protocol: fragment[0],
                        offset: upper.offset + 8,
                        field: upper.offset,
                    };
                    continue;
                }
                _ => break,
            }
            // these extension headers advertise their size in units of eight octets.
            let [next, length] = *bytes[upper.offset..]
                .first_chunk::<2>()
                .ok_or(PacketError::MalformedIp)?;
            let offset = upper.offset + (usize::from(length) + 1) * 8;
            // reject a truncated extension before following its next-header field.
            if offset > len {
                return Err(PacketError::MalformedIp);
            }
            upper = Header { protocol: next, offset, field: upper.offset };
        }
        Ok(Self {
            endpoints: Endpoints::V6(
                Ipv6Addr::from_bits(u128::from_be_bytes(
                    fixed[8..24].try_into().unwrap(),
                )),
                Ipv6Addr::from_bits(u128::from_be_bytes(
                    fixed[24..40].try_into().unwrap(),
                )),
            ),
            fragmented,
            upper,
            // ESP goes before options for the final destination and after routing headers.
            transport: final_options.unwrap_or(upper),
            traffic_class: (fixed[0] << 4) | (fixed[1] >> 4),
            len,
        })
    }
}

pub fn checksum(bytes: &[u8], mut sum: u32) -> u16 {
    let (words, tail) = bytes.as_chunks::<2>();
    for word in words {
        sum += u32::from(u16::from_be_bytes(*word));
    }
    if let [last] = *tail {
        sum += u32::from(last) << 8;
    }
    sum = (sum & 0xffff) + (sum >> 16);
    !((sum & 0xffff) as u16 + (sum >> 16) as u16)
}

pub fn update_v4_checksum(bytes: &mut [u8]) {
    let header_len = usize::from(bytes[0] & 0x0f) * 4;
    bytes[10..12].fill(0);
    let checksum = checksum(&bytes[..header_len], 0);
    bytes[10..12].copy_from_slice(&checksum.to_be_bytes());
}
