use std::{net::IpAddr, ops::RangeInclusive, time::Instant};

use super::{
    PacketError, Spi, Template,
    ip::{Endpoints, Packet},
};

/// the stage at which a security policy applies.
#[derive(Clone, Copy, Debug, Eq, Ord, PartialEq, PartialOrd)]
pub enum Direction {
    /// inbound traffic delivered locally.
    Inbound,
    /// inbound traffic routed onward after ingress policy evaluation.
    Forward,
    /// traffic about to leave the local IPsec boundary.
    Outbound,
}

/// the routing decision for an ingress packet, made on its clear IP header.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum InboundDirection {
    /// deliver the packet locally.
    Local,
    /// forward the packet to another host.
    Forward,
}

impl From<InboundDirection> for Direction {
    fn from(direction: InboundDirection) -> Self {
        match direction {
            InboundDirection::Local => Self::Inbound,
            InboundDirection::Forward => Self::Forward,
        }
    }
}

/// an IP prefix used by a policy selector.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct Prefix {
    address: IpAddr,
    length: u8,
}

impl Prefix {
    /// construct a prefix, ignoring host bits in `address`.
    pub fn new(address: IpAddr, length: u8) -> Option<Self> {
        let width = if address.is_ipv4() { 32 } else { 128 };
        // a prefix longer than its address family cannot be matched.
        (length <= width).then_some(Self { address, length })
    }

    /// whether this prefix contains the given address.
    pub fn contains(self, address: IpAddr) -> bool {
        match (self.address, address) {
            (IpAddr::V4(prefix), IpAddr::V4(address)) => {
                (prefix.to_bits() ^ address.to_bits()).leading_zeros()
                    >= self.length.into()
            }
            (IpAddr::V6(prefix), IpAddr::V6(address)) => {
                (prefix.to_bits() ^ address.to_bits()).leading_zeros()
                    >= self.length.into()
            }
            _ => false,
        }
    }
}

/// the clear packet fields used to match security policy.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct Flow {
    /// the IP endpoints visible above IPsec.
    pub endpoints: Endpoints,
    /// the upper-layer protocol number after IP extension headers.
    pub protocol: u8,
    /// source and destination ports for TCP, UDP, UDP-Lite, SCTP and DCCP.
    pub ports: Option<(u16, u16)>,
}

impl Flow {
    pub(super) fn from_packet(ip: Packet, bytes: &[u8]) -> Result<Self, PacketError> {
        let ports = match ip.upper.protocol {
            6 | 17 | 33 | 132 | 136 => {
                // a truncated transport header must never fall through to a wildcard rule.
                let [a, b, c, d] = *bytes[ip.upper.offset..]
                    .first_chunk::<4>()
                    .ok_or(PacketError::MalformedTransport)?;
                Some((u16::from_be_bytes([a, b]), u16::from_be_bytes([c, d])))
            }
            _ => None,
        };
        Ok(Self {
            endpoints: ip.endpoints,
            protocol: ip.upper.protocol,
            ports,
        })
    }
}

/// fields that constrain a policy match, with `None` matching any value.
#[derive(Clone, Debug, Default, Eq, PartialEq)]
pub struct Selector {
    /// source address prefix.
    pub source: Option<Prefix>,
    /// destination address prefix.
    pub destination: Option<Prefix>,
    /// numeric IP protocol.
    pub protocol: Option<u8>,
    /// allowed source ports.
    pub source_ports: Option<RangeInclusive<u16>>,
    /// allowed destination ports.
    pub destination_ports: Option<RangeInclusive<u16>>,
}

impl Selector {
    /// match fields present in every fragment of the same datagram.
    fn matches_addresses(&self, endpoints: Endpoints) -> bool {
        self.source.is_none_or(|prefix| prefix.contains(endpoints.source()))
            && self
                .destination
                .is_none_or(|prefix| prefix.contains(endpoints.destination()))
    }

    /// match fields available only for a complete datagram.
    fn matches_transport(&self, flow: Flow) -> bool {
        self.protocol.is_none_or(|protocol| protocol == flow.protocol)
            && self.source_ports.as_ref().is_none_or(|ports| {
                flow.ports.is_some_and(|(source, _)| ports.contains(&source))
            })
            && self.destination_ports.as_ref().is_none_or(|ports| {
                flow.ports
                    .is_some_and(|(_, destination)| ports.contains(&destination))
            })
    }
}

/// a policy's disposition for matching packets.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum Action {
    /// allow this traffic in the clear.
    Bypass,
    /// discard this traffic.
    Discard,
    /// require ESP using an association matching this template.
    Protect(Template),
    /// require a particular SPI within the protection template.
    ProtectSpi(Template, Spi),
}

/// a stable identity chosen by the control plane.
#[derive(Clone, Copy, Debug, Eq, Ord, PartialEq, PartialOrd)]
pub struct PolicyId(pub u64);

/// an entry in the security policy database.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct Policy {
    /// the packet processing stage.
    pub direction: Direction,
    /// lower values win, with smaller policy IDs breaking ties.
    pub priority: u32,
    /// the traffic covered by this rule.
    pub selector: Selector,
    /// the result of matching this rule.
    pub action: Action,
}

#[derive(Default)]
pub struct Database {
    policies: Vec<Entry>,
}

pub struct Entry {
    pub id: PolicyId,
    pub policy: Policy,
    pub last_use: Option<Instant>,
}

impl Database {
    pub fn set(&mut self, id: PolicyId, policy: Policy) {
        let last_use = self.take(id).and_then(|entry| entry.last_use);
        let index = self.policies.partition_point(|entry| {
            (entry.policy.direction, entry.policy.priority, entry.id)
                < (policy.direction, policy.priority, id)
        });
        self.policies.insert(index, Entry { id, policy, last_use });
    }

    pub fn remove(&mut self, id: PolicyId) -> Option<Policy> {
        Some(self.take(id)?.policy)
    }

    fn take(&mut self, id: PolicyId) -> Option<Entry> {
        let index = self.policies.iter().position(|entry| entry.id == id)?;
        Some(self.policies.remove(index))
    }

    pub fn last_use(&self, id: PolicyId) -> Option<Instant> {
        self.policies.iter().find(|entry| entry.id == id)?.last_use
    }

    pub fn lookup(
        &mut self,
        direction: Direction,
        flow: Flow,
    ) -> Result<&mut Entry, PacketError> {
        self.candidates(direction, flow.endpoints)
            .find(|entry| entry.policy.selector.matches_transport(flow))
            .ok_or(PacketError::NoPolicy)
    }

    /// decide a fragment's policy only when the addresses alone suffice.
    pub fn lookup_fragment(
        &mut self,
        direction: Direction,
        endpoints: Endpoints,
    ) -> Result<&mut Entry, PacketError> {
        let entry = self
            .candidates(direction, endpoints)
            .next()
            .ok_or(PacketError::NoPolicy)?;
        let selector = &entry.policy.selector;
        // never skip a potentially matching transport rule to use a later
        // wildcard. apply this restriction even to the first fragment.
        if selector.protocol.is_some()
            || selector.source_ports.is_some()
            || selector.destination_ports.is_some()
        {
            return Err(PacketError::Fragment);
        }
        Ok(entry)
    }

    /// visit policies covering the addresses in priority order.
    fn candidates(
        &mut self,
        direction: Direction,
        endpoints: Endpoints,
    ) -> impl Iterator<Item = &mut Entry> {
        let start = self
            .policies
            .partition_point(|entry| entry.policy.direction < direction);
        // RFC 4301 requires an explicit disposition before forwarding a packet.
        self.policies[start..]
            .iter_mut()
            .take_while(move |entry| entry.policy.direction == direction)
            .filter(move |entry| entry.policy.selector.matches_addresses(endpoints))
    }
}
