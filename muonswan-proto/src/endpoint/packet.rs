use std::{net::SocketAddr, num::NonZeroU16, time::Instant};

use super::super::{
    Action, Direction, Encapsulation, Endpoints, Flow, InboundDirection, PacketError,
    SaDirection, SaId, Template, esp,
    ip::{DUMMY, ESP, Packet, UDP},
    wire::{self, UdpPayload},
};
use super::Endpoint;

/// a complete IP datagram ready for transmission by the driver.
#[derive(Debug, Eq, PartialEq)]
pub enum Outbound {
    /// the matching policy allowed the unchanged datagram in the clear.
    Bypass(Vec<u8>),
    /// the matching policy applied ESP to the packet.
    Esp {
        /// the association that sealed the packet.
        association: SaId,
        /// the complete IP datagram on the wire.
        packet: Vec<u8>,
    },
}

/// a result of processing an ingress IP datagram.
#[derive(Debug, Eq, PartialEq)]
pub enum Inbound {
    /// the datagram passed ingress policy and can be delivered or forwarded.
    Ip {
        /// the direction selected by the driver's routing decision.
        direction: InboundDirection,
        /// the authenticated association, if the datagram was protected by ESP.
        association: Option<SaId>,
        /// the clear IP packet, possibly a fragment for address-based routing.
        packet: Vec<u8>,
    },
    /// a UDP-encapsulated IKE message for the key manager.
    Ike {
        /// the peer's UDP endpoint.
        source: SocketAddr,
        /// the bound local UDP endpoint.
        destination: SocketAddr,
        /// the UDP payload following the non-ESP marker.
        message: Vec<u8>,
    },
    /// an authenticated ESP dummy or a NAT keepalive.
    Consumed,
}

impl Endpoint {
    /// apply egress policy and ESP to a complete clear datagram.
    ///
    /// an [Acquire error](PacketError::Acquire) supplies the matching policy,
    /// template and flow to the key manager. the driver controls negotiation retries.
    pub fn handle_outbound(
        &mut self,
        now: Instant,
        mut packet: Vec<u8>,
    ) -> Result<Outbound, PacketError> {
        self.handle_timeout(now);
        let ip = Packet::parse(&packet)?;
        let flow = Flow::from_packet(ip, &packet)?;
        let entry = self.policies.lookup(Direction::Outbound, flow)?;
        let result = match entry.policy.action {
            Action::Bypass => Ok(Outbound::Bypass(packet)),
            Action::Discard => Err(PacketError::Blocked),
            Action::Protect(template) | Action::ProtectSpi(template, _) => {
                let spi = match entry.policy.action {
                    Action::ProtectSpi(_, spi) => Some(spi),
                    _ => None,
                };
                let sa = self
                    .associations
                    .outbound(template, spi)
                    .ok_or(PacketError::Acquire { policy: entry.id, template, flow })?;
                let id = sa.config.id();
                let result = wire::protect(&mut packet, ip, sa);
                let exhausted = sa.exhausted();
                self.associations.complete(
                    self.now,
                    id,
                    result.as_ref().ok().copied(),
                    exhausted,
                );
                result?;
                Ok(Outbound::Esp { association: id, packet })
            }
        };
        if result.is_ok() {
            entry.last_use = Some(self.now);
        }
        result
    }

    /// receive an IP datagram from the wire and apply ingress policy.
    ///
    /// `route` sees the clear flow after ESP authentication and decapsulation. use
    /// it to choose local or forward policy. the returned datagram has passed policy.
    pub fn handle_inbound(
        &mut self,
        now: Instant,
        packet: Vec<u8>,
        route: impl FnOnce(&Flow) -> InboundDirection,
    ) -> Result<Inbound, PacketError> {
        self.receive(now, packet, |_, flow| {
            // the flow-based API promises a complete upper-layer header.
            flow.map(route).ok_or(PacketError::Fragment)
        })
    }

    /// receive an IP datagram with an address-only routing decision.
    ///
    /// authenticated tunnel fragments may pass to a host that handles reassembly
    /// when the first applicable policy depends only on the IP addresses.
    /// outer packets and transport-mode payloads still require reassembly.
    pub fn handle_inbound_by_address(
        &mut self,
        now: Instant,
        packet: Vec<u8>,
        route: impl FnOnce(Endpoints) -> InboundDirection,
    ) -> Result<Inbound, PacketError> {
        self.receive(now, packet, |endpoints, _| Ok(route(endpoints)))
    }

    /// authenticate the wire packet before applying cleartext ingress policy.
    fn receive(
        &mut self,
        now: Instant,
        mut packet: Vec<u8>,
        route: impl FnOnce(Endpoints, Option<&Flow>) -> Result<InboundDirection, PacketError>,
    ) -> Result<Inbound, PacketError> {
        self.handle_timeout(now);
        let outer = Packet::parse(&packet)?;
        let (offset, encapsulation) = match outer.upper.protocol {
            ESP => (outer.upper.offset, Encapsulation::Native),
            UDP => {
                let flow = Flow::from_packet(outer, &packet)?;
                let address = outer.endpoints.destination();
                let destination = flow.ports.and_then(|(_, port)| NonZeroU16::new(port));
                // a UDP binding delegates this local socket to the IPsec key manager.
                let Some(port) =
                    destination.filter(|port| self.udp.contains(&(address, *port)))
                else {
                    return self.deliver(
                        packet,
                        outer.endpoints,
                        Some(flow),
                        route,
                        None,
                    );
                };
                let (source, payload) = wire::udp_payload(outer, &packet)?;
                match payload {
                    UdpPayload::Esp { offset } => {
                        (offset, Encapsulation::Udp { source, destination: port })
                    }
                    UdpPayload::Ike { offset } => {
                        packet.drain(..offset);
                        let source =
                            SocketAddr::new(outer.endpoints.source(), source.get());
                        let destination = SocketAddr::new(address, port.get());
                        return Ok(Inbound::Ike { source, destination, message: packet });
                    }
                    UdpPayload::Keepalive => return Ok(Inbound::Consumed),
                }
            }
            _ => {
                let flow = Flow::from_packet(outer, &packet)?;
                return self.deliver(packet, outer.endpoints, Some(flow), route, None);
            }
        };
        let data = &mut packet[offset..];
        let header = esp::Header::parse(data)?;
        let id = SaId {
            direction: SaDirection::Inbound,
            destination: outer.endpoints.destination(),
            spi: header.spi,
        };
        let sa = self
            .associations
            .inbound(id, outer.endpoints, encapsulation)
            .ok_or(PacketError::UnknownAssociation)?;
        let template = sa.config.template;
        let options = sa.config.tunnel;
        let len = sa.open(data, header)?;
        let (len, next) = esp::trailer(&data[..len])?;
        self.associations.complete(self.now, id, Some(len), false);
        if next == DUMMY {
            return Ok(Inbound::Consumed);
        }
        let ip =
            wire::restore(&mut packet, outer, template.mode, options, offset, len, next)?;
        // a fragment's first payload bytes need not be transport ports.
        let flow =
            (!ip.fragmented).then(|| Flow::from_packet(ip, &packet)).transpose()?;
        self.deliver(packet, ip.endpoints, flow, route, Some((id, template)))
    }

    /// require the selected rule to authorize the exact protection received.
    fn deliver(
        &mut self,
        packet: Vec<u8>,
        endpoints: Endpoints,
        flow: Option<Flow>,
        route: impl FnOnce(Endpoints, Option<&Flow>) -> Result<InboundDirection, PacketError>,
        protection: Option<(SaId, Template)>,
    ) -> Result<Inbound, PacketError> {
        let direction = route(endpoints, flow.as_ref())?;
        let entry = match flow {
            Some(flow) => self.policies.lookup(direction.into(), flow)?,
            None => self.policies.lookup_fragment(direction.into(), endpoints)?,
        };
        // ingress policy must agree with the packet's actual protection.
        let association = match (entry.policy.action, protection) {
            (Action::Bypass, None) => None,
            (Action::Protect(required), Some((id, applied))) if required == applied => {
                Some(id)
            }
            (Action::ProtectSpi(required, spi), Some((id, applied)))
                if required == applied && spi == id.spi =>
            {
                Some(id)
            }
            (Action::Discard, _) => return Err(PacketError::Blocked),
            _ => return Err(PacketError::Protection),
        };
        entry.last_use = Some(self.now);
        Ok(Inbound::Ip { direction, association, packet })
    }
}
