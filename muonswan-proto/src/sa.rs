use std::{net::IpAddr, num::NonZeroU16, time::Instant};

use super::{
    ConfigError, Endpoints, Expiry, Key, Lifetime, PacketError, ReplayWindowSize,
    SequenceMode, esp, lifetime, replay,
};

/// an ESP security parameters index, excluding values reserved by IANA.
#[derive(Clone, Copy, Debug, Eq, Hash, Ord, PartialEq, PartialOrd)]
pub struct Spi(u32);

impl Spi {
    /// construct an SPI from its numeric value.
    pub fn new(value: u32) -> Option<Self> {
        // RFC 4303 reserves zero and the remaining low values for IANA.
        (value >= 256).then_some(Self(value))
    }

    /// return the numeric SPI in host byte order.
    pub fn get(self) -> u32 {
        self.0
    }
}

/// the direction in which an SA can be used.
#[derive(Clone, Copy, Debug, Eq, Ord, PartialEq, PartialOrd)]
pub enum SaDirection {
    /// authenticate and open packets from a peer.
    Inbound,
    /// seal packets for a peer.
    Outbound,
}

/// ESP's relationship to the original IP header.
#[derive(Clone, Copy, Debug, Eq, Hash, Ord, PartialEq, PartialOrd)]
pub enum Mode {
    /// preserve the original IP header and protect its transport payload.
    Transport,
    /// protect the entire original datagram under a new outer IP header.
    Tunnel,
}

/// how an outer IPv4 tunnel header sets the Don't Fragment flag.
#[derive(Clone, Copy, Debug, Default, Eq, PartialEq)]
pub enum DontFragment {
    /// always set the flag.
    #[default]
    Set,
    /// always clear the flag.
    Clear,
    /// copy the inner IPv4 flag, or set it for inner IPv6.
    Copy,
}

/// tunnel header settings supplied by the key manager.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct TunnelOptions {
    /// how to set the outer IPv4 Don't Fragment flag.
    pub dont_fragment: DontFragment,
    /// propagate ECN between inner and outer headers.
    pub ecn: bool,
    /// copy inner DSCP into a new outer header.
    pub dscp_out: bool,
    /// copy outer DSCP to the delivered inner header.
    pub dscp_in: bool,
    /// minimum ESP payload length for traffic-flow confidentiality in tunnel mode.
    pub tfc_padding: u16,
}

impl Default for TunnelOptions {
    fn default() -> Self {
        Self {
            dont_fragment: DontFragment::Set,
            ecn: true,
            dscp_out: true,
            dscp_in: false,
            tfc_padding: 0,
        }
    }
}

/// the protection required by a policy and provided by a matching association.
#[derive(Clone, Copy, Debug, Eq, Hash, Ord, PartialEq, PartialOrd)]
pub struct Template {
    /// a control-plane request ID shared by successive SAs during rekey.
    pub reqid: u32,
    /// the IP addresses that must appear on the wire, in packet order.
    pub endpoints: Endpoints,
    /// the required ESP mode.
    pub mode: Mode,
}

/// how the ESP packet is carried on the network.
#[derive(Clone, Copy, Debug, Default, Eq, PartialEq)]
pub enum Encapsulation {
    /// carry ESP as the IP upper-layer protocol.
    #[default]
    Native,
    /// carry ESP over UDP for NAT traversal in tunnel mode.
    Udp {
        /// the source port visible on the wire.
        source: NonZeroU16,
        /// the destination port visible on the wire.
        destination: NonZeroU16,
    },
}

/// an SA's identity within an endpoint.
#[derive(Clone, Copy, Debug, Eq, Ord, PartialEq, PartialOrd)]
pub struct SaId {
    /// the direction in which the SA is used.
    pub direction: SaDirection,
    /// the destination on the wire.
    pub destination: IpAddr,
    /// the SPI on the wire.
    pub spi: Spi,
}

/// the negotiated settings of a unidirectional ESP SA.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct Association {
    /// which policies can use this SA.
    pub template: Template,
    /// the SPI on the wire.
    pub spi: Spi,
    /// the direction of ESP processing.
    pub direction: SaDirection,
    /// native ESP or UDP encapsulation.
    pub encapsulation: Encapsulation,
    /// the negotiated size of the sequence number.
    pub sequence: SequenceMode,
    /// the size of the inbound replay window.
    pub replay_window: ReplayWindowSize,
    /// rekey and retirement thresholds.
    pub lifetime: Lifetime,
    /// the IP header settings used in tunnel mode.
    pub tunnel: TunnelOptions,
}

impl Association {
    /// start with native ESP, 32-bit sequencing and a 64-packet replay window.
    ///
    /// the key manager can set lifetimes appropriate to the negotiated algorithm.
    pub fn new(direction: SaDirection, spi: Spi, template: Template) -> Self {
        Self {
            direction,
            spi,
            template,
            encapsulation: Encapsulation::default(),
            sequence: SequenceMode::default(),
            replay_window: ReplayWindowSize::default(),
            lifetime: Lifetime::default(),
            tunnel: TunnelOptions::default(),
        }
    }

    /// calculate the identity used for lookup and lifecycle events.
    pub fn id(self) -> SaId {
        SaId {
            direction: self.direction,
            destination: self.template.endpoints.destination(),
            spi: self.spi,
        }
    }
}

/// a change in an association's lifecycle.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum Event {
    /// the SA remains active and should be rekeyed.
    SoftExpired(SaId, Expiry),
    /// the SA has been removed.
    HardExpired(SaId, Expiry),
}

enum Sequence {
    Outbound(u64),
    Inbound(replay::Window),
}

pub struct State {
    pub config: Association,
    pub key: Key,
    sequence: Sequence,
    pub lifetime: lifetime::State,
}

impl State {
    pub fn new(now: Instant, config: Association, key: Key) -> Result<Self, ConfigError> {
        let sequence = match config.direction {
            SaDirection::Inbound => {
                Sequence::Inbound(replay::Window::new(config.replay_window))
            }
            SaDirection::Outbound => Sequence::Outbound(0),
        };
        let lifetime = lifetime::State::new(now, config.lifetime)?;
        Ok(Self { config, key, sequence, lifetime })
    }

    pub fn next_sequence(&mut self) -> Result<u64, PacketError> {
        let Sequence::Outbound(last) = &mut self.sequence else { unreachable!() };
        // an exhausted sequence must never wrap and reuse an AEAD nonce.
        let next = last
            .checked_add(1)
            .filter(|next| *next <= self.config.sequence.maximum())
            .ok_or(PacketError::SequenceExhausted)?;
        *last = next;
        Ok(next)
    }

    pub fn exhausted(&self) -> bool {
        matches!(self.sequence, Sequence::Outbound(last) if last == self.config.sequence.maximum())
    }

    pub fn open(
        &mut self,
        bytes: &mut [u8],
        header: esp::Header,
    ) -> Result<usize, PacketError> {
        let Sequence::Inbound(window) = &mut self.sequence else { unreachable!() };
        let mode = self.config.sequence;
        let sequence = window.check(mode, header.low_sequence)?;
        let len = self.key.open(bytes, header, mode, sequence)?;
        window.commit(sequence);
        Ok(len)
    }
}
