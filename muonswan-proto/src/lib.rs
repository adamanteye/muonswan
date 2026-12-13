//! packet-driven IPsec for an I/O layer or a deterministic network simulator.
//!
//! an [Endpoint] owns the security policy database and unidirectional security
//! associations. the driver supplies keys, complete IP datagrams and monotonic time.
//! it transmits outbound results, chooses the ingress policy direction after
//! decapsulation and arms the next deadline returned by [Endpoint::poll_timeout].
//! drain [Endpoint::poll_event] after processing packets, installing SAs or advancing time.
//!
//! policies default to discard. a PROTECT policy selects a [Template], which stays
//! stable during rekey while the SPI changes. installing a new outbound SA replaces
//! the old one for that template. inbound SAs can overlap until the driver removes
//! them or their hard lifetime expires.
//!
//! supported transforms are single-layer ESP in IPv4 and IPv6 transport and tunnel
//! modes, including mixed-family tunnels and UDP encapsulation in tunnel mode. ESP
//! supports AES-128-GCM, AES-256-GCM and ChaCha20-Poly1305 with full-length tags.
//! the driver supplies reassembled datagrams with finalized IPv4 header checksums
//! and manages routing, PMTU discovery, fragmentation, and key negotiation.
//! [Endpoint::handle_inbound_by_address] can return authenticated inner fragments
//! for host reassembly when the ingress policy needs no transport fields.
//! tunnel output uses a hop limit of 64 and sets the IPv4 Don't Fragment flag by default.
//! the current transform coverage leaves AH, IPComp, ESP-in-TCP, transform bundles,
//! and the Linux XFRM netlink ABI for future work.

#![forbid(unsafe_code)]
#![deny(missing_docs)]

use thiserror::Error;

mod endpoint;
mod esp;
mod ip;
mod lifetime;
mod policy;
mod replay;
mod sa;
mod sad;
mod wire;

pub use endpoint::{Endpoint, Inbound, Outbound};
pub use esp::{Algorithm, Key};
pub use ip::Endpoints;
pub use lifetime::{Counters, Expiry, Lifetime, Limit};
pub use policy::{
    Action, Direction, Flow, InboundDirection, Policy, PolicyId, Prefix, Selector,
};
pub use replay::{ReplayWindowSize, SequenceMode};
pub use sa::{
    Association, DontFragment, Encapsulation, Event, Mode, SaDirection, SaId, Spi,
    Template, TunnelOptions,
};

/// a rejected association or configuration operation.
#[derive(Clone, Copy, Debug, Eq, Error, PartialEq)]
pub enum ConfigError {
    /// keying material did not have the selected algorithm's key and salt lengths.
    #[error("invalid ESP keying material length")]
    KeyLength,
    /// the endpoint already contains the given association identity.
    #[error("security association already exists")]
    DuplicateSa,
    /// transport mode requires native ESP.
    #[error("ESP-in-UDP requires tunnel mode")]
    TransportUdp,
    /// the supplied lifetime overflows the clock's range.
    #[error("SA lifetime exceeds the clock's range")]
    Deadline,
}

/// the packet was discarded or could not be transformed.
#[derive(Clone, Copy, Debug, Eq, Error, PartialEq)]
pub enum PacketError {
    /// the packet's IP header, length or IPv4 header checksum was invalid.
    #[error("invalid IP datagram")]
    MalformedIp,
    /// the caller must reassemble or normalize the datagram before processing.
    #[error("IP fragment requires normalization before IPsec")]
    Fragment,
    /// the transport header was truncated or UDP encapsulation was invalid.
    #[error("invalid transport header")]
    MalformedTransport,
    /// the ESP header, alignment, padding or next header was invalid.
    #[error("invalid ESP packet")]
    MalformedEsp,
    /// no policy matched this packet.
    #[error("no matching IPsec policy")]
    NoPolicy,
    /// the matching policy discards this packet.
    #[error("packet blocked by IPsec policy")]
    Blocked,
    /// the packet's observed protection or endpoints differ from policy.
    #[error("packet protection does not match IPsec policy")]
    Protection,
    /// a protect policy matched but no outbound SA is installed.
    #[error("policy {policy:?} requires an outbound security association")]
    Acquire {
        /// the policy that matched.
        policy: PolicyId,
        /// the negotiated SA must match this template.
        template: Template,
        /// the original flow, for a key manager that negotiates traffic selectors.
        flow: Flow,
    },
    /// the SPI, endpoints or encapsulation did not identify an inbound SA.
    #[error("no matching inbound security association")]
    UnknownAssociation,
    /// the sequence number was reserved, previously accepted or outside the window.
    #[error("ESP sequence rejected by replay window")]
    Replay,
    /// AEAD sealing or authentication failed.
    #[error("ESP cryptographic operation failed")]
    Crypto,
    /// the transformed datagram would exceed the length representable by IP.
    #[error("transformed datagram exceeds the IP length field")]
    PacketTooLarge,
    /// outer congestion marking could not be propagated to the inner flow.
    #[error("invalid tunnel ECN combination")]
    Ecn,
    /// the outbound SA has no remaining sequence numbers.
    #[error("ESP sequence exhausted")]
    SequenceExhausted,
}
