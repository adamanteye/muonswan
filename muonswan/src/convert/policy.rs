//! convert strongSwan policy priorities and traffic selectors.

use std::net::IpAddr;

use kernel_rust_protocol as rpc;
use muonswan_proto as proto;

use super::{endpoints, invalid, unsupported};

pub fn policy(
    id: &rpc::PolicyId,
    config: &rpc::PolicyConfig,
) -> rpc::Result<proto::Policy> {
    // port bypasses are handled separately; policies on a TUN never send clear traffic.
    if id.security_label.is_some()
        || id.interface.as_ref().is_some_and(|name| !name.is_empty())
        || id.mark.mask != 0
        || config.hw_offload != rpc::HwOffload::No
        || config.pcpu_acquires
        || config.forward_icmp
        || config.kind == rpc::PolicyKind::Pass
    {
        return unsupported();
    }
    // both selectors must refer to one IP family on an identified tunnel interface.
    if id.interface_id == 0 || id.src.from.is_ipv4() != id.dst.from.is_ipv4() {
        return Err(invalid());
    }
    let direction = match id.direction {
        rpc::PolicyDirection::Inbound => proto::Direction::Inbound,
        rpc::PolicyDirection::Forward => proto::Direction::Forward,
        rpc::PolicyDirection::Outbound => proto::Direction::Outbound,
        _ => return unsupported(),
    };
    let action = match config.kind {
        rpc::PolicyKind::Ipsec => {
            let sa = config.sa.as_ref().ok_or_else(invalid)?;
            // only a single tunnel ESP transform can be represented by an engine policy.
            if sa.mode != rpc::IpsecMode::Tunnel
                || !sa.esp.used
                || sa.ah.used
                || sa.ipcomp.transform != rpc::IpcompTransform::None
            {
                return unsupported();
            }
            if sa.reqid == 0 {
                return Err(invalid());
            }
            let endpoints = endpoints(
                config.src.ok_or_else(invalid)?,
                config.dst.ok_or_else(invalid)?,
            )?;
            let template = proto::Template {
                reqid: sa.reqid,
                endpoints,
                mode: proto::Mode::Tunnel,
            };
            if direction == proto::Direction::Outbound && sa.esp.spi != 0 {
                proto::Action::ProtectSpi(
                    template,
                    proto::Spi::new(sa.esp.spi).ok_or_else(invalid)?,
                )
            } else {
                proto::Action::Protect(template)
            }
        }
        rpc::PolicyKind::Drop => proto::Action::Discard,
        _ => return unsupported(),
    };
    let (src, src_len) = prefix(&id.src)?;
    let (dst, dst_len) = prefix(&id.dst)?;
    // the two transport selectors must agree if both specify a protocol.
    if id.src.protocol != 0 && id.dst.protocol != 0 && id.src.protocol != id.dst.protocol
    {
        return Err(invalid());
    }
    let protocol = id.src.protocol.max(id.dst.protocol);
    let source_ports = ports(&id.src)?;
    let destination_ports = ports(&id.dst)?;
    // a port constraint requires an upper layer with ports in the engine.
    if (source_ports.is_some() || destination_ports.is_some())
        && !matches!(protocol, 0 | 6 | 17 | 33 | 132 | 136)
    {
        return unsupported();
    }
    let base = match config.priority {
        rpc::PolicyPriority::Pass => 200_000,
        rpc::PolicyPriority::Default | rpc::PolicyPriority::Routed => 400_000,
        rpc::PolicyPriority::Fallback => 600_000,
        _ => return unsupported(),
    };
    let priority = if config.manual_priority == 0 {
        base - (u32::from(src_len) + u32::from(dst_len)) * 512
            - if protocol == 0 { 0 } else { 256 }
            - (port_bits(&source_ports) + port_bits(&destination_ports)) * 4
            - u32::from(config.priority != rpc::PolicyPriority::Routed)
    } else {
        config.manual_priority
    };
    Ok(proto::Policy {
        direction,
        priority,
        action,
        selector: proto::Selector {
            source: Some(src),
            destination: Some(dst),
            protocol: (protocol != 0).then_some(protocol),
            source_ports,
            destination_ports,
        },
    })
}

fn prefix(selector: &rpc::Selector) -> rpc::Result<(proto::Prefix, u8)> {
    let (low, high, width) = match (selector.kind, selector.from, selector.to) {
        (rpc::SelectorKind::Ipv4Range, IpAddr::V4(low), IpAddr::V4(high)) => {
            (u128::from(low.to_bits()), u128::from(high.to_bits()), 32)
        }
        (rpc::SelectorKind::Ipv6Range, IpAddr::V6(low), IpAddr::V6(high)) => {
            (low.to_bits(), high.to_bits(), 128)
        }
        _ => return unsupported(),
    };
    let host_bits = width - (low ^ high).leading_zeros().saturating_sub(128 - width);
    let length = width - host_bits;
    let host_mask = u128::MAX.checked_shr(128 - host_bits).unwrap_or(0);
    // converting an unaligned range to its containing prefix would broaden policy.
    if selector.dynamic || low & host_mask != 0 || high != low | host_mask {
        return Err(invalid());
    }
    let length = length as u8;
    Ok((proto::Prefix::new(selector.from, length).ok_or_else(invalid)?, length))
}

fn ports(selector: &rpc::Selector) -> rpc::Result<Option<std::ops::RangeInclusive<u16>>> {
    // a reversed port interval is invalid control-plane input.
    if selector.from_port > selector.to_port {
        return Err(invalid());
    }
    Ok((selector.from_port != 0 || selector.to_port != u16::MAX)
        .then_some(selector.from_port..=selector.to_port))
}

fn port_bits(range: &Option<std::ops::RangeInclusive<u16>>) -> u32 {
    range
        .as_ref()
        .map_or(0, |range| (range.start() ^ range.end()).leading_zeros())
}

pub fn acquire(flow: proto::Flow, reqid: u32) -> rpc::Event {
    let selector = |address: IpAddr, port: Option<u16>| rpc::Selector {
        kind: if address.is_ipv4() {
            rpc::SelectorKind::Ipv4Range
        } else {
            rpc::SelectorKind::Ipv6Range
        },
        dynamic: false,
        from: address,
        to: address,
        protocol: flow.protocol,
        from_port: port.unwrap_or(0),
        to_port: port.unwrap_or(u16::MAX),
    };
    rpc::Event::Acquire(rpc::Acquire {
        reqid,
        src: selector(flow.endpoints.source(), flow.ports.map(|ports| ports.0)),
        dst: selector(flow.endpoints.destination(), flow.ports.map(|ports| ports.1)),
        sequence: 0,
    })
}
