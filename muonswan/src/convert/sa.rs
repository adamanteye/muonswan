//! convert strongSwan's negotiated tunnel settings and keying material.

use std::{num::NonZeroU16, time::Duration};

use kernel_rust_protocol as rpc;
use muonswan_proto as proto;

use super::super::underlay::ESP;
use super::{endpoints, invalid, unsupported};

pub fn sa(
    id: &rpc::SaId,
    config: &rpc::SaConfig,
) -> rpc::Result<(proto::Association, proto::Key)> {
    // the engine implements software tunnel ESP with an AEAD key and salt.
    if id.protocol != ESP
        || id.mark.mask != 0
        || config.mode != rpc::IpsecMode::Tunnel
        || config.ipcomp != rpc::IpcompTransform::None
        || config.cpi != 0
        || config.hw_offload != rpc::HwOffload::No
        || config.cpu != u32::MAX
        || config.security_label.is_some()
        || config.interface.as_ref().is_some_and(|name| !name.is_empty())
        || config.forward_icmp
        || (config.inbound && config.output_mark.mask != 0)
        || matches!(config.copy_dscp, rpc::DscpCopy::Other(_))
        || config.integrity.id != rpc::IntegrityAlgorithm::Undefined
        || !config.integrity.key.is_empty()
    {
        return unsupported();
    }
    // interface ID zero cannot identify a TUN, and reqid zero cannot identify a CHILD_SA.
    if id.interface_id == 0 || config.reqid == 0 {
        return Err(invalid());
    }
    let spi = proto::Spi::new(id.spi).ok_or_else(invalid)?;
    let endpoints = endpoints(id.src, id.dst)?;
    let direction = if config.inbound {
        proto::SaDirection::Inbound
    } else {
        proto::SaDirection::Outbound
    };
    let template = proto::Template {
        reqid: config.reqid,
        endpoints,
        mode: proto::Mode::Tunnel,
    };
    let mut association = proto::Association::new(direction, spi, template);
    if config.udp_encapsulation {
        // charon must be able to bind the negotiated local UDP port without capabilities.
        if id.src.port < 1024 || id.dst.port < 1024 {
            return Err(invalid());
        }
        let source = NonZeroU16::new(id.src.port).ok_or_else(invalid)?;
        let destination = NonZeroU16::new(id.dst.port).ok_or_else(invalid)?;
        association.encapsulation = proto::Encapsulation::Udp { source, destination };
    }
    if config.esn {
        association.sequence = proto::SequenceMode::Extended;
    }
    if config.inbound {
        // the replay window is negotiated/configured and cannot be silently reduced.
        association.replay_window = u16::try_from(config.replay_window)
            .ok()
            .and_then(proto::ReplayWindowSize::new)
            .ok_or(rpc::Error::Kernel(libc::EOPNOTSUPP))?;
    }
    if let Some(lifetime) = &config.lifetime {
        association.lifetime = proto::Lifetime {
            soft: proto::Limit {
                time: nonzero(lifetime.time.rekey).map(Duration::from_secs),
                packets: nonzero(lifetime.packets.rekey),
                bytes: nonzero(lifetime.bytes.rekey),
            },
            hard: proto::Limit {
                time: nonzero(lifetime.time.life).map(Duration::from_secs),
                packets: nonzero(lifetime.packets.life),
                bytes: nonzero(lifetime.bytes.life),
            },
        };
    }
    association.tunnel = proto::TunnelOptions {
        dont_fragment: if config.copy_df {
            proto::DontFragment::Copy
        } else {
            proto::DontFragment::Clear
        },
        ecn: config.copy_ecn,
        dscp_out: matches!(config.copy_dscp, rpc::DscpCopy::Yes | rpc::DscpCopy::OutOnly),
        dscp_in: matches!(config.copy_dscp, rpc::DscpCopy::Yes | rpc::DscpCopy::InOnly),
        // a tunnel pads within the range representable in the IP length field.
        tfc_padding: u16::try_from(config.tfc).map_err(|_| invalid())?,
    };
    let algorithm = match (config.encryption.id, config.encryption.key.len()) {
        (rpc::EncryptionAlgorithm::AesGcmIcv16, 20) => proto::Algorithm::Aes128Gcm,
        (rpc::EncryptionAlgorithm::AesGcmIcv16, 36) => proto::Algorithm::Aes256Gcm,
        (rpc::EncryptionAlgorithm::ChaCha20Poly1305, 36) => {
            proto::Algorithm::ChaCha20Poly1305
        }
        _ => return unsupported(),
    };
    let key =
        proto::Key::new(algorithm, &config.encryption.key).map_err(|_| invalid())?;
    Ok((association, key))
}

fn nonzero(value: u64) -> Option<u64> {
    // zero is strongSwan's representation for an unlimited lifetime.
    (value != 0).then_some(value)
}
