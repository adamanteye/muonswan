//! resolve new SAs against charon's authenticated identities outside the packet path.

use std::{collections::BTreeMap, io, net::IpAddr, path::Path, time::Duration};

use compio::{
    io::{AsyncReadExt, AsyncWriteExt},
    net::UnixStream,
    time::{sleep, timeout},
};
use muonswan_proto::SaDirection;
use serde::Deserialize;

use super::super::state::Shared;
use super::{State, family};

#[derive(Deserialize)]
#[serde(rename_all = "kebab-case")]
struct Ike {
    remote_id: String,
    local_host: String,
    remote_host: String,
    #[serde(default)]
    child_sas: BTreeMap<String, Child>,
}

#[derive(Default, Deserialize)]
#[serde(default, rename_all = "kebab-case")]
struct Child {
    if_id_in: String,
    if_id_out: String,
    spi_in: String,
    spi_out: String,
}

fn identity(id: &str) -> Option<(&str, &str)> {
    // plain IKE names have no organization. never use an address or a serial as a peer.
    let mut org = "unknown";
    let mut peer = None;
    for field in id.split(',').map(str::trim) {
        if let Some(value) = field.strip_prefix("O=") {
            org = value;
        }
        if let Some(value) = field.strip_prefix("CN=") {
            peer = Some(value);
        }
    }
    let peer = peer.or_else(|| (!id.contains('=')).then_some(id))?;
    // reserve the unknown pair for unresolved traffic so it cannot be emitted twice.
    (!peer.is_empty()
        && peer != "%any"
        && peer.parse::<IpAddr>().is_err()
        && (org, peer) != ("unknown", "unknown"))
        .then_some((org, peer))
}

impl Ike {
    fn bind(&self, state: &mut State) {
        let labels = identity(&self.remote_id);
        let (Ok(local), Ok(remote)) =
            (self.local_host.parse::<IpAddr>(), self.remote_host.parse::<IpAddr>())
        else {
            return;
        };
        let Some(registry) = &mut state.metrics else { return };
        for child in self.child_sas.values() {
            for (interface, spi, direction, src, dst) in [
                (&child.if_id_in, &child.spi_in, SaDirection::Inbound, remote, local),
                (&child.if_id_out, &child.spi_out, SaDirection::Outbound, local, remote),
            ] {
                // VICI encodes IDs and SPIs as hex and may omit uninstalled directions.
                let (Ok(id), Ok(spi)) =
                    (u32::from_str_radix(interface, 16), u32::from_str_radix(spi, 16))
                else {
                    continue;
                };
                // overlapping CHILD_SAs share a TUN. only bind the exact live SA.
                if let Some(link) = state.tunnels.get(&id)
                    && let Some(sa) = link.sas.iter().find(|sa| {
                        sa.engine.direction == direction
                            && sa.id.spi == spi
                            && sa.id.src.address == src
                            && sa.id.dst.address == dst
                    })
                    && let Some(account) = &sa.account
                {
                    // a matched IP-only identity cannot improve on another query.
                    account.peer.get_or_init(|| match labels {
                        Some((org, peer)) => {
                            registry.series(org, peer, family(dst), direction)
                        }
                        None => account.unknown.clone(),
                    });
                }
            }
        }
    }
}

async fn receive(socket: &mut UnixStream) -> io::Result<Vec<u8>> {
    let len = socket.read_u32().await? as usize;
    // VICI packets have a one-byte type and a 512 KiB maximum payload.
    if !(1..=512 * 1024).contains(&len) {
        return Err(io::ErrorKind::InvalidData.into());
    }
    let compio::BufResult(result, packet) = socket.read_exact(vec![0; len]).await;
    result?;
    Ok(packet)
}

async fn query(shared: &Shared, path: &Path) -> io::Result<()> {
    let mut socket = UnixStream::connect(path).await?;
    // register for list-sa events before issuing the streaming list-sas command.
    socket.write_all(b"\0\0\0\x09\x03\x07list-sa").await.0?;
    if receive(&mut socket).await? != [5] {
        return Err(io::ErrorKind::InvalidData.into());
    }
    socket.write_all(b"\0\0\0\x0a\0\x08list-sas").await.0?;
    loop {
        let packet = receive(&mut socket).await?;
        // a command response terminates the stream. accept only our named event.
        if packet[0] == 1 {
            return Ok(());
        }
        let body = packet
            .strip_prefix(b"\x07\x07list-sa")
            .ok_or(io::ErrorKind::InvalidData)?;
        let events: BTreeMap<String, Ike> =
            serde_vici::from_slice(body).map_err(io::Error::other)?;
        for ike in events.values() {
            ike.bind(&mut shared.borrow_mut());
        }
    }
}

fn pending(state: &State) -> bool {
    state.tunnels.values().flat_map(|link| &link.sas).any(|sa| {
        sa.account
            .as_ref()
            .is_some_and(|account| account.peer.get().is_none())
    })
}

pub async fn resolve(shared: Shared, path: &Path) {
    let mut delay = 1;
    loop {
        sleep(Duration::from_secs(delay)).await;
        if !pending(&shared.borrow()) {
            delay = 1;
            continue;
        }
        // charon may still be starting or finishing the CHILD_SA installation.
        match timeout(Duration::from_secs(5), query(&shared, path)).await {
            Ok(Ok(())) => {}
            Ok(Err(error)) => eprintln!("muonswan: VICI {}: {error}", path.display()),
            Err(_) => eprintln!("muonswan: VICI {} timed out", path.display()),
        }
        delay = if pending(&shared.borrow()) { (delay * 2).min(30) } else { 1 };
    }
}
