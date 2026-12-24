//! drive TUN packets, raw-IP receives and protocol deadlines on compio.

use std::{
    cell::RefCell,
    future, io,
    rc::Weak,
    time::{Duration, Instant},
};

use futures::{
    StreamExt,
    channel::mpsc,
    future::{AbortHandle, Abortable, Either, select},
};
use kernel_rust_protocol as rpc;
use muonswan_proto as proto;

use super::{
    convert, metrics, network,
    state::{Shared, State},
    tunnel, underlay,
};

pub fn spawn_tunnel(
    shared: Weak<RefCell<State>>,
    id: u32,
    device: tunnel::Device,
) -> AbortHandle {
    let (abort, registration) = AbortHandle::new_pair();
    compio::runtime::spawn(async move {
        if let Ok(Err(error)) =
            Abortable::new(egress(&shared, id, device), registration).await
            && let Some(shared) = shared.upgrade()
        {
            shared
                .borrow_mut()
                .fail(io::Error::other(format!("tunnel {id} receive failed: {error}")));
        }
    })
    .detach();
    abort
}

async fn egress(
    shared: &Weak<RefCell<State>>,
    id: u32,
    device: tunnel::Device,
) -> io::Result<()> {
    loop {
        let packet = tunnel::read(&device).await?;
        let bytes = packet.len();
        let Some(shared) = shared.upgrade() else { return Ok(()) };
        let outbound = {
            let mut state = shared.borrow_mut();
            let State { tunnels, metrics, .. } = &mut *state;
            let Some(link) = tunnels.get_mut(&id) else { return Ok(()) };
            let now = Instant::now();
            let output = link.endpoint.handle_outbound(now, packet);
            if let (Some(registry), Err(error)) = (metrics, &output) {
                registry.outbound_drop(&link.sas, *error);
            }
            let acquire = match output {
                Err(proto::PacketError::Acquire { policy, template, flow }) => {
                    use std::collections::btree_map::Entry;
                    let send = match link.last_acquire.entry(policy) {
                        Entry::Occupied(mut entry) => {
                            // coalesce traffic to a trap while charon is starting negotiation.
                            if now.duration_since(*entry.get()) < Duration::from_secs(2) {
                                false
                            } else {
                                entry.insert(now);
                                true
                            }
                        }
                        Entry::Vacant(entry) => {
                            entry.insert(now);
                            true
                        }
                    };
                    send.then(|| convert::acquire(flow, template.reqid))
                }
                _ => None,
            };
            let deliver = match output {
                Ok(proto::Outbound::Esp { association, packet }) => {
                    link.sas.iter().find(|sa| sa.engine == association).and_then(|sa| {
                        Some((
                            sa.output.clone()?,
                            association.destination,
                            packet,
                            sa.account.clone(),
                        ))
                    })
                }
                _ => None,
            };
            if let Some(event) = acquire {
                state.push_event(event);
            }
            state.drain_link_events(id);
            deliver
        };
        if let Some((sender, destination, packet, account)) = outbound {
            let result = sender.send(destination, packet).await;
            if let Some(account) = account {
                account.record(bytes, &result, "send");
            }
            if let Err(error) = result {
                eprintln!("muonswan: sending ESP to {destination}: {error}");
            }
        }
    }
}

pub async fn ingress(shared: Shared, receiver: underlay::Receiver) -> io::Result<()> {
    let mut buffer = Vec::new();
    loop {
        let (packet, identity) = receiver.recv(buffer).await?;
        buffer = packet;
        let deliver = {
            let mut state = shared.borrow_mut();
            let State { local, tunnels, inbound, metrics, .. } = &mut *state;
            let Some(key) = identity else { continue };
            let Some(entry) = inbound.get(&key) else {
                // unmatched raw UDP includes unrelated traffic, IKE and keepalives.
                if receiver.native_esp()
                    && let Some(registry) = metrics
                {
                    registry.unknown_spi(key.0);
                }
                continue;
            };
            let id = entry.interface;
            let Some(link) = tunnels.get_mut(&id) else { continue };
            let result = link.endpoint.handle_inbound_by_address(
                Instant::now(),
                std::mem::take(&mut buffer),
                |endpoints| {
                    if local.contains(&endpoints.destination()) {
                        proto::InboundDirection::Local
                    } else {
                        proto::InboundDirection::Forward
                    }
                },
            );
            let deliver = match result {
                Ok(proto::Inbound::Ip { packet, association: Some(_), .. }) => {
                    Some((link.device.clone(), packet, entry.account.clone()))
                }
                Err(error) => {
                    if let Some(account) = &entry.account {
                        account.dropped(metrics::reason(error));
                    }
                    None
                }
                _ => None,
            };
            state.drain_link_events(id);
            deliver
        };
        if let Some((device, packet, account)) = deliver {
            let bytes = packet.len();
            let result = tunnel::write(&device, packet).await;
            if let Some(account) = account {
                account.record(bytes, &result, "tun_write");
            }
            if let Err(error) = result {
                eprintln!("muonswan: delivering clear packet to TUN: {error}");
            }
        }
    }
}

pub async fn timers(shared: Shared, mut wake: mpsc::Receiver<()>) -> io::Result<()> {
    loop {
        let deadline = shared.borrow().deadline();
        let sleep = Box::pin(async {
            match deadline {
                Some(deadline) => compio::time::sleep_until(deadline).await,
                None => future::pending::<()>().await,
            }
        });
        match select(wake.next(), sleep).await {
            Either::Left((None, _)) => return Ok(()),
            _ => shared.borrow_mut().advance(Instant::now()),
        }
    }
}

pub async fn watch_addresses(
    shared: Shared,
    socket: compio::runtime::fd::PollFd<netlink_sys::Socket>,
) -> io::Result<()> {
    loop {
        network::changed(&socket).await?;
        let local = network::local_addresses()?;
        let mut state = shared.borrow_mut();
        if local != state.local {
            state.local = local;
            state.push_event(rpc::Event::Roam { address_changed: true });
        }
    }
}
