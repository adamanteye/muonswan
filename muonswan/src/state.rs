//! single-threaded state shared by the compio packet and RPC tasks.

use std::{
    cell::RefCell,
    collections::{BTreeMap, BTreeSet},
    io,
    net::IpAddr,
    rc::Rc,
    time::Instant,
};

use futures::{
    channel::{mpsc, oneshot},
    future::AbortHandle,
};
use kernel_rust_protocol as rpc;
use muonswan_proto as proto;

use super::{dataplane, metrics, network, policies::Policies, tunnel, underlay};

mod session;

use session::Session;

pub type Shared = Rc<RefCell<State>>;
pub type InboundKey = (IpAddr, proto::Spi);

pub struct Inbound {
    pub interface: u32,
    pub account: Option<Rc<metrics::Account>>,
}

pub struct Settings {
    pub mtu: u16,
    pub prefix: String,
}

pub struct Tunnel {
    pub device: tunnel::Device,
    pub endpoint: proto::Endpoint,
    pub policies: Policies,
    pub sas: Vec<Sa>,
    pub last_acquire: BTreeMap<proto::PolicyId, Instant>,
    abort: AbortHandle,
}

impl Drop for Tunnel {
    fn drop(&mut self) {
        self.abort.abort();
    }
}

pub struct Sa {
    pub id: rpc::SaId,
    pub engine: proto::SaId,
    pub output: Option<Rc<underlay::Output>>,
    pub account: Option<Rc<metrics::Account>>,
}

pub struct Reservation {
    pub source: IpAddr,
    pub until: Instant,
}

pub struct State {
    pub settings: Settings,
    session: Option<Session>,
    pub metrics: Option<metrics::Registry>,
    pub tunnels: BTreeMap<u32, Tunnel>,
    pub inbound: BTreeMap<InboundKey, Inbound>,
    pub reservations: BTreeMap<InboundKey, Reservation>,
    pub local: BTreeSet<IpAddr>,
    pub sender: underlay::Sender,
    timer: mpsc::Sender<()>,
    failure: Option<oneshot::Sender<io::Error>>,
}

impl State {
    pub fn new(
        settings: Settings,
        sender: underlay::Sender,
        timer: mpsc::Sender<()>,
        failure: oneshot::Sender<io::Error>,
    ) -> io::Result<Shared> {
        Ok(Rc::new(RefCell::new(Self {
            settings,
            session: None,
            metrics: None,
            tunnels: BTreeMap::new(),
            inbound: BTreeMap::new(),
            reservations: BTreeMap::new(),
            local: network::local_addresses()?,
            sender,
            timer,
            failure: Some(failure),
        })))
    }

    pub fn connected(&self) -> bool {
        self.session.is_some()
    }

    pub fn ensure(&mut self, shared: &Shared, id: u32) -> io::Result<&mut Tunnel> {
        Ok(match self.tunnels.entry(id) {
            std::collections::btree_map::Entry::Occupied(entry) => entry.into_mut(),
            std::collections::btree_map::Entry::Vacant(entry) => {
                let name = format!("{}{:08x}", self.settings.prefix, id);
                let device = tunnel::open_device(&name, self.settings.mtu)?;
                let abort =
                    dataplane::spawn_tunnel(Rc::downgrade(shared), id, device.clone());
                entry.insert(Tunnel {
                    device,
                    endpoint: proto::Endpoint::new(Instant::now()),
                    policies: Policies::default(),
                    sas: Vec::new(),
                    last_acquire: BTreeMap::new(),
                    abort,
                })
            }
        })
    }

    pub fn cleanup(&mut self, id: u32) {
        // leaving a trap policy installed keeps its interface and routes available.
        if self
            .tunnels
            .get(&id)
            .is_some_and(|link| link.policies.is_empty() && link.sas.is_empty())
        {
            self.tunnels.remove(&id);
        }
    }

    pub fn advance(&mut self, now: Instant) {
        let mut events = Vec::new();
        self.reservations.retain(|_, spi| spi.until > now);
        for (&id, link) in &mut self.tunnels {
            link.endpoint.handle_timeout(now);
            link.collect_events(id, &mut self.inbound, &mut events);
        }
        for event in events {
            self.push_event(event);
        }
        self.tunnels
            .retain(|_, link| !link.sas.is_empty() || !link.policies.is_empty());
    }

    pub fn deadline(&self) -> Option<Instant> {
        self.tunnels
            .values()
            .filter_map(|link| link.endpoint.poll_timeout())
            .chain(self.reservations.values().map(|reserved| reserved.until))
            .min()
    }

    pub fn wake_timer(&mut self) {
        // one outstanding wakeup is enough to recompute the earliest deadline.
        let _ = self.timer.try_send(());
    }

    pub fn drain_link_events(&mut self, id: u32) {
        let mut events = Vec::new();
        if let Some(link) = self.tunnels.get_mut(&id) {
            link.collect_events(id, &mut self.inbound, &mut events);
        }
        for event in events {
            self.push_event(event);
        }
        self.cleanup(id);
    }
}

impl Tunnel {
    fn collect_events(
        &mut self,
        id: u32,
        inbound: &mut BTreeMap<InboundKey, Inbound>,
        pending: &mut Vec<rpc::Event>,
    ) {
        while let Some(event) = self.endpoint.poll_event() {
            let (engine, hard) = match event {
                proto::Event::SoftExpired(engine, _) => (engine, false),
                proto::Event::HardExpired(engine, _) => (engine, true),
            };
            if let Some(index) = self.sas.iter().position(|entry| entry.engine == engine)
            {
                let entry = &self.sas[index];
                pending.push(rpc::Event::Expire(rpc::Expiry {
                    protocol: entry.id.protocol,
                    spi: entry.id.spi,
                    destination: entry.id.dst,
                    hard,
                }));
                if hard {
                    self.sas.swap_remove(index);
                    let key = (engine.destination, engine.spi);
                    if engine.direction == proto::SaDirection::Inbound
                        && inbound.get(&key).is_some_and(|entry| entry.interface == id)
                    {
                        inbound.remove(&key);
                    }
                }
            }
        }
    }
}
