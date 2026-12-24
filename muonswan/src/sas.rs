//! manage larval SPI reservations and installed security associations.

use std::time::{Duration, Instant};

use kernel_rust_protocol as rpc;
use muonswan_proto as proto;

use super::{
    convert, network,
    state::{Inbound, Reservation, Sa, Shared, State},
    underlay::ESP,
};

const RESERVATION_TIME: Duration = Duration::from_secs(30);

impl State {
    pub fn allocate(
        &mut self,
        src: rpc::Endpoint,
        dst: rpc::Endpoint,
        protocol: u8,
        minimum: u32,
        maximum: u32,
    ) -> rpc::Result<u32> {
        // the plugin requests SPI allocations for ESP only, with zero and low values reserved.
        if protocol != ESP {
            return convert::unsupported();
        }
        if minimum < 256 || minimum > maximum {
            return Err(convert::invalid());
        }
        convert::endpoints(src, dst)?;
        let now = Instant::now();
        self.advance(now);
        let size = u64::from(maximum) - u64::from(minimum) + 1;
        let random =
            getrandom::u64().map_err(|error| rpc::Error::Failed(error.to_string()))?;
        let start = random % size;
        let candidates =
            size.min((self.inbound.len() + self.reservations.len() + 1) as u64);
        for offset in 0..candidates {
            let spi =
                proto::Spi::new(minimum + ((start + offset) % size) as u32).unwrap();
            let key = (dst.address, spi);
            if let std::collections::btree_map::Entry::Vacant(entry) =
                self.reservations.entry(key)
                && !self.inbound.contains_key(&key)
            {
                entry.insert(Reservation {
                    source: src.address,
                    until: now + RESERVATION_TIME,
                });
                self.wake_timer();
                return Ok(spi.get());
            }
        }
        Err(rpc::Error::Kernel(libc::ENOSPC))
    }

    pub fn install_sa(
        &mut self,
        shared: &Shared,
        id: rpc::SaId,
        config: rpc::SaConfig,
    ) -> rpc::Result<()> {
        let (association, key) = convert::sa(&id, &config)?;
        let now = Instant::now();
        self.advance(now);
        let inbound_key = (id.dst.address, association.spi);
        if config.inbound {
            // libcharon can use an SPI reservation after it expires, as long as it is still free.
            if self.inbound.contains_key(&inbound_key)
                || self.reservations.get(&inbound_key).is_some_and(|reserved| {
                    !config.update || reserved.source != id.src.address
                })
            {
                return Err(rpc::Error::Kernel(libc::EEXIST));
            }
        } else if config.update {
            // updates may complete a larval inbound SA, never replace a live outbound key.
            return convert::unsupported();
        }
        let output = if config.inbound {
            None
        } else {
            Some(self.sender.output(
                id.dst.address,
                config.output_mark.value & config.output_mark.mask,
            )?)
        };
        let interface = id.interface_id;
        let account = self
            .metrics
            .as_ref()
            .map(|registry| registry.account(id.dst.address, association.direction));
        let link = self.ensure(shared, interface)?;
        let engine = match link.endpoint.install_parallel(now, association, key) {
            Ok(id) => id,
            Err(error) => {
                self.cleanup(interface);
                return Err(match error {
                    proto::ConfigError::DuplicateSa => rpc::Error::Kernel(libc::EEXIST),
                    _ => rpc::Error::Failed(error.to_string()),
                });
            }
        };
        if config.inbound
            && let proto::Encapsulation::Udp { destination, .. } =
                association.encapsulation
        {
            link.endpoint.bind_udp(id.dst.address, destination);
        }
        link.sas.push(Sa { id, engine, output, account: account.clone() });
        if config.inbound {
            self.inbound.insert(inbound_key, Inbound { interface, account });
            self.reservations.remove(&inbound_key);
        }
        self.drain_link_events(interface);
        self.wake_timer();
        Ok(())
    }

    pub fn query_sa(&self, id: &rpc::SaId, cpi: u16) -> rpc::Result<rpc::SaUsage> {
        // IPComp CPI lookups have no corresponding ESP association.
        if cpi != 0 {
            return convert::unsupported();
        }
        let link = self.tunnels.get(&id.interface_id).ok_or_else(convert::missing)?;
        let sa = link.sas.iter().find(|sa| sa.id == *id).ok_or_else(convert::missing)?;
        let count = link.endpoint.counters(sa.engine).ok_or_else(convert::missing)?;
        Ok(rpc::SaUsage {
            bytes: count.bytes,
            packets: count.packets,
            last_use: network::monotonic_seconds(
                link.endpoint.association_last_use(sa.engine),
            ),
        })
    }

    pub fn remove_sa(&mut self, id: rpc::SaId, cpi: u16) -> rpc::Result<()> {
        if cpi != 0 {
            return convert::unsupported();
        }
        // match the full logical identity before deleting a live SA.
        if let Some(link) = self.tunnels.get_mut(&id.interface_id)
            && let Some(index) = link.sas.iter().position(|sa| sa.id == id)
        {
            let sa = link.sas.swap_remove(index);
            link.endpoint.remove_association(sa.engine);
            if sa.engine.direction == proto::SaDirection::Inbound {
                self.inbound.remove(&(sa.engine.destination, sa.engine.spi));
            }
            self.cleanup(id.interface_id);
            self.wake_timer();
        } else if let Some(spi) = proto::Spi::new(id.spi) {
            let key = (id.dst.address, spi);
            // reservations have no interface ID until the inbound SA is installed.
            if self
                .reservations
                .get(&key)
                .is_some_and(|reserved| reserved.source == id.src.address)
            {
                self.reservations.remove(&key);
                self.wake_timer();
            }
        }
        Ok(())
    }

    pub fn flush_sas(&mut self) {
        for link in self.tunnels.values_mut() {
            for sa in link.sas.drain(..) {
                link.endpoint.remove_association(sa.engine);
            }
        }
        self.tunnels.retain(|_, link| !link.policies.is_empty());
        self.inbound.clear();
        self.reservations.clear();
        self.wake_timer();
    }
}
