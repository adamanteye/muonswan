use std::{collections::BTreeSet, net::IpAddr, num::NonZeroU16, time::Instant};

use super::{
    Association, ConfigError, Counters, Event, Key, Policy, PolicyId, SaId, policy, sad,
};

mod packet;

pub use packet::{Inbound, Outbound};

/// the security policy database and ESP association state for one IPsec boundary.
pub struct Endpoint {
    now: Instant,
    policies: policy::Database,
    associations: sad::Database,
    udp: BTreeSet<(IpAddr, NonZeroU16)>,
}

impl Endpoint {
    /// create an endpoint with empty databases at the driver's monotonic time.
    pub fn new(now: Instant) -> Self {
        Self {
            now,
            policies: Default::default(),
            associations: Default::default(),
            udp: Default::default(),
        }
    }

    /// insert or replace a policy, taking effect for the next packet.
    pub fn set_policy(&mut self, id: PolicyId, policy: Policy) {
        self.policies.set(id, policy);
    }

    /// remove a policy and return its configuration.
    pub fn remove_policy(&mut self, id: PolicyId) -> Option<Policy> {
        self.policies.remove(id)
    }

    /// demultiplex ESP, IKE and NAT keepalives on this local IP address and port.
    ///
    /// enable this for the local sockets delegated to the IPsec key manager before
    /// receiving UDP-encapsulated ESP. IKE is returned separately for key-manager validation.
    pub fn bind_udp(&mut self, address: IpAddr, port: NonZeroU16) -> bool {
        self.udp.insert((address, port))
    }

    /// stop intercepting UDP datagrams on this local address and port.
    pub fn unbind_udp(&mut self, address: IpAddr, port: NonZeroU16) -> bool {
        self.udp.remove(&(address, port))
    }

    /// install an association with fresh keying material.
    ///
    /// a new outbound SPI takes over its template immediately. inbound SAs can
    /// coexist by SPI. the returned identity is used to remove or inspect the SA.
    pub fn install(
        &mut self,
        now: Instant,
        association: Association,
        key: Key,
    ) -> Result<SaId, ConfigError> {
        self.handle_timeout(now);
        self.associations.install(self.now, association, key, true)
    }

    /// install an SA while retaining older outbound SPIs for explicit policies.
    ///
    /// unpinned policies select the newest outbound SA for the template.
    pub fn install_parallel(
        &mut self,
        now: Instant,
        association: Association,
        key: Key,
    ) -> Result<SaId, ConfigError> {
        self.handle_timeout(now);
        self.associations.install(self.now, association, key, false)
    }

    /// remove an SA explicitly, returning whether it was present.
    pub fn remove_association(&mut self, id: SaId) -> bool {
        self.associations.remove(id)
    }

    /// read the counters of an installed SA.
    pub fn counters(&self, id: SaId) -> Option<Counters> {
        self.associations.counters(id)
    }

    /// read the last time the association successfully processed ESP.
    pub fn association_last_use(&self, id: SaId) -> Option<Instant> {
        self.associations.last_use(id)
    }

    /// read the last time a packet passed the policy.
    pub fn policy_last_use(&self, id: PolicyId) -> Option<Instant> {
        self.policies.last_use(id)
    }

    /// retrieve the next SA lifetime deadline, if any.
    pub fn poll_timeout(&self) -> Option<Instant> {
        self.associations.timeout()
    }

    /// advance the supplied clock and retire any due associations.
    ///
    /// timestamps older than the endpoint's current time are treated as current.
    pub fn handle_timeout(&mut self, now: Instant) {
        self.now = self.now.max(now);
        self.associations.advance(self.now);
    }

    /// retrieve the oldest pending SA lifecycle event.
    pub fn poll_event(&mut self) -> Option<Event> {
        self.associations.event()
    }
}
