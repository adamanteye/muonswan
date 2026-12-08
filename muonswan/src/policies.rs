//! maintain strongSwan policy references across overlapping CHILD_SAs.

use std::time::Instant;

use kernel_rust_protocol as rpc;
use muonswan_proto as proto;

use super::{
    convert, network,
    state::{Shared, State},
};

#[derive(Default)]
pub struct Policies {
    entries: Vec<Entry>,
    next_id: u64,
}

struct Entry {
    id: rpc::PolicyId,
    engine: proto::PolicyId,
    references: Vec<proto::Policy>,
}

impl Entry {
    fn apply(&self, endpoint: &mut proto::Endpoint) {
        // for equal priority refs the newest policy wins, with a pinned SA ahead of a trap.
        if let Some(active) = self.references.iter().rev().min_by_key(|policy| {
            (policy.priority, !matches!(policy.action, proto::Action::ProtectSpi(..)))
        }) {
            endpoint.set_policy(self.engine, active.clone());
        }
    }
}

impl Policies {
    pub fn is_empty(&self) -> bool {
        self.entries.is_empty()
    }

    fn install(
        &mut self,
        endpoint: &mut proto::Endpoint,
        id: rpc::PolicyId,
        policy: proto::Policy,
    ) {
        if let Some(entry) = self.entries.iter_mut().find(|entry| entry.id == id) {
            entry.references.push(policy);
            entry.apply(endpoint);
            return;
        }
        let engine = proto::PolicyId(self.next_id);
        self.next_id += 1;
        endpoint.set_policy(engine, policy.clone());
        self.entries.push(Entry { id, engine, references: vec![policy] });
    }

    fn remove(
        &mut self,
        endpoint: &mut proto::Endpoint,
        id: &rpc::PolicyId,
        policy: &proto::Policy,
    ) -> Option<proto::PolicyId> {
        let index = self.entries.iter().position(|entry| entry.id == *id)?;
        let entry = &mut self.entries[index];
        let reference =
            entry.references.iter().rposition(|candidate| candidate == policy)?;
        entry.references.remove(reference);
        if entry.references.is_empty() {
            let entry = self.entries.swap_remove(index);
            endpoint.remove_policy(entry.engine);
            Some(entry.engine)
        } else {
            entry.apply(endpoint);
            None
        }
    }

    fn usage(
        &self,
        endpoint: &proto::Endpoint,
        id: &rpc::PolicyId,
    ) -> rpc::Result<Option<Instant>> {
        let entry = self
            .entries
            .iter()
            .find(|entry| entry.id == *id)
            .ok_or_else(convert::missing)?;
        Ok(endpoint.policy_last_use(entry.engine))
    }

    fn clear(&mut self, endpoint: &mut proto::Endpoint) {
        for entry in self.entries.drain(..) {
            endpoint.remove_policy(entry.engine);
        }
    }
}

impl State {
    pub fn install_policy(
        &mut self,
        shared: &Shared,
        id: rpc::PolicyId,
        config: rpc::PolicyConfig,
    ) -> rpc::Result<()> {
        let policy = convert::policy(&id, &config)?;
        let link = self.ensure(shared, id.interface_id)?;
        link.policies.install(&mut link.endpoint, id, policy);
        Ok(())
    }

    pub fn query_policy(&self, id: &rpc::PolicyId) -> rpc::Result<u64> {
        let link = self.tunnels.get(&id.interface_id).ok_or_else(convert::missing)?;
        Ok(network::monotonic_seconds(link.policies.usage(&link.endpoint, id)?))
    }

    pub fn remove_policy(
        &mut self,
        id: rpc::PolicyId,
        config: rpc::PolicyConfig,
    ) -> rpc::Result<()> {
        let policy = convert::policy(&id, &config)?;
        if let Some(link) = self.tunnels.get_mut(&id.interface_id)
            && let Some(engine) = link.policies.remove(&mut link.endpoint, &id, &policy)
        {
            link.last_acquire.remove(&engine);
        }
        self.cleanup(id.interface_id);
        Ok(())
    }

    pub fn flush_policies(&mut self) {
        for link in self.tunnels.values_mut() {
            link.policies.clear(&mut link.endpoint);
            link.last_acquire.clear();
        }
        self.tunnels.retain(|_, link| !link.sas.is_empty());
    }
}
