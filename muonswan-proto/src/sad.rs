use std::{
    collections::{BTreeMap, BTreeSet, VecDeque},
    time::Instant,
};

use super::{
    Association, ConfigError, Counters, Encapsulation, Endpoints, Event, Expiry, Key,
    Mode, SaDirection, SaId, Template, sa::State,
};

#[derive(Default)]
pub struct Database {
    entries: BTreeMap<SaId, State>,
    outbound: BTreeMap<Template, SaId>,
    timers: BTreeSet<(Instant, SaId)>,
    events: VecDeque<Event>,
}

impl Database {
    pub fn install(
        &mut self,
        now: Instant,
        config: Association,
        key: Key,
    ) -> Result<SaId, ConfigError> {
        let id = config.id();
        // reinstalling the same live identity could reset its IV or replay state.
        if self.entries.contains_key(&id) {
            return Err(ConfigError::DuplicateSa);
        }
        // transport NAT traversal needs checksum repair against the pre-NAT addresses.
        if config.template.mode == Mode::Transport
            && config.encapsulation != Encapsulation::Native
        {
            return Err(ConfigError::TransportUdp);
        }
        let state = State::new(now, config, key)?;
        if let Some(deadline) = state.lifetime.deadline() {
            self.timers.insert((deadline, id));
        }
        self.entries.insert(id, state);
        // a rekey that is already hard-expired must not displace the current outbound SA.
        self.evaluate(now, id, false);
        if config.direction == SaDirection::Outbound
            && self.entries.contains_key(&id)
            && let Some(old) = self.outbound.insert(config.template, id)
        {
            self.remove(old);
        }
        Ok(id)
    }

    pub fn remove(&mut self, id: SaId) -> bool {
        let Some(state) = self.entries.remove(&id) else { return false };
        // removal of an inbound SA or a superseded outbound SA must leave the active SA alone.
        if self.outbound.get(&state.config.template) == Some(&id) {
            self.outbound.remove(&state.config.template);
        }
        if let Some(deadline) = state.lifetime.deadline() {
            self.timers.remove(&(deadline, id));
        }
        true
    }

    pub fn timeout(&self) -> Option<Instant> {
        self.timers.first().map(|(deadline, _)| *deadline)
    }

    pub fn advance(&mut self, now: Instant) {
        while let Some(&(deadline, id)) = self.timers.first() {
            // timers are sorted, so nothing else can be due before this deadline.
            if deadline > now {
                break;
            }
            self.evaluate(now, id, false);
        }
    }

    pub fn event(&mut self) -> Option<Event> {
        self.events.pop_front()
    }

    pub fn counters(&self, id: SaId) -> Option<Counters> {
        Some(self.entries.get(&id)?.lifetime.counters)
    }

    pub fn outbound(&mut self, template: Template) -> Option<&mut State> {
        self.entries.get_mut(self.outbound.get(&template)?)
    }

    pub fn inbound(
        &mut self,
        id: SaId,
        endpoints: Endpoints,
        encapsulation: Encapsulation,
    ) -> Option<&mut State> {
        let state = self.entries.get_mut(&id)?;
        // both the peer and the negotiated encapsulation must match the selected SA.
        (state.config.template.endpoints == endpoints
            && state.config.encapsulation == encapsulation)
            .then_some(state)
    }

    pub fn complete(
        &mut self,
        now: Instant,
        id: SaId,
        bytes: Option<usize>,
        exhausted: bool,
    ) {
        if let Some(bytes) = bytes {
            self.entries.get_mut(&id).unwrap().lifetime.account(bytes);
        }
        self.evaluate(now, id, exhausted);
    }

    fn evaluate(&mut self, now: Instant, id: SaId, exhausted: bool) {
        let state = self.entries.get_mut(&id).unwrap();
        let previous = state.lifetime.deadline();
        let hard = state
            .lifetime
            .hard_expiry(now)
            .or(exhausted.then_some(Expiry::Sequence));
        // a retired SA cannot also request a soft rekey in the same transition.
        if let Some(reason) = hard {
            self.remove(id);
            self.events.push_back(Event::HardExpired(id, reason));
            return;
        }
        if let Some(reason) = state.lifetime.soft_expiry(now) {
            self.events.push_back(Event::SoftExpired(id, reason));
            if let Some(deadline) = previous {
                self.timers.remove(&(deadline, id));
            }
            if let Some(deadline) = state.lifetime.deadline() {
                self.timers.insert((deadline, id));
            }
        }
    }
}
