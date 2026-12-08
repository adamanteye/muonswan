use std::time::{Duration, Instant};

use super::ConfigError;

/// independent thresholds measured from installation of an SA.
#[derive(Clone, Copy, Debug, Default, Eq, PartialEq)]
pub struct Limit {
    /// elapsed time.
    pub time: Option<Duration>,
    /// successfully processed ESP packets.
    pub packets: Option<u64>,
    /// processed ESP payload octets, including any traffic-flow confidentiality padding.
    pub bytes: Option<u64>,
}

/// thresholds for requesting rekey and retiring an association.
#[derive(Clone, Copy, Debug, Default, Eq, PartialEq)]
pub struct Lifetime {
    /// request rekey when any threshold is reached.
    pub soft: Limit,
    /// retire the association when any threshold is reached.
    pub hard: Limit,
}

/// the packet and byte counters of an installed association.
#[derive(Clone, Copy, Debug, Default, Eq, PartialEq)]
pub struct Counters {
    /// successfully processed ESP packets.
    pub packets: u64,
    /// successfully processed ESP payload octets.
    pub bytes: u64,
}

/// the condition that caused a lifetime event.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum Expiry {
    /// the time limit has elapsed.
    Time,
    /// the packet limit has been reached.
    Packets,
    /// the byte limit has been reached.
    Bytes,
    /// the outbound sequence space has been exhausted.
    Sequence,
}

struct Thresholds {
    deadline: Option<Instant>,
    limits: Limit,
}

impl Thresholds {
    fn new(now: Instant, limits: Limit) -> Result<Self, ConfigError> {
        // an unrepresentable deadline would silently disable a requested expiration.
        let deadline = limits
            .time
            .map(|duration| now.checked_add(duration).ok_or(ConfigError::Deadline))
            .transpose()?;
        Ok(Self { deadline, limits })
    }

    fn reached(&self, now: Instant, counters: Counters) -> Option<Expiry> {
        // the first applicable configured threshold triggers expiration.
        if self.deadline.is_some_and(|deadline| now >= deadline) {
            Some(Expiry::Time)
        } else if self.limits.packets.is_some_and(|limit| counters.packets >= limit) {
            Some(Expiry::Packets)
        } else if self.limits.bytes.is_some_and(|limit| counters.bytes >= limit) {
            Some(Expiry::Bytes)
        } else {
            None
        }
    }
}

pub struct State {
    soft: Option<Thresholds>,
    hard: Thresholds,
    pub counters: Counters,
    pub last_use: Option<Instant>,
}

impl State {
    pub fn new(now: Instant, lifetime: Lifetime) -> Result<Self, ConfigError> {
        Ok(Self {
            soft: Some(Thresholds::new(now, lifetime.soft)?),
            hard: Thresholds::new(now, lifetime.hard)?,
            counters: Counters::default(),
            last_use: None,
        })
    }

    pub fn deadline(&self) -> Option<Instant> {
        let soft = self.soft.as_ref().and_then(|soft| soft.deadline);
        soft.into_iter().chain(self.hard.deadline).min()
    }

    pub fn account(&mut self, now: Instant, bytes: usize) {
        self.last_use = Some(now);
        self.counters.packets = self.counters.packets.saturating_add(1);
        self.counters.bytes = self.counters.bytes.saturating_add(bytes as u64);
    }

    pub fn hard_expiry(&self, now: Instant) -> Option<Expiry> {
        self.hard.reached(now, self.counters)
    }

    pub fn soft_expiry(&mut self, now: Instant) -> Option<Expiry> {
        let reason = self.soft.as_ref()?.reached(now, self.counters)?;
        self.soft = None;
        Some(reason)
    }
}
