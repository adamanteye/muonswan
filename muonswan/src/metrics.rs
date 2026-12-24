//! accumulate delivered inner traffic across overlapping and retired SAs.

use std::{
    cell::{Cell, OnceCell, RefCell},
    collections::BTreeMap,
    io,
    net::IpAddr,
    rc::Rc,
};

use muonswan_proto::{PacketError, SaDirection};

use super::state::{Sa, State};

mod http;
mod render;
mod vici;

pub use http::start;

#[derive(Default)]
struct Counts {
    packets: Cell<u64>,
    bytes: Cell<u64>,
    drops: RefCell<BTreeMap<&'static str, u64>>,
}

impl Counts {
    fn dropped(&self, reason: &'static str) {
        *self.drops.borrow_mut().entry(reason).or_default() += 1;
    }

    fn drain_into(&self, totals: &Self) {
        totals.packets.update(|value| value + self.packets.take());
        totals.bytes.update(|value| value + self.bytes.take());
        let mut drops = totals.drops.borrow_mut();
        for (reason, count) in self.drops.borrow_mut().iter_mut() {
            *drops.entry(reason).or_default() += std::mem::take(count);
        }
    }
}

#[derive(Default)]
struct Series {
    sas: Cell<usize>,
    totals: Counts,
}

/// retain a packet's original account across async writes and hard expiry.
/// only a scrape or retirement moves deltas into process-lifetime counters.
pub struct Account {
    pending: Counts,
    peer: OnceCell<Rc<Series>>,
    unknown: Rc<Series>,
}

impl Account {
    pub fn record(&self, bytes: usize, result: &io::Result<()>, failure: &'static str) {
        // count inner bytes only after a complete datagram reaches the socket or TUN.
        match result {
            Ok(()) => {
                self.pending.packets.update(|value| value + 1);
                self.pending.bytes.update(|value| value + bytes as u64);
            }
            Err(_) => self.dropped(failure),
        }
    }

    pub fn dropped(&self, reason: &'static str) {
        self.pending.dropped(reason);
    }

    fn flush(&self) -> &Series {
        let series = self.peer.get().unwrap_or(&self.unknown);
        self.pending.drain_into(&series.totals);
        series
    }
}

impl Drop for Account {
    fn drop(&mut self) {
        self.flush();
    }
}

#[derive(Default)]
pub struct Registry {
    peers: BTreeMap<String, [Rc<Series>; 2]>,
    unknown: [[Rc<Series>; 2]; 3],
}

const FAMILIES: [&str; 3] = ["ipv4", "ipv6", "unknown"];

fn family(address: IpAddr) -> usize {
    usize::from(address.is_ipv6())
}

impl Registry {
    fn series(
        &mut self,
        org: &str,
        peer: &str,
        family: usize,
        direction: SaDirection,
    ) -> Rc<Series> {
        // prometheus text requires quoting backslashes, double quotes and line feeds.
        let escape = |value: &str| {
            value.replace('\\', "\\\\").replace('"', "\\\"").replace('\n', "\\n")
        };
        let family = FAMILIES[family];
        let labels = format!(
            "org=\"{}\",peer=\"{}\",family=\"{family}\"",
            escape(org),
            escape(peer)
        );
        let pair = self.peers.entry(labels).or_default();
        pair[usize::from(direction == SaDirection::Outbound)].clone()
    }

    pub fn account(&self, address: IpAddr, direction: SaDirection) -> Rc<Account> {
        let index = usize::from(direction == SaDirection::Outbound);
        Rc::new(Account {
            pending: Counts::default(),
            peer: OnceCell::new(),
            unknown: self.unknown[family(address)][index].clone(),
        })
    }

    pub fn unknown_spi(&self, destination: IpAddr) {
        self.unknown[family(destination)][0].totals.dropped("unknown_sa");
    }

    pub fn outbound_drop(&self, sas: &[Sa], error: PacketError) {
        // before policy selection a shared TUN may have no unambiguous peer.
        let mut candidates = sas
            .iter()
            .filter(|sa| sa.output.is_some())
            .filter_map(|sa| sa.account.as_ref());
        if !matches!(error, PacketError::Acquire { .. })
            && let Some(account) = candidates.next()
            && candidates.all(|other| {
                account
                    .peer
                    .get()
                    .zip(other.peer.get())
                    .is_some_and(|(left, right)| Rc::ptr_eq(left, right))
            })
        {
            account.dropped(reason(error));
            return;
        }
        let family = match error {
            PacketError::Acquire { template, .. } => {
                family(template.endpoints.destination())
            }
            _ => 2,
        };
        self.unknown[family][1].totals.dropped(reason(error));
    }
}

pub fn reason(error: PacketError) -> &'static str {
    match error {
        PacketError::MalformedIp
        | PacketError::MalformedTransport
        | PacketError::MalformedEsp => "malformed",
        PacketError::Fragment => "fragment",
        PacketError::NoPolicy => "no_policy",
        PacketError::Blocked => "blocked",
        PacketError::Protection => "protection",
        PacketError::Acquire { .. } => "acquire",
        PacketError::UnknownAssociation => "unknown_sa",
        PacketError::Replay => "replay",
        PacketError::Crypto => "crypto",
        PacketError::PacketTooLarge => "too_large",
        PacketError::Ecn => "ecn",
        PacketError::SequenceExhausted => "sequence_exhausted",
    }
}
