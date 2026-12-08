use std::num::NonZeroU8;

use super::PacketError;

/// the negotiated width of ESP sequence numbers.
#[derive(Clone, Copy, Debug, Default, Eq, PartialEq)]
pub enum SequenceMode {
    /// 32-bit wire and association sequence numbers.
    #[default]
    Standard,
    /// 64-bit sequence numbers with only their low word on the wire.
    Extended,
}

impl SequenceMode {
    pub(super) fn maximum(self) -> u64 {
        match self {
            Self::Standard => u64::from(u32::MAX),
            Self::Extended => u64::MAX,
        }
    }
}

/// the number of sequence numbers retained by the inbound replay window.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct ReplayWindowSize(NonZeroU8);

impl ReplayWindowSize {
    /// construct a window between 1 and 128 packets, inclusive.
    pub fn new(packets: u8) -> Option<Self> {
        // the replay bitmap has exactly 128 bits.
        NonZeroU8::new(packets).filter(|size| size.get() <= 128).map(Self)
    }
}

impl Default for ReplayWindowSize {
    fn default() -> Self {
        Self(NonZeroU8::new(64).unwrap())
    }
}

pub struct Window {
    width: u64,
    highest: u64,
    seen: u128,
}

impl Window {
    pub fn new(size: ReplayWindowSize) -> Self {
        Self { width: size.0.get().into(), highest: 0, seen: 0 }
    }

    pub fn check(&self, mode: SequenceMode, low: u32) -> Result<u64, PacketError> {
        let high = match mode {
            SequenceMode::Standard => 0,
            SequenceMode::Extended => self.high_word(low).ok_or(PacketError::Replay)?,
        };
        let sequence = (u64::from(high) << 32) | u64::from(low);
        // sequence zero is reserved for a fresh SA with no packets sent.
        if sequence == 0 {
            return Err(PacketError::Replay);
        }
        if let Some(distance) = self.highest.checked_sub(sequence) {
            // packets outside the window or already authenticated cannot be accepted.
            if distance >= self.width || self.seen & (1 << distance) != 0 {
                return Err(PacketError::Replay);
            }
        }
        Ok(sequence)
    }

    fn high_word(&self, low: u32) -> Option<u32> {
        // a new SA has no previous subspace, so its first packet uses high word zero.
        if self.highest == 0 {
            return Some(0);
        }
        let high = (self.highest >> 32) as u32;
        let top = self.highest as u32;
        let (bottom, spans_wrap) = top.overflowing_sub(self.width as u32 - 1);
        // RFC 4303 appendix A2 infers the high word relative to the window's bottom.
        match (spans_wrap, low >= bottom) {
            (true, true) => high.checked_sub(1),
            (false, false) => high.checked_add(1),
            _ => Some(high),
        }
    }

    pub fn commit(&mut self, sequence: u64) {
        // only authenticated packets can move the window or consume an entry.
        if let Some(distance) = self.highest.checked_sub(sequence) {
            self.seen |= 1 << distance;
        } else {
            let advance = sequence - self.highest;
            self.seen =
                if advance >= self.width { 1 } else { (self.seen << advance) | 1 };
            self.highest = sequence;
        }
    }
}
