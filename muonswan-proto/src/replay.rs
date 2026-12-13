use std::num::NonZeroU16;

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
pub struct ReplayWindowSize(NonZeroU16);

impl ReplayWindowSize {
    /// construct a window between 1 and 4096 packets, inclusive.
    pub fn new(packets: u16) -> Option<Self> {
        // bound the bitmap allocation per SA while accepting ranet's 4096-packet window.
        NonZeroU16::new(packets).filter(|size| size.get() <= 4096).map(Self)
    }
}

impl Default for ReplayWindowSize {
    fn default() -> Self {
        Self(NonZeroU16::new(64).unwrap())
    }
}

pub struct Window {
    width: u64,
    highest: u64,
    seen: Box<[u64]>,
}

impl Window {
    pub fn new(size: ReplayWindowSize) -> Self {
        let width = size.0.get();
        // one spare word keeps the oldest partial block intact when the
        // highest sequence advances into the next block (RFC 6479).
        let words = usize::from(width.div_ceil(64)) + 1;
        Self {
            width: width.into(),
            highest: 0,
            seen: vec![0; words].into_boxed_slice(),
        }
    }

    /// map an absolute block of 64 sequence numbers into the circular bitmap.
    fn slot(&self, block: u64) -> usize {
        (block % self.seen.len() as u64) as usize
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
            let word = self.seen[self.slot(sequence / 64)];
            if distance >= self.width || word & (1 << (sequence % 64)) != 0 {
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
        let block = sequence / 64;
        if sequence > self.highest {
            // a jump past the entire window retires every old sequence.
            // otherwise clear only the blocks newly entering the window.
            if sequence - self.highest >= self.width {
                self.seen.fill(0);
            } else {
                for next in self.highest / 64 + 1..=block {
                    let slot = self.slot(next);
                    self.seen[slot] = 0;
                }
            }
            self.highest = sequence;
        }
        let slot = self.slot(block);
        self.seen[slot] |= 1 << (sequence % 64);
    }
}
