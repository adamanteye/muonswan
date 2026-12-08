use ring::aead::{self, Aad, LessSafeKey, Nonce, UnboundKey};

use super::{ConfigError, PacketError, SequenceMode, Spi};

const SPI_AND_SEQUENCE: usize = 8;
pub const HEADER_LEN: usize = SPI_AND_SEQUENCE + 8;
const TAG_LEN: usize = 16;
const TRAILER_LEN: usize = 2;

/// the authenticated cipher negotiated for an ESP SA.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum Algorithm {
    /// AES-GCM with a 128-bit key and a 128-bit tag, from RFC 4106.
    Aes128Gcm,
    /// AES-GCM with a 256-bit key and a 128-bit tag, from RFC 4106.
    Aes256Gcm,
    /// ChaCha20-Poly1305 with a 128-bit tag, from RFC 7634.
    ChaCha20Poly1305,
}

/// secret key and salt for a single unidirectional ESP SA.
pub struct Key {
    cipher: LessSafeKey,
    salt: [u8; 4],
}

impl Key {
    /// import keying material in the negotiated cipher's format, key followed by salt.
    ///
    /// the key manager must supply fresh material for every SA, including across
    /// endpoint instances and restarts. an outbound SA starts its explicit IV at one.
    pub fn new(algorithm: Algorithm, keymat: &[u8]) -> Result<Self, ConfigError> {
        let cipher = match algorithm {
            Algorithm::Aes128Gcm => &aead::AES_128_GCM,
            Algorithm::Aes256Gcm => &aead::AES_256_GCM,
            Algorithm::ChaCha20Poly1305 => &aead::CHACHA20_POLY1305,
        };
        // the negotiated algorithms all require a four-octet salt and a fixed-size key.
        let (key, salt) = keymat.split_last_chunk::<4>().ok_or(ConfigError::KeyLength)?;
        let key = UnboundKey::new(cipher, key).map_err(|_| ConfigError::KeyLength)?;
        Ok(Self { cipher: LessSafeKey::new(key), salt: *salt })
    }

    pub(super) fn seal(
        &self,
        bytes: &mut [u8],
        payload_len: usize,
        next_header: u8,
        spi: Spi,
        mode: SequenceMode,
        sequence: u64,
    ) -> Result<(), PacketError> {
        let iv = sequence.to_be_bytes();
        bytes[..4].copy_from_slice(&spi.get().to_be_bytes());
        bytes[4..SPI_AND_SEQUENCE].copy_from_slice(&iv[4..]);
        bytes[SPI_AND_SEQUENCE..HEADER_LEN].copy_from_slice(&iv);

        let padding = padding_len(payload_len);
        let trailer = HEADER_LEN + payload_len;
        for (index, byte) in bytes[trailer..trailer + padding].iter_mut().enumerate() {
            *byte = index as u8 + 1;
        }
        bytes[trailer + padding] = padding as u8;
        bytes[trailer + padding + 1] = next_header;

        let tag_offset = bytes.len() - TAG_LEN;
        let aad = associated_data(spi, mode, sequence);
        let tag = self
            .cipher
            .seal_in_place_separate_tag(
                self.nonce(&iv),
                Aad::from(aad.as_slice()),
                &mut bytes[HEADER_LEN..tag_offset],
            )
            .map_err(|_| PacketError::Crypto)?;
        bytes[tag_offset..].copy_from_slice(tag.as_ref());
        Ok(())
    }

    pub(super) fn open(
        &self,
        bytes: &mut [u8],
        header: Header,
        mode: SequenceMode,
        sequence: u64,
    ) -> Result<usize, PacketError> {
        let aad = associated_data(header.spi, mode, sequence);
        let plaintext = self
            .cipher
            .open_within(
                self.nonce(&header.iv),
                Aad::from(aad.as_slice()),
                bytes,
                HEADER_LEN..,
            )
            .map_err(|_| PacketError::Crypto)?;
        Ok(plaintext.len())
    }

    fn nonce(&self, iv: &[u8; 8]) -> Nonce {
        let mut nonce = [0; 12];
        nonce[..4].copy_from_slice(&self.salt);
        nonce[4..].copy_from_slice(iv);
        // the sender uses a previously unused sequence number under this SA's key.
        Nonce::assume_unique_for_key(nonce)
    }
}

struct AssociatedData {
    bytes: [u8; 12],
    len: usize,
}

impl AssociatedData {
    fn as_slice(&self) -> &[u8] {
        &self.bytes[..self.len]
    }
}

fn associated_data(spi: Spi, mode: SequenceMode, sequence: u64) -> AssociatedData {
    let mut bytes = [0; 12];
    bytes[..4].copy_from_slice(&spi.get().to_be_bytes());
    let word = sequence.to_be_bytes();
    let sequence = match mode {
        SequenceMode::Standard => &word[4..],
        SequenceMode::Extended => &word[..],
    };
    let len = 4 + sequence.len();
    bytes[4..len].copy_from_slice(sequence);
    AssociatedData { bytes, len }
}

pub struct Header {
    pub spi: Spi,
    pub low_sequence: u32,
    iv: [u8; 8],
}

impl Header {
    pub fn parse(bytes: &[u8]) -> Result<Self, PacketError> {
        // ESP's encrypted trailer ends on a four-octet boundary before the tag.
        if bytes.len() < HEADER_LEN + 4 + TAG_LEN || !bytes.len().is_multiple_of(4) {
            return Err(PacketError::MalformedEsp);
        }
        let spi = u32::from_be_bytes(bytes[..4].try_into().unwrap());
        Ok(Self {
            // reserved SPIs are never valid ESP associations.
            spi: Spi::new(spi).ok_or(PacketError::MalformedEsp)?,
            low_sequence: u32::from_be_bytes(bytes[4..8].try_into().unwrap()),
            iv: bytes[8..HEADER_LEN].try_into().unwrap(),
        })
    }
}

pub fn trailer(bytes: &[u8]) -> Result<(usize, u8), PacketError> {
    let (body, &[padding_len, next_header]) = bytes.split_last_chunk::<2>().unwrap();
    // the authenticated pad length must leave a complete payload inside the plaintext.
    let payload_len = body
        .len()
        .checked_sub(usize::from(padding_len))
        .ok_or(PacketError::MalformedEsp)?;
    // these AEAD profiles use RFC 4303's default increasing padding bytes.
    if !body[payload_len..].iter().copied().eq(1..=padding_len) {
        return Err(PacketError::MalformedEsp);
    }
    Ok((payload_len, next_header))
}

pub fn sealed_len(payload_len: usize) -> usize {
    HEADER_LEN + payload_len + padding_len(payload_len) + TRAILER_LEN + TAG_LEN
}

fn padding_len(payload_len: usize) -> usize {
    (4 - (payload_len + TRAILER_LEN) % 4) % 4
}
