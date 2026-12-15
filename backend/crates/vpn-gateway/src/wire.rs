//! Encrypted tunnel framing.
//!
//! Frame layout (all integers big-endian):
//!
//! ```text
//! [u32 len][12-byte nonce][ciphertext + 16-byte Poly1305 tag]
//! ```
//!
//! `len` counts the ciphertext including the tag. Each direction uses its own
//! key derived as `SHA-256(shared_secret || direction_label)`, so a frame
//! reflected back at the sender can never decrypt.

use std::fmt;

use chacha20poly1305::aead::{Aead, KeyInit};
use chacha20poly1305::{ChaCha20Poly1305, Key, Nonce};
use rand::rngs::OsRng;
use rand::RngCore;
use sha2::{Digest, Sha256};
use zeroize::Zeroize;

/// Largest accepted plaintext payload.
pub const MAX_FRAME: usize = 64 * 1024;

const NONCE_LEN: usize = 12;
const TAG_LEN: usize = 16;
const LEN_LEN: usize = 4;
const HEADER_LEN: usize = LEN_LEN + NONCE_LEN;

const C2S_LABEL: &[u8] = b"c2s";
const S2C_LABEL: &[u8] = b"s2c";

#[derive(Debug, Clone, Copy, PartialEq, Eq, thiserror::Error)]
pub enum WireError {
    #[error("truncated frame")]
    Truncated,
    #[error("frame too large")]
    TooLarge,
    #[error("decryption failed")]
    DecryptFailed,
}

/// Per-direction AEAD keys. Never printed: `Debug` is redacted and the bytes
/// are zeroized on drop.
pub struct DirectionKeys {
    pub c2s: [u8; 32],
    pub s2c: [u8; 32],
}

impl fmt::Debug for DirectionKeys {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("DirectionKeys")
            .field("c2s", &"<redacted>")
            .field("s2c", &"<redacted>")
            .finish()
    }
}

impl Drop for DirectionKeys {
    fn drop(&mut self) {
        self.c2s.zeroize();
        self.s2c.zeroize();
    }
}

/// Derives the two independent direction keys from an X25519 shared secret.
pub fn derive_keys(shared_secret: &[u8; 32]) -> DirectionKeys {
    DirectionKeys {
        c2s: derive_one(shared_secret, C2S_LABEL),
        s2c: derive_one(shared_secret, S2C_LABEL),
    }
}

fn derive_one(shared_secret: &[u8; 32], label: &[u8]) -> [u8; 32] {
    let mut hasher = Sha256::new();
    hasher.update(shared_secret);
    hasher.update(label);
    hasher.finalize().into()
}

/// Seals `plaintext` into a single frame with a fresh random nonce.
pub fn seal_frame(key: &[u8; 32], plaintext: &[u8]) -> Vec<u8> {
    let cipher = ChaCha20Poly1305::new(Key::from_slice(key));
    let mut nonce_bytes = [0u8; NONCE_LEN];
    OsRng.fill_bytes(&mut nonce_bytes);
    let nonce = Nonce::from_slice(&nonce_bytes);

    // In-memory AEAD encryption only fails on absurd buffer sizes; a panic here
    // is preferable to emitting an unauthenticated frame.
    let ciphertext = cipher
        .encrypt(nonce, plaintext)
        .expect("chacha20poly1305 in-memory encryption cannot fail");

    let mut frame = Vec::with_capacity(HEADER_LEN + ciphertext.len());
    frame.extend_from_slice(&(ciphertext.len() as u32).to_be_bytes());
    frame.extend_from_slice(&nonce_bytes);
    frame.extend_from_slice(&ciphertext);
    frame
}

/// Opens a frame produced by [`seal_frame`]. Any structural or authentication
/// failure is an error — there is no partial-trust path.
pub fn open_frame(key: &[u8; 32], frame: &[u8]) -> Result<Vec<u8>, WireError> {
    if frame.len() < HEADER_LEN {
        return Err(WireError::Truncated);
    }

    let len_bytes: [u8; LEN_LEN] = frame[..LEN_LEN]
        .try_into()
        .map_err(|_| WireError::Truncated)?;
    let len = u32::from_be_bytes(len_bytes) as usize;

    // Reject oversized declarations before allocating or decrypting.
    if len > MAX_FRAME + TAG_LEN {
        return Err(WireError::TooLarge);
    }
    if len < TAG_LEN {
        return Err(WireError::Truncated);
    }
    if frame.len() != HEADER_LEN + len {
        return Err(WireError::Truncated);
    }

    let nonce = Nonce::from_slice(&frame[LEN_LEN..HEADER_LEN]);
    let ciphertext = &frame[HEADER_LEN..];

    let cipher = ChaCha20Poly1305::new(Key::from_slice(key));
    cipher
        .decrypt(nonce, ciphertext)
        .map_err(|_| WireError::DecryptFailed)
}

#[cfg(test)]
mod tests {
    use super::*;

    fn key(byte: u8) -> [u8; 32] {
        [byte; 32]
    }

    #[test]
    fn seal_open_roundtrip() {
        let k = key(1);
        let plaintext = b"hello zero trust";
        let frame = seal_frame(&k, plaintext);

        assert_eq!(frame.len(), HEADER_LEN + plaintext.len() + TAG_LEN);
        assert_eq!(open_frame(&k, &frame).expect("opens"), plaintext);
    }

    #[test]
    fn empty_payload_roundtrip() {
        let k = key(2);
        let frame = seal_frame(&k, b"");
        assert_eq!(open_frame(&k, &frame).expect("opens"), b"");
    }

    #[test]
    fn tampered_frame_fails_to_decrypt() {
        let k = key(3);
        let mut frame = seal_frame(&k, b"payload");
        let last = frame.len() - 1;
        frame[last] ^= 0x01;
        assert_eq!(open_frame(&k, &frame), Err(WireError::DecryptFailed));
    }

    #[test]
    fn wrong_key_fails_to_decrypt() {
        let frame = seal_frame(&key(4), b"payload");
        assert_eq!(open_frame(&key(5), &frame), Err(WireError::DecryptFailed));
    }

    #[test]
    fn oversized_declaration_is_rejected() {
        let mut frame = Vec::new();
        frame.extend_from_slice(&((MAX_FRAME + TAG_LEN + 1) as u32).to_be_bytes());
        frame.extend_from_slice(&[0u8; NONCE_LEN]);
        frame.extend_from_slice(&[0u8; TAG_LEN]);
        assert_eq!(open_frame(&key(6), &frame), Err(WireError::TooLarge));
    }

    #[test]
    fn short_frame_is_truncated() {
        assert_eq!(open_frame(&key(7), &[0u8; 8]), Err(WireError::Truncated));
    }

    #[test]
    fn length_mismatch_is_truncated() {
        let k = key(8);
        let mut frame = seal_frame(&k, b"payload");
        frame.pop();
        assert_eq!(open_frame(&k, &frame), Err(WireError::Truncated));
    }

    #[test]
    fn direction_keys_differ() {
        let keys = derive_keys(&[42u8; 32]);
        assert_ne!(keys.c2s, keys.s2c);
    }

    #[test]
    fn direction_keys_are_deterministic() {
        let a = derive_keys(&[42u8; 32]);
        let b = derive_keys(&[42u8; 32]);
        assert_eq!(a.c2s, b.c2s);
        assert_eq!(a.s2c, b.s2c);
    }

    #[test]
    fn debug_redacts_keys() {
        let rendered = format!("{:?}", derive_keys(&[42u8; 32]));
        assert!(rendered.contains("<redacted>"));
        assert!(!rendered.contains("42"));
    }
}
