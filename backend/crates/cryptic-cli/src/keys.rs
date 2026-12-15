//! Client key material: Ed25519 device identity and X25519 tunnel agreement.
//!
//! RSA is deliberately absent. Only Ed25519, X25519, ChaCha20-Poly1305 and
//! SHA-256 are used anywhere in this crate.

use base64::engine::general_purpose::STANDARD;
use base64::Engine as _;
use ed25519_dalek::SigningKey;
use rand::rngs::OsRng;
use x25519_dalek::{PublicKey as X25519PublicKey, StaticSecret};

use crate::error::CliError;

/// Generates an Ed25519 key pair as `(secret, public)`.
pub fn generate_ed25519() -> ([u8; 32], [u8; 32]) {
    let signing = SigningKey::generate(&mut OsRng);
    (signing.to_bytes(), signing.verifying_key().to_bytes())
}

/// Generates an X25519 key pair as `(secret, public)`.
pub fn generate_x25519() -> ([u8; 32], [u8; 32]) {
    let secret = StaticSecret::random_from_rng(OsRng);
    let public = X25519PublicKey::from(&secret);
    (secret.to_bytes(), public.to_bytes())
}

/// Standard, padded base64 — the encoding the API contract mandates for keys.
pub fn b64(bytes: &[u8]) -> String {
    STANDARD.encode(bytes)
}

/// Decodes standard base64 into raw bytes.
pub fn unb64(s: &str) -> Result<Vec<u8>, CliError> {
    STANDARD
        .decode(s.trim())
        .map_err(|_| CliError::Config("invalid base64 value".into()))
}

/// Decodes a base64 value that must be exactly 32 bytes.
pub fn unb64_key(s: &str) -> Result<[u8; 32], CliError> {
    let bytes = unb64(s)?;
    bytes
        .try_into()
        .map_err(|_| CliError::Config("expected a 32-byte key".into()))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn ed25519_keys_are_32_bytes_and_distinct() {
        let (secret, public) = generate_ed25519();
        assert_eq!(secret.len(), 32);
        assert_eq!(public.len(), 32);
        assert_ne!(secret, public);
    }

    #[test]
    fn x25519_keys_are_32_bytes_and_distinct() {
        let (secret, public) = generate_x25519();
        assert_eq!(secret.len(), 32);
        assert_eq!(public.len(), 32);
        assert_ne!(secret, public);
    }

    #[test]
    fn generated_keys_differ_between_calls() {
        let (a, _) = generate_x25519();
        let (b, _) = generate_x25519();
        assert_ne!(a, b);
    }

    #[test]
    fn b64_roundtrip() {
        let (secret, _) = generate_ed25519();
        let encoded = b64(&secret);
        assert_eq!(unb64(&encoded).expect("decodes"), secret.to_vec());
        assert_eq!(unb64_key(&encoded).expect("32 bytes"), secret);
    }

    #[test]
    fn unb64_rejects_garbage() {
        assert!(unb64("not base64!!").is_err());
        assert!(unb64_key(&b64(&[1u8; 16])).is_err());
    }
}
