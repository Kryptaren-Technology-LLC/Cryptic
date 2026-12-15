//! Cryptographic primitives: Argon2id passwords, opaque tokens, RFC 6238 TOTP
//! (HMAC-SHA-256) and ChaCha20-Poly1305 secret sealing.
//!
//! RSA is deliberately absent. Only Ed25519, X25519, ChaCha20-Poly1305,
//! Argon2id and SHA-256 are permitted in this project.

use argon2::password_hash::rand_core::OsRng;
use argon2::password_hash::{PasswordHash, PasswordHasher, PasswordVerifier, SaltString};
use argon2::{Algorithm, Argon2, Params, Version};
use base64::engine::general_purpose::URL_SAFE_NO_PAD;
use base64::Engine as _;
use chacha20poly1305::aead::{Aead, AeadCore, KeyInit, OsRng as AeadOsRng, Payload};
use chacha20poly1305::{ChaCha20Poly1305, Key, Nonce};
use hmac::{Hmac, Mac};
use rand::RngCore;
use sha2::{Digest, Sha256};
use subtle::ConstantTimeEq;
use uuid::Uuid;
use zeroize::Zeroizing;

use crate::error::{AuthError, Result};

const TOTP_STEP_SECONDS: u64 = 30;
const TOTP_DIGITS: u32 = 6;
const TOTP_SKEW_STEPS: i64 = 1;
const TOKEN_BYTES: usize = 32;
const TOTP_SECRET_BYTES: usize = 20;
const NONCE_BYTES: usize = 12;

/// Argon2id cost parameters, pinned explicitly instead of relying on
/// `Argon2::default()` so a dependency bump cannot silently weaken hashing.
///
/// `m = 19 MiB`, `t = 2`, `p = 1` is the OWASP 2024 minimum for interactive
/// password verification. Changing these invalidates nothing (the PHC string
/// records its own parameters) but must be a deliberate, reviewed decision.
pub const ARGON2_M_COST_KIB: u32 = 19_456;
pub const ARGON2_T_COST: u32 = 2;
pub const ARGON2_P_COST: u32 = 1;

type HmacSha256 = Hmac<Sha256>;

/// Argon2id instance with the pinned parameters above.
fn argon2() -> Result<Argon2<'static>> {
    let params = Params::new(ARGON2_M_COST_KIB, ARGON2_T_COST, ARGON2_P_COST, None)
        .map_err(|_| AuthError::Internal("password hashing failed".into()))?;
    Ok(Argon2::new(Algorithm::Argon2id, Version::V0x13, params))
}

/// Argon2id hash with a fresh random salt.
pub fn hash_password(password: &str) -> Result<String> {
    // The plaintext copy is zeroized on drop; the caller's `&str` is untouched.
    let password = Zeroizing::new(password.to_owned());
    let salt = SaltString::generate(&mut OsRng);
    argon2()?
        .hash_password(password.as_bytes(), &salt)
        .map(|hash| hash.to_string())
        .map_err(|_| AuthError::Internal("password hashing failed".into()))
}

/// Verifies `password` against a PHC string. A malformed hash is a failed
/// verification, never an error that could be mistaken for success.
pub fn verify_password(hash: &str, password: &str) -> Result<bool> {
    let password = Zeroizing::new(password.to_owned());
    let parsed = match PasswordHash::new(hash) {
        Ok(parsed) => parsed,
        Err(_) => return Ok(false),
    };
    Ok(argon2()?
        .verify_password(password.as_bytes(), &parsed)
        .is_ok())
}

/// 32 random bytes, base64url without padding.
pub fn generate_session_token() -> String {
    let mut bytes = [0u8; TOKEN_BYTES];
    OsRng.fill_bytes(&mut bytes);
    URL_SAFE_NO_PAD.encode(bytes)
}

/// SHA-256 of the token bytes; only the digest is ever persisted.
pub fn hash_token(token: &str) -> Vec<u8> {
    Sha256::digest(token.as_bytes()).to_vec()
}

/// 20 random bytes, the RFC 4226 recommended secret length.
pub fn generate_totp_secret() -> Vec<u8> {
    let mut secret = vec![0u8; TOTP_SECRET_BYTES];
    OsRng.fill_bytes(&mut secret);
    secret
}

/// Time step counter for a Unix timestamp.
pub fn totp_step(unix_time: u64) -> i64 {
    (unix_time / TOTP_STEP_SECONDS) as i64
}

/// RFC 6238 dynamic truncation over HMAC-SHA-256, reduced to 31 bits.
///
/// Returns `None` for an empty secret (a TOTP secret is never empty) or if the
/// HMAC key is rejected. Callers must treat `None` as "no code", never as zero.
fn totp_truncated(secret: &[u8], step: i64) -> Option<u32> {
    if secret.is_empty() {
        return None;
    }
    let mut mac = <HmacSha256 as Mac>::new_from_slice(secret).ok()?;
    mac.update(&step.to_be_bytes());
    let digest = mac.finalize().into_bytes();
    let offset = (digest[digest.len() - 1] & 0x0f) as usize;
    let slice = &digest[offset..offset + 4];
    Some(u32::from_be_bytes([slice[0], slice[1], slice[2], slice[3]]) & 0x7fff_ffff)
}

/// Fallible 6-digit code. `None` means the secret could not produce a code.
fn totp_code_checked(secret: &[u8], unix_time: u64) -> Option<String> {
    let modulus = 10u32.pow(TOTP_DIGITS);
    let value = totp_truncated(secret, totp_step(unix_time))? % modulus;
    Some(format!("{value:0width$}", width = TOTP_DIGITS as usize))
}

/// 6-digit, zero-padded TOTP code for `unix_time`.
///
/// The signature is infallible for compatibility, but a failure yields an empty
/// string — never `"000000"`, which would be a valid-looking code. Verification
/// paths use [`totp_code_checked`] and fail closed.
pub fn totp_code(secret: &[u8], unix_time: u64) -> String {
    totp_code_checked(secret, unix_time).unwrap_or_default()
}

/// Accepts a code within ±1 step of `unix_time` and returns the matched step.
///
/// The comparison is constant-time; the returned step lets the caller enforce
/// single-use semantics (replay protection). A secret that cannot produce a
/// code yields `None` (fail-closed).
pub fn verify_totp(secret: &[u8], code: &str, unix_time: u64) -> Option<i64> {
    let candidate = code.as_bytes();
    if candidate.len() != TOTP_DIGITS as usize || !candidate.iter().all(u8::is_ascii_digit) {
        return None;
    }

    let now_step = totp_step(unix_time);
    let mut matched = None;
    for step in (now_step - TOTP_SKEW_STEPS)..=(now_step + TOTP_SKEW_STEPS) {
        if step < 0 {
            continue;
        }
        let expected = totp_code_checked(secret, (step as u64) * TOTP_STEP_SECONDS)?;
        let equal: bool = expected.as_bytes().ct_eq(candidate).into();
        if equal && matched.is_none() {
            matched = Some(step);
        }
    }
    matched
}

/// Percent-encodes everything outside the RFC 3986 unreserved set
/// (`A-Z a-z 0-9 - . _ ~`). Local implementation to avoid a new dependency.
fn percent_encode(s: &str) -> String {
    use std::fmt::Write as _;

    let mut out = String::with_capacity(s.len());
    for byte in s.bytes() {
        match byte {
            b'A'..=b'Z' | b'a'..=b'z' | b'0'..=b'9' | b'-' | b'.' | b'_' | b'~' => {
                out.push(byte as char)
            }
            // `write!` into the existing buffer avoids a temporary allocation
            // per escaped byte.
            _ => {
                let _ = write!(out, "%{byte:02X}");
            }
        }
    }
    out
}

/// `otpauth://` provisioning URI for authenticator apps.
///
/// `issuer` and `account` are percent-encoded so characters such as `&`, `?`,
/// `#` or `:` cannot break out of the label or inject query parameters.
pub fn otpauth_uri(issuer: &str, account: &str, secret: &[u8]) -> String {
    let encoded = base32::encode(base32::Alphabet::Rfc4648 { padding: false }, secret);
    let issuer = percent_encode(issuer);
    let account = percent_encode(account);
    format!(
        "otpauth://totp/{issuer}:{account}?secret={encoded}&issuer={issuer}&algorithm=SHA256&digits={TOTP_DIGITS}&period={TOTP_STEP_SECONDS}"
    )
}

/// ChaCha20-Poly1305 encryption with a fresh 12-byte nonce and no AAD.
/// Returns `(ciphertext, nonce)`.
pub fn seal_secret(master_key: &[u8; 32], plaintext: &[u8]) -> Result<(Vec<u8>, Vec<u8>)> {
    seal_secret_with_aad(master_key, plaintext, b"")
}

/// ChaCha20-Poly1305 encryption binding `aad` to the ciphertext.
///
/// The AAD is authenticated but not encrypted; use it to bind a sealed secret
/// to its owner (e.g. `user_id.as_bytes()`) so a ciphertext moved to another
/// row fails to open.
pub fn seal_secret_with_aad(
    master_key: &[u8; 32],
    plaintext: &[u8],
    aad: &[u8],
) -> Result<(Vec<u8>, Vec<u8>)> {
    let cipher = ChaCha20Poly1305::new(Key::from_slice(master_key));
    let nonce = ChaCha20Poly1305::generate_nonce(&mut AeadOsRng);
    let ciphertext = cipher
        .encrypt(&nonce, Payload { msg: plaintext, aad })
        .map_err(|_| AuthError::Internal("encrypt failed".into()))?;
    Ok((ciphertext, nonce.to_vec()))
}

/// Decrypts a sealed secret with no AAD. Any failure collapses to a single
/// opaque error.
pub fn open_secret(master_key: &[u8; 32], ciphertext: &[u8], nonce: &[u8]) -> Result<Vec<u8>> {
    open_secret_with_aad(master_key, ciphertext, nonce, b"")
}

/// Decrypts a sealed secret, verifying `aad`. A mismatched AAD is an error.
pub fn open_secret_with_aad(
    master_key: &[u8; 32],
    ciphertext: &[u8],
    nonce: &[u8],
    aad: &[u8],
) -> Result<Vec<u8>> {
    if nonce.len() != NONCE_BYTES {
        return Err(AuthError::Internal("decrypt failed".into()));
    }
    let cipher = ChaCha20Poly1305::new(Key::from_slice(master_key));
    // Decrypt into a zeroizing buffer, then hand the caller a copy: the
    // intermediate plaintext is wiped on drop. The public signature returns a
    // plain `Vec<u8>`, so the returned copy is the caller's responsibility.
    let plaintext = Zeroizing::new(
        cipher
            .decrypt(Nonce::from_slice(nonce), Payload { msg: ciphertext, aad })
            .map_err(|_| AuthError::Internal("decrypt failed".into()))?,
    );
    Ok(plaintext.to_vec())
}

/// Random v4 UUID for new rows.
pub fn random_id() -> Uuid {
    Uuid::new_v4()
}

/// 32 random bytes, base64url without padding. Used for challenge ids and
/// short-lived VPN grant tokens.
pub fn random_token() -> String {
    let mut bytes = [0u8; TOKEN_BYTES];
    OsRng.fill_bytes(&mut bytes);
    URL_SAFE_NO_PAD.encode(bytes)
}

#[cfg(test)]
mod tests {
    use super::*;

    /// RFC 6238 Appendix B uses a 32-byte seed and 8 digits for SHA-256.
    /// The 20-byte seed belongs to the SHA-1 table; using it with SHA-256
    /// yields different codes, so the authoritative vectors are asserted here
    /// and the 6-digit production output is cross-checked separately.
    const RFC_SEED: &[u8] = b"12345678901234567890123456789012";

    fn rfc8(secret: &[u8], unix_time: u64) -> String {
        let value = totp_truncated(secret, totp_step(unix_time)).expect("hmac") % 100_000_000;
        format!("{value:08}")
    }

    #[test]
    fn rfc6238_sha256_vectors() {
        let vectors: [(u64, &str); 6] = [
            (59, "46119246"),
            (1111111109, "68084774"),
            (1111111111, "67062674"),
            (1234567890, "91819424"),
            (2000000000, "90698825"),
            (20000000000, "77737706"),
        ];
        for (time, expected) in vectors {
            assert_eq!(rfc8(RFC_SEED, time), expected, "t={time}");
        }
    }

    /// The task brief paired the RFC 6238 SHA-256 expected values with the
    /// 20-byte SHA-1 seed. That combination is not a valid vector: the seed
    /// length is part of the HMAC key. This test pins the actual output so the
    /// deviation is explicit rather than silently "fixed" by a wrong algorithm.
    #[test]
    fn twenty_byte_seed_does_not_reproduce_sha256_vectors() {
        let seed = b"12345678901234567890";
        assert_eq!(totp_code(seed, 59), "247374");
        assert_ne!(totp_code(seed, 59), "46119246");
    }

    #[test]
    fn six_digit_codes_are_zero_padded_and_stable() {
        let secret = b"12345678901234567890";
        assert_eq!(totp_code(secret, 59), "247374");
        assert_eq!(totp_code(secret, 1111111109), "756375");
        assert_eq!(totp_code(secret, 1234567890), "829826");
        for time in [0u64, 59, 1_111_111_109, 1_234_567_890] {
            let code = totp_code(secret, time);
            assert_eq!(code.len(), 6);
            assert!(code.chars().all(|c| c.is_ascii_digit()));
        }
    }

    #[test]
    fn totp_step_is_thirty_seconds() {
        assert_eq!(totp_step(0), 0);
        assert_eq!(totp_step(29), 0);
        assert_eq!(totp_step(30), 1);
        assert_eq!(totp_step(59), 1);
        assert_eq!(totp_step(60), 2);
    }

    #[test]
    fn verify_totp_accepts_skew_of_one_step() {
        let secret = b"12345678901234567890";
        let now = 1_234_567_890u64;
        let now_step = totp_step(now);

        let previous = totp_code(secret, now - 30);
        let current = totp_code(secret, now);
        let next = totp_code(secret, now + 30);

        assert_eq!(verify_totp(secret, &previous, now), Some(now_step - 1));
        assert_eq!(verify_totp(secret, &current, now), Some(now_step));
        assert_eq!(verify_totp(secret, &next, now), Some(now_step + 1));
    }

    #[test]
    fn verify_totp_rejects_two_step_drift() {
        let secret = b"12345678901234567890";
        let now = 1_234_567_890u64;
        let too_old = totp_code(secret, now - 60);
        let too_new = totp_code(secret, now + 60);
        assert_eq!(verify_totp(secret, &too_old, now), None);
        assert_eq!(verify_totp(secret, &too_new, now), None);
    }

    #[test]
    fn verify_totp_rejects_malformed_input() {
        let secret = b"12345678901234567890";
        let now = 1_234_567_890u64;
        assert_eq!(verify_totp(secret, "", now), None);
        assert_eq!(verify_totp(secret, "12345", now), None);
        assert_eq!(verify_totp(secret, "1234567", now), None);
        assert_eq!(verify_totp(secret, "abcdef", now), None);
        assert_eq!(verify_totp(secret, "12 456", now), None);
    }

    #[test]
    fn seal_open_roundtrip() {
        let key = [7u8; 32];
        let plaintext = b"JBSWY3DPEHPK3PXP";
        let (ciphertext, nonce) = seal_secret(&key, plaintext).expect("seal");
        assert_eq!(nonce.len(), 12);
        assert_ne!(ciphertext, plaintext);
        let opened = open_secret(&key, &ciphertext, &nonce).expect("open");
        assert_eq!(opened, plaintext);
    }

    #[test]
    fn seal_uses_fresh_nonce_per_call() {
        let key = [1u8; 32];
        let (_, nonce_a) = seal_secret(&key, b"same").expect("seal a");
        let (_, nonce_b) = seal_secret(&key, b"same").expect("seal b");
        assert_ne!(nonce_a, nonce_b);
    }

    #[test]
    fn tampered_ciphertext_is_rejected() {
        let key = [9u8; 32];
        let (mut ciphertext, nonce) = seal_secret(&key, b"secret").expect("seal");
        ciphertext[0] ^= 0xff;
        let err = open_secret(&key, &ciphertext, &nonce).expect_err("must fail");
        assert_eq!(err.to_string(), "internal error");
    }

    #[test]
    fn wrong_key_and_bad_nonce_are_rejected() {
        let key = [3u8; 32];
        let (ciphertext, nonce) = seal_secret(&key, b"secret").expect("seal");
        assert!(open_secret(&[4u8; 32], &ciphertext, &nonce).is_err());
        assert!(open_secret(&key, &ciphertext, &nonce[..11]).is_err());
    }

    #[test]
    fn password_hash_roundtrip() {
        let hash = hash_password("correct horse battery staple").expect("hash");
        assert!(hash.starts_with("$argon2id$"));
        assert!(verify_password(&hash, "correct horse battery staple").expect("verify"));
        assert!(!verify_password(&hash, "wrong password").expect("verify"));
    }

    #[test]
    fn password_hash_uses_pinned_argon2id_params() {
        let hash = hash_password("correct horse battery staple").expect("hash");
        assert!(
            hash.starts_with("$argon2id$v=19$m=19456,t=2,p=1$"),
            "unexpected PHC parameters: {hash}"
        );
    }

    #[test]
    fn malformed_hash_is_false_not_error() {
        assert!(!verify_password("not-a-phc-string", "anything").expect("verify"));
        assert!(!verify_password("", "anything").expect("verify"));
    }

    #[test]
    fn session_tokens_are_url_safe_and_long_enough() {
        let token = generate_session_token();
        assert_eq!(token.len(), 43, "32 bytes base64url no pad");
        assert!(token
            .chars()
            .all(|c| c.is_ascii_alphanumeric() || c == '-' || c == '_'));
        assert_ne!(token, generate_session_token());
    }

    #[test]
    fn token_hash_is_sha256() {
        let digest = hash_token("abc");
        assert_eq!(digest.len(), 32);
        assert_eq!(
            hex::encode(&digest),
            "ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad"
        );
    }

    #[test]
    fn totp_secret_is_twenty_bytes() {
        let secret = generate_totp_secret();
        assert_eq!(secret.len(), 20);
        assert_ne!(secret, generate_totp_secret());
    }

    #[test]
    fn otpauth_uri_shape() {
        let secret = b"12345678901234567890";
        let uri = otpauth_uri("Cryptic", "admin@example.test", secret);
        // `@` is not RFC 3986 unreserved, so it is percent-encoded in the label.
        assert!(uri.starts_with("otpauth://totp/Cryptic:admin%40example.test?secret="));
        assert!(uri.contains("&issuer=Cryptic"));
        assert!(uri.contains("&algorithm=SHA256"));
        assert!(uri.contains("&digits=6"));
        assert!(uri.contains("&period=30"));
        let encoded = base32::encode(base32::Alphabet::Rfc4648 { padding: false }, secret);
        assert_eq!(encoded, "GEZDGNBVGY3TQOJQGEZDGNBVGY3TQOJQ");
        assert!(uri.contains(&encoded));
    }

    #[test]
    fn otpauth_uri_percent_encodes_label_and_issuer() {
        let secret = b"12345678901234567890";
        let uri = otpauth_uri("Cryptic", "a&b@c.com", secret);
        assert!(
            uri.starts_with("otpauth://totp/Cryptic:a%26b%40c.com?secret="),
            "account not encoded: {uri}"
        );
        assert!(!uri.contains("a&b@c.com"), "raw account leaked: {uri}");

        // Issuer is encoded in both the label and the query parameter.
        let uri = otpauth_uri("Acme & Co", "user@example.test", secret);
        assert!(uri.starts_with("otpauth://totp/Acme%20%26%20Co:user%40example.test?secret="));
        assert!(uri.contains("&issuer=Acme%20%26%20Co&"));
    }

    #[test]
    fn percent_encode_leaves_unreserved_untouched() {
        assert_eq!(percent_encode("AZaz09-._~"), "AZaz09-._~");
        assert_eq!(percent_encode("a b"), "a%20b");
        assert_eq!(percent_encode("a&b=c?d#e/f:g"), "a%26b%3Dc%3Fd%23e%2Ff%3Ag");
        assert_eq!(percent_encode("é"), "%C3%A9");
    }

    #[test]
    fn seal_open_with_aad_roundtrip_and_mismatch() {
        let key = [5u8; 32];
        let aad = b"user-id-bytes";
        let (ciphertext, nonce) =
            seal_secret_with_aad(&key, b"JBSWY3DPEHPK3PXP", aad).expect("seal");
        let opened = open_secret_with_aad(&key, &ciphertext, &nonce, aad).expect("open");
        assert_eq!(opened, b"JBSWY3DPEHPK3PXP");

        // Wrong AAD must fail authentication.
        assert!(open_secret_with_aad(&key, &ciphertext, &nonce, b"other-user").is_err());
        // AAD-sealed ciphertext must not open without AAD.
        assert!(open_secret(&key, &ciphertext, &nonce).is_err());
    }

    #[test]
    fn totp_code_never_returns_zero_code_for_bad_secret() {
        // Empty secret cannot produce a code; the infallible wrapper must not
        // fabricate "000000".
        assert_eq!(totp_code(b"", 59), "");
        assert_eq!(verify_totp(b"", "000000", 59), None);
        assert_eq!(verify_totp(b"", "247374", 59), None);
    }

    #[test]
    fn random_ids_and_tokens_are_unique() {
        assert_ne!(random_id(), random_id());
        let token = random_token();
        assert_eq!(token.len(), 43);
        assert_ne!(token, random_token());
    }
}
