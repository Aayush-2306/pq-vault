//! AES-256-GCM with a fresh random nonce for every message.
//!
//! AES-GCM is authenticated encryption: `open` fails unless the key, the nonce, the
//! associated data (AAD) and every ciphertext bit are exactly what `seal` used. The AAD is
//! authenticated but not encrypted; callers use it to bind a ciphertext to its context
//! (for example the Redis key it is stored under).
//!
//! Nonces are 96 random bits. A nonce must never repeat under one key; with random nonces
//! the safe limit is about 2^32 messages per key, far more than any one key here encrypts.

use aes_gcm::Aes256Gcm;
use aes_gcm::aead::{Aead, KeyInit, Payload};

use super::{CryptoError, rand};

pub const KEY_LEN: usize = 32;
pub const NONCE_LEN: usize = 12;
pub const TAG_LEN: usize = 16;

/// Encrypt `plaintext` under `key`, authenticating `aad` too. Returns the random nonce and
/// the ciphertext with the 16-byte tag appended.
pub fn seal(
    key: &[u8; KEY_LEN],
    aad: &[u8],
    plaintext: &[u8],
) -> Result<([u8; NONCE_LEN], Vec<u8>), CryptoError> {
    let nonce: [u8; NONCE_LEN] = rand::array()?;
    let ciphertext = seal_with_nonce(key, &nonce, aad, plaintext)?;
    Ok((nonce, ciphertext))
}

/// [`seal`] with a nonce the caller has already drawn from [`rand`], for formats whose AAD
/// includes the nonce itself. The nonce must be fresh and random: never pass a reused one.
pub(super) fn seal_with_nonce(
    key: &[u8; KEY_LEN],
    nonce: &[u8; NONCE_LEN],
    aad: &[u8],
    plaintext: &[u8],
) -> Result<Vec<u8>, CryptoError> {
    cipher(key)
        .encrypt(
            nonce.into(),
            Payload {
                msg: plaintext,
                aad,
            },
        )
        .map_err(|_| CryptoError::Encrypt)
}

/// Decrypt and verify. Fails if anything differs from what `seal` used.
pub fn open(
    key: &[u8; KEY_LEN],
    nonce: &[u8; NONCE_LEN],
    aad: &[u8],
    ciphertext: &[u8],
) -> Result<Vec<u8>, CryptoError> {
    cipher(key)
        .decrypt(
            nonce.into(),
            Payload {
                msg: ciphertext,
                aad,
            },
        )
        .map_err(|_| CryptoError::Decrypt)
}

/// The cipher's key schedule is wiped when it is dropped (aes-gcm's `zeroize` feature).
fn cipher(key: &[u8; KEY_LEN]) -> Aes256Gcm {
    Aes256Gcm::new(key.into())
}

#[cfg(test)]
mod tests {
    use std::collections::HashSet;

    use super::*;

    const KEY: [u8; 32] = [7; 32];

    #[test]
    fn round_trip() {
        let (nonce, ct) = seal(&KEY, b"context", b"synthetic value").unwrap();
        assert_eq!(ct.len(), b"synthetic value".len() + TAG_LEN);
        assert_eq!(
            open(&KEY, &nonce, b"context", &ct).unwrap(),
            b"synthetic value"
        );
    }

    #[test]
    fn empty_plaintext_round_trips() {
        let (nonce, ct) = seal(&KEY, b"", b"").unwrap();
        assert_eq!(ct.len(), TAG_LEN);
        assert_eq!(open(&KEY, &nonce, b"", &ct).unwrap(), b"");
    }

    #[test]
    fn wrong_key_fails() {
        let (nonce, ct) = seal(&KEY, b"aad", b"value").unwrap();
        let other = [8u8; 32];
        assert!(matches!(
            open(&other, &nonce, b"aad", &ct),
            Err(CryptoError::Decrypt)
        ));
    }

    #[test]
    fn wrong_aad_fails() {
        let (nonce, ct) = seal(&KEY, b"user:1:note", b"value").unwrap();
        assert!(open(&KEY, &nonce, b"user:2:note", &ct).is_err());
        assert!(open(&KEY, &nonce, b"", &ct).is_err());
    }

    #[test]
    fn wrong_nonce_fails() {
        let (mut nonce, ct) = seal(&KEY, b"aad", b"value").unwrap();
        nonce[0] ^= 1;
        assert!(open(&KEY, &nonce, b"aad", &ct).is_err());
    }

    #[test]
    fn any_flipped_ciphertext_bit_fails() {
        let (nonce, ct) = seal(&KEY, b"aad", b"synthetic value").unwrap();
        for byte in 0..ct.len() {
            for bit in 0..8 {
                let mut bad = ct.clone();
                bad[byte] ^= 1 << bit;
                assert!(open(&KEY, &nonce, b"aad", &bad).is_err(), "{byte}/{bit}");
            }
        }
    }

    #[test]
    fn truncated_ciphertext_fails() {
        let (nonce, ct) = seal(&KEY, b"aad", b"value").unwrap();
        for len in 0..ct.len() {
            assert!(open(&KEY, &nonce, b"aad", &ct[..len]).is_err());
        }
    }

    #[test]
    fn ten_thousand_seals_use_distinct_nonces() {
        let nonces: HashSet<[u8; NONCE_LEN]> = (0..10_000)
            .map(|_| seal(&KEY, b"", b"x").unwrap().0)
            .collect();
        assert_eq!(nonces.len(), 10_000);
    }
}
