//! Cryptography: the key hierarchy, the stored-value envelope and the keystore.
//!
//! Everything here is plain synchronous code with no tokio dependency. Callers on the async
//! side run the slow parts (Argon2, redb, large values) on the blocking pool.
//!
//! No primitive is implemented here: AES-256-GCM, HKDF-SHA256, Argon2id and ML-KEM-768 come
//! from RustCrypto crates. Random bytes come from the operating system through `getrandom`.
//! Key material is wiped from memory when dropped (`zeroize`).

pub mod aead;
pub mod rand;

/// Errors from this module. Messages never contain key material or plaintext.
#[derive(Debug, thiserror::Error)]
pub enum CryptoError {
    #[error("the operating system's random number generator failed")]
    Random,

    /// The value was too long for AES-GCM. Can't happen for values that fit in a request.
    #[error("encryption failed")]
    Encrypt,

    /// Wrong key, wrong associated data, or altered ciphertext: AES-GCM can't tell which.
    #[error("decryption failed: wrong key or altered data")]
    Decrypt,
}
