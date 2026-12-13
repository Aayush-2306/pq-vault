//! Cryptography: the key hierarchy, the stored-value envelope and the keystore.
//!
//! Everything here is plain synchronous code with no tokio dependency. Callers on the async
//! side run the slow parts (Argon2, redb, large values) on the blocking pool.
//!
//! No primitive is implemented here: AES-256-GCM, HKDF-SHA256, Argon2id and ML-KEM-768 come
//! from RustCrypto crates. Random bytes come from the operating system through `getrandom`.
//! Key material is wiped from memory when dropped (`zeroize`).

pub mod aead;
pub mod masterkey;
pub mod rand;

use std::path::PathBuf;

pub use masterkey::MasterKey;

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

    #[error(
        "master key passphrase must be at least {} characters",
        masterkey::MIN_PASSPHRASE_CHARS
    )]
    WeakPassphrase,

    #[error("invalid Argon2 parameters")]
    InvalidKdfParams,

    #[error("master key file {}: {source}", path.display())]
    MasterKeyIo {
        path: PathBuf,
        source: std::io::Error,
    },

    #[error("master key file {} already exists; refusing to overwrite it", .0.display())]
    MasterKeyExists(PathBuf),

    /// Deliberately one message for both causes, so a failed load doesn't reveal whether
    /// the passphrase or the file was wrong.
    #[error("master key: wrong passphrase or corrupted file")]
    MasterKeyInvalid,
}
