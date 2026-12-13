//! Cryptography: the key hierarchy, the stored-value envelope and the keystore.
//!
//! Everything here is plain synchronous code with no tokio dependency. Callers on the async
//! side run the slow parts (Argon2, redb, large values) on the blocking pool.
//!
//! No primitive is implemented here: AES-256-GCM, HKDF-SHA256, Argon2id and ML-KEM-768 come
//! from RustCrypto crates. Random bytes come from the operating system through `getrandom`.
//! Key material is wiped from memory when dropped (`zeroize`).

pub mod aead;
pub mod envelope;
pub mod kem;
pub mod keystore;
pub mod masterkey;
pub mod rand;

use std::path::PathBuf;

use zeroize::Zeroizing;

pub use keystore::{Keystore, SubjectKey};
pub use masterkey::MasterKey;

/// A subject's 32-byte data key (DEK), wiped from memory when dropped.
#[derive(Clone)]
pub struct Dek(Zeroizing<[u8; aead::KEY_LEN]>);

impl Dek {
    /// A new random DEK.
    pub fn generate() -> Result<Dek, CryptoError> {
        Ok(Dek(Zeroizing::new(rand::array()?)))
    }

    pub fn as_bytes(&self) -> &[u8; aead::KEY_LEN] {
        &self.0
    }

    fn from_slice(bytes: &[u8]) -> Option<Dek> {
        let bytes: [u8; aead::KEY_LEN] = bytes.try_into().ok()?;
        Some(Dek(Zeroizing::new(bytes)))
    }
}

impl std::fmt::Debug for Dek {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str("Dek(..)")
    }
}

/// Identifies one DEK: 16 random bytes, new for every DEK. An envelope records the key id it
/// was sealed with, so after a subject's DEK is deleted and a new one made, old envelopes
/// are recognised as belonging to the deleted key. Not secret.
#[derive(Clone, Copy, PartialEq, Eq, Hash)]
pub struct KeyId([u8; KeyId::LEN]);

impl KeyId {
    pub const LEN: usize = 16;

    pub fn generate() -> Result<KeyId, CryptoError> {
        Ok(KeyId(rand::array()?))
    }

    pub fn as_bytes(&self) -> &[u8; KeyId::LEN] {
        &self.0
    }

    pub fn from_slice(bytes: &[u8]) -> Option<KeyId> {
        bytes.try_into().ok().map(KeyId)
    }
}

impl std::fmt::Debug for KeyId {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(f, "KeyId(")?;
        for b in self.0 {
            write!(f, "{b:02x}")?;
        }
        write!(f, ")")
    }
}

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

    #[error("key derivation failed")]
    Kdf,

    #[error("keystore record is malformed")]
    MalformedRecord,

    #[error("subject id is too long")]
    SubjectTooLong,

    /// Wrong magic, truncated, or a length field pointing past the end.
    #[error("stored envelope is malformed")]
    MalformedEnvelope,

    #[error("value is too long to encrypt")]
    ValueTooLong,

    /// A redb error (I/O, locking, a damaged file), as text.
    #[error("keystore: {0}")]
    Keystore(String),
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn dek_debug_hides_the_key() {
        assert_eq!(format!("{:?}", Dek::generate().unwrap()), "Dek(..)");
    }

    #[test]
    fn deks_and_key_ids_are_random() {
        assert_ne!(
            Dek::generate().unwrap().as_bytes(),
            Dek::generate().unwrap().as_bytes()
        );
        assert_ne!(KeyId::generate().unwrap(), KeyId::generate().unwrap());
    }

    #[test]
    fn from_slice_checks_the_length() {
        assert!(KeyId::from_slice(&[0; 15]).is_none());
        assert!(KeyId::from_slice(&[0; 17]).is_none());
        assert_eq!(
            format!("{:?}", KeyId::from_slice(&[0xab; 16]).unwrap()),
            format!("KeyId({})", "ab".repeat(16))
        );
        assert!(Dek::from_slice(&[0; 31]).is_none());
        assert!(Dek::from_slice(&[0; 32]).is_some());
    }
}
