//! The master key: one ML-KEM-768 key pair, stored as its 64-byte seed in a file protected by a
//! passphrase.
//!
//! File layout (`keys/master.key`, 125 bytes):
//!
//! | Field | Size |
//! |---|---|
//! | magic `PQVK1` | 5 |
//! | Argon2id salt | 16 |
//! | m_cost (KiB), t_cost, p_cost, each u32 big-endian | 12 |
//! | AES-GCM nonce | 12 |
//! | AES-256-GCM(seed) + tag | 64 + 16 |
//!
//! The passphrase goes through Argon2id to make a 32-byte file key, which encrypts the seed.
//! Argon2id is deliberately slow and memory-hard (64 MiB per guess by default), so guessing
//! passphrases offline is expensive. A fast hash such as SHA-256 would allow billions of
//! guesses per second on a GPU. The AAD is every byte before the ciphertext, so the salt and
//! Argon2 parameters can't be changed without the file failing to load.
//!
//! ML-KEM's seed is the crate's preferred serialization of a private key: the full key pair is
//! derived from it deterministically.

use std::fs::OpenOptions;
use std::io::Write;
use std::path::Path;

use argon2::{Algorithm, Argon2, Params, Version};
use ml_kem::{DecapsulationKey768, EncapsulationKey768};
use zeroize::Zeroizing;

use super::{CryptoError, aead, rand};

const MAGIC: &[u8; 5] = b"PQVK1";
const SALT_LEN: usize = 16;
const SEED_LEN: usize = 64;
/// Bytes covered by the AAD: magic, salt, parameters and nonce.
const HEADER_LEN: usize = MAGIC.len() + SALT_LEN + 12 + aead::NONCE_LEN;
const FILE_LEN: usize = HEADER_LEN + SEED_LEN + aead::TAG_LEN;

/// The shortest passphrase `create` accepts, in characters.
pub const MIN_PASSPHRASE_CHARS: usize = 12;

/// Argon2id cost parameters, stored in the file.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct KdfParams {
    /// Memory in KiB.
    pub m_cost: u32,
    /// Passes over the memory.
    pub t_cost: u32,
    /// Lanes.
    pub p_cost: u32,
}

impl KdfParams {
    /// Used by `keygen`: 64 MiB, 3 passes, 1 lane (a few hundred milliseconds, once at startup).
    pub const DEFAULT: KdfParams = KdfParams {
        m_cost: 64 * 1024,
        t_cost: 3,
        p_cost: 1,
    };

    /// Upper bounds checked before deriving, so a corrupted file can't make startup allocate
    /// gigabytes or spin for minutes before the tag check rejects it.
    const MAX: KdfParams = KdfParams {
        m_cost: 1024 * 1024, // 1 GiB
        t_cost: 10,
        p_cost: 16,
    };

    fn within_limits(self) -> bool {
        self.m_cost <= Self::MAX.m_cost
            && self.t_cost <= Self::MAX.t_cost
            && self.p_cost <= Self::MAX.p_cost
    }
}

/// The master ML-KEM-768 key pair. The decapsulation (private) key is wiped from memory when
/// dropped (ml-kem's `zeroize` feature); the encapsulation (public) key is derived from it.
pub struct MasterKey {
    dk: DecapsulationKey768,
}

impl std::fmt::Debug for MasterKey {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str("MasterKey(..)")
    }
}

impl MasterKey {
    /// A new random key pair, kept in memory only (tests and benchmarks).
    pub fn generate() -> Result<MasterKey, CryptoError> {
        let seed = Zeroizing::new(rand::array::<SEED_LEN>()?);
        Ok(MasterKey::from_seed(&seed))
    }

    /// Generate a key pair and write it to a new file at `path`, protected by `passphrase`.
    /// Refuses to overwrite an existing file.
    pub fn create(path: &Path, passphrase: &str) -> Result<MasterKey, CryptoError> {
        Self::create_with_params(path, passphrase, KdfParams::DEFAULT)
    }

    /// [`MasterKey::create`] with explicit Argon2 costs. Tests use tiny ones.
    pub(crate) fn create_with_params(
        path: &Path,
        passphrase: &str,
        params: KdfParams,
    ) -> Result<MasterKey, CryptoError> {
        if passphrase.chars().count() < MIN_PASSPHRASE_CHARS {
            return Err(CryptoError::WeakPassphrase);
        }
        let seed = Zeroizing::new(rand::array::<SEED_LEN>()?);
        let salt: [u8; SALT_LEN] = rand::array()?;
        let file_key = derive_file_key(passphrase, &salt, params)
            .map_err(|_| CryptoError::InvalidKdfParams)?;

        let mut header = Vec::with_capacity(FILE_LEN);
        header.extend_from_slice(MAGIC);
        header.extend_from_slice(&salt);
        for value in [params.m_cost, params.t_cost, params.p_cost] {
            header.extend_from_slice(&value.to_be_bytes());
        }
        // The AAD is the whole header, nonce included, so the nonce is picked first.
        let nonce: [u8; aead::NONCE_LEN] = rand::array()?;
        header.extend_from_slice(&nonce);
        debug_assert_eq!(header.len(), HEADER_LEN);
        let ciphertext = aead::seal_with_nonce(&file_key, &nonce, &header, &seed[..])?;
        let mut file = header;
        file.extend_from_slice(&ciphertext);
        write_new_file(path, &file)?;
        Ok(MasterKey::from_seed(&seed))
    }

    /// Read the file at `path` and decrypt the seed with `passphrase`.
    ///
    /// A wrong passphrase and a damaged file give the same error on purpose: telling them
    /// apart would tell an attacker whether a guess was close to working.
    pub fn load(path: &Path, passphrase: &str) -> Result<MasterKey, CryptoError> {
        let bytes = std::fs::read(path).map_err(|source| CryptoError::MasterKeyIo {
            path: path.to_path_buf(),
            source,
        })?;
        Self::from_file_bytes(&bytes, passphrase)
    }

    fn from_file_bytes(bytes: &[u8], passphrase: &str) -> Result<MasterKey, CryptoError> {
        let invalid = || CryptoError::MasterKeyInvalid;
        if bytes.len() != FILE_LEN || !bytes.starts_with(MAGIC) {
            return Err(invalid());
        }
        let (header, ciphertext) = bytes.split_at(HEADER_LEN);
        let salt = &header[5..5 + SALT_LEN];
        let u32_at = |at: usize| {
            u32::from_be_bytes([header[at], header[at + 1], header[at + 2], header[at + 3]])
        };
        let params = KdfParams {
            m_cost: u32_at(21),
            t_cost: u32_at(25),
            p_cost: u32_at(29),
        };
        if !params.within_limits() {
            return Err(invalid());
        }
        let mut nonce = [0u8; aead::NONCE_LEN];
        nonce.copy_from_slice(&header[33..HEADER_LEN]);

        let file_key = derive_file_key(passphrase, salt, params).map_err(|_| invalid())?;
        let seed = Zeroizing::new(
            aead::open(&file_key, &nonce, header, ciphertext).map_err(|_| invalid())?,
        );
        let seed: &[u8; SEED_LEN] = seed[..].try_into().map_err(|_| invalid())?;
        Ok(MasterKey::from_seed(seed))
    }

    fn from_seed(seed: &[u8; SEED_LEN]) -> MasterKey {
        MasterKey {
            dk: DecapsulationKey768::from_seed((*seed).into()),
        }
    }

    pub fn decapsulation_key(&self) -> &DecapsulationKey768 {
        &self.dk
    }

    pub fn encapsulation_key(&self) -> &EncapsulationKey768 {
        self.dk.encapsulation_key()
    }
}

/// Argon2id(passphrase, salt) → 32-byte AES key.
fn derive_file_key(
    passphrase: &str,
    salt: &[u8],
    params: KdfParams,
) -> Result<Zeroizing<[u8; aead::KEY_LEN]>, argon2::Error> {
    let params = Params::new(
        params.m_cost,
        params.t_cost,
        params.p_cost,
        Some(aead::KEY_LEN),
    )?;
    let mut key = Zeroizing::new([0u8; aead::KEY_LEN]);
    Argon2::new(Algorithm::Argon2id, Version::V0x13, params).hash_password_into(
        passphrase.as_bytes(),
        salt,
        &mut key[..],
    )?;
    Ok(key)
}

/// Create `path` (and its directory), failing if it already exists. `create_new` makes the
/// existence check and the creation one atomic step, so two `keygen` runs can't both write.
fn write_new_file(path: &Path, bytes: &[u8]) -> Result<(), CryptoError> {
    let io = |source| CryptoError::MasterKeyIo {
        path: path.to_path_buf(),
        source,
    };
    if let Some(dir) = path.parent().filter(|d| !d.as_os_str().is_empty()) {
        std::fs::create_dir_all(dir).map_err(io)?;
    }
    let mut file = OpenOptions::new()
        .write(true)
        .create_new(true)
        .open(path)
        .map_err(|e| match e.kind() {
            std::io::ErrorKind::AlreadyExists => CryptoError::MasterKeyExists(path.to_path_buf()),
            _ => io(e),
        })?;
    let written = file.write_all(bytes).and_then(|()| file.sync_all());
    if let Err(e) = written {
        drop(file);
        let _ = std::fs::remove_file(path); // don't leave a half-written key behind
        return Err(io(e));
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use ml_kem::{Decapsulate, Encapsulate};

    use super::*;

    /// Cheap Argon2 costs so the tests run fast. The file format is the same.
    const FAST: KdfParams = KdfParams {
        m_cost: 8,
        t_cost: 1,
        p_cost: 1,
    };
    const PASSPHRASE: &str = "synthetic passphrase 1";

    fn temp_path() -> (tempfile::TempDir, std::path::PathBuf) {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("keys").join("master.key");
        (dir, path)
    }

    /// Two keys are the same pair if a secret encapsulated to one decapsulates with the other.
    fn same_pair(a: &MasterKey, b: &MasterKey) -> bool {
        let (ct, secret) = a.encapsulation_key().encapsulate();
        b.decapsulation_key().decapsulate(&ct) == secret
    }

    #[test]
    fn create_then_load_round_trips() {
        let (_dir, path) = temp_path();
        let created = MasterKey::create_with_params(&path, PASSPHRASE, FAST).unwrap();
        assert_eq!(std::fs::metadata(&path).unwrap().len(), FILE_LEN as u64);
        let loaded = MasterKey::load(&path, PASSPHRASE).unwrap();
        assert!(same_pair(&created, &loaded));
        assert!(same_pair(&loaded, &created));
    }

    #[test]
    fn generated_keys_differ() {
        let a = MasterKey::generate().unwrap();
        let b = MasterKey::generate().unwrap();
        assert!(!same_pair(&a, &b));
    }

    #[test]
    fn wrong_passphrase_gives_the_generic_error() {
        let (_dir, path) = temp_path();
        MasterKey::create_with_params(&path, PASSPHRASE, FAST).unwrap();
        let err = MasterKey::load(&path, "synthetic passphrase 2").unwrap_err();
        assert_eq!(
            err.to_string(),
            "master key: wrong passphrase or corrupted file"
        );
    }

    #[test]
    fn create_refuses_to_overwrite() {
        let (_dir, path) = temp_path();
        MasterKey::create_with_params(&path, PASSPHRASE, FAST).unwrap();
        let before = std::fs::read(&path).unwrap();
        let err = MasterKey::create_with_params(&path, PASSPHRASE, FAST).unwrap_err();
        assert!(matches!(err, CryptoError::MasterKeyExists(_)), "{err}");
        assert_eq!(std::fs::read(&path).unwrap(), before, "file unchanged");
    }

    #[test]
    fn a_flipped_byte_anywhere_fails_to_load() {
        let (_dir, path) = temp_path();
        MasterKey::create_with_params(&path, PASSPHRASE, FAST).unwrap();
        let good = std::fs::read(&path).unwrap();
        for i in 0..good.len() {
            let mut bad = good.clone();
            bad[i] ^= 0x01;
            assert!(
                matches!(
                    MasterKey::from_file_bytes(&bad, PASSPHRASE),
                    Err(CryptoError::MasterKeyInvalid)
                ),
                "byte {i}"
            );
        }
    }

    #[test]
    fn truncated_or_extended_file_fails_to_load() {
        let (_dir, path) = temp_path();
        MasterKey::create_with_params(&path, PASSPHRASE, FAST).unwrap();
        let good = std::fs::read(&path).unwrap();
        for len in [0, 5, HEADER_LEN, good.len() - 1] {
            assert!(MasterKey::from_file_bytes(&good[..len], PASSPHRASE).is_err());
        }
        let mut longer = good.clone();
        longer.push(0);
        assert!(MasterKey::from_file_bytes(&longer, PASSPHRASE).is_err());
    }

    #[test]
    fn oversized_argon2_parameters_are_rejected_before_deriving() {
        let (_dir, path) = temp_path();
        MasterKey::create_with_params(&path, PASSPHRASE, FAST).unwrap();
        let good = std::fs::read(&path).unwrap();
        // m_cost = 4 GiB: if this were derived, the test would allocate 4 GiB.
        let mut bad = good.clone();
        bad[21..25].copy_from_slice(&(4 * 1024 * 1024u32).to_be_bytes());
        assert!(matches!(
            MasterKey::from_file_bytes(&bad, PASSPHRASE),
            Err(CryptoError::MasterKeyInvalid)
        ));
        let mut bad = good;
        bad[25..29].copy_from_slice(&1_000u32.to_be_bytes()); // t_cost
        assert!(MasterKey::from_file_bytes(&bad, PASSPHRASE).is_err());
    }

    #[test]
    fn short_passphrase_is_refused() {
        let (_dir, path) = temp_path();
        let err = MasterKey::create_with_params(&path, "short", FAST).unwrap_err();
        assert!(matches!(err, CryptoError::WeakPassphrase));
        assert!(!path.exists());
    }

    #[test]
    fn missing_file_names_the_path() {
        let (_dir, path) = temp_path();
        let err = MasterKey::load(&path, PASSPHRASE).unwrap_err();
        assert!(err.to_string().contains("master.key"), "{err}");
    }

    #[test]
    fn debug_does_not_print_key_material() {
        let key = MasterKey::generate().unwrap();
        assert_eq!(format!("{key:?}"), "MasterKey(..)");
    }
}
