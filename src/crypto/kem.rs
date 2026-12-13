//! Wrapping a subject's data key (DEK) under the master ML-KEM-768 key.
//!
//! ML-KEM is a key *encapsulation* mechanism, not an encryption scheme: it can't encrypt a
//! chosen message. `encapsulate` makes a fresh random 32-byte shared secret plus a ciphertext
//! that only the private key can turn back into that secret. So the DEK is wrapped KEM-DEM
//! style:
//!
//! 1. `(kem_ct, ss) = ML-KEM-768.Encapsulate(master public key)`
//! 2. `KEK = HKDF-SHA256(ikm = ss, info = "pqv/v1/dek-wrap" ‖ key_id ‖ len(subject) ‖ subject)`
//! 3. `wrapped = AES-256-GCM(KEK, random nonce, DEK, aad = "pqv/v1/dek" ‖ key_id ‖ len(subject) ‖ subject)`
//!
//! Binding `key_id` and the subject into both the KEK and the AAD means a wrapped key only
//! unwraps for the subject and key id it was made for. The length prefix keeps distinct
//! (key_id, subject) pairs from ever producing the same bytes.
//!
//! `decapsulate` never fails: ML-KEM uses implicit rejection, so a wrong private key or a
//! damaged ciphertext gives a random-looking secret. The AES-GCM tag check on the wrapped
//! DEK is what turns that into an error.

use hkdf::Hkdf;
use ml_kem::{Decapsulate, DecapsulationKey768, Encapsulate, EncapsulationKey768};
use sha2::Sha256;
use zeroize::{Zeroize, Zeroizing};

use super::{CryptoError, Dek, KeyId, aead};

const KEK_INFO: &[u8] = b"pqv/v1/dek-wrap";
const WRAP_AAD: &[u8] = b"pqv/v1/dek";

/// ML-KEM-768 ciphertext size (FIPS 203).
pub const KEM_CT_LEN: usize = 1088;
const WRAPPED_LEN: usize = 32 + aead::TAG_LEN;
const RECORD_VERSION: u8 = 1;
/// `version | key_id | kem_ct | nonce | wrapped_dek`
pub const RECORD_LEN: usize = 1 + KeyId::LEN + KEM_CT_LEN + aead::NONCE_LEN + WRAPPED_LEN;

/// A DEK wrapped for one subject, as stored in the keystore.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct WrappedDek {
    pub key_id: KeyId,
    kem_ct: Vec<u8>,
    nonce: [u8; aead::NONCE_LEN],
    wrapped: Vec<u8>,
}

impl WrappedDek {
    pub fn to_bytes(&self) -> Vec<u8> {
        let mut out = Vec::with_capacity(RECORD_LEN);
        out.push(RECORD_VERSION);
        out.extend_from_slice(self.key_id.as_bytes());
        out.extend_from_slice(&self.kem_ct);
        out.extend_from_slice(&self.nonce);
        out.extend_from_slice(&self.wrapped);
        out
    }

    pub fn from_bytes(bytes: &[u8]) -> Result<WrappedDek, CryptoError> {
        let malformed = || CryptoError::MalformedRecord;
        if bytes.len() != RECORD_LEN || bytes[0] != RECORD_VERSION {
            return Err(malformed());
        }
        let (key_id, rest) = bytes[1..].split_at(KeyId::LEN);
        let (kem_ct, rest) = rest.split_at(KEM_CT_LEN);
        let (nonce, wrapped) = rest.split_at(aead::NONCE_LEN);
        Ok(WrappedDek {
            key_id: KeyId::from_slice(key_id).ok_or_else(malformed)?,
            kem_ct: kem_ct.to_vec(),
            nonce: nonce.try_into().map_err(|_| malformed())?,
            wrapped: wrapped.to_vec(),
        })
    }
}

/// Wrap `dek` for `subject` under the master public key.
pub fn wrap_dek(
    ek: &EncapsulationKey768,
    key_id: KeyId,
    subject: &[u8],
    dek: &Dek,
) -> Result<WrappedDek, CryptoError> {
    let (kem_ct, mut shared) = ek.encapsulate();
    let kek = derive_kek(&shared, &key_id, subject);
    shared[..].zeroize();
    let kek = kek?;
    let (nonce, wrapped) = aead::seal(&kek, &wrap_aad(&key_id, subject)?, dek.as_bytes())?;
    Ok(WrappedDek {
        key_id,
        kem_ct: kem_ct.to_vec(),
        nonce,
        wrapped,
    })
}

/// Unwrap a DEK. Fails with [`CryptoError::Decrypt`] for the wrong master key, subject or
/// key id, or for any damage to the record.
pub fn unwrap_dek(
    dk: &DecapsulationKey768,
    wrapped: &WrappedDek,
    subject: &[u8],
) -> Result<Dek, CryptoError> {
    let mut shared = dk
        .decapsulate_slice(&wrapped.kem_ct)
        .map_err(|_| CryptoError::MalformedRecord)?;
    let kek = derive_kek(&shared, &wrapped.key_id, subject);
    shared[..].zeroize();
    let kek = kek?;
    let plain = Zeroizing::new(aead::open(
        &kek,
        &wrapped.nonce,
        &wrap_aad(&wrapped.key_id, subject)?,
        &wrapped.wrapped,
    )?);
    Dek::from_slice(&plain).ok_or(CryptoError::Decrypt)
}

fn derive_kek(
    shared: &[u8],
    key_id: &KeyId,
    subject: &[u8],
) -> Result<Zeroizing<[u8; aead::KEY_LEN]>, CryptoError> {
    let len = subject_len(subject)?;
    let mut kek = Zeroizing::new([0u8; aead::KEY_LEN]);
    Hkdf::<Sha256>::new(None, shared)
        .expand_multi_info(&[KEK_INFO, key_id.as_bytes(), &len, subject], &mut kek[..])
        .map_err(|_| CryptoError::Kdf)?;
    Ok(kek)
}

fn wrap_aad(key_id: &KeyId, subject: &[u8]) -> Result<Vec<u8>, CryptoError> {
    Ok([WRAP_AAD, key_id.as_bytes(), &subject_len(subject)?, subject].concat())
}

fn subject_len(subject: &[u8]) -> Result<[u8; 4], CryptoError> {
    u32::try_from(subject.len())
        .map(u32::to_be_bytes)
        .map_err(|_| CryptoError::SubjectTooLong)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::crypto::MasterKey;

    fn setup() -> (MasterKey, KeyId, Dek) {
        (
            MasterKey::generate().unwrap(),
            KeyId::generate().unwrap(),
            Dek::generate().unwrap(),
        )
    }

    #[test]
    fn wrap_then_unwrap_round_trips() {
        let (master, key_id, dek) = setup();
        let wrapped = wrap_dek(master.encapsulation_key(), key_id, b"42", &dek).unwrap();
        let back = unwrap_dek(master.decapsulation_key(), &wrapped, b"42").unwrap();
        assert_eq!(back.as_bytes(), dek.as_bytes());
    }

    #[test]
    fn sizes_match_the_record_layout() {
        let (master, key_id, dek) = setup();
        let wrapped = wrap_dek(master.encapsulation_key(), key_id, b"42", &dek).unwrap();
        assert_eq!(wrapped.kem_ct.len(), 1088);
        assert_eq!(wrapped.wrapped.len(), 48);
        assert_eq!(RECORD_LEN, 1165);
        let bytes = wrapped.to_bytes();
        assert_eq!(bytes.len(), RECORD_LEN);
        assert_eq!(WrappedDek::from_bytes(&bytes).unwrap(), wrapped);
    }

    #[test]
    fn a_different_master_key_fails() {
        let (master, key_id, dek) = setup();
        let wrapped = wrap_dek(master.encapsulation_key(), key_id, b"42", &dek).unwrap();
        let other = MasterKey::generate().unwrap();
        assert!(matches!(
            unwrap_dek(other.decapsulation_key(), &wrapped, b"42"),
            Err(CryptoError::Decrypt)
        ));
    }

    #[test]
    fn a_different_subject_fails() {
        let (master, key_id, dek) = setup();
        let wrapped = wrap_dek(master.encapsulation_key(), key_id, b"42", &dek).unwrap();
        for other in [&b"43"[..], b"420", b"4", b""] {
            assert!(unwrap_dek(master.decapsulation_key(), &wrapped, other).is_err());
        }
    }

    #[test]
    fn a_different_key_id_fails() {
        let (master, key_id, dek) = setup();
        let mut wrapped = wrap_dek(master.encapsulation_key(), key_id, b"42", &dek).unwrap();
        wrapped.key_id = KeyId::generate().unwrap();
        assert!(unwrap_dek(master.decapsulation_key(), &wrapped, b"42").is_err());
    }

    #[test]
    fn any_damaged_record_byte_fails() {
        let (master, key_id, dek) = setup();
        let good = wrap_dek(master.encapsulation_key(), key_id, b"42", &dek)
            .unwrap()
            .to_bytes();
        for i in 0..good.len() {
            let mut bad = good.clone();
            bad[i] ^= 0x01;
            let result = WrappedDek::from_bytes(&bad)
                .and_then(|w| unwrap_dek(master.decapsulation_key(), &w, b"42"));
            assert!(result.is_err(), "byte {i}");
        }
    }

    #[test]
    fn truncated_or_unknown_version_records_fail_to_parse() {
        let (master, key_id, dek) = setup();
        let good = wrap_dek(master.encapsulation_key(), key_id, b"42", &dek)
            .unwrap()
            .to_bytes();
        for len in [0, 1, 17, RECORD_LEN - 1] {
            assert!(matches!(
                WrappedDek::from_bytes(&good[..len]),
                Err(CryptoError::MalformedRecord)
            ));
        }
        let mut v2 = good.clone();
        v2[0] = 2;
        assert!(WrappedDek::from_bytes(&v2).is_err());
    }

    #[test]
    fn wrapping_the_same_dek_twice_gives_different_records() {
        let (master, key_id, dek) = setup();
        let a = wrap_dek(master.encapsulation_key(), key_id, b"42", &dek).unwrap();
        let b = wrap_dek(master.encapsulation_key(), key_id, b"42", &dek).unwrap();
        assert_ne!(a.kem_ct, b.kem_ct, "fresh encapsulation each time");
        assert_ne!(a.wrapped, b.wrapped);
    }

    #[test]
    fn binary_subject_ids_work() {
        let (master, key_id, dek) = setup();
        let subject = b"\xff\x00id";
        let wrapped = wrap_dek(master.encapsulation_key(), key_id, subject, &dek).unwrap();
        let back = unwrap_dek(master.decapsulation_key(), &wrapped, subject).unwrap();
        assert_eq!(back.as_bytes(), dek.as_bytes());
    }
}
