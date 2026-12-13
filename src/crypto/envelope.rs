//! The envelope: how an encrypted value is stored in blobasaur.
//!
//! | Offset | Field | Size |
//! |---|---|---|
//! | 0 | magic `PQV1` | 4 |
//! | 4 | key_id (which DEK) | 16 |
//! | 20 | nonce | 12 |
//! | 32 | masked_len (u32 big-endian) | 4 |
//! | 36 | masked copy | masked_len |
//! | 36 + masked_len | AES-256-GCM ciphertext + tag | len(value) + 16 |
//!
//! Fixed overhead: 52 bytes, plus the masked copy.
//!
//! The masked copy is stored readable, so an analyst read doesn't need the plaintext, but it
//! is still authenticated. The AAD is:
//!
//! `bytes[0 .. 36 + masked_len] ‖ kind ‖ u32(len key) ‖ key ‖ u32(len field) ‖ field`
//!
//! - The header (masked copy included) can't be changed without `open` failing.
//! - The Redis key binds the value to where it is stored: an envelope copied or moved to
//!   another key fails to open. For a hash, the field is bound too.
//! - `kind` separates a string value from a hash field, so `SET k` and `HSET k ""` (same
//!   key, empty field) can't be swapped either.
//!
//! Every value gets a fresh random nonce. With one DEK per subject, no key comes anywhere
//! near the ~2^32 messages that random 96-bit nonces allow.

use super::{CryptoError, Dek, KeyId, aead, rand};

pub const MAGIC: &[u8; 4] = b"PQV1";
const MASKED_LEN_AT: usize = MAGIC.len() + KeyId::LEN + aead::NONCE_LEN;
const HEADER_LEN: usize = MASKED_LEN_AT + 4;
/// Bytes an envelope adds besides the masked copy.
pub const OVERHEAD: usize = HEADER_LEN + aead::TAG_LEN;

/// What kind of Redis value the envelope is stored as.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Kind {
    String = 0,
    HashField = 1,
}

/// Where an envelope is stored. It must be the same for `seal` and `open`.
#[derive(Debug, Clone, Copy)]
pub struct Context<'a> {
    pub kind: Kind,
    pub key: &'a [u8],
    pub field: &'a [u8],
}

impl<'a> Context<'a> {
    /// A SET/GET value under `key`.
    pub fn string(key: &'a [u8]) -> Context<'a> {
        Context {
            kind: Kind::String,
            key,
            field: b"",
        }
    }

    /// An HSET/HGET value under hash `key`, field `field`.
    pub fn hash_field(key: &'a [u8], field: &'a [u8]) -> Context<'a> {
        Context {
            kind: Kind::HashField,
            key,
            field,
        }
    }
}

/// A parsed envelope, borrowing from the stored bytes.
#[derive(Debug)]
pub struct Header<'a> {
    pub key_id: KeyId,
    nonce: [u8; aead::NONCE_LEN],
    /// The masked copy. Only trust it after [`open`] has succeeded.
    pub masked: &'a [u8],
    /// `bytes[0 .. 36 + masked_len]`, the first part of the AAD.
    authenticated: &'a [u8],
    ciphertext: &'a [u8],
}

/// True if `value` starts with the envelope magic. Clients may not store such values
/// themselves, so on read this reliably tells envelopes from plain values.
pub fn is_envelope(value: &[u8]) -> bool {
    value.starts_with(MAGIC)
}

/// Encrypt `value` under `dek` and build the envelope.
pub fn seal(
    dek: &Dek,
    key_id: KeyId,
    masked: &[u8],
    value: &[u8],
    ctx: &Context<'_>,
) -> Result<Vec<u8>, CryptoError> {
    let masked_len = u32::try_from(masked.len()).map_err(|_| CryptoError::ValueTooLong)?;
    let nonce: [u8; aead::NONCE_LEN] = rand::array()?;
    let mut out = Vec::with_capacity(OVERHEAD + masked.len() + value.len());
    out.extend_from_slice(MAGIC);
    out.extend_from_slice(key_id.as_bytes());
    out.extend_from_slice(&nonce);
    out.extend_from_slice(&masked_len.to_be_bytes());
    out.extend_from_slice(masked);
    let ciphertext = aead::seal_with_nonce(dek.as_bytes(), &nonce, &aad(&out, ctx)?, value)?;
    out.extend_from_slice(&ciphertext);
    Ok(out)
}

/// Parse an envelope without decrypting it. Never panics: every length is checked.
///
/// The format doesn't store the ciphertext's length (it runs to the end), so a truncation
/// inside the ciphertext parses and is caught by the tag check in [`open`].
pub fn parse(bytes: &[u8]) -> Result<Header<'_>, CryptoError> {
    let malformed = CryptoError::MalformedEnvelope;
    if !is_envelope(bytes) {
        return Err(malformed);
    }
    let header = bytes
        .get(..HEADER_LEN)
        .ok_or(CryptoError::MalformedEnvelope)?;
    let key_id = KeyId::from_slice(&header[MAGIC.len()..MAGIC.len() + KeyId::LEN])
        .ok_or(CryptoError::MalformedEnvelope)?;
    let mut nonce = [0u8; aead::NONCE_LEN];
    nonce.copy_from_slice(&header[MAGIC.len() + KeyId::LEN..MASKED_LEN_AT]);
    let mut len = [0u8; 4];
    len.copy_from_slice(&header[MASKED_LEN_AT..HEADER_LEN]);
    let masked_end = usize::try_from(u32::from_be_bytes(len))
        .ok()
        .and_then(|n| HEADER_LEN.checked_add(n))
        .ok_or(CryptoError::MalformedEnvelope)?;
    let authenticated = bytes
        .get(..masked_end)
        .ok_or(CryptoError::MalformedEnvelope)?;
    let ciphertext = bytes
        .get(masked_end..)
        .ok_or(CryptoError::MalformedEnvelope)?;
    if ciphertext.len() < aead::TAG_LEN {
        return Err(CryptoError::MalformedEnvelope);
    }
    Ok(Header {
        key_id,
        nonce,
        masked: &authenticated[HEADER_LEN..],
        authenticated,
        ciphertext,
    })
}

/// Decrypt and verify. Fails if the DEK, the context or any byte of the envelope (masked
/// copy included) differs from what [`seal`] used.
pub fn open(dek: &Dek, header: &Header<'_>, ctx: &Context<'_>) -> Result<Vec<u8>, CryptoError> {
    aead::open(
        dek.as_bytes(),
        &header.nonce,
        &aad(header.authenticated, ctx)?,
        header.ciphertext,
    )
}

fn aad(authenticated: &[u8], ctx: &Context<'_>) -> Result<Vec<u8>, CryptoError> {
    let len = |b: &[u8]| {
        u32::try_from(b.len())
            .map(u32::to_be_bytes)
            .map_err(|_| CryptoError::ValueTooLong)
    };
    Ok([
        authenticated,
        &[ctx.kind as u8],
        &len(ctx.key)?,
        ctx.key,
        &len(ctx.field)?,
        ctx.field,
    ]
    .concat())
}

#[cfg(test)]
mod tests {
    use super::*;

    const KEY: &[u8] = b"user:42:note";
    const VALUE: &[u8] = b"call 98765 43210 or mail test.user@example.com";
    const MASKED: &[u8] = b"call <PHONE_IN> or mail <EMAIL>";

    fn sealed(value: &[u8], ctx: &Context<'_>) -> (Dek, Vec<u8>) {
        let dek = Dek::generate().unwrap();
        let key_id = KeyId::generate().unwrap();
        let env = seal(&dek, key_id, MASKED, value, ctx).unwrap();
        (dek, env)
    }

    fn open_bytes(dek: &Dek, env: &[u8], ctx: &Context<'_>) -> Result<Vec<u8>, CryptoError> {
        open(dek, &parse(env)?, ctx)
    }

    #[test]
    fn seal_then_open_round_trips() {
        let ctx = Context::string(KEY);
        let (dek, env) = sealed(VALUE, &ctx);
        let header = parse(&env).unwrap();
        assert_eq!(header.masked, MASKED);
        assert_eq!(open(&dek, &header, &ctx).unwrap(), VALUE);
    }

    #[test]
    fn empty_and_one_mib_values_round_trip() {
        let ctx = Context::string(KEY);
        for value in [Vec::new(), vec![b'x'; 1024 * 1024]] {
            let (dek, env) = sealed(&value, &ctx);
            assert_eq!(open_bytes(&dek, &env, &ctx).unwrap(), value);
        }
    }

    #[test]
    fn overhead_is_52_bytes_plus_the_masked_copy() {
        let ctx = Context::string(KEY);
        let (_, env) = sealed(VALUE, &ctx);
        assert_eq!(OVERHEAD, 52);
        assert_eq!(env.len(), VALUE.len() + MASKED.len() + 52);
    }

    #[test]
    fn the_plaintext_is_not_in_the_envelope() {
        let ctx = Context::string(KEY);
        let (_, env) = sealed(VALUE, &ctx);
        assert!(!env.windows(10).any(|w| w == b"98765 4321"));
        assert!(!env.windows(5).any(|w| w == b"test."));
    }

    #[test]
    fn every_truncated_prefix_fails_without_panicking() {
        let ctx = Context::string(KEY);
        let (dek, env) = sealed(VALUE, &ctx);
        let tag_starts = HEADER_LEN + MASKED.len() + aead::TAG_LEN;
        for len in 0..env.len() {
            let prefix = &env[..len];
            if len < tag_starts {
                assert!(parse(prefix).is_err(), "parse accepted {len} bytes");
            } else {
                // Cut inside the ciphertext: parses, but the tag check fails.
                assert!(
                    open_bytes(&dek, prefix, &ctx).is_err(),
                    "opened {len} bytes"
                );
            }
        }
    }

    #[test]
    fn masked_len_past_the_end_is_an_error() {
        let ctx = Context::string(KEY);
        let (_, mut env) = sealed(VALUE, &ctx);
        for len in [env.len() as u32, u32::MAX] {
            env[MASKED_LEN_AT..HEADER_LEN].copy_from_slice(&len.to_be_bytes());
            assert!(matches!(parse(&env), Err(CryptoError::MalformedEnvelope)));
        }
    }

    #[test]
    fn wrong_magic_is_an_error() {
        let ctx = Context::string(KEY);
        let (_, mut env) = sealed(VALUE, &ctx);
        env[3] = b'2';
        assert!(parse(&env).is_err());
        assert!(!is_envelope(&env));
    }

    #[test]
    fn a_flipped_bit_in_the_masked_copy_fails_open() {
        let ctx = Context::string(KEY);
        let (dek, env) = sealed(VALUE, &ctx);
        for i in HEADER_LEN..HEADER_LEN + MASKED.len() {
            let mut bad = env.clone();
            bad[i] ^= 0x01;
            assert!(open_bytes(&dek, &bad, &ctx).is_err(), "byte {i}");
        }
    }

    #[test]
    fn any_flipped_byte_fails() {
        let ctx = Context::string(KEY);
        let (dek, env) = sealed(VALUE, &ctx);
        for i in 0..env.len() {
            let mut bad = env.clone();
            bad[i] ^= 0x01;
            assert!(open_bytes(&dek, &bad, &ctx).is_err(), "byte {i}");
        }
    }

    #[test]
    fn opening_under_another_key_name_fails() {
        let (dek, env) = sealed(VALUE, &Context::string(b"user:1:note"));
        assert!(open_bytes(&dek, &env, &Context::string(b"user:2:note")).is_err());
    }

    #[test]
    fn opening_under_another_hash_field_fails() {
        let (dek, env) = sealed(VALUE, &Context::hash_field(b"user_42", b"phone"));
        let ok = Context::hash_field(b"user_42", b"phone");
        assert_eq!(open_bytes(&dek, &env, &ok).unwrap(), VALUE);
        assert!(open_bytes(&dek, &env, &Context::hash_field(b"user_42", b"email")).is_err());
        assert!(open_bytes(&dek, &env, &Context::hash_field(b"user_43", b"phone")).is_err());
    }

    #[test]
    fn string_and_hash_field_contexts_are_not_interchangeable() {
        let (dek, env) = sealed(VALUE, &Context::string(b"user_42"));
        assert!(open_bytes(&dek, &env, &Context::hash_field(b"user_42", b"")).is_err());
    }

    #[test]
    fn key_and_field_boundaries_are_unambiguous() {
        // Without length prefixes, key "ab" + field "c" and key "a" + field "bc" would match.
        let (dek, env) = sealed(VALUE, &Context::hash_field(b"ab", b"c"));
        assert!(open_bytes(&dek, &env, &Context::hash_field(b"a", b"bc")).is_err());
    }

    #[test]
    fn another_dek_fails() {
        let ctx = Context::string(KEY);
        let (_, env) = sealed(VALUE, &ctx);
        assert!(open_bytes(&Dek::generate().unwrap(), &env, &ctx).is_err());
    }
}
