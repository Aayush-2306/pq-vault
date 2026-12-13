//! The envelope: how an encrypted value is stored in blobasaur.
//!
//! | Offset | Field | Size |
//! |---|---|---|
//! | 0 | magic `PQV1` | 4 |
//! | 4 | key_id (which DEK) | 16 |
//! | 20 | nonce | 12 |
//! | 32 | AES-256-GCM ciphertext + tag | len(value) + 16 |
//!
//! Fixed overhead: 48 bytes (a 32-byte header and the 16-byte tag).
//!
//! Nothing about the value is stored readable. An analyst's masked view is built on read,
//! from the decrypted value, so text the detector doesn't recognise never reaches
//! blobasaur in the clear, and deleting the DEK makes the whole value unreadable.
//!
//! The AAD is:
//!
//! `header (32 bytes) ‖ kind ‖ u32(len key) ‖ key ‖ u32(len field) ‖ field`
//!
//! - The header can't be changed without `open` failing.
//! - The Redis key binds the value to where it is stored: an envelope copied or moved to
//!   another key fails to open. For a hash, the field is bound too.
//! - `kind` separates a string value from a hash field, so `SET k` and `HSET k ""` (same
//!   key, empty field) can't be swapped either.
//!
//! Every value gets a fresh random nonce. With one DEK per subject, no key comes anywhere
//! near the ~2^32 messages that random 96-bit nonces allow.

use super::{CryptoError, Dek, KeyId, aead, rand};

pub const MAGIC: &[u8; 4] = b"PQV1";
const NONCE_AT: usize = MAGIC.len() + KeyId::LEN;
const HEADER_LEN: usize = NONCE_AT + aead::NONCE_LEN;
/// Bytes an envelope adds to the value.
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
    /// The 32 header bytes, the first part of the AAD.
    header: &'a [u8],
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
    value: &[u8],
    ctx: &Context<'_>,
) -> Result<Vec<u8>, CryptoError> {
    let nonce: [u8; aead::NONCE_LEN] = rand::array()?;
    let mut out = Vec::with_capacity(OVERHEAD + value.len());
    out.extend_from_slice(MAGIC);
    out.extend_from_slice(key_id.as_bytes());
    out.extend_from_slice(&nonce);
    let ciphertext = aead::seal_with_nonce(dek.as_bytes(), &nonce, &aad(&out, ctx)?, value)?;
    out.extend_from_slice(&ciphertext);
    Ok(out)
}

/// Parse an envelope without decrypting it. Never panics: every length is checked.
///
/// The format doesn't store the ciphertext's length (it runs to the end), so a truncation
/// inside the ciphertext parses and is caught by the tag check in [`open`].
pub fn parse(bytes: &[u8]) -> Result<Header<'_>, CryptoError> {
    if !is_envelope(bytes) || bytes.len() < OVERHEAD {
        return Err(CryptoError::MalformedEnvelope);
    }
    let (header, ciphertext) = bytes.split_at(HEADER_LEN);
    let key_id =
        KeyId::from_slice(&header[MAGIC.len()..NONCE_AT]).ok_or(CryptoError::MalformedEnvelope)?;
    let mut nonce = [0u8; aead::NONCE_LEN];
    nonce.copy_from_slice(&header[NONCE_AT..]);
    Ok(Header {
        key_id,
        nonce,
        header,
        ciphertext,
    })
}

/// Decrypt and verify. Fails if the DEK, the context or any byte of the envelope differs
/// from what [`seal`] used.
pub fn open(dek: &Dek, header: &Header<'_>, ctx: &Context<'_>) -> Result<Vec<u8>, CryptoError> {
    aead::open(
        dek.as_bytes(),
        &header.nonce,
        &aad(header.header, ctx)?,
        header.ciphertext,
    )
}

fn aad(header: &[u8], ctx: &Context<'_>) -> Result<Vec<u8>, CryptoError> {
    let len = |b: &[u8]| {
        u32::try_from(b.len())
            .map(u32::to_be_bytes)
            .map_err(|_| CryptoError::ValueTooLong)
    };
    Ok([
        header,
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
    const VALUE: &[u8] = b"hello, call 98765 43210 or mail test.user@example.com";

    fn sealed(value: &[u8], ctx: &Context<'_>) -> (Dek, Vec<u8>) {
        let dek = Dek::generate().unwrap();
        let key_id = KeyId::generate().unwrap();
        let env = seal(&dek, key_id, value, ctx).unwrap();
        (dek, env)
    }

    fn open_bytes(dek: &Dek, env: &[u8], ctx: &Context<'_>) -> Result<Vec<u8>, CryptoError> {
        open(dek, &parse(env)?, ctx)
    }

    #[test]
    fn seal_then_open_round_trips() {
        let ctx = Context::string(KEY);
        let (dek, env) = sealed(VALUE, &ctx);
        assert_eq!(open_bytes(&dek, &env, &ctx).unwrap(), VALUE);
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
    fn overhead_is_48_bytes() {
        let ctx = Context::string(KEY);
        let (_, env) = sealed(VALUE, &ctx);
        assert_eq!(HEADER_LEN, 32);
        assert_eq!(OVERHEAD, 48);
        assert_eq!(env.len(), VALUE.len() + 48);
    }

    #[test]
    fn no_part_of_the_value_is_in_the_envelope() {
        let ctx = Context::string(KEY);
        let (_, env) = sealed(VALUE, &ctx);
        for word in [&b"hello"[..], b"98765", b"test."] {
            assert!(!env.windows(word.len()).any(|w| w == word));
        }
    }

    #[test]
    fn every_truncated_prefix_fails_without_panicking() {
        let ctx = Context::string(KEY);
        let (dek, env) = sealed(VALUE, &ctx);
        for len in 0..env.len() {
            let prefix = &env[..len];
            if len < OVERHEAD {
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
    fn wrong_magic_is_an_error() {
        let ctx = Context::string(KEY);
        let (_, mut env) = sealed(VALUE, &ctx);
        env[3] = b'2';
        assert!(parse(&env).is_err());
        assert!(!is_envelope(&env));
    }

    #[test]
    fn a_flipped_bit_in_the_header_fails_open() {
        let ctx = Context::string(KEY);
        let (dek, env) = sealed(VALUE, &ctx);
        // Skip the magic: changing it makes the value a non-envelope, tested above.
        for i in MAGIC.len()..HEADER_LEN {
            for bit in 0..8 {
                let mut bad = env.clone();
                bad[i] ^= 1 << bit;
                assert!(open_bytes(&dek, &bad, &ctx).is_err(), "byte {i} bit {bit}");
            }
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
    fn an_empty_value_is_still_authenticated() {
        let ctx = Context::string(KEY);
        let (dek, env) = sealed(b"", &ctx);
        assert_eq!(env.len(), OVERHEAD);
        assert_eq!(open_bytes(&dek, &env, &ctx).unwrap(), b"");
        assert!(open_bytes(&dek, &env, &Context::string(b"other")).is_err());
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
