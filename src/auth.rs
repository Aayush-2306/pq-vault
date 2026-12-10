//! Authentication: password digests and (later) AUTH verification.

use sha2::{Digest, Sha256};
use subtle::ConstantTimeEq;
use zeroize::Zeroizing;

/// SHA-256 digest of a password, wiped from memory on drop.
///
/// We compare digests rather than raw passwords so the comparison always runs over
/// 32 bytes and its timing does not reveal the password's length.
#[derive(Clone)]
pub struct PasswordDigest(Zeroizing<[u8; 32]>);

impl PasswordDigest {
    pub fn of(password: &[u8]) -> Self {
        let mut out = Zeroizing::new([0u8; 32]);
        out.copy_from_slice(&Sha256::digest(password));
        Self(out)
    }

    /// Constant-time equality check.
    pub fn matches(&self, other: &PasswordDigest) -> bool {
        self.0.ct_eq(&*other.0).into()
    }
}

impl std::fmt::Debug for PasswordDigest {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str("PasswordDigest(<redacted>)")
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn same_password_matches() {
        assert!(
            PasswordDigest::of(b"synthetic-pass").matches(&PasswordDigest::of(b"synthetic-pass"))
        );
    }

    #[test]
    fn different_password_does_not_match() {
        assert!(
            !PasswordDigest::of(b"synthetic-pass").matches(&PasswordDigest::of(b"synthetic-pasS"))
        );
        assert!(!PasswordDigest::of(b"").matches(&PasswordDigest::of(b"x")));
    }

    #[test]
    fn debug_does_not_print_digest() {
        let printed = format!("{:?}", PasswordDigest::of(b"synthetic-pass"));
        assert_eq!(printed, "PasswordDigest(<redacted>)");
    }
}
