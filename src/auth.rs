//! Authentication: checking `AUTH` credentials against the configured users.
//!
//! Both Redis forms are supported:
//! - `AUTH <username> <password>` checks the named user.
//! - `AUTH <password>` checks `default_user` (what `redis-cli -a` and `redis-benchmark -a` send).
//!
//! Every failure looks the same to the client (one WRONGPASS message), so an attacker
//! cannot tell an unknown username from a wrong password. For an unknown username we
//! still run a comparison against a dummy digest, so both failures take about the same time.

use sha2::{Digest, Sha256};
use subtle::ConstantTimeEq;
use zeroize::Zeroizing;

use crate::config::{Config, Role, User};

/// The identity a session gets after a successful AUTH.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct AuthedUser {
    pub name: String,
    pub role: Role,
}

pub struct Authenticator {
    users: Vec<User>,
    default_user: String,
    /// Compared against when the username is unknown, to keep timing uniform.
    dummy: PasswordDigest,
}

impl Authenticator {
    pub fn new(config: &Config) -> Self {
        Self {
            users: config.users.clone(),
            default_user: config.default_user.clone(),
            dummy: PasswordDigest::of(b"pq-vault-dummy-password"),
        }
    }

    /// Returns the user if the credentials are valid. `username = None` means `default_user`.
    pub fn verify(&self, username: Option<&[u8]>, password: &[u8]) -> Option<AuthedUser> {
        let name = username.unwrap_or(self.default_user.as_bytes());
        let candidate = PasswordDigest::of(password);
        // Usernames are not secret, so an ordinary lookup is fine here.
        match self.users.iter().find(|u| u.name.as_bytes() == name) {
            Some(user) if user.password.matches(&candidate) => Some(AuthedUser {
                name: user.name.clone(),
                role: user.role,
            }),
            Some(_) => None,
            None => {
                let _ = self.dummy.matches(&candidate);
                None
            }
        }
    }
}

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

    fn authenticator() -> Authenticator {
        let toml = r#"
            listen = "127.0.0.1:6390"
            default_user = "analyst"
            policy_file = "policy.toml"
            [upstream]
            addr = "127.0.0.1:6379"
            [[users]]
            name = "admin"
            role = "admin"
            password_env = "A"
            [[users]]
            name = "analyst"
            role = "analyst"
            password_env = "B"
        "#;
        let cfg = Config::from_toml_str(toml, |k| match k {
            "A" => Some("synthetic-admin".into()),
            "B" => Some("synthetic-analyst".into()),
            _ => None,
        })
        .unwrap();
        Authenticator::new(&cfg)
    }

    #[test]
    fn named_user_with_right_password_gets_role() {
        let user = authenticator()
            .verify(Some(b"admin"), b"synthetic-admin")
            .unwrap();
        assert_eq!(user.name, "admin");
        assert_eq!(user.role, Role::Admin);
    }

    #[test]
    fn single_arg_auth_uses_default_user() {
        let user = authenticator().verify(None, b"synthetic-analyst").unwrap();
        assert_eq!(user.name, "analyst");
        assert_eq!(user.role, Role::Analyst);
        // The admin password does not work for the default user.
        assert_eq!(authenticator().verify(None, b"synthetic-admin"), None);
    }

    #[test]
    fn wrong_password_fails() {
        assert_eq!(
            authenticator().verify(Some(b"admin"), b"synthetic-analyst"),
            None
        );
    }

    #[test]
    fn unknown_user_fails() {
        assert_eq!(
            authenticator().verify(Some(b"root"), b"synthetic-admin"),
            None
        );
    }

    #[test]
    fn empty_password_fails() {
        assert_eq!(authenticator().verify(Some(b"admin"), b""), None);
        assert_eq!(authenticator().verify(None, b""), None);
    }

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
