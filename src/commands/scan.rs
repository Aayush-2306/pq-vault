//! Make a value safe on the way in ([`protect`], SET and HSET) and on the way out
//! ([`reveal`], GET and HGET).
//!
//! ## Writes
//!
//! Under every rule, a value starting with the envelope magic (`PQV1`) is refused: only the
//! proxy writes envelopes, so on read an envelope is always one the proxy made.
//!
//! Then the policy rule for the key decides what happens to the value:
//! - `allow`: forwarded unchanged.
//! - `redact`: scanned for PII; each finding is replaced with its typed placeholder.
//!   A value with no findings is forwarded as the original bytes (no copy). A value that
//!   isn't valid UTF-8 can't be scanned as text, so it is forwarded unchanged and counted.
//! - `encrypt`: **every** value is encrypted, PII or not, because confidentiality must not
//!   depend on what the detector happens to recognise. The key must yield a subject id;
//!   the value is sealed in an envelope under that subject's DEK. Nothing readable is
//!   stored: an analyst's masked view is built on read, from the decrypted value.
//!
//! Values over [`BLOCKING_SCAN_BYTES`] are scanned or sealed on tokio's blocking pool so they
//! don't stall other sessions; keystore access always runs there on a cache miss. Every failure fails
//! closed: the command gets an error and **nothing is forwarded**. The proxy never falls
//! back to storing an unscanned or unencrypted value.
//!
//! ## Reads
//!
//! Every envelope is decrypted, which verifies it, before anything is returned. An admin
//! gets the plaintext. An analyst gets a masked copy built from the plaintext: detect +
//! redact, or `<BINARY>` if it isn't UTF-8. If the subject's DEK is gone, or was replaced
//! (its key id differs from the envelope's), the value reads as `nil` for both roles: it has
//! been erased. A malformed or failing envelope gets `ERR stored value failed integrity
//! check`, never a partial value.
//!
//! A plain (non-envelope) value under a `redact` or `encrypt` rule was written before that
//! rule existed. An analyst gets it masked too, so it never reaches them unmasked.
//!
//! Logs carry the number of findings per kind only, never the matched text, the value or
//! the key.

use std::sync::Arc;
use std::sync::atomic::{AtomicU64, Ordering};

use bytes::Bytes;
use redis_protocol::resp2::types::BytesFrame;
use tracing::{debug, error, warn};

use super::{Command, Shared};
use crate::config::Role;
use crate::crypto::envelope::{self, Context};
use crate::crypto::{CryptoError, Keystore, SubjectKey};
use crate::detect::{Detector, Finding, PiiKind};
use crate::error::ReplyError;
use crate::mask;
use crate::policy::Action;

/// What an analyst reads instead of a value that isn't UTF-8 (it can't be scanned, so none
/// of it is shown).
pub const BINARY_PLACEHOLDER: &[u8] = b"<BINARY>";

/// Values larger than this are scanned (or sealed) with `spawn_blocking`. Up to 8 KiB, a scan blocks the
/// session's runtime thread for at most about 1.3 ms, even on crafted digit-dense input
/// (about 0.1 ms on ordinary text; see `bench/results/phase2-detect.md`).
pub const BLOCKING_SCAN_BYTES: usize = 8 * 1024;

/// Counters for the whole process, logged at shutdown.
#[derive(Debug, Default)]
pub struct Stats {
    values_redacted: AtomicU64,
    non_utf8_skipped: AtomicU64,
    blocking_scans: AtomicU64,
    values_encrypted: AtomicU64,
    erased_reads: AtomicU64,
    integrity_failures: AtomicU64,
    pub(super) subjects_forgotten: AtomicU64,
    tls_handshake_failures: AtomicU64,
}

impl Stats {
    /// Values that had at least one finding replaced.
    pub fn values_redacted(&self) -> u64 {
        self.values_redacted.load(Ordering::Relaxed)
    }

    /// Values under a `redact` rule that weren't scanned because they aren't UTF-8.
    pub fn non_utf8_skipped(&self) -> u64 {
        self.non_utf8_skipped.load(Ordering::Relaxed)
    }

    /// Values over [`BLOCKING_SCAN_BYTES`], scanned, sealed or opened on tokio's blocking
    /// pool.
    pub fn blocking_scans(&self) -> u64 {
        self.blocking_scans.load(Ordering::Relaxed)
    }

    /// Values stored as envelopes under an `encrypt` rule.
    pub fn values_encrypted(&self) -> u64 {
        self.values_encrypted.load(Ordering::Relaxed)
    }

    /// Envelopes read as `nil` because their subject's DEK is gone or was replaced.
    pub fn erased_reads(&self) -> u64 {
        self.erased_reads.load(Ordering::Relaxed)
    }

    /// Stored values that failed to parse or decrypt.
    pub fn integrity_failures(&self) -> u64 {
        self.integrity_failures.load(Ordering::Relaxed)
    }

    /// Client connections that failed or timed out in the TLS handshake.
    pub fn tls_handshake_failures(&self) -> u64 {
        self.tls_handshake_failures.load(Ordering::Relaxed)
    }

    pub(crate) fn count_tls_handshake_failure(&self) {
        self.tls_handshake_failures.fetch_add(1, Ordering::Relaxed);
    }

    /// `PQV.FORGET` calls that deleted a subject's key.
    pub fn subjects_forgotten(&self) -> u64 {
        self.subjects_forgotten.load(Ordering::Relaxed)
    }
}

/// Which stored value a command addresses. The key is always `args[0]`.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Slot {
    /// SET/GET: a string value under the key.
    String,
    /// HSET/HGET: a hash field, named by `args[1]`, of the hash at the key.
    HashField,
}

impl Slot {
    /// Index of the value argument in a write command.
    fn value_at(self) -> usize {
        match self {
            Slot::String => 1,
            Slot::HashField => 2,
        }
    }

    /// The envelope context: where the value is stored, bound into its AAD. The field is
    /// `args[1]` in both HSET and HGET, so writes and reads build the same context.
    fn context(self, cmd: &Command) -> Context<'_> {
        match self {
            Slot::String => Context::string(&cmd.args[0]),
            Slot::HashField => Context::hash_field(&cmd.args[0], &cmd.args[1]),
        }
    }
}

/// Return a copy of `cmd` whose value is safe to forward, according to the policy rule for
/// its key. Cloning a `Command` is cheap: its arguments are reference-counted `Bytes`.
pub async fn protect(cmd: &Command, slot: Slot, shared: &Shared) -> Result<Command, ReplyError> {
    let value_at = slot.value_at();
    if envelope::is_envelope(&cmd.args[value_at]) {
        return Err(ReplyError::ReservedPrefix);
    }
    let mut out = cmd.clone();
    match shared.policy.action_for(&cmd.args[0]) {
        Action::Allow => {}
        Action::Redact => {
            out.args[value_at] = redact_value(&cmd.name, &cmd.args[value_at], shared).await?;
        }
        Action::Encrypt => {
            out.args[value_at] = encrypt_value(cmd, slot, shared).await?;
        }
    }
    Ok(out)
}

/// The result of scanning one value.
#[derive(Debug, PartialEq)]
enum Scan {
    NotUtf8,
    Clean,
    Redacted {
        text: String,
        findings: Vec<Finding>,
    },
}

/// Plain synchronous work: UTF-8 check, detection and redaction.
fn scan(detector: &Detector, value: &[u8]) -> Scan {
    let Ok(text) = std::str::from_utf8(value) else {
        return Scan::NotUtf8;
    };
    let findings = detector.detect(text);
    if findings.is_empty() {
        Scan::Clean
    } else {
        let text = mask::redact(text, &findings);
        Scan::Redacted { text, findings }
    }
}

async fn redact_value(command: &str, value: &Bytes, shared: &Shared) -> Result<Bytes, ReplyError> {
    let result = if value.len() > BLOCKING_SCAN_BYTES {
        shared.stats.blocking_scans.fetch_add(1, Ordering::Relaxed);
        let detector = Arc::clone(&shared.detector);
        let owned = value.clone();
        blocking(command, move || scan(&detector, &owned)).await?
    } else {
        scan(&shared.detector, value)
    };

    match result {
        Scan::NotUtf8 => {
            shared
                .stats
                .non_utf8_skipped
                .fetch_add(1, Ordering::Relaxed);
            debug!(command, "value is not UTF-8; forwarded unscanned");
            Ok(value.clone())
        }
        Scan::Clean => Ok(value.clone()),
        Scan::Redacted { text, findings } => {
            shared.stats.values_redacted.fetch_add(1, Ordering::Relaxed);
            log_findings(command, "redacted", &findings);
            Ok(Bytes::from(text))
        }
    }
}

async fn encrypt_value(cmd: &Command, slot: Slot, shared: &Shared) -> Result<Bytes, ReplyError> {
    let subject = shared
        .policy
        .subject_for(&cmd.args[0])
        .ok_or(ReplyError::NoSubject)?;
    let keystore = keystore(shared)?;
    let key = write_key(&cmd.name, keystore, subject).await?;

    let sealed = if cmd.args[slot.value_at()].len() > BLOCKING_SCAN_BYTES {
        shared.stats.blocking_scans.fetch_add(1, Ordering::Relaxed);
        let owned = cmd.clone();
        blocking(&cmd.name, move || seal_value(&key, &owned, slot)).await?
    } else {
        seal_value(&key, cmd, slot)
    }
    .map_err(|e| crypto_failure(&cmd.name, &e))?;

    shared
        .stats
        .values_encrypted
        .fetch_add(1, Ordering::Relaxed);
    debug!(command = %cmd.name, "encrypted");
    Ok(Bytes::from(sealed))
}

fn seal_value(key: &SubjectKey, cmd: &Command, slot: Slot) -> Result<Vec<u8>, CryptoError> {
    envelope::seal(
        &key.dek,
        key.key_id,
        &cmd.args[slot.value_at()],
        &slot.context(cmd),
    )
}

/// Decide what this session may see of a GET/HGET reply. `cmd` is the read command.
pub async fn reveal(
    cmd: &Command,
    slot: Slot,
    role: Role,
    reply: BytesFrame,
    shared: &Shared,
) -> Result<BytesFrame, ReplyError> {
    let BytesFrame::BulkString(stored) = &reply else {
        // nil, or an error from the store: nothing to protect.
        return Ok(reply);
    };
    if !envelope::is_envelope(stored) {
        let protected_key = shared.policy.action_for(&cmd.args[0]) != Action::Allow;
        if role == Role::Analyst && protected_key {
            let masked = mask_value(&cmd.name, stored.clone(), shared).await?;
            return Ok(BytesFrame::BulkString(masked));
        }
        return Ok(reply);
    }

    let Some(plaintext) = open_stored(cmd, slot, stored, shared).await? else {
        return Ok(BytesFrame::Null);
    };
    let value = Bytes::from(plaintext);
    match role {
        Role::Admin => Ok(BytesFrame::BulkString(value)),
        Role::Analyst => Ok(BytesFrame::BulkString(
            mask_value(&cmd.name, value, shared).await?,
        )),
    }
}

/// Verify and decrypt a stored envelope. `Ok(None)` means erased: the subject has no DEK,
/// or a newer one than the envelope was sealed with.
async fn open_stored(
    cmd: &Command,
    slot: Slot,
    stored: &Bytes,
    shared: &Shared,
) -> Result<Option<Vec<u8>>, ReplyError> {
    let integrity_failure = |reason: &str| {
        shared
            .stats
            .integrity_failures
            .fetch_add(1, Ordering::Relaxed);
        warn!(command = %cmd.name, reason, "stored value failed integrity check");
        ReplyError::IntegrityCheck
    };

    let header = envelope::parse(stored).map_err(|_| integrity_failure("malformed envelope"))?;
    let Some(subject) = shared.policy.subject_for(&cmd.args[0]) else {
        return Err(integrity_failure("key does not identify a subject"));
    };
    let Some(keystore) = shared.keystore.as_ref() else {
        return Err(integrity_failure("no keystore configured"));
    };
    let key = match read_key(&cmd.name, keystore, subject).await? {
        Some(key) if key.key_id == header.key_id => key,
        _ => {
            shared.stats.erased_reads.fetch_add(1, Ordering::Relaxed);
            debug!(command = %cmd.name, "subject key erased; value reads as nil");
            return Ok(None);
        }
    };

    let opened = if stored.len() > BLOCKING_SCAN_BYTES {
        shared.stats.blocking_scans.fetch_add(1, Ordering::Relaxed);
        let (owned_cmd, owned) = (cmd.clone(), stored.clone());
        blocking(&cmd.name, move || {
            open_value(&key, &owned_cmd, slot, &owned)
        })
        .await?
    } else {
        open_value(&key, cmd, slot, stored)
    };
    opened
        .map(Some)
        .map_err(|_| integrity_failure("decryption failed"))
}

fn open_value(
    key: &SubjectKey,
    cmd: &Command,
    slot: Slot,
    stored: &[u8],
) -> Result<Vec<u8>, CryptoError> {
    let header = envelope::parse(stored)?;
    envelope::open(&key.dek, &header, &slot.context(cmd))
}

/// An analyst's view of `value`: PII replaced by placeholders, `<BINARY>` if it isn't UTF-8.
async fn mask_value(command: &str, value: Bytes, shared: &Shared) -> Result<Bytes, ReplyError> {
    let result = if value.len() > BLOCKING_SCAN_BYTES {
        shared.stats.blocking_scans.fetch_add(1, Ordering::Relaxed);
        let detector = Arc::clone(&shared.detector);
        let owned = value.clone();
        blocking(command, move || scan(&detector, &owned)).await?
    } else {
        scan(&shared.detector, &value)
    };
    Ok(match result {
        Scan::NotUtf8 => Bytes::from_static(BINARY_PLACEHOLDER),
        Scan::Clean => value,
        Scan::Redacted { text, findings } => {
            log_findings(command, "masked", &findings);
            Bytes::from(text)
        }
    })
}

/// The subject's DEK for a read: from the cache, else loaded on the blocking pool.
async fn read_key(
    command: &str,
    keystore: &Arc<Keystore>,
    subject: &[u8],
) -> Result<Option<SubjectKey>, ReplyError> {
    if let Some(key) = keystore.cached(subject) {
        return Ok(Some(key));
    }
    let keystore = Arc::clone(keystore);
    let subject = subject.to_vec();
    blocking(command, move || keystore.get(&subject))
        .await?
        .map_err(|e| crypto_failure(command, &e))
}

/// The subject's DEK for a write: from the cache, else created or loaded on the blocking
/// pool (redb commits with fsync).
async fn write_key(
    command: &str,
    keystore: &Arc<Keystore>,
    subject: &[u8],
) -> Result<SubjectKey, ReplyError> {
    if let Some(key) = keystore.cached(subject) {
        return Ok(key);
    }
    let keystore = Arc::clone(keystore);
    let subject = subject.to_vec();
    blocking(command, move || keystore.get_or_create(&subject))
        .await?
        .map_err(|e| crypto_failure(command, &e))
}

fn keystore(shared: &Shared) -> Result<&Arc<Keystore>, ReplyError> {
    shared.keystore.as_ref().ok_or_else(|| {
        // Startup refuses an encrypt policy without a keystore, so this is a bug.
        error!("encrypt rule but no keystore configured; command not forwarded");
        ReplyError::Internal
    })
}

/// Run `f` on tokio's blocking pool. If the task panics or the runtime is shutting down,
/// the command fails (nothing is forwarded).
pub(super) async fn blocking<T: Send + 'static>(
    command: &str,
    f: impl FnOnce() -> T + Send + 'static,
) -> Result<T, ReplyError> {
    tokio::task::spawn_blocking(f).await.map_err(|e| {
        error!(command, error = %e, "blocking task failed; command not forwarded");
        ReplyError::Internal
    })
}

/// Crypto and keystore errors never reach the client in detail. The log says what failed,
/// never the key name or value.
pub(super) fn crypto_failure(command: &str, e: &CryptoError) -> ReplyError {
    error!(command, error = %e, "encryption or keystore failure; command not forwarded");
    ReplyError::Internal
}

fn log_findings(command: &str, what: &'static str, findings: &[Finding]) {
    let count = |kind: PiiKind| findings.iter().filter(|f| f.kind == kind).count();
    debug!(
        command,
        aadhaar = count(PiiKind::Aadhaar),
        pan = count(PiiKind::Pan),
        card = count(PiiKind::Card),
        phone = count(PiiKind::Phone),
        email = count(PiiKind::Email),
        "{what}"
    );
}

#[cfg(test)]
mod tests {
    use super::super::test_support::{cmd, shared_with_keystore, shared_with_policy};
    use super::*;

    const POLICY: &str = r#"
        default_action = "allow"
        [[rules]]
        prefix = "user:"
        action = "redact"
    "#;

    // Synthetic values. The PAN fourth letter is a valid holder type; the phone starts 6-9.
    const PII: &str = "call 98765 43210 or mail test.user@example.com, PAN ABCPE1234F";
    const REDACTED: &str = "call <PHONE_IN> or mail <EMAIL>, PAN <IN_PAN>";

    fn value_of(out: &Command, at: usize) -> &[u8] {
        &out.args[at]
    }

    #[tokio::test]
    async fn set_under_redact_rule_replaces_pii() {
        let shared = shared_with_policy(POLICY);
        let out = protect(&cmd(&["SET", "user:42:note", PII]), Slot::String, &shared)
            .await
            .unwrap();
        assert_eq!(value_of(&out, 1), REDACTED.as_bytes());
        assert_eq!(out.args[0], "user:42:note", "the key is not changed");
        assert_eq!(shared.stats.values_redacted(), 1);
    }

    #[tokio::test]
    async fn set_options_are_kept() {
        let shared = shared_with_policy(POLICY);
        let original = cmd(&["SET", "user:1", PII, "EX", "60"]);
        let out = protect(&original, Slot::String, &shared).await.unwrap();
        assert_eq!(out.name, "SET");
        assert_eq!(&out.args[2..], &original.args[2..]);
    }

    #[tokio::test]
    async fn allow_rule_leaves_value_unchanged() {
        let shared = shared_with_policy(POLICY);
        let original = cmd(&["SET", "session:9", PII]);
        let out = protect(&original, Slot::String, &shared).await.unwrap();
        assert_eq!(out, original);
        assert_eq!(shared.stats.values_redacted(), 0);
    }

    #[tokio::test]
    async fn hset_matches_the_namespace_and_scans_only_the_value() {
        let shared = shared_with_policy(POLICY);
        // The field name holds a phone number: fields aren't scanned (see threat model).
        let out = protect(
            &cmd(&["HSET", "user:7", "9876543210", PII]),
            Slot::HashField,
            &shared,
        )
        .await
        .unwrap();
        assert_eq!(out.args[1], "9876543210");
        assert_eq!(value_of(&out, 2), REDACTED.as_bytes());
    }

    #[tokio::test]
    async fn hset_rule_is_not_matched_against_the_field() {
        let shared = shared_with_policy(POLICY);
        let original = cmd(&["HSET", "notes", "user:7", PII]);
        let out = protect(&original, Slot::HashField, &shared).await.unwrap();
        assert_eq!(out, original);
    }

    #[tokio::test]
    async fn clean_value_is_forwarded_without_a_copy() {
        let shared = shared_with_policy(POLICY);
        let original = cmd(&["SET", "user:1", "no personal data here"]);
        let out = protect(&original, Slot::String, &shared).await.unwrap();
        assert_eq!(out.args[1].as_ptr(), original.args[1].as_ptr());
        assert_eq!(shared.stats.values_redacted(), 0);
    }

    #[tokio::test]
    async fn empty_value_is_unchanged() {
        let shared = shared_with_policy(POLICY);
        let original = cmd(&["SET", "user:1", ""]);
        assert_eq!(
            protect(&original, Slot::String, &shared).await.unwrap(),
            original
        );
    }

    #[tokio::test]
    async fn non_utf8_value_passes_through_and_is_counted() {
        let shared = shared_with_policy(POLICY);
        let mut original = cmd(&["SET", "user:1", ""]);
        // Invalid UTF-8 (0xff) around digits that would otherwise be a phone number.
        original.args[1] = Bytes::from_static(b"\xff 9876543210 \xfe");
        let out = protect(&original, Slot::String, &shared).await.unwrap();
        assert_eq!(out, original);
        assert_eq!(shared.stats.non_utf8_skipped(), 1);
        assert_eq!(shared.stats.values_redacted(), 0);
    }

    #[tokio::test]
    async fn large_value_is_scanned_on_the_blocking_pool() {
        let shared = shared_with_policy(POLICY);
        let filler = "x ".repeat(BLOCKING_SCAN_BYTES);
        let value = format!("{filler}{PII}");
        assert!(value.len() > BLOCKING_SCAN_BYTES);
        let out = protect(&cmd(&["SET", "user:1", &value]), Slot::String, &shared)
            .await
            .unwrap();
        assert_eq!(value_of(&out, 1), format!("{filler}{REDACTED}").as_bytes());
        assert_eq!(shared.stats.blocking_scans(), 1);
    }

    #[tokio::test]
    async fn only_values_over_8_kib_take_the_blocking_path() {
        let shared = shared_with_policy(POLICY);
        // Ends with a phone number, so both sizes are redacted the same way.
        let value = |len: usize| format!("{} 9876543210", "x".repeat(len - 11));

        let at_limit = value(BLOCKING_SCAN_BYTES);
        assert_eq!(at_limit.len(), 8 * 1024);
        let out = protect(&cmd(&["SET", "user:1", &at_limit]), Slot::String, &shared)
            .await
            .unwrap();
        assert!(out.args[1].ends_with(b" <PHONE_IN>"));
        assert_eq!(shared.stats.blocking_scans(), 0, "8 KiB is scanned inline");

        let just_over = value(BLOCKING_SCAN_BYTES + 1);
        let out = protect(&cmd(&["SET", "user:1", &just_over]), Slot::String, &shared)
            .await
            .unwrap();
        assert!(out.args[1].ends_with(b" <PHONE_IN>"));
        assert_eq!(shared.stats.blocking_scans(), 1, "8 KiB + 1 byte is not");
    }

    // ---- encrypt rule ----

    fn encrypt_policy() -> crate::policy::Policy {
        crate::policy::Policy::from_toml_str(
            r#"
            default_action = "allow"
            [[rules]]
            prefix = "user:"
            action = "encrypt"
            subject_from = "user:{id}:"
            [[rules]]
            prefix = "user_"
            action = "encrypt"
            subject_from = "user_{id}"
            [[rules]]
            prefix = "notes:"
            action = "redact"
        "#,
        )
        .unwrap()
    }

    /// Open an envelope the way a read would: the subject's DEK from the keystore.
    fn open_envelope(shared: &Shared, subject: &[u8], ctx: &Context<'_>, sealed: &[u8]) -> Vec<u8> {
        let header = envelope::parse(sealed).unwrap();
        let key = shared
            .keystore
            .as_ref()
            .unwrap()
            .get(subject)
            .unwrap()
            .unwrap();
        assert_eq!(header.key_id, key.key_id);
        envelope::open(&key.dek, &header, ctx).unwrap()
    }

    fn contains(haystack: &[u8], needle: &[u8]) -> bool {
        haystack.windows(needle.len()).any(|w| w == needle)
    }

    #[tokio::test]
    async fn reserved_prefix_is_rejected_under_every_rule() {
        let (_dir, shared) = shared_with_keystore(encrypt_policy());
        for key in ["session:1", "notes:1", "user:42:note"] {
            let err = protect(
                &cmd(&["SET", key, "PQV1 looks like an envelope"]),
                Slot::String,
                &shared,
            )
            .await
            .unwrap_err();
            assert_eq!(err, ReplyError::ReservedPrefix, "key {key}");
        }
        let err = protect(
            &cmd(&["HSET", "user_42", "f", "PQV1"]),
            Slot::HashField,
            &shared,
        )
        .await
        .unwrap_err();
        assert_eq!(err, ReplyError::ReservedPrefix);
        // Only a prefix is reserved.
        assert!(
            protect(&cmd(&["SET", "session:1", "xPQV1"]), Slot::String, &shared)
                .await
                .is_ok()
        );
    }

    #[tokio::test]
    async fn set_under_encrypt_rule_stores_an_envelope() {
        let (_dir, shared) = shared_with_keystore(encrypt_policy());
        let value = format!("hello {PII}");
        let out = protect(
            &cmd(&["SET", "user:42:note", &value]),
            Slot::String,
            &shared,
        )
        .await
        .unwrap();
        let sealed = &out.args[1];
        assert!(envelope::is_envelope(sealed));
        assert!(
            !contains(sealed, b"98765"),
            "PII must not be stored in the clear"
        );
        assert!(!contains(sealed, b"hello"), "non-PII text is encrypted too");

        assert_eq!(sealed.len(), value.len() + envelope::OVERHEAD);
        let opened = open_envelope(&shared, b"42", &Context::string(b"user:42:note"), sealed);
        assert_eq!(opened, value.as_bytes());
        assert_eq!(shared.stats.values_encrypted(), 1);
        assert_eq!(
            shared.stats.values_redacted(),
            0,
            "redaction counts redact rules only"
        );
    }

    #[tokio::test]
    async fn value_without_pii_is_still_encrypted() {
        let (_dir, shared) = shared_with_keystore(encrypt_policy());
        let out = protect(
            &cmd(&["SET", "user:42:note", "hello world"]),
            Slot::String,
            &shared,
        )
        .await
        .unwrap();
        assert!(!contains(&out.args[1], b"hello"));
        let opened = open_envelope(
            &shared,
            b"42",
            &Context::string(b"user:42:note"),
            &out.args[1],
        );
        assert_eq!(opened, b"hello world");
        assert_eq!(shared.stats.values_encrypted(), 1);
    }

    #[tokio::test]
    async fn the_same_subject_reuses_its_key_and_others_get_their_own() {
        let (_dir, shared) = shared_with_keystore(encrypt_policy());
        let key_id = |out: &Command| envelope::parse(&out.args[1]).unwrap().key_id;
        let a = protect(&cmd(&["SET", "user:42:a", "x"]), Slot::String, &shared)
            .await
            .unwrap();
        let b = protect(&cmd(&["SET", "user:42:b", "x"]), Slot::String, &shared)
            .await
            .unwrap();
        let c = protect(&cmd(&["SET", "user:7:a", "x"]), Slot::String, &shared)
            .await
            .unwrap();
        assert_eq!(key_id(&a), key_id(&b));
        assert_ne!(key_id(&a), key_id(&c));
    }

    #[tokio::test]
    async fn key_without_a_subject_is_rejected() {
        let (_dir, shared) = shared_with_keystore(encrypt_policy());
        // Matches the "user:" rule but not its "user:{id}:" pattern.
        let err = protect(&cmd(&["SET", "user:42", PII]), Slot::String, &shared)
            .await
            .unwrap_err();
        assert_eq!(err, ReplyError::NoSubject);
        assert_eq!(shared.stats.values_encrypted(), 0);
    }

    #[tokio::test]
    async fn non_utf8_value_is_encrypted() {
        let (_dir, shared) = shared_with_keystore(encrypt_policy());
        let mut original = cmd(&["SET", "user:42:blob", ""]);
        original.args[1] = Bytes::from_static(b"\xff 9876543210 \xfe");
        let out = protect(&original, Slot::String, &shared).await.unwrap();
        assert!(!contains(&out.args[1], b"9876543210"));
        let opened = open_envelope(
            &shared,
            b"42",
            &Context::string(b"user:42:blob"),
            &out.args[1],
        );
        assert_eq!(opened, &original.args[1][..]);
        assert_eq!(
            shared.stats.non_utf8_skipped(),
            0,
            "counts redact rules only"
        );
    }

    #[tokio::test]
    async fn hset_envelope_is_bound_to_its_field() {
        let (_dir, shared) = shared_with_keystore(encrypt_policy());
        let out = protect(
            &cmd(&["HSET", "user_42", "phone", PII]),
            Slot::HashField,
            &shared,
        )
        .await
        .unwrap();
        assert_eq!(out.args[1], "phone", "the field name is not changed");
        let sealed = &out.args[2];
        let opened = open_envelope(
            &shared,
            b"42",
            &Context::hash_field(b"user_42", b"phone"),
            sealed,
        );
        assert_eq!(opened, PII.as_bytes());

        let header = envelope::parse(sealed).unwrap();
        let dek = shared
            .keystore
            .as_ref()
            .unwrap()
            .get(b"42")
            .unwrap()
            .unwrap()
            .dek;
        for wrong in [
            Context::hash_field(b"user_42", b"email"),
            Context::string(b"user_42"),
            Context::hash_field(b"user_43", b"phone"),
        ] {
            assert!(envelope::open(&dek, &header, &wrong).is_err());
        }
    }

    #[tokio::test]
    async fn large_value_is_sealed_on_the_blocking_pool() {
        let (_dir, shared) = shared_with_keystore(encrypt_policy());
        let value = format!("{}{PII}", "x ".repeat(BLOCKING_SCAN_BYTES));
        let out = protect(&cmd(&["SET", "user:42:big", &value]), Slot::String, &shared)
            .await
            .unwrap();
        assert_eq!(shared.stats.blocking_scans(), 1);
        let opened = open_envelope(
            &shared,
            b"42",
            &Context::string(b"user:42:big"),
            &out.args[1],
        );
        assert_eq!(opened, value.as_bytes());
    }

    #[tokio::test]
    async fn set_options_are_kept_under_encrypt() {
        let (_dir, shared) = shared_with_keystore(encrypt_policy());
        let original = cmd(&["SET", "user:42:note", PII, "EX", "60"]);
        let out = protect(&original, Slot::String, &shared).await.unwrap();
        assert_eq!(out.args[0], "user:42:note");
        assert_eq!(&out.args[2..], &original.args[2..]);
    }

    #[tokio::test]
    async fn encrypt_rule_without_a_keystore_fails_closed() {
        let mut shared = shared_with_policy(POLICY);
        shared.policy = encrypt_policy();
        let err = protect(&cmd(&["SET", "user:42:note", "x"]), Slot::String, &shared)
            .await
            .unwrap_err();
        assert_eq!(err, ReplyError::Internal);
    }

    // ---- reads ----

    /// Write `value` through `protect` with a SET, and return what the store would hold.
    async fn stored_by_set(shared: &Shared, key: &str, value: &[u8]) -> Bytes {
        let mut set = cmd(&["SET", key, ""]);
        set.args[1] = Bytes::copy_from_slice(value);
        protect(&set, Slot::String, shared).await.unwrap().args[1].clone()
    }

    async fn get_as(
        shared: &Shared,
        role: Role,
        key: &str,
        stored: Bytes,
    ) -> Result<BytesFrame, ReplyError> {
        let get = cmd(&["GET", key]);
        reveal(
            &get,
            Slot::String,
            role,
            BytesFrame::BulkString(stored),
            shared,
        )
        .await
    }

    fn bulk(bytes: &[u8]) -> BytesFrame {
        BytesFrame::BulkString(Bytes::copy_from_slice(bytes))
    }

    #[tokio::test]
    async fn admin_reads_plaintext_and_analyst_a_masked_copy() {
        let (_dir, shared) = shared_with_keystore(encrypt_policy());
        let stored = stored_by_set(&shared, "user:42:note", PII.as_bytes()).await;
        let admin = get_as(&shared, Role::Admin, "user:42:note", stored.clone());
        assert_eq!(admin.await.unwrap(), bulk(PII.as_bytes()));
        let analyst = get_as(&shared, Role::Analyst, "user:42:note", stored);
        assert_eq!(analyst.await.unwrap(), bulk(REDACTED.as_bytes()));
    }

    #[tokio::test]
    async fn analyst_reads_a_value_without_pii_unchanged() {
        let (_dir, shared) = shared_with_keystore(encrypt_policy());
        let stored = stored_by_set(&shared, "user:42:note", b"hello world").await;
        let reply = get_as(&shared, Role::Analyst, "user:42:note", stored).await;
        assert_eq!(reply.unwrap(), bulk(b"hello world"));
    }

    #[tokio::test]
    async fn analyst_reads_a_non_utf8_value_as_binary() {
        let (_dir, shared) = shared_with_keystore(encrypt_policy());
        let value = b"\xff 9876543210 \xfe";
        let stored = stored_by_set(&shared, "user:42:blob", value).await;
        let analyst = get_as(&shared, Role::Analyst, "user:42:blob", stored.clone());
        assert_eq!(analyst.await.unwrap(), bulk(BINARY_PLACEHOLDER));
        let admin = get_as(&shared, Role::Admin, "user:42:blob", stored);
        assert_eq!(admin.await.unwrap(), bulk(value));
    }

    #[tokio::test]
    async fn hget_opens_only_under_its_own_field() {
        let (_dir, shared) = shared_with_keystore(encrypt_policy());
        let hset = cmd(&["HSET", "user_42", "phone", PII]);
        let stored = protect(&hset, Slot::HashField, &shared).await.unwrap().args[2].clone();
        let reply = BytesFrame::BulkString(stored);

        let same_field = cmd(&["HGET", "user_42", "phone"]);
        let ok = reveal(
            &same_field,
            Slot::HashField,
            Role::Admin,
            reply.clone(),
            &shared,
        )
        .await;
        assert_eq!(ok.unwrap(), bulk(PII.as_bytes()));
        let other_field = cmd(&["HGET", "user_42", "email"]);
        let moved = reveal(&other_field, Slot::HashField, Role::Admin, reply, &shared).await;
        assert_eq!(moved.unwrap_err(), ReplyError::IntegrityCheck);
    }

    #[tokio::test]
    async fn erased_subject_reads_as_nil_for_both_roles() {
        let (_dir, shared) = shared_with_keystore(encrypt_policy());
        let stored = stored_by_set(&shared, "user:42:note", PII.as_bytes()).await;
        shared.keystore.as_ref().unwrap().delete(b"42").unwrap();
        for role in [Role::Admin, Role::Analyst] {
            let reply = get_as(&shared, role, "user:42:note", stored.clone()).await;
            assert_eq!(reply.unwrap(), BytesFrame::Null);
        }
        assert_eq!(shared.stats.erased_reads(), 2);

        // A new key for the subject doesn't bring old envelopes back.
        let fresh = stored_by_set(&shared, "user:42:note", b"new").await;
        let old = get_as(&shared, Role::Admin, "user:42:note", stored).await;
        assert_eq!(old.unwrap(), BytesFrame::Null);
        let new = get_as(&shared, Role::Admin, "user:42:note", fresh).await;
        assert_eq!(new.unwrap(), bulk(b"new"));
    }

    #[tokio::test]
    async fn tampered_or_moved_envelope_fails_the_integrity_check() {
        let (_dir, shared) = shared_with_keystore(encrypt_policy());
        let stored = stored_by_set(&shared, "user:42:note", PII.as_bytes()).await;

        let mut tampered = stored.to_vec();
        let last = tampered.len() - 1;
        tampered[last] ^= 0x01;
        let truncated = stored.slice(..envelope::OVERHEAD - 1);
        for (key, value) in [
            ("user:42:note", Bytes::from(tampered)),
            ("user:42:note", truncated),
            ("user:42:other", stored.clone()),
        ] {
            for role in [Role::Admin, Role::Analyst] {
                let reply = get_as(&shared, role, key, value.clone()).await;
                assert_eq!(reply.unwrap_err(), ReplyError::IntegrityCheck, "{key}");
            }
        }
        assert_eq!(shared.stats.integrity_failures(), 6);
    }

    #[tokio::test]
    async fn envelope_for_another_subject_reads_as_erased_or_fails() {
        let (_dir, shared) = shared_with_keystore(encrypt_policy());
        let stored = stored_by_set(&shared, "user:1:note", PII.as_bytes()).await;
        // Subject 2 has no key yet: the envelope can't be opened, so it reads as erased.
        let reply = get_as(&shared, Role::Admin, "user:2:note", stored.clone()).await;
        assert_eq!(reply.unwrap(), BytesFrame::Null);
        // Once subject 2 has a key, the key ids differ: still nothing is revealed.
        stored_by_set(&shared, "user:2:note", b"x").await;
        let reply = get_as(&shared, Role::Admin, "user:2:note", stored).await;
        assert_eq!(reply.unwrap(), BytesFrame::Null);
    }

    #[tokio::test]
    async fn envelope_where_no_subject_or_keystore_fails_the_integrity_check() {
        let (_dir, shared) = shared_with_keystore(encrypt_policy());
        let stored = stored_by_set(&shared, "user:42:note", PII.as_bytes()).await;
        for key in ["user:42", "session:1"] {
            let reply = get_as(&shared, Role::Admin, key, stored.clone()).await;
            assert_eq!(reply.unwrap_err(), ReplyError::IntegrityCheck, "{key}");
        }
        let no_keystore = shared_with_policy(POLICY);
        let reply = get_as(&no_keystore, Role::Admin, "user:42:note", stored).await;
        assert_eq!(reply.unwrap_err(), ReplyError::IntegrityCheck);
    }

    #[tokio::test]
    async fn non_bulk_replies_pass_through() {
        let (_dir, shared) = shared_with_keystore(encrypt_policy());
        let get = cmd(&["GET", "user:42:note"]);
        let error = BytesFrame::Error("ERR something".into());
        for reply in [BytesFrame::Null, error] {
            let out = reveal(&get, Slot::String, Role::Analyst, reply.clone(), &shared).await;
            assert_eq!(out.unwrap(), reply);
        }
    }

    #[tokio::test]
    async fn legacy_plaintext_is_masked_for_analysts_under_protected_rules() {
        let (_dir, shared) = shared_with_keystore(encrypt_policy());
        let pii = Bytes::from_static(PII.as_bytes());
        // "user:" is an encrypt rule, "notes:" a redact rule, "session:" falls to allow.
        for key in ["user:42:note", "notes:1"] {
            let analyst = get_as(&shared, Role::Analyst, key, pii.clone()).await;
            assert_eq!(analyst.unwrap(), bulk(REDACTED.as_bytes()), "{key}");
            let admin = get_as(&shared, Role::Admin, key, pii.clone()).await;
            assert_eq!(admin.unwrap(), bulk(PII.as_bytes()), "{key}");
        }
        let allowed = get_as(&shared, Role::Analyst, "session:1", pii).await;
        assert_eq!(allowed.unwrap(), bulk(PII.as_bytes()));

        let binary = Bytes::from_static(b"\xff 9876543210");
        let reply = get_as(&shared, Role::Analyst, "notes:1", binary).await;
        assert_eq!(reply.unwrap(), bulk(BINARY_PLACEHOLDER));
    }

    #[tokio::test]
    async fn large_envelope_is_opened_and_masked_on_the_blocking_pool() {
        let (_dir, shared) = shared_with_keystore(encrypt_policy());
        let filler = "x ".repeat(BLOCKING_SCAN_BYTES);
        let value = format!("{filler}{PII}");
        let stored = stored_by_set(&shared, "user:42:big", value.as_bytes()).await;
        assert_eq!(shared.stats.blocking_scans(), 1, "sealed on the pool");

        let analyst = get_as(&shared, Role::Analyst, "user:42:big", stored).await;
        assert_eq!(
            analyst.unwrap(),
            bulk(format!("{filler}{REDACTED}").as_bytes())
        );
        assert_eq!(
            shared.stats.blocking_scans(),
            3,
            "opened, then masked, on the pool"
        );
    }

    #[tokio::test]
    async fn read_after_cache_clear_loads_the_key_from_the_keystore() {
        let (_dir, shared) = shared_with_keystore(encrypt_policy());
        let stored = stored_by_set(&shared, "user:42:note", PII.as_bytes()).await;
        shared.keystore.as_ref().unwrap().clear_cache();
        let reply = get_as(&shared, Role::Admin, "user:42:note", stored).await;
        assert_eq!(reply.unwrap(), bulk(PII.as_bytes()));
    }

    #[test]
    fn scan_reports_each_outcome() {
        let detector = Detector::new().unwrap();
        assert_eq!(scan(&detector, b"\xff"), Scan::NotUtf8);
        assert_eq!(scan(&detector, b"plain text"), Scan::Clean);
        let Scan::Redacted { text, findings } = scan(&detector, b"call 9876543210") else {
            panic!("expected a redaction");
        };
        assert_eq!(text, "call <PHONE_IN>");
        assert_eq!(findings.len(), 1);
    }
}
