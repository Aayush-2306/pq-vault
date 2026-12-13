//! Make a write command's value safe before it is forwarded (SET and HSET).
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
//! Logs carry the number of findings per kind only, never the matched text, the value or
//! the key.

use std::sync::Arc;
use std::sync::atomic::{AtomicU64, Ordering};

use bytes::Bytes;
use tracing::{debug, error};

use super::{Command, Shared};
use crate::crypto::envelope::{self, Context};
use crate::crypto::{CryptoError, Keystore, SubjectKey};
use crate::detect::{Detector, Finding, PiiKind};
use crate::error::ReplyError;
use crate::mask;
use crate::policy::Action;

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

    /// Values over [`BLOCKING_SCAN_BYTES`], scanned or sealed on tokio's blocking pool.
    pub fn blocking_scans(&self) -> u64 {
        self.blocking_scans.load(Ordering::Relaxed)
    }

    /// Values stored as envelopes under an `encrypt` rule.
    pub fn values_encrypted(&self) -> u64 {
        self.values_encrypted.load(Ordering::Relaxed)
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

    /// The envelope context: where the value is stored, bound into its AAD.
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
async fn blocking<T: Send + 'static>(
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
fn crypto_failure(command: &str, e: &CryptoError) -> ReplyError {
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
        use crate::policy::Policy;
        Policy::for_tests(
            Action::Allow,
            &[
                ("user:", Action::Encrypt, Some("user:{id}:")),
                ("user_", Action::Encrypt, Some("user_{id}")),
                ("notes:", Action::Redact, None),
            ],
        )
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
