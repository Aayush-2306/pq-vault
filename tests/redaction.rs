//! PII redaction through the proxy, against the fake upstream. No Docker needed.
//!
//! Every value here is synthetic: the Aadhaar and card numbers are made-up numbers with
//! valid checksums, the email uses the reserved example.com domain.

mod common;

use common::*;
use pq_vault::policy::Policy;

const ONE_MIB: usize = 1024 * 1024;

const POLICY: &str = r#"
    default_action = "allow"

    [[rules]]
    prefix = "user:"
    action = "redact"
"#;

/// Each PII value on its own, so tests can check none of them reached the upstream.
const AADHAAR: &str = "2345 6789 0124";
const CARD: &str = "4111 1111 1111 1111";
const PAN: &str = "ABCPE1234F";
const PHONE: &str = "+91 98765 43210";
const EMAIL: &str = "test.user@example.com";
const ORIGINALS: [&str; 5] = [AADHAAR, CARD, PAN, PHONE, EMAIL];

fn note() -> String {
    format!("Aadhaar {AADHAAR}, card {CARD}, PAN {PAN}, call {PHONE}, mail {EMAIL}.")
}

const REDACTED_NOTE: &str =
    "Aadhaar <IN_AADHAAR>, card <CARD>, PAN <IN_PAN>, call <PHONE_IN>, mail <EMAIL>.";

async fn start() -> (FakeUpstream, Client) {
    let fake = FakeUpstream::start().await;
    let policy = Policy::from_toml_str(POLICY).unwrap();
    let proxy = start_proxy_with(config(fake.addr, ONE_MIB), policy).await;
    (fake, Client::admin(proxy).await)
}

/// No argument of any command the upstream received contains an original PII value.
fn assert_no_pii_reached(fake: &FakeUpstream) {
    for command in fake.received() {
        for arg in &command {
            for pii in ORIGINALS {
                assert!(!arg.contains(pii), "upstream received original PII");
            }
        }
    }
}

#[tokio::test]
async fn set_under_redact_prefix_stores_placeholders() {
    let (fake, mut c) = start().await;

    assert_eq!(
        c.call(&["SET", "user:42:note", &note()]).await,
        simple("OK")
    );
    assert_eq!(c.call(&["GET", "user:42:note"]).await, bulk(REDACTED_NOTE));
    assert_eq!(
        fake.received()[0],
        vec!["SET", "user:42:note", REDACTED_NOTE]
    );
    assert_no_pii_reached(&fake);
}

#[tokio::test]
async fn set_keeps_its_ttl_option() {
    let (fake, mut c) = start().await;

    assert_eq!(
        c.call(&["SET", "user:1:note", &note(), "EX", "60"]).await,
        simple("OK")
    );
    assert_eq!(
        fake.received()[0],
        vec!["SET", "user:1:note", REDACTED_NOTE, "EX", "60"]
    );
}

#[tokio::test]
async fn hset_under_redact_namespace_stores_placeholders() {
    let (fake, mut c) = start().await;

    let reply = c.call(&["HSET", "user:42", "note", &note()]).await;
    assert_eq!(reply, redis_protocol::resp2::types::BytesFrame::Integer(1));
    assert_eq!(
        c.call(&["HGET", "user:42", "note"]).await,
        bulk(REDACTED_NOTE)
    );
    assert_no_pii_reached(&fake);
}

#[tokio::test]
async fn allow_prefix_stores_value_unchanged() {
    let (fake, mut c) = start().await;

    let value = note();
    assert_eq!(c.call(&["SET", "session:9", &value]).await, simple("OK"));
    assert_eq!(c.call(&["GET", "session:9"]).await, bulk(&value));
    assert_eq!(fake.received()[0], vec!["SET", "session:9", value.as_str()]);
}

#[tokio::test]
async fn value_without_pii_is_stored_unchanged() {
    let (fake, mut c) = start().await;

    let value = "order 12 shipped on 2026-01-15";
    assert_eq!(c.call(&["SET", "user:3:status", value]).await, simple("OK"));
    assert_eq!(fake.received()[0], vec!["SET", "user:3:status", value]);
}

/// Over 64 KiB, the scan runs on tokio's blocking pool. The result must be the same.
#[tokio::test]
async fn large_value_is_redacted() {
    let (fake, mut c) = start().await;

    let filler = "lorem ipsum ".repeat(8 * 1024); // ~96 KiB
    let value = format!("{filler}{}", note());
    assert!(value.len() > 64 * 1024);

    assert_eq!(c.call(&["SET", "user:5:big", &value]).await, simple("OK"));
    assert_eq!(
        c.call(&["GET", "user:5:big"]).await,
        bulk(&format!("{filler}{REDACTED_NOTE}"))
    );
    assert_no_pii_reached(&fake);
}

/// A value that isn't UTF-8 can't be scanned as text: it is forwarded byte for byte.
#[tokio::test]
async fn non_utf8_value_passes_through_unchanged() {
    let (fake, mut c) = start().await;

    let value: &[u8] = b"\xff\xfe 9876543210";
    assert_eq!(
        c.call_raw(&[b"SET", b"user:8:blob", value]).await,
        simple("OK")
    );
    assert_eq!(fake.received_raw()[0][2], value);
    let reply = c.call_raw(&[b"GET", b"user:8:blob"]).await;
    assert_eq!(
        reply,
        redis_protocol::resp2::types::BytesFrame::BulkString(bytes::Bytes::from_static(value))
    );
}
