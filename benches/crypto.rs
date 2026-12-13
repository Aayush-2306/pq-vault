//! Costs of the encryption path.
//!
//!     cargo bench --bench crypto
//!
//! Groups:
//! - `envelope_seal` / `envelope_open`: AES-256-GCM envelope at 100 B, 1 KiB, 64 KiB, 1 MiB.
//! - `analyst_read`: open plus detect + redact, what an analyst GET costs beyond an admin's.
//! - `keystore`: DEK lookup from the cache (hit), from redb with ML-KEM decapsulation and
//!   unwrap (miss), and `get_or_create` for a new subject (ML-KEM encapsulation, wrap, and
//!   a redb commit with fsync).
//! - `master_key_load`: Argon2id (64 MiB, t=3) plus unwrapping the seed, once per startup.
//!
//! All values are synthetic.

use std::hint::black_box;

use criterion::{BenchmarkId, Criterion, Throughput, criterion_group, criterion_main};
use pq_vault::crypto::envelope::{self, Context};
use pq_vault::crypto::{Dek, KeyId, Keystore, MasterKey};
use pq_vault::detect::Detector;
use pq_vault::mask;

const SIZES: [(&str, usize); 4] = [
    ("100B", 100),
    ("1KiB", 1024),
    ("64KiB", 64 * 1024),
    ("1MiB", 1024 * 1024),
];

/// Prose with a synthetic phone number every ~200 bytes.
fn text(size: usize) -> Vec<u8> {
    const CHUNK: &str = "The follow-up meeting covered delivery timelines and the budget \
                         review, and the notes were shared with the team on Monday. \
                         Call 98765 43210 for the agenda. ";
    CHUNK.repeat(size / CHUNK.len() + 1).as_bytes()[..size].to_vec()
}

fn bench_envelope(c: &mut Criterion) {
    let dek = Dek::generate().unwrap();
    let key_id = KeyId::generate().unwrap();
    let ctx = Context::string(b"user:42:note");

    let mut seal = c.benchmark_group("envelope_seal");
    for (name, size) in SIZES {
        let value = text(size);
        seal.throughput(Throughput::Bytes(size as u64));
        seal.bench_function(BenchmarkId::from_parameter(name), |b| {
            b.iter(|| envelope::seal(&dek, key_id, black_box(&value), &ctx).unwrap())
        });
    }
    seal.finish();

    let mut open = c.benchmark_group("envelope_open");
    for (name, size) in SIZES {
        let sealed = envelope::seal(&dek, key_id, &text(size), &ctx).unwrap();
        open.throughput(Throughput::Bytes(size as u64));
        open.bench_function(BenchmarkId::from_parameter(name), |b| {
            b.iter(|| {
                let header = envelope::parse(black_box(&sealed)).unwrap();
                envelope::open(&dek, &header, &ctx).unwrap()
            })
        });
    }
    open.finish();

    let detector = Detector::new().unwrap();
    let mut analyst = c.benchmark_group("analyst_read");
    for (name, size) in &SIZES[..3] {
        let sealed = envelope::seal(&dek, key_id, &text(*size), &ctx).unwrap();
        analyst.throughput(Throughput::Bytes(*size as u64));
        analyst.bench_function(BenchmarkId::from_parameter(name), |b| {
            b.iter(|| {
                let header = envelope::parse(black_box(&sealed)).unwrap();
                let plain = envelope::open(&dek, &header, &ctx).unwrap();
                let text = std::str::from_utf8(&plain).unwrap();
                mask::redact(text, &detector.detect(text))
            })
        });
    }
    analyst.finish();
}

fn bench_keystore(c: &mut Criterion) {
    let dir = tempfile::tempdir().unwrap();
    let keystore = Keystore::open(
        &dir.path().join("keystore.redb"),
        MasterKey::generate().unwrap(),
        10_000,
    )
    .unwrap();
    keystore.get_or_create(b"42").unwrap();

    let mut group = c.benchmark_group("keystore");
    group.bench_function("cache_hit", |b| {
        b.iter(|| keystore.cached(black_box(b"42")).unwrap())
    });
    group.bench_function("cache_miss", |b| {
        b.iter(|| {
            keystore.clear_cache();
            keystore.get(black_box(b"42")).unwrap().unwrap()
        })
    });
    let mut next = 0u64;
    group.bench_function("get_or_create_new_subject", |b| {
        b.iter(|| {
            next += 1;
            keystore
                .get_or_create(format!("new-{next}").as_bytes())
                .unwrap()
        })
    });
    group.finish();
}

fn bench_master_key(c: &mut Criterion) {
    let dir = tempfile::tempdir().unwrap();
    let path = dir.path().join("master.key");
    let passphrase = "synthetic-bench-passphrase";
    MasterKey::create(&path, passphrase).unwrap();

    let mut group = c.benchmark_group("master_key_load");
    group.sample_size(10);
    group.bench_function("argon2id_64mib_t3", |b| {
        b.iter(|| MasterKey::load(black_box(&path), passphrase).unwrap())
    });
    group.finish();
}

criterion_group!(benches, bench_envelope, bench_keystore, bench_master_key);
criterion_main!(benches);
