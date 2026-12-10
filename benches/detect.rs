//! Detector throughput on 1 MiB of synthetic text, reported in bytes per second.
//!
//!     cargo bench --bench detect --features synthetic
//!
//! Cases:
//! - `prose_with_pii`: prose with a PII value (in one of several formats) every 20 words.
//! - `prose_without_pii`: the same kind of prose with no PII, the common case.
//! - `adversarial`: short digit groups separated by single spaces plus many spaced
//!   12-digit numbers that fail Verhoeff. Every group starts a candidate that the regex
//!   and the checksum must reject, so this is close to the worst case for the detector.
//! - `detect_and_redact`: the full write-path cost for `prose_with_pii`.

use std::hint::black_box;

use criterion::{Criterion, Throughput, criterion_group, criterion_main};
use pq_vault::detect::{Detector, synthetic};
use pq_vault::mask;

const SIZE: usize = 1024 * 1024;

fn prose_without_pii(size: usize) -> String {
    const SENTENCE: &str = "The quarterly report was shared with the review team on Monday, \
                            and the follow-up meeting covered delivery timelines and budget. ";
    SENTENCE.repeat(size / SENTENCE.len() + 1)[..size].to_string()
}

fn bench_detect(c: &mut Criterion) {
    let detector = Detector::new().expect("patterns compile");
    let cases = [
        ("prose_with_pii", synthetic::text(SIZE, 1)),
        ("prose_without_pii", prose_without_pii(SIZE)),
        ("adversarial", synthetic::adversarial(SIZE, 2)),
    ];

    let mut group = c.benchmark_group("detect_1mib");
    group.sample_size(20);
    for (name, text) in &cases {
        group.throughput(Throughput::Bytes(text.len() as u64));
        group.bench_function(*name, |b| b.iter(|| detector.detect(black_box(text))));
    }

    let text = &cases[0].1;
    group.throughput(Throughput::Bytes(text.len() as u64));
    group.bench_function("detect_and_redact", |b| {
        b.iter(|| {
            let findings = detector.detect(black_box(text));
            mask::redact(text, &findings)
        })
    });
    group.finish();
}

criterion_group!(benches, bench_detect);
criterion_main!(benches);
