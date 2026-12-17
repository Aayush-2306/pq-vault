//! Measures the detector on labelled synthetic records and writes a Markdown report.
//!
//!     cargo run --release --example eval --features synthetic
//!
//! The report goes to `bench/results/phase5-eval.md`. The records come from a fixed seed and
//! the report holds no date or machine, so the output only changes when the detector or the
//! generator does. CI runs this and fails if the committed report is out of date.
//!
//! A value counts as found only if both its kind and its exact position are right. A partly
//! covered value, or one reported as another kind, is a false negative for the expected kind
//! *and* a false positive for the reported one.

use std::collections::BTreeMap;
use std::fmt::Write as _;
use std::path::Path;

use anyhow::Context;
use pq_vault::detect::synthetic::{self, Group, Labelled};
use pq_vault::detect::{Detector, Finding, PiiKind};

const SEED: u64 = 2026;
const RECORDS: usize = 10_000;
const LIMIT_RECORDS: usize = 500;

/// Counts for one kind of PII.
#[derive(Debug, Default, Clone, Copy, PartialEq)]
struct Counts {
    true_pos: usize,
    false_pos: usize,
    false_neg: usize,
}

impl Counts {
    fn precision(&self) -> f64 {
        ratio(self.true_pos, self.true_pos + self.false_pos)
    }

    fn recall(&self) -> f64 {
        ratio(self.true_pos, self.true_pos + self.false_neg)
    }

    fn f1(&self) -> f64 {
        // The same as the harmonic mean of precision and recall.
        ratio(
            2 * self.true_pos,
            2 * self.true_pos + self.false_pos + self.false_neg,
        )
    }

    fn add(&mut self, other: &Counts) {
        self.true_pos += other.true_pos;
        self.false_pos += other.false_pos;
        self.false_neg += other.false_neg;
    }
}

/// `part / whole`, or 0 when there is nothing to divide by.
fn ratio(part: usize, whole: usize) -> f64 {
    if whole == 0 {
        0.0
    } else {
        part as f64 / whole as f64
    }
}

/// Results over a set of records.
#[derive(Debug, Default)]
struct Scores {
    kinds: BTreeMap<PiiKind, Counts>,
    /// (expected kind, reported kind) → number of values reported as the wrong kind.
    wrong_kind: BTreeMap<(PiiKind, PiiKind), usize>,
    /// Right kind, wrong position.
    wrong_span: usize,
    /// Nothing reported anywhere on the value.
    missed: usize,
}

impl Scores {
    fn record(&mut self, expected: &[Finding], found: &[Finding]) {
        for f in found {
            let counts = self.kinds.entry(f.kind).or_default();
            if expected.contains(f) {
                counts.true_pos += 1;
            } else {
                counts.false_pos += 1;
            }
        }
        for e in expected.iter().filter(|e| !found.contains(e)) {
            self.kinds.entry(e.kind).or_default().false_neg += 1;
            let mut overlapping = found.iter().filter(|f| f.start < e.end && e.start < f.end);
            match overlapping.next() {
                None => self.missed += 1,
                Some(f) if f.kind == e.kind => self.wrong_span += 1,
                Some(f) => *self.wrong_kind.entry((e.kind, f.kind)).or_default() += 1,
            }
        }
    }

    fn total(&self) -> Counts {
        let mut total = Counts::default();
        self.kinds.values().for_each(|c| total.add(c));
        total
    }
}

/// Per group name, in order of first appearance: records, and records with any finding.
fn flagged(
    records: &[Labelled],
    detector: &Detector,
    name_of: fn(Group) -> Option<&'static str>,
) -> Vec<(&'static str, usize, usize, String)> {
    let mut rows: Vec<(&'static str, usize, usize, BTreeMap<PiiKind, usize>)> = Vec::new();
    for record in records {
        let Some(name) = name_of(record.group) else {
            continue;
        };
        let found = detector.detect(&record.text);
        let i = rows.iter().position(|r| r.0 == name).unwrap_or_else(|| {
            rows.push((name, 0, 0, BTreeMap::new()));
            rows.len() - 1
        });
        let row = &mut rows[i];
        row.1 += 1;
        row.2 += usize::from(!found.is_empty());
        for f in &found {
            *row.3.entry(f.kind).or_default() += 1;
        }
    }
    rows.into_iter()
        .map(|(name, n, hits, kinds)| (name, n, hits, kinds_text(&kinds)))
        .collect()
}

fn kinds_text(kinds: &BTreeMap<PiiKind, usize>) -> String {
    if kinds.is_empty() {
        return "–".into();
    }
    let parts: Vec<String> = kinds
        .iter()
        .map(|(kind, n)| format!("{} ({n})", label(*kind)))
        .collect();
    parts.join(", ")
}

fn label(kind: PiiKind) -> &'static str {
    match kind {
        PiiKind::Aadhaar => "Aadhaar",
        PiiKind::Pan => "PAN",
        PiiKind::Card => "Card",
        PiiKind::Phone => "Indian mobile",
        PiiKind::Email => "Email",
    }
}

fn percent(x: f64) -> String {
    format!("{:.2}%", x * 100.0)
}

fn report(detector: &Detector) -> Result<String, std::fmt::Error> {
    let records = synthetic::corpus(SEED, RECORDS);
    let limits = synthetic::known_limits(SEED, LIMIT_RECORDS);
    let mut scores = Scores::default();
    for r in &records {
        scores.record(&r.expected, &detector.detect(&r.text));
    }
    let values: usize = records.iter().map(|r| r.expected.len()).sum();
    let positives = records.iter().filter(|r| !r.expected.is_empty()).count();

    let mut out = String::new();
    write!(
        out,
        "# Phase 5: detection evaluation

**What this measures: whether the patterns work as designed. It does not show how well they
would do on real-world data.** The records are synthetic, and the generator follows the same
format rules as the patterns, so high recall is expected. Real text has typos, unusual
formats and PII no pattern covers (names, addresses). Precision also depends on how many
hard negatives the test contains, and which ones.

- Command: `cargo run --release --example eval --features synthetic`
- Data: {RECORDS} records from a fixed seed ({SEED}): {positives} with PII ({values} values) and
  {} hard negatives. Generator: `src/detect/synthetic.rs`.
- A value counts as found only if its kind **and** its exact position are right. A value
  reported as the wrong kind counts against both kinds.

## Precision, recall and F1

False positives include those from the hard negatives.

| Kind | Values | TP | FP | FN | Precision | Recall | F1 |
|---|---:|---:|---:|---:|---:|---:|---:|
",
        RECORDS - positives
    )?;
    for kind in PiiKind::ALL {
        let counts = scores.kinds.get(&kind).copied().unwrap_or_default();
        write_counts(&mut out, label(kind), &counts)?;
    }
    write_counts(&mut out, "**All**", &scores.total())?;

    write!(
        out,
        "
## Values reported as the wrong kind

| Expected | Reported as | Count |
|---|---|---:|
"
    )?;
    for ((expected, reported), n) in &scores.wrong_kind {
        writeln!(out, "| {} | {} | {n} |", label(*expected), label(*reported))?;
    }
    if scores.wrong_kind.is_empty() {
        writeln!(out, "| none | | 0 |")?;
    }
    write!(
        out,
        "
The value is still redacted in these cases, with another kind's placeholder. Other values
not found: {} with the right kind but the wrong position, and {} missed completely.

A phone written as `91` plus ten digits has the shape of an Aadhaar number (12 digits, first
digit 2–9). About 1 in 10 also passes the Verhoeff check by chance, and Aadhaar wins overlaps
because it has a checksum.

## False positives on hard negatives

None of these records contains PII.

| Hard negative | Records | Flagged | False-positive rate | Reported as |
|---|---:|---:|---:|---|
",
        scores.wrong_span, scores.missed
    )?;
    let negatives = flagged(&records, detector, |g| match g {
        Group::HardNegative(name) => Some(name),
        _ => None,
    });
    let (n, hits) = negatives
        .iter()
        .fold((0, 0), |(n, hits), r| (n + r.1, hits + r.2));
    for (name, n, hits, kinds) in &negatives {
        let rate = percent(ratio(*hits, *n));
        writeln!(out, "| {name} | {n} | {hits} | {rate} | {kinds} |")?;
    }
    let rate = percent(ratio(hits, n));
    writeln!(out, "| **All** | {n} | {hits} | {rate} | |")?;

    write!(
        out,
        "
- **Numeric order IDs:** Luhn accepts about 1 in 10 random numbers, and a card must start
  with 2–6 or 8, so roughly 1 in 15 is taken for a card.
- **12-digit numbers failing Verhoeff:** the few flagged ones start with `91` followed by
  6–9, which is also a valid way to write a mobile number.

## Known limits

Measured separately and **not** part of the numbers above. These are the documented gaps
(`docs/threat-model.md`). For PII, a low detection rate is the limit; for the last row,
which isn't PII, a high one is.

| Case | PII? | Records | Detected | Rate |
|---|---|---:|---:|---:|
"
    )?;
    let rows = flagged(&limits, detector, |g| match g {
        Group::KnownLimit(name) => Some(name),
        _ => None,
    });
    for (name, n, hits, _) in rows {
        let pii = limits
            .iter()
            .any(|r| r.group == Group::KnownLimit(name) && !r.expected.is_empty());
        let pii = if pii { "yes" } else { "no" };
        let rate = percent(ratio(hits, n));
        writeln!(out, "| {name} | {pii} | {n} | {hits} | {rate} |")?;
    }
    Ok(out)
}

fn write_counts(out: &mut String, name: &str, c: &Counts) -> std::fmt::Result {
    writeln!(
        out,
        "| {name} | {} | {} | {} | {} | {} | {} | {} |",
        c.true_pos + c.false_neg,
        c.true_pos,
        c.false_pos,
        c.false_neg,
        percent(c.precision()),
        percent(c.recall()),
        percent(c.f1()),
    )
}

fn main() -> anyhow::Result<()> {
    let detector = Detector::new().context("compiling PII detector patterns")?;
    let text = report(&detector)?;
    let path = Path::new(env!("CARGO_MANIFEST_DIR"))
        .join("bench")
        .join("results")
        .join("phase5-eval.md");
    std::fs::write(&path, &text).with_context(|| format!("writing {}", path.display()))?;
    println!("{text}\nWritten to {}", path.display());
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    fn finding(kind: PiiKind, start: usize, end: usize) -> Finding {
        Finding { kind, start, end }
    }

    fn score(expected: &[Finding], found: &[Finding]) -> Scores {
        let mut scores = Scores::default();
        scores.record(expected, found);
        scores
    }

    #[test]
    fn an_exact_match_is_a_true_positive() {
        let f = [finding(PiiKind::Pan, 3, 13)];
        let s = score(&f, &f);
        assert_eq!(s.total().true_pos, 1);
        assert_eq!((s.total().precision(), s.total().recall()), (1.0, 1.0));
    }

    #[test]
    fn a_partial_match_counts_against_both_precision_and_recall() {
        let s = score(
            &[finding(PiiKind::Phone, 0, 13)],
            &[finding(PiiKind::Phone, 3, 13)],
        );
        let c = s.kinds[&PiiKind::Phone];
        assert_eq!((c.true_pos, c.false_pos, c.false_neg), (0, 1, 1));
        assert_eq!((s.wrong_span, s.missed), (1, 0));
        assert!(s.wrong_kind.is_empty());
    }

    #[test]
    fn a_wrong_kind_counts_against_both_kinds() {
        let s = score(
            &[finding(PiiKind::Phone, 0, 12)],
            &[finding(PiiKind::Aadhaar, 0, 12)],
        );
        assert_eq!(s.kinds[&PiiKind::Phone].false_neg, 1);
        assert_eq!(s.kinds[&PiiKind::Aadhaar].false_pos, 1);
        assert_eq!(s.wrong_kind[&(PiiKind::Phone, PiiKind::Aadhaar)], 1);
    }

    #[test]
    fn a_miss_and_a_false_alarm_are_counted() {
        let s = score(&[finding(PiiKind::Email, 0, 9)], &[]);
        assert_eq!((s.missed, s.total().false_neg), (1, 1));
        let s = score(&[], &[finding(PiiKind::Card, 0, 16)]);
        assert_eq!(s.total().false_pos, 1);
    }

    #[test]
    fn f1_is_the_harmonic_mean() {
        let c = Counts {
            true_pos: 6,
            false_pos: 2,
            false_neg: 4,
        };
        let (p, r) = (c.precision(), c.recall());
        assert!((c.f1() - 2.0 * p * r / (p + r)).abs() < 1e-12);
        assert_eq!(Counts::default().f1(), 0.0);
    }
}
