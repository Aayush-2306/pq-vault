//! Synthetic PII for tests and benchmarks. Never real data.
//!
//! - Aadhaar and phone digits are random, with valid checksums/shapes.
//! - Cards use the public test prefixes 4111 and 5555.
//! - Emails use the reserved `example.com` / `example.org` domains.
//!
//! [`corpus`] builds labelled records (a text plus the exact position of every PII value) for
//! measuring the detector; see `examples/eval.rs`.
//!
//! The generator is a tiny seeded xorshift so runs are reproducible. It is not
//! cryptographic and must never be used for keys.

use std::ops::RangeInclusive;

use super::aadhaar::verhoeff_check_digit;
use super::card::luhn_check_digit;
use super::{Finding, PiiKind};

/// xorshift64* pseudo-random generator.
pub struct Rng(u64);

impl Rng {
    pub fn new(seed: u64) -> Rng {
        // Mix the seed and make sure the state is never zero.
        Rng(seed.wrapping_mul(0x9E37_79B9_7F4A_7C15) | 1)
    }

    pub fn next_u64(&mut self) -> u64 {
        let mut x = self.0;
        x ^= x >> 12;
        x ^= x << 25;
        x ^= x >> 27;
        self.0 = x;
        x.wrapping_mul(0x2545_F491_4F6C_DD1D)
    }

    /// A number in `0..n`.
    pub fn below(&mut self, n: u64) -> u64 {
        self.next_u64() % n
    }

    fn digit(&mut self) -> u8 {
        self.below(10) as u8
    }

    fn letter(&mut self) -> char {
        char::from(b'A' + self.below(26) as u8)
    }

    fn pick<'a>(&mut self, items: &[&'a str]) -> &'a str {
        items[self.below(items.len() as u64) as usize]
    }
}

fn to_text(digits: &[u8]) -> String {
    digits.iter().map(|d| char::from(b'0' + d)).collect()
}

/// `payload` followed by its Verhoeff check digit, as text.
pub fn with_verhoeff(payload: &[u8]) -> String {
    let mut d = payload.to_vec();
    d.push(verhoeff_check_digit(payload));
    to_text(&d)
}

/// 12 digits, first 2–9, valid Verhoeff check digit.
pub fn aadhaar(rng: &mut Rng) -> String {
    let mut d = vec![2 + rng.below(8) as u8];
    d.extend((0..10).map(|_| rng.digit()));
    d.push(verhoeff_check_digit(&d));
    to_text(&d)
}

/// 12 digits shaped like an Aadhaar (first 2–9) whose Verhoeff check fails.
pub fn aadhaar_invalid(rng: &mut Rng) -> String {
    let mut d = vec![2 + rng.below(8) as u8];
    d.extend((0..10).map(|_| rng.digit()));
    let good = verhoeff_check_digit(&d);
    d.push((good + 1 + rng.below(9) as u8) % 10);
    to_text(&d)
}

/// 16-digit card with a public test prefix and a valid Luhn check digit.
pub fn card(rng: &mut Rng) -> String {
    let prefix: &[u8] = if rng.below(2) == 0 {
        &[4, 1, 1, 1]
    } else {
        &[5, 5, 5, 5]
    };
    let mut d = prefix.to_vec();
    d.extend((0..11).map(|_| rng.digit()));
    d.push(luhn_check_digit(&d));
    to_text(&d)
}

/// Card of `len` digits starting with 4, valid Luhn.
pub fn card_with_len(rng: &mut Rng, len: usize) -> String {
    let mut d = vec![4];
    d.extend((0..len - 2).map(|_| rng.digit()));
    d.push(luhn_check_digit(&d));
    to_text(&d)
}

/// PAN: `[A-Z]{3}[ABCFGHJLPT][A-Z][0-9]{4}[A-Z]`.
pub fn pan(rng: &mut Rng) -> String {
    let mut s = String::with_capacity(10);
    (0..3).for_each(|_| s.push(rng.letter()));
    s.push_str(rng.pick(&["A", "B", "C", "F", "G", "H", "J", "L", "P", "T"]));
    s.push(rng.letter());
    (0..4).for_each(|_| s.push(char::from(b'0' + rng.digit())));
    s.push(rng.letter());
    s
}

/// Indian mobile: `[6-9]` followed by 9 digits.
pub fn phone(rng: &mut Rng) -> String {
    let mut d = vec![6 + rng.below(4) as u8];
    d.extend((0..9).map(|_| rng.digit()));
    to_text(&d)
}

/// Email on a reserved domain.
pub fn email(rng: &mut Rng) -> String {
    let name = rng.pick(&["test", "demo", "sample", "user"]);
    let domain = rng.pick(&["example.com", "example.org", "mail.example.com"]);
    format!("{name}.{}@{domain}", rng.below(100_000))
}

const WORDS: &[&str] = &[
    "the", "customer", "called", "about", "order", "delivery", "refund", "account", "please",
    "update", "status", "on", "friday", "ticket", "resolved", "with", "note", "and", "for",
    "invoice", "shipped", "pending", "review", "agent",
];

/// About `size` bytes of prose with one PII item (cycling through all kinds and formats)
/// every 20 words.
pub fn text(size: usize, seed: u64) -> String {
    let mut rng = Rng::new(seed);
    let mut out = String::with_capacity(size + 64);
    let mut n = 0u64;
    while out.len() < size {
        n += 1;
        if n.is_multiple_of(20) {
            let item = match (n / 20) % 7 {
                0 => aadhaar(&mut rng),
                1 => {
                    let a = aadhaar(&mut rng);
                    format!("{} {} {}", &a[..4], &a[4..8], &a[8..])
                }
                2 => card(&mut rng),
                3 => pan(&mut rng),
                4 => phone(&mut rng),
                5 => {
                    let p = phone(&mut rng);
                    format!("+91 {}-{}", &p[..5], &p[5..])
                }
                _ => email(&mut rng),
            };
            out.push_str(&item);
        } else {
            out.push_str(rng.pick(WORDS));
        }
        out.push_str(if n.is_multiple_of(13) { ". " } else { " " });
    }
    out
}

/// About `size` bytes designed to make the detectors work hard: long runs of short digit
/// groups separated by single spaces (every position looks like the start of a card, an
/// Aadhaar or a phone), plus many Aadhaar-shaped numbers that fail Verhoeff.
pub fn adversarial(size: usize, seed: u64) -> String {
    let mut rng = Rng::new(seed);
    let mut out = String::with_capacity(size + 64);
    while out.len() < size {
        if rng.below(4) == 0 {
            let a = aadhaar_invalid(&mut rng);
            out.push_str(&format!("{} {} {}", &a[..4], &a[4..8], &a[8..]));
        } else {
            for _ in 0..1 + rng.below(6) {
                out.push(char::from(b'0' + rng.digit()));
            }
        }
        out.push(' ');
    }
    out
}

/// What a labelled record is for.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Group {
    /// PII in formats the patterns are designed to find.
    Positive,
    /// No PII, only something that looks like it.
    HardNegative(&'static str),
    /// A documented limit of the detector (see `docs/threat-model.md`): PII it is expected
    /// to miss, or a harmless number it is expected to flag.
    KnownLimit(&'static str),
}

/// A text and the PII in it, sorted by position.
#[derive(Debug, Clone, PartialEq)]
pub struct Labelled {
    pub text: String,
    pub expected: Vec<Finding>,
    pub group: Group,
}

impl Labelled {
    fn empty(group: Group) -> Labelled {
        Labelled {
            text: String::new(),
            expected: Vec::new(),
            group,
        }
    }

    /// Append `template` with its first `{}` replaced by `value`. With a `kind`, the value
    /// is labelled as PII of that kind.
    fn push(&mut self, template: &str, kind: Option<PiiKind>, value: &str) {
        let (before, after) = template.split_once("{}").unwrap_or((template, ""));
        self.text.push_str(before);
        let start = self.text.len();
        self.text.push_str(value);
        let end = self.text.len();
        self.text.push_str(after);
        if let Some(kind) = kind {
            self.expected.push(Finding { kind, start, end });
        }
    }
}

/// Makes one random value.
type Generator = fn(&mut Rng) -> String;

/// `digits` in groups of four joined by `sep`.
fn grouped(digits: &str, sep: &str) -> String {
    let mut out = String::with_capacity(digits.len() * 2);
    for (i, c) in digits.chars().enumerate() {
        if i > 0 && i % 4 == 0 {
            out.push_str(sep);
        }
        out.push(c);
    }
    out
}

/// `n` random digits, the first one in `first`.
fn number(rng: &mut Rng, n: usize, first: RangeInclusive<u8>) -> String {
    let choices = u64::from(first.end() - first.start()) + 1;
    let mut d = vec![first.start() + rng.below(choices) as u8];
    d.extend((1..n).map(|_| rng.digit()));
    to_text(&d)
}

/// A value of `kind` in one of the formats its pattern documents as supported.
fn formatted(rng: &mut Rng, kind: PiiKind) -> String {
    match kind {
        PiiKind::Aadhaar => grouped(&aadhaar(rng), rng.pick(&["", " ", "-"])),
        PiiKind::Card => {
            let digits = match rng.below(4) {
                0 => card_with_len(rng, 13),
                1 => card_with_len(rng, 19),
                _ => card(rng),
            };
            grouped(&digits, rng.pick(&["", " ", "-"]))
        }
        PiiKind::Pan => pan(rng),
        PiiKind::Phone => {
            let digits = phone(rng);
            let prefix = rng.pick(&["", "", "+91", "+91 ", "+91-", "91", "91 ", "91-", "0"]);
            let sep = rng.pick(&["", " ", "-"]);
            format!("{prefix}{}{sep}{}", &digits[..5], &digits[5..])
        }
        PiiKind::Email => email(rng),
    }
}

/// Surroundings for a PII value. None contains a digit, so the only numbers in a positive
/// record are the labelled ones.
const CONTEXTS: &[&str] = &[
    "customer shared {} on the call",
    "please update the record to {}.",
    "({}) was verified",
    "{\"contact\": \"{}\"}",
    "value={};status=open",
    "note: {}, see ticket",
    "ग्राहक{}सत्यापित",
    "{}",
    // Not used for emails: `_` is part of an address, so the label would be wrong.
    "acct_{}_old",
];

/// A record with one to three PII values of random kinds.
fn positive(rng: &mut Rng) -> Labelled {
    let mut record = Labelled::empty(Group::Positive);
    for i in 0..1 + rng.below(3) {
        if i > 0 {
            record.text.push_str(" and then ");
        }
        let kind = PiiKind::ALL[rng.below(PiiKind::ALL.len() as u64) as usize];
        let contexts = match kind {
            PiiKind::Email => &CONTEXTS[..CONTEXTS.len() - 1],
            _ => CONTEXTS,
        };
        let value = formatted(rng, kind);
        record.push(rng.pick(contexts), Some(kind), &value);
    }
    record
}

/// Values that look like PII but aren't.
const HARD_NEGATIVES: &[(&str, Generator)] = &[
    ("13-digit millisecond timestamp", |rng| {
        // September 2020 to May 2033.
        (1_600_000_000_000 + rng.below(400_000_000_000)).to_string()
    }),
    ("Order ID with a letter prefix", |rng| {
        let prefix = rng.pick(&["ORD", "INV-", "SO/", "PO_"]);
        let len = 7 + rng.below(3) as usize;
        format!("{prefix}{}", number(rng, len, 0..=9))
    }),
    ("14–16 digit numeric order ID", |rng| {
        let len = 14 + rng.below(3) as usize;
        number(rng, len, 1..=9)
    }),
    ("12-digit number failing Verhoeff", aadhaar_invalid),
    ("10-digit number starting with 0–5", |rng| {
        number(rng, 10, 0..=5)
    }),
];

const NEGATIVE_CONTEXTS: &[&str] = &[
    "event {} was logged by the worker",
    "reference {}, please check",
    "{\"id\": {}}",
    "id={};status=open",
    "{}",
];

/// `n` labelled records: 60% with PII, then 40% hard negatives, split evenly over
/// [`HARD_NEGATIVES`]. The same seed always gives the same records.
pub fn corpus(seed: u64, n: usize) -> Vec<Labelled> {
    let mut rng = Rng::new(seed);
    let positives = n * 6 / 10;
    let mut records: Vec<Labelled> = (0..positives).map(|_| positive(&mut rng)).collect();
    for i in 0..n - positives {
        let (name, generate) = HARD_NEGATIVES[i % HARD_NEGATIVES.len()];
        let value = generate(&mut rng);
        let mut record = Labelled::empty(Group::HardNegative(name));
        record.push(rng.pick(NEGATIVE_CONTEXTS), None, &value);
        records.push(record);
    }
    records
}

/// The documented limits: name, the kind it really is (`None` if it isn't PII), the
/// surrounding text, and the value.
const KNOWN_LIMITS: &[(&str, Option<PiiKind>, &str, Generator)] = &[
    (
        "PAN in lower case",
        Some(PiiKind::Pan),
        "PAN is {}",
        |rng| pan(rng).to_ascii_lowercase(),
    ),
    (
        "Phone grouped 3-3-4",
        Some(PiiKind::Phone),
        "call {} today",
        |rng| {
            let p = phone(rng);
            format!("{} {} {}", &p[..3], &p[3..6], &p[6..])
        },
    ),
    (
        "Phone in Devanagari digits",
        Some(PiiKind::Phone),
        "call {} today",
        |rng| {
            let digits = ['०', '१', '२', '३', '४', '५', '६', '७', '८', '९'];
            let p = phone(rng);
            p.bytes().map(|b| digits[usize::from(b - b'0')]).collect()
        },
    ),
    (
        "Phone glued to letters",
        Some(PiiKind::Phone),
        "see ref{} today",
        phone,
    ),
    (
        "Aadhaar separated by dots",
        Some(PiiKind::Aadhaar),
        "Aadhaar {} given",
        |rng| grouped(&aadhaar(rng), "."),
    ),
    (
        "10-digit reference number starting with 6–9",
        None,
        "reference {}, please check",
        |rng| number(rng, 10, 6..=9),
    ),
];

/// `per_case` records for each documented limit. Kept apart from [`corpus`], so they never
/// blend into its numbers.
pub fn known_limits(seed: u64, per_case: usize) -> Vec<Labelled> {
    let mut rng = Rng::new(seed);
    let mut records = Vec::new();
    for &(name, kind, template, generate) in KNOWN_LIMITS {
        for _ in 0..per_case {
            let mut record = Labelled::empty(Group::KnownLimit(name));
            let value = generate(&mut rng);
            record.push(template, kind, &value);
            records.push(record);
        }
    }
    records
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn same_seed_same_output() {
        assert_eq!(text(2000, 42), text(2000, 42));
        assert_ne!(text(2000, 42), text(2000, 43));
    }

    #[test]
    fn shapes() {
        let mut rng = Rng::new(5);
        assert_eq!(aadhaar(&mut rng).len(), 12);
        assert_eq!(card(&mut rng).len(), 16);
        assert_eq!(card_with_len(&mut rng, 13).len(), 13);
        assert_eq!(pan(&mut rng).len(), 10);
        assert_eq!(phone(&mut rng).len(), 10);
        assert!(email(&mut rng).contains("@"));
        let adv = adversarial(10_000, 1);
        assert!(adv.len() >= 10_000);
        assert!(adv.bytes().all(|b| b.is_ascii_digit() || b == b' '));
    }

    #[test]
    fn corpus_is_reproducible_and_has_the_documented_mix() {
        let records = corpus(7, 1000);
        assert_eq!(records, corpus(7, 1000));
        assert_ne!(records, corpus(8, 1000));
        assert_eq!(records.len(), 1000);
        let positives = records.iter().filter(|r| r.group == Group::Positive);
        assert_eq!(positives.count(), 600);
        for (name, _) in HARD_NEGATIVES {
            let group = Group::HardNegative(name);
            assert_eq!(records.iter().filter(|r| r.group == group).count(), 80);
        }
    }

    #[test]
    fn labels_point_at_the_generated_values() {
        for record in corpus(9, 2000) {
            let mut end = 0;
            for f in &record.expected {
                assert!(f.start >= end, "sorted, no overlap: {record:?}");
                end = f.end;
                let value = &record.text[f.start..f.end];
                let digits = value.bytes().filter(u8::is_ascii_digit).count();
                match f.kind {
                    PiiKind::Aadhaar => assert_eq!(digits, 12),
                    PiiKind::Card => assert!((13..=19).contains(&digits)),
                    PiiKind::Phone => assert!((10..=12).contains(&digits)),
                    PiiKind::Pan => assert_eq!(value.len(), 10),
                    PiiKind::Email => assert!(value.contains("@")),
                }
            }
            let labelled = !record.expected.is_empty();
            assert_eq!(labelled, record.group == Group::Positive, "{record:?}");
        }
    }

    #[test]
    fn digits_in_a_positive_record_are_always_labelled() {
        for record in corpus(10, 2000) {
            let inside = |i| {
                record
                    .expected
                    .iter()
                    .any(|f| (f.start..f.end).contains(&i))
            };
            let stray = record.text.bytes().enumerate();
            let mut stray = stray.filter(|(i, b)| b.is_ascii_digit() && !inside(*i));
            assert!(record.group != Group::Positive || stray.next().is_none());
        }
    }

    #[test]
    fn known_limits_cover_every_case() {
        let records = known_limits(3, 5);
        assert_eq!(records.len(), KNOWN_LIMITS.len() * 5);
        assert!(records.iter().all(|r| !r.text.contains("{}")));
    }
}
