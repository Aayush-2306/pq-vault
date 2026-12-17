# Phase 5: detection evaluation

**What this measures: whether the patterns work as designed. It does not show how well they
would do on real-world data.** The records are synthetic, and the generator follows the same
format rules as the patterns, so high recall is expected. Real text has typos, unusual
formats and PII no pattern covers (names, addresses). Precision also depends on how many
hard negatives the test contains, and which ones.

- Command: `cargo run --release --example eval --features synthetic`
- Data: 10000 records from a fixed seed (2026): 6000 with PII (12134 values) and
  4000 hard negatives. Generator: `src/detect/synthetic.rs`.
- A value counts as found only if its kind **and** its exact position are right. A value
  reported as the wrong kind counts against both kinds.

## Precision, recall and F1

False positives include those from the hard negatives.

| Kind | Values | TP | FP | FN | Precision | Recall | F1 |
|---|---:|---:|---:|---:|---:|---:|---:|
| Aadhaar | 2423 | 2423 | 19 | 0 | 99.22% | 100.00% | 99.61% |
| PAN | 2490 | 2490 | 0 | 0 | 100.00% | 100.00% | 100.00% |
| Card | 2339 | 2339 | 51 | 0 | 97.87% | 100.00% | 98.92% |
| Indian mobile | 2423 | 2404 | 3 | 19 | 99.88% | 99.22% | 99.54% |
| Email | 2459 | 2459 | 0 | 0 | 100.00% | 100.00% | 100.00% |
| **All** | 12134 | 12115 | 73 | 19 | 99.40% | 99.84% | 99.62% |

## Values reported as the wrong kind

| Expected | Reported as | Count |
|---|---|---:|
| Indian mobile | Aadhaar | 19 |

The value is still redacted in these cases, with another kind's placeholder. Other values
not found: 0 with the right kind but the wrong position, and 0 missed completely.

A phone written as `91` plus ten digits has the shape of an Aadhaar number (12 digits, first
digit 2–9). About 1 in 10 also passes the Verhoeff check by chance, and Aadhaar wins overlaps
because it has a checksum.

## False positives on hard negatives

None of these records contains PII.

| Hard negative | Records | Flagged | False-positive rate | Reported as |
|---|---:|---:|---:|---|
| 13-digit millisecond timestamp | 800 | 0 | 0.00% | – |
| Order ID with a letter prefix | 800 | 0 | 0.00% | – |
| 14–16 digit numeric order ID | 800 | 51 | 6.38% | Card (51) |
| 12-digit number failing Verhoeff | 800 | 3 | 0.38% | Indian mobile (3) |
| 10-digit number starting with 0–5 | 800 | 0 | 0.00% | – |
| **All** | 4000 | 54 | 1.35% | |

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
| PAN in lower case | yes | 500 | 0 | 0.00% |
| Phone grouped 3-3-4 | yes | 500 | 0 | 0.00% |
| Phone in Devanagari digits | yes | 500 | 0 | 0.00% |
| Phone glued to letters | yes | 500 | 0 | 0.00% |
| Aadhaar separated by dots | yes | 500 | 0 | 0.00% |
| 10-digit reference number starting with 6–9 | no | 500 | 500 | 100.00% |
