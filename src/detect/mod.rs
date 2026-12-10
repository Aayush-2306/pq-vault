//! PII detection.
//!
//! Plain synchronous code with no tokio dependency, so it can be unit-tested and
//! benchmarked on its own.
//!
//! Each kind of PII is a [`Pattern`]: a regex that finds candidates plus an optional check
//! (a checksum for Aadhaar and cards). The regex crate runs in linear time, so a crafted
//! value can't make a scan hang.
//!
//! **Boundaries.** A match must never sit inside a longer run of ASCII letters or digits.
//! Only `A–Z a–z 0–9` count: `_` and non-ASCII text don't block a match, so
//! `acct_9876543210` and `मोबाइल9876543210` are still caught. The regex crate has no
//! lookaround, so:
//! - the **leading** side is checked in code. If the byte before a candidate is ASCII
//!   alphanumeric (or the check fails), the search resumes inside the rejected candidate,
//!   not at its end, so a valid match overlapping it is not skipped. It resumes at the
//!   first position that can pass the leading check (see [`next_viable_start`]), which
//!   finds the same matches as resuming at `start + 1`;
//! - the **trailing** side is part of each regex: every pattern ends with
//!   `(?:[^0-9A-Za-z]|\z)`, which consumes one following character (or the end of the text).
//!   Inside the regex, the engine picks the longest match that ends at a boundary; checked
//!   only afterwards, a greedy match could swallow digits of a neighbouring number, fail, and
//!   lose the real match. The consumed character is not part of the finding: a finding ends
//!   just after the last ASCII alphanumeric character of the match (the consumed character
//!   may be multi-byte, e.g. `9876543210मोबाइल`).
//!
//! **Overlaps.** Candidates from all patterns are resolved greedily: checksum-verified kinds
//! win (card > Aadhaar > others), then the longer match, then the earlier one.

mod aadhaar;
mod card;
mod email;
mod pan;
mod phone;

#[cfg(any(test, feature = "synthetic"))]
pub mod synthetic;

use std::collections::BTreeMap;

use regex::Regex;

/// The kinds of PII the proxy detects.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, PartialOrd, Ord)]
pub enum PiiKind {
    Aadhaar,
    Pan,
    Card,
    Phone,
    Email,
}

impl PiiKind {
    pub const ALL: [PiiKind; 5] = [
        PiiKind::Aadhaar,
        PiiKind::Pan,
        PiiKind::Card,
        PiiKind::Phone,
        PiiKind::Email,
    ];

    /// The typed placeholder that replaces a finding of this kind.
    pub fn placeholder(self) -> &'static str {
        match self {
            PiiKind::Aadhaar => "<IN_AADHAAR>",
            PiiKind::Pan => "<IN_PAN>",
            PiiKind::Card => "<CARD>",
            PiiKind::Phone => "<PHONE_IN>",
            PiiKind::Email => "<EMAIL>",
        }
    }

    pub fn as_str(self) -> &'static str {
        match self {
            PiiKind::Aadhaar => "aadhaar",
            PiiKind::Pan => "pan",
            PiiKind::Card => "card",
            PiiKind::Phone => "phone",
            PiiKind::Email => "email",
        }
    }

    /// Checksum-verified kinds are more trustworthy, so they win overlaps.
    fn priority(self) -> u8 {
        match self {
            PiiKind::Card => 3,
            PiiKind::Aadhaar => 2,
            PiiKind::Pan | PiiKind::Phone | PiiKind::Email => 1,
        }
    }
}

/// One detected span, as byte offsets into the scanned text (`text[start..end]`).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Finding {
    pub kind: PiiKind,
    pub start: usize,
    pub end: usize,
}

impl Finding {
    pub fn len(&self) -> usize {
        self.end - self.start
    }

    pub fn is_empty(&self) -> bool {
        self.start == self.end
    }
}

/// Validates a candidate. Returns the length in bytes of the accepted prefix (usually the
/// whole candidate), or `None` to reject it.
type Check = fn(&str) -> Option<usize>;

/// Accepts every candidate as a whole (kinds without a checksum).
fn accept_all(candidate: &str) -> Option<usize> {
    Some(candidate.len())
}

/// One kind of PII: a candidate regex plus a check.
struct Pattern {
    kind: PiiKind,
    /// Unanchored search for the next candidate: the full pattern, or for an
    /// [anchored](Pattern::anchored) pattern only its first character.
    regex: Regex,
    /// For an anchored pattern: the full pattern, matched only at the candidate's start.
    anchored: Option<Regex>,
    check: Check,
}

/// Appended to every pattern: one character that is not an ASCII letter or digit, or the
/// end of the text.
const TRAILING_BOUNDARY: &str = "(?:[^0-9A-Za-z]|\\z)";

impl Pattern {
    /// `core` must start and end with an ASCII character, and end with an alphanumeric one.
    /// The trailing-boundary group is appended here.
    fn new(kind: PiiKind, core: &str, check: Check) -> Result<Pattern, regex::Error> {
        Ok(Pattern {
            kind,
            regex: Regex::new(&format!("(?:{core}){TRAILING_BOUNDARY}"))?,
            anchored: None,
            check,
        })
    }

    /// Like [`Pattern::new`], but candidates are found by searching for `first` (the class
    /// of the pattern's first character) and the full pattern is then matched anchored there.
    ///
    /// For patterns with a long counted repetition, such as the card's `{12,18}`. Searched
    /// unanchored, such a pattern makes the regex engine track a match attempt from every
    /// start in the last few dozen bytes at once. On digit-dense text that state set
    /// explodes, the lazy DFA's cache keeps filling up, and the engine falls back to a much
    /// slower one (about 2 µs per byte on the adversarial benchmark). Anchored, there is one
    /// attempt at a time. The findings are the same.
    fn anchored(
        kind: PiiKind,
        first: &str,
        core: &str,
        check: Check,
    ) -> Result<Pattern, regex::Error> {
        Ok(Pattern {
            kind,
            regex: Regex::new(first)?,
            anchored: Some(Regex::new(&format!("^(?:{core}){TRAILING_BOUNDARY}"))?),
            check,
        })
    }

    fn find_all(&self, text: &str, out: &mut Vec<Finding>) {
        let mut pos = 0;
        while let Some(m) = self.regex.find_at(text, pos) {
            let start = m.start();
            let accepted = if leading_boundary_ok(text, start) {
                self.candidate(text, m).and_then(|candidate| {
                    let end = end_of_alnum(candidate);
                    (self.check)(&candidate[..end]).filter(|&len| len > 0)
                })
            } else {
                None
            };
            match accepted {
                Some(len) => {
                    out.push(Finding {
                        kind: self.kind,
                        start,
                        end: start + len,
                    });
                    pos = start + len;
                }
                // Resume inside the rejected candidate, not at its end, so a valid match
                // overlapping it is still found.
                None => pos = next_viable_start(text, start),
            }
            if pos > text.len() {
                break;
            }
        }
    }

    /// The full match at `m.start()`, including the consumed trailing-boundary character.
    fn candidate<'t>(&self, text: &'t str, m: regex::Match<'t>) -> Option<&'t str> {
        match &self.anchored {
            None => Some(m.as_str()),
            // `^` matches at the start of the slice, i.e. at `m.start()`.
            Some(full) => full.find(&text[m.start()..]).map(|c| c.as_str()),
        }
    }
}

/// The byte before `start` must not be an ASCII letter or digit. Bytes of multi-byte UTF-8
/// characters are all >= 0x80, so they never count.
fn leading_boundary_ok(text: &str, start: usize) -> bool {
    start == 0 || !text.as_bytes()[start - 1].is_ascii_alphanumeric()
}

/// Where to resume after rejecting a candidate at `from`: just after the first character at
/// or after `from` that is not an ASCII letter or digit (`text.len() + 1` if there is none).
///
/// This gives the same findings as resuming at `from + 1`, only faster. Every position in
/// between follows an ASCII letter or digit, so a match there would fail
/// [`leading_boundary_ok`] anyway. Without the skip, a long run of digits restarts the
/// regex search at every digit, which made the adversarial benchmark about 2x slower.
fn next_viable_start(text: &str, from: usize) -> usize {
    text[from..]
        .char_indices()
        .find(|&(_, c)| !c.is_ascii_alphanumeric())
        .map_or(text.len() + 1, |(i, c)| from + i + c.len_utf8())
}

/// Offset just after the last ASCII alphanumeric character in `matched`. This drops the
/// trailing-boundary character the regex consumed, whatever its UTF-8 length.
fn end_of_alnum(matched: &str) -> usize {
    matched
        .bytes()
        .rposition(|b| b.is_ascii_alphanumeric())
        .map_or(0, |i| i + 1)
}

/// Keep the best non-overlapping findings, sorted by start.
///
/// Kept findings never overlap, so in a map keyed by start, the only kept finding that can
/// overlap a new one `[s, e)` is the one with the greatest start below `e`. That makes each
/// check O(log n) instead of comparing against every kept finding.
fn resolve_overlaps(mut candidates: Vec<Finding>) -> Vec<Finding> {
    candidates.sort_by(|a, b| {
        b.kind
            .priority()
            .cmp(&a.kind.priority())
            .then(b.len().cmp(&a.len()))
            .then(a.start.cmp(&b.start))
    });
    let mut kept: BTreeMap<usize, Finding> = BTreeMap::new();
    for f in candidates {
        let overlaps = kept
            .range(..f.end)
            .next_back()
            .is_some_and(|(_, k)| k.end > f.start);
        if !overlaps {
            kept.insert(f.start, f);
        }
    }
    kept.into_values().collect()
}

/// All PII patterns, compiled once at startup.
pub struct Detector {
    patterns: Vec<Pattern>,
}

impl Detector {
    pub fn new() -> Result<Detector, regex::Error> {
        Ok(Detector {
            patterns: vec![
                aadhaar::pattern()?,
                card::pattern()?,
                pan::pattern()?,
                phone::pattern()?,
                email::pattern()?,
            ],
        })
    }

    /// Find PII in `text`. Findings are sorted by start and never overlap.
    pub fn detect(&self, text: &str) -> Vec<Finding> {
        let mut candidates = Vec::new();
        for p in &self.patterns {
            p.find_all(text, &mut candidates);
        }
        resolve_overlaps(candidates)
    }
}

impl std::fmt::Debug for Detector {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(f, "Detector({} patterns)", self.patterns.len())
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    /// A stand-in pattern: exactly four digits.
    fn four_digits() -> Pattern {
        Pattern::new(PiiKind::Phone, "[0-9]{4}", accept_all).unwrap()
    }

    fn spans<'t>(p: &Pattern, text: &'t str) -> Vec<&'t str> {
        let mut out = Vec::new();
        p.find_all(text, &mut out);
        out.iter().map(|f| &text[f.start..f.end]).collect()
    }

    fn finding(kind: PiiKind, start: usize, end: usize) -> Finding {
        Finding { kind, start, end }
    }

    #[test]
    fn whole_runs_only() {
        let p = four_digits();
        assert_eq!(spans(&p, "1234"), vec!["1234"]);
        assert_eq!(spans(&p, "a 1234 b"), vec!["1234"]);
        assert_eq!(spans(&p, "12345"), Vec::<&str>::new());
        assert_eq!(spans(&p, "x1234"), Vec::<&str>::new());
        assert_eq!(spans(&p, "1234x"), Vec::<&str>::new());
    }

    #[test]
    fn underscore_and_non_ascii_do_not_block() {
        let p = four_digits();
        assert_eq!(spans(&p, "id_1234_x"), vec!["1234"]);
        assert_eq!(spans(&p, "पिन1234"), vec!["1234"]);
    }

    #[test]
    fn multibyte_trailing_character_is_not_part_of_the_finding() {
        let p = four_digits();
        let text = "1234मोबाइल";
        let mut out = Vec::new();
        p.find_all(text, &mut out);
        assert_eq!(out, vec![finding(PiiKind::Phone, 0, 4)]);
    }

    #[test]
    fn adjacent_matches_separated_by_one_character() {
        let p = four_digits();
        assert_eq!(spans(&p, "1234,5678"), vec!["1234", "5678"]);
    }

    #[test]
    fn devanagari_digits_are_not_digits() {
        let p = four_digits();
        assert_eq!(spans(&p, "१२३४"), Vec::<&str>::new());
    }

    #[test]
    fn rejected_candidate_resumes_at_start_plus_one() {
        // Candidate "+1234" is rejected (preceded by 'a'); the overlapping "1234" after the
        // '+' must still be found.
        let p = Pattern::new(PiiKind::Phone, r"\+?[0-9]{4}", accept_all).unwrap();
        assert_eq!(spans(&p, "a+1234"), vec!["1234"]);
    }

    #[test]
    fn failed_check_resumes_at_start_plus_one() {
        // The check rejects candidates starting with '0'. In "01234" the regex proposes the
        // whole run, the check fails, and "1234" is then preceded by a digit: nothing.
        // In "0123 4567" the rejected "0123" must not stop the search before "4567".
        fn no_leading_zero(c: &str) -> Option<usize> {
            (!c.starts_with('0')).then_some(c.len())
        }
        let p = Pattern::new(PiiKind::Phone, "[0-9]{4,5}", no_leading_zero).unwrap();
        assert_eq!(spans(&p, "01234"), Vec::<&str>::new());
        assert_eq!(spans(&p, "0123 4567"), vec!["4567"]);
    }

    #[test]
    fn empty_text_has_no_findings() {
        assert_eq!(spans(&four_digits(), ""), Vec::<&str>::new());
    }

    #[test]
    fn higher_priority_wins_overlap() {
        let out = resolve_overlaps(vec![
            finding(PiiKind::Phone, 0, 12),
            finding(PiiKind::Aadhaar, 0, 12),
        ]);
        assert_eq!(out, vec![finding(PiiKind::Aadhaar, 0, 12)]);
    }

    #[test]
    fn card_beats_aadhaar_even_when_shorter_rival_overlaps() {
        let out = resolve_overlaps(vec![
            finding(PiiKind::Aadhaar, 4, 16),
            finding(PiiKind::Card, 0, 16),
            finding(PiiKind::Phone, 6, 16),
        ]);
        assert_eq!(out, vec![finding(PiiKind::Card, 0, 16)]);
    }

    #[test]
    fn equal_priority_longer_wins() {
        let out = resolve_overlaps(vec![
            finding(PiiKind::Phone, 0, 10),
            finding(PiiKind::Email, 0, 22),
        ]);
        assert_eq!(out, vec![finding(PiiKind::Email, 0, 22)]);
    }

    #[test]
    fn non_overlapping_findings_are_all_kept_in_order() {
        let out = resolve_overlaps(vec![
            finding(PiiKind::Email, 20, 40),
            finding(PiiKind::Phone, 0, 10),
            finding(PiiKind::Card, 10, 20),
        ]);
        assert_eq!(
            out,
            vec![
                finding(PiiKind::Phone, 0, 10),
                finding(PiiKind::Card, 10, 20),
                finding(PiiKind::Email, 20, 40),
            ]
        );
    }

    #[test]
    fn detector_compiles_all_patterns() {
        let d = Detector::new().unwrap();
        assert_eq!(format!("{d:?}"), "Detector(5 patterns)");
    }

    #[test]
    fn mixed_text_finds_every_kind_in_order() {
        // An Aadhaar-shaped number with a deliberately wrong check digit, then a valid one.
        let payload = [2, 3, 4, 5, 6, 7, 8, 9, 0, 1, 2];
        let good = aadhaar::verhoeff_check_digit(&payload);
        let bad = format!("2345 6789 012{}", (good + 1) % 10);
        let valid = format!("2345 6789 012{good}");
        let text = format!(
            "Aadhaar {bad}? or {valid}; card 4111-1111-1111-1111, PAN ABCPE1234F, \
             call +91 98765-43210 or mail test.user@example.com"
        );
        let d = Detector::new().unwrap();
        let found: Vec<(PiiKind, &str)> = d
            .detect(&text)
            .iter()
            .map(|f| (f.kind, &text[f.start..f.end]))
            .collect();
        assert_eq!(
            found,
            vec![
                (PiiKind::Aadhaar, valid.as_str()),
                (PiiKind::Card, "4111-1111-1111-1111"),
                (PiiKind::Pan, "ABCPE1234F"),
                (PiiKind::Phone, "+91 98765-43210"),
                (PiiKind::Email, "test.user@example.com"),
            ]
        );
    }

    #[test]
    fn generated_text_has_findings_of_every_kind() {
        let text = synthetic::text(20_000, 9);
        let found = Detector::new().unwrap().detect(&text);
        for kind in PiiKind::ALL {
            assert!(found.iter().any(|f| f.kind == kind), "no {kind:?} found");
        }
    }

    #[test]
    fn placeholders_are_distinct() {
        let mut seen: Vec<&str> = PiiKind::ALL.iter().map(|k| k.placeholder()).collect();
        seen.sort();
        seen.dedup();
        assert_eq!(seen.len(), 5);
    }

    // ---- the speed-ups don't change the findings ----

    /// The straightforward version of [`Pattern::find_all`]: search the full pattern
    /// unanchored and resume at `start + 1` after every rejection.
    fn reference_find_all(p: &Pattern, text: &str) -> Vec<Finding> {
        let full = match &p.anchored {
            None => p.regex.clone(),
            Some(anchored) => Regex::new(anchored.as_str().strip_prefix('^').unwrap()).unwrap(),
        };
        let mut out = Vec::new();
        let mut pos = 0;
        while let Some(m) = full.find_at(text, pos) {
            let start = m.start();
            let accepted = if leading_boundary_ok(text, start) {
                let end = start + end_of_alnum(m.as_str());
                (p.check)(&text[start..end]).filter(|&len| len > 0)
            } else {
                None
            };
            match accepted {
                Some(len) => {
                    out.push(Finding {
                        kind: p.kind,
                        start,
                        end: start + len,
                    });
                    pos = start + len;
                }
                None => pos = start + 1,
            }
            if pos > text.len() {
                break;
            }
        }
        out
    }

    #[test]
    fn find_all_matches_the_reference_on_generated_text() {
        let detector = Detector::new().unwrap();
        let mut inputs = Vec::new();
        for seed in 1..=4 {
            inputs.push(synthetic::text(16 * 1024, seed));
            inputs.push(synthetic::adversarial(16 * 1024, seed));
            // Non-ASCII text glued to numbers and words.
            inputs.push(synthetic::text(4 * 1024, seed).replace(' ', "मो"));
            inputs.push(synthetic::adversarial(4 * 1024, seed).replace(' ', "-"));
        }
        for text in &inputs {
            for p in &detector.patterns {
                let mut fast = Vec::new();
                p.find_all(text, &mut fast);
                assert_eq!(fast, reference_find_all(p, text), "{:?}", p.kind);
            }
        }
    }

    #[test]
    fn next_viable_start_skips_to_after_a_non_alphanumeric_character() {
        assert_eq!(next_viable_start("123 456", 0), 4);
        assert_eq!(next_viable_start("ab+91", 2), 3);
        assert_eq!(next_viable_start("12मो34", 0), 2 + 'म'.len_utf8());
        assert_eq!(next_viable_start("1234", 1), 5, "none left: past the end");
    }
}
