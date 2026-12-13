//! Payment cards: 13–19 digits, optionally separated by single spaces or hyphens, with a
//! valid Luhn check digit.
//!
//! The first digit must be 2–6 or 8 (Mastercard 2/5, Amex 3, Visa 4, Discover/RuPay 6,
//! RuPay 8), so 13-digit millisecond timestamps and other IDs starting with 1 or 9 are
//! never taken for cards.

use super::{Pattern, PiiKind};

const CORE: &str = "[2-68](?:[ -]?[0-9]){12,18}";

/// Anchored: `{12,18}` is slow to search unanchored on digit-dense text (see
/// [`Pattern::anchored`]).
pub(super) fn pattern() -> Result<Pattern, regex::Error> {
    Pattern::anchored(PiiKind::Card, "[2-68]", CORE, check)
}

/// Accept the longest Luhn-valid prefix that ends at the candidate's end or just before a
/// separator, with at least 13 digits.
///
/// Trying shorter prefixes matters when a card is followed by other digits after a
/// separator, e.g. `4111 1111 1111 1111 27`: the regex reads 18 digits, which fail Luhn,
/// but the first 16 are the card.
fn check(candidate: &str) -> Option<usize> {
    let mut ends: Vec<usize> = candidate
        .bytes()
        .enumerate()
        .filter(|(_, b)| !b.is_ascii_digit())
        .map(|(i, _)| i)
        .collect();
    ends.push(candidate.len());

    for &end in ends.iter().rev() {
        let digits = digits_of(&candidate[..end]);
        if digits.len() < 13 {
            break;
        }
        if digits.len() <= 19 && luhn_valid(&digits) {
            return Some(end);
        }
    }
    None
}

fn digits_of(s: &str) -> Vec<u8> {
    s.bytes()
        .filter(u8::is_ascii_digit)
        .map(|b| b - b'0')
        .collect()
}

/// Luhn sum. From the right, every second digit is doubled (and 9 subtracted if over 9).
/// `double_rightmost` shifts that by one, for computing a check digit before it exists.
fn luhn_sum(digits: &[u8], double_rightmost: bool) -> u32 {
    digits
        .iter()
        .rev()
        .enumerate()
        .map(|(i, &d)| {
            let d = u32::from(d);
            let double = (i % 2 == 1) != double_rightmost;
            match (double, d * 2) {
                (true, x) if x > 9 => x - 9,
                (true, x) => x,
                (false, _) => d,
            }
        })
        .sum()
}

/// True if `digits`, including its last check digit, passes Luhn.
pub(crate) fn luhn_valid(digits: &[u8]) -> bool {
    luhn_sum(digits, false).is_multiple_of(10)
}

/// The Luhn check digit to append to `payload`.
#[cfg_attr(not(any(test, feature = "synthetic")), allow(dead_code))]
pub(crate) fn luhn_check_digit(payload: &[u8]) -> u8 {
    ((10 - luhn_sum(payload, true) % 10) % 10) as u8
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::detect::Detector;
    use crate::detect::synthetic::{self, Rng};

    fn kinds_and_text(text: &str) -> Vec<(PiiKind, &str)> {
        Detector::new()
            .unwrap()
            .detect(text)
            .iter()
            .map(|f| (f.kind, &text[f.start..f.end]))
            .collect()
    }

    fn digits(s: &str) -> Vec<u8> {
        digits_of(s)
    }

    #[test]
    fn luhn_published_examples() {
        assert!(luhn_valid(&digits("79927398713")));
        assert!(!luhn_valid(&digits("79927398710")));
        assert_eq!(luhn_check_digit(&digits("7992739871")), 3);
        // Public test card numbers.
        assert!(luhn_valid(&digits("4111111111111111")));
        assert!(luhn_valid(&digits("378282246310005")));
    }

    #[test]
    fn generated_cards_are_found_plain_and_grouped() {
        let mut rng = Rng::new(10);
        for _ in 0..50 {
            let plain = synthetic::card(&mut rng);
            let grouped: Vec<&str> = (0..4).map(|i| &plain[i * 4..i * 4 + 4]).collect();
            let spaced = grouped.join(" ");
            let dashed = grouped.join("-");
            for form in [&plain, &spaced, &dashed] {
                let text = format!("card {form} on file");
                assert_eq!(kinds_and_text(&text), vec![(PiiKind::Card, form.as_str())]);
            }
        }
    }

    #[test]
    fn amex_grouping_and_13_and_19_digit_cards_are_found() {
        assert_eq!(
            kinds_and_text("amex 3782 822463 10005"),
            vec![(PiiKind::Card, "3782 822463 10005")]
        );
        let mut rng = Rng::new(11);
        for len in [13, 19] {
            let n = synthetic::card_with_len(&mut rng, len);
            assert_eq!(kinds_and_text(&n), vec![(PiiKind::Card, n.as_str())]);
        }
    }

    #[test]
    fn one_wrong_digit_is_not_a_card() {
        let mut rng = Rng::new(12);
        let mut d = digits(&synthetic::card(&mut rng));
        d[15] = (d[15] + 1) % 10;
        let text: String = d.iter().map(|x| char::from(b'0' + x)).collect();
        assert!(
            kinds_and_text(&text)
                .iter()
                .all(|(k, _)| *k != PiiKind::Card)
        );
    }

    #[test]
    fn luhn_valid_13_digits_starting_with_1_is_not_detected() {
        // Shaped like a millisecond timestamp.
        let mut d = digits("176543210987");
        d.push(luhn_check_digit(&d));
        assert!(luhn_valid(&d));
        let text: String = d.iter().map(|x| char::from(b'0' + x)).collect();
        assert_eq!(kinds_and_text(&text), vec![]);
    }

    #[test]
    fn card_followed_by_other_digits_after_a_separator_is_still_found() {
        let mut rng = Rng::new(13);
        let plain = synthetic::card(&mut rng);
        let grouped: Vec<&str> = (0..4).map(|i| &plain[i * 4..i * 4 + 4]).collect();
        let spaced = grouped.join(" ");
        for tail in [" 2024", " 27", " 12/27"] {
            let text = format!("{spaced}{tail}");
            assert_eq!(
                kinds_and_text(&text).first(),
                Some(&(PiiKind::Card, spaced.as_str())),
                "{text}"
            );
        }
    }

    #[test]
    fn card_inside_a_longer_digit_run_is_not_found() {
        let mut rng = Rng::new(14);
        let n = synthetic::card(&mut rng);
        let text = format!("{n}12345"); // 21 digits
        assert!(
            kinds_and_text(&text)
                .iter()
                .all(|(k, _)| *k != PiiKind::Card)
        );
    }
}
