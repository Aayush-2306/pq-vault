//! Aadhaar: 12 digits, first digit 2–9, optionally grouped 4-4-4 with spaces or hyphens,
//! last digit a Verhoeff check digit.

use super::{Pattern, PiiKind};

/// The same separator throughout. The regex crate has no backreferences, so each form is
/// its own alternative.
const CORE: &str = "[2-9][0-9]{3}(?: [0-9]{4} [0-9]{4}|-[0-9]{4}-[0-9]{4}|[0-9]{8})";

pub(super) fn pattern() -> Result<Pattern, regex::Error> {
    Pattern::new(PiiKind::Aadhaar, CORE, check)
}

fn check(candidate: &str) -> Option<usize> {
    let digits = digits_of(candidate);
    verhoeff_valid(&digits).then_some(candidate.len())
}

fn digits_of(s: &str) -> Vec<u8> {
    s.bytes()
        .filter(u8::is_ascii_digit)
        .map(|b| b - b'0')
        .collect()
}

// Verhoeff tables: multiplication in the dihedral group D5, the position permutation, and
// the inverse.
const D: [[u8; 10]; 10] = [
    [0, 1, 2, 3, 4, 5, 6, 7, 8, 9],
    [1, 2, 3, 4, 0, 6, 7, 8, 9, 5],
    [2, 3, 4, 0, 1, 7, 8, 9, 5, 6],
    [3, 4, 0, 1, 2, 8, 9, 5, 6, 7],
    [4, 0, 1, 2, 3, 9, 5, 6, 7, 8],
    [5, 9, 8, 7, 6, 0, 4, 3, 2, 1],
    [6, 5, 9, 8, 7, 1, 0, 4, 3, 2],
    [7, 6, 5, 9, 8, 2, 1, 0, 4, 3],
    [8, 7, 6, 5, 9, 3, 2, 1, 0, 4],
    [9, 8, 7, 6, 5, 4, 3, 2, 1, 0],
];
const P: [[u8; 10]; 8] = [
    [0, 1, 2, 3, 4, 5, 6, 7, 8, 9],
    [1, 5, 7, 6, 2, 8, 3, 0, 9, 4],
    [5, 8, 0, 3, 7, 9, 6, 1, 4, 2],
    [8, 9, 1, 6, 0, 4, 3, 5, 2, 7],
    [9, 4, 5, 3, 1, 2, 6, 8, 7, 0],
    [4, 2, 8, 6, 5, 7, 3, 9, 0, 1],
    [2, 7, 9, 3, 8, 0, 6, 4, 1, 5],
    [7, 0, 4, 6, 9, 1, 3, 2, 5, 8],
];
const INV: [u8; 10] = [0, 4, 3, 2, 1, 5, 6, 7, 8, 9];

/// True if `digits` (each 0–9), including its last check digit, passes Verhoeff.
pub(crate) fn verhoeff_valid(digits: &[u8]) -> bool {
    let mut c = 0u8;
    for (i, &d) in digits.iter().rev().enumerate() {
        c = D[c as usize][P[i % 8][d as usize] as usize];
    }
    c == 0
}

/// The Verhoeff check digit to append to `digits`.
#[cfg_attr(not(any(test, feature = "synthetic")), allow(dead_code))]
pub(crate) fn verhoeff_check_digit(digits: &[u8]) -> u8 {
    let mut c = 0u8;
    for (i, &d) in digits.iter().rev().enumerate() {
        c = D[c as usize][P[(i + 1) % 8][d as usize] as usize];
    }
    INV[c as usize]
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::detect::synthetic::{self, Rng};
    use crate::detect::{Detector, Finding};

    fn find(text: &str) -> Vec<Finding> {
        Detector::new().unwrap().detect(text)
    }

    fn kinds_and_text(text: &str) -> Vec<(PiiKind, &str)> {
        find(text)
            .iter()
            .map(|f| (f.kind, &text[f.start..f.end]))
            .collect()
    }

    #[test]
    fn verhoeff_published_example() {
        // Standard example: 236 has check digit 3.
        assert_eq!(verhoeff_check_digit(&[2, 3, 6]), 3);
        assert!(verhoeff_valid(&[2, 3, 6, 3]));
        assert!(!verhoeff_valid(&[2, 3, 6, 4]));
    }

    #[test]
    fn verhoeff_catches_every_single_digit_change() {
        let mut rng = Rng::new(7);
        let number = synthetic::aadhaar(&mut rng);
        let digits = digits_of(&number);
        assert!(verhoeff_valid(&digits));
        for pos in 0..digits.len() {
            for delta in 1..10 {
                let mut changed = digits.clone();
                changed[pos] = (changed[pos] + delta) % 10;
                assert!(!verhoeff_valid(&changed), "change at {pos} not caught");
            }
        }
    }

    #[test]
    fn valid_numbers_in_all_three_formats_are_found() {
        let mut rng = Rng::new(1);
        for _ in 0..50 {
            let plain = synthetic::aadhaar(&mut rng);
            let spaced = format!("{} {} {}", &plain[..4], &plain[4..8], &plain[8..]);
            let dashed = spaced.replace(' ', "-");
            for form in [&plain, &spaced, &dashed] {
                let text = format!("aadhaar: {form}.");
                assert_eq!(
                    kinds_and_text(&text),
                    vec![(PiiKind::Aadhaar, form.as_str())]
                );
            }
        }
    }

    #[test]
    fn wrong_check_digit_is_not_aadhaar() {
        let mut rng = Rng::new(2);
        let mut digits = digits_of(&synthetic::aadhaar(&mut rng));
        digits[11] = (digits[11] + 1) % 10;
        let text: String = digits.iter().map(|d| char::from(b'0' + d)).collect();
        assert!(
            find(&text).iter().all(|f| f.kind != PiiKind::Aadhaar),
            "{text}"
        );
    }

    #[test]
    fn mixed_separators_and_first_digit_0_or_1_are_rejected() {
        let mut rng = Rng::new(3);
        let n = synthetic::aadhaar(&mut rng);
        let mixed = format!("{} {}-{}", &n[..4], &n[4..8], &n[8..]);
        assert!(find(&mixed).iter().all(|f| f.kind != PiiKind::Aadhaar));

        // A Verhoeff-valid 12-digit number starting with 1.
        let mut digits: Vec<u8> = vec![1, 2, 3, 4, 5, 6, 7, 8, 9, 0, 1];
        digits.push(verhoeff_check_digit(&digits));
        let text: String = digits.iter().map(|d| char::from(b'0' + d)).collect();
        assert!(find(&text).iter().all(|f| f.kind != PiiKind::Aadhaar));
    }

    #[test]
    fn aadhaar_inside_a_longer_number_is_not_found() {
        let mut rng = Rng::new(4);
        let n = synthetic::aadhaar(&mut rng);
        // 13-digit runs: the Aadhaar inside must not be reported. (A 13-digit run could
        // still be a Luhn-valid card, so only the Aadhaar kind is checked.)
        for text in [format!("7{n}"), format!("{n}7")] {
            assert!(
                find(&text).iter().all(|f| f.kind != PiiKind::Aadhaar),
                "{text}"
            );
        }
    }
}
