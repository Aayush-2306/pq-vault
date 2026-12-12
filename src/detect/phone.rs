//! Indian mobile numbers: optional `+91`, `91` or `0` prefix (`+91`/`91` may be followed by
//! one space or hyphen), then `[6-9]` and 9 more digits. One space or hyphen is allowed
//! between the 5th and 6th digits (`98765 43210`), nowhere else.

use super::{Pattern, PiiKind, accept_all};

const CORE: &str = r"(?:\+91[ -]?|91[ -]?|0)?[6-9][0-9]{4}[ -]?[0-9]{5}";

pub(super) fn pattern() -> Result<Pattern, regex::Error> {
    Pattern::new(PiiKind::Phone, CORE, accept_all)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::detect::Detector;
    use crate::detect::aadhaar::verhoeff_check_digit;
    use crate::detect::synthetic::{self, Rng};

    fn kinds_and_text(text: &str) -> Vec<(PiiKind, &str)> {
        Detector::new()
            .unwrap()
            .detect(text)
            .iter()
            .map(|f| (f.kind, &text[f.start..f.end]))
            .collect()
    }

    fn phone(text: &str) -> Vec<(PiiKind, &str)> {
        vec![(PiiKind::Phone, text)]
    }

    #[test]
    fn accepted_formats() {
        for form in [
            "9876543210",
            "98765 43210",
            "98765-43210",
            "+91-98765-43210",
            "+91 9876543210",
            "+919876543210",
            "919876543210",
            "09876543210",
        ] {
            let text = format!("call {form} now");
            assert_eq!(kinds_and_text(&text), phone(form), "{form}");
        }
    }

    #[test]
    fn generated_phones_are_found() {
        let mut rng = Rng::new(30);
        for _ in 0..50 {
            let p = synthetic::phone(&mut rng);
            assert_eq!(kinds_and_text(&format!("m: {p}")), phone(&p));
        }
    }

    #[test]
    fn rejected_formats() {
        for text in [
            "98765  43210",   // two spaces
            "98765-4321",     // too short
            "98765 432101",   // followed by another digit
            "5876543210",     // must start 6-9
            "98765 4 3210",   // separator in the wrong place
            "987 654 3210",   // other grouping (known miss)
            "12398765432104", // inside a longer number
        ] {
            assert_eq!(kinds_and_text(text), vec![], "{text}");
        }
    }

    #[test]
    fn underscore_does_not_block() {
        assert_eq!(kinds_and_text("acct_9876543210"), phone("9876543210"));
    }

    #[test]
    fn unicode_text_right_next_to_a_phone() {
        assert_eq!(kinds_and_text("मोबाइल9876543210"), phone("9876543210"));
        assert_eq!(kinds_and_text("फ़ोन:9876543210"), phone("9876543210"));
        // The trailing neighbour is multi-byte; the finding must end after the last digit.
        let text = "9876543210मोबाइल";
        let found = Detector::new().unwrap().detect(text);
        assert_eq!(found.len(), 1);
        assert_eq!((found[0].start, found[0].end), (0, 10));
    }

    #[test]
    fn devanagari_digits_are_not_detected() {
        assert_eq!(kinds_and_text("९८७६५४३२१०"), vec![]);
    }

    #[test]
    fn restart_after_rejection_finds_the_overlapping_match() {
        // "+91-98765-43210" is rejected because 'd' touches it; the overlapping
        // "91-98765-43210" (after the '+') must still be found.
        assert_eq!(kinds_and_text("id+91-98765-43210"), phone("91-98765-43210"));
    }

    #[test]
    fn two_phones_separated_by_a_comma() {
        assert_eq!(
            kinds_and_text("9876543210,8765432109"),
            vec![
                (PiiKind::Phone, "9876543210"),
                (PiiKind::Phone, "8765432109")
            ]
        );
    }

    #[test]
    fn phone_that_is_also_a_valid_aadhaar_is_one_aadhaar_finding() {
        // 91 + 98765432 1 + Verhoeff digit: a phone with the 91 prefix AND a valid Aadhaar.
        let mut d: Vec<u8> = vec![9, 1, 9, 8, 7, 6, 5, 4, 3, 2, 1];
        d.push(verhoeff_check_digit(&d));
        let text: String = d.iter().map(|x| char::from(b'0' + x)).collect();
        assert_eq!(
            kinds_and_text(&text),
            vec![(PiiKind::Aadhaar, text.as_str())]
        );
    }

    #[test]
    fn unquoted_json_number() {
        let text = r#"{"phone": 9876543210}"#;
        assert_eq!(kinds_and_text(text), phone("9876543210"));
    }
}
