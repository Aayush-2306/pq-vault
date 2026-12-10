//! PAN (Permanent Account Number): `[A-Z]{3}[ABCFGHJLPT][A-Z][0-9]{4}[A-Z]`.
//!
//! The 4th letter is the holder type (P = person, C = company, ...). There is no public
//! checksum, so every well-formed, well-bounded candidate is accepted. Upper case only.

use super::{Pattern, PiiKind, accept_all};

const CORE: &str = "[A-Z]{3}[ABCFGHJLPT][A-Z][0-9]{4}[A-Z]";

pub(super) fn pattern() -> Result<Pattern, regex::Error> {
    Pattern::new(PiiKind::Pan, CORE, accept_all)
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

    #[test]
    fn generated_pans_are_found() {
        let mut rng = Rng::new(20);
        for _ in 0..50 {
            let pan = synthetic::pan(&mut rng);
            let text = format!("PAN: {pan}, verified");
            assert_eq!(kinds_and_text(&text), vec![(PiiKind::Pan, pan.as_str())]);
        }
    }

    #[test]
    fn invalid_holder_type_or_lower_case_is_not_a_pan() {
        assert_eq!(kinds_and_text("ABCDE1234F"), vec![]); // D is not a holder type
        assert_eq!(kinds_and_text("abcpe1234f"), vec![]);
    }

    #[test]
    fn pan_inside_a_longer_word_is_not_found() {
        assert_eq!(kinds_and_text("XABCPE1234F"), vec![]);
        assert_eq!(kinds_and_text("ABCPE1234FX"), vec![]);
        assert_eq!(kinds_and_text("ABCPE1234F9"), vec![]);
        assert_eq!(
            kinds_and_text("ref_ABCPE1234F"),
            vec![(PiiKind::Pan, "ABCPE1234F")]
        );
    }
}
