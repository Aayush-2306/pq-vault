//! Building safe copies of values from detector findings.
//!
//! Phase 2: [`redact`] replaces each finding with a typed placeholder such as `<PHONE_IN>`.
//! Phase 3 builds the analyst's masked copy here as well.

use crate::detect::Finding;

/// Replace every finding with its kind's placeholder.
///
/// `findings` must be sorted by start and non-overlapping, as `Detector::detect` returns
/// them, with offsets on char boundaries of `text`.
pub fn redact(text: &str, findings: &[Finding]) -> String {
    let mut out = String::with_capacity(text.len());
    let mut last = 0;
    for f in findings {
        debug_assert!(
            f.start >= last,
            "findings must be sorted and non-overlapping"
        );
        out.push_str(&text[last..f.start]);
        out.push_str(f.kind.placeholder());
        last = f.end;
    }
    out.push_str(&text[last..]);
    out
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::detect::Detector;

    fn redacted(text: &str) -> String {
        redact(text, &Detector::new().unwrap().detect(text))
    }

    #[test]
    fn no_findings_leaves_text_unchanged() {
        assert_eq!(redacted("order 42 shipped"), "order 42 shipped");
        assert_eq!(redacted(""), "");
    }

    #[test]
    fn every_kind_gets_its_placeholder() {
        assert_eq!(
            redacted(
                "card 4111 1111 1111 1111, PAN ABCPE1234F, call 98765 43210, \
                 mail test@example.com"
            ),
            "card <CARD>, PAN <IN_PAN>, call <PHONE_IN>, mail <EMAIL>"
        );
    }

    #[test]
    fn aadhaar_placeholder() {
        let n = crate::detect::synthetic::with_verhoeff(&[2, 3, 4, 5, 6, 7, 8, 9, 0, 1, 2]);
        let text = format!("id {}-{}-{} ok", &n[..4], &n[4..8], &n[8..]);
        assert_eq!(redacted(&text), "id <IN_AADHAAR> ok");
    }

    #[test]
    fn unicode_around_findings_is_preserved() {
        assert_eq!(redacted("मोबाइल9876543210।"), "मोबाइल<PHONE_IN>।");
        assert_eq!(redacted("9876543210मोबाइल"), "<PHONE_IN>मोबाइल");
    }

    /// Records current behaviour: an unquoted JSON number is replaced by a bare
    /// placeholder, which makes the JSON invalid (see docs/threat-model.md).
    #[test]
    fn unquoted_json_number_becomes_a_bare_placeholder() {
        assert_eq!(
            redacted(r#"{"phone": 9876543210}"#),
            r#"{"phone": <PHONE_IN>}"#
        );
        // A quoted number stays valid JSON.
        assert_eq!(
            redacted(r#"{"phone": "9876543210"}"#),
            r#"{"phone": "<PHONE_IN>"}"#
        );
    }
}
