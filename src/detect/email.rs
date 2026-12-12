//! Email addresses: a practical pattern, not full RFC 5322.
//!
//! Local part: 1–64 of `A-Z a-z 0-9 . _ % + -`. Domain: dot-separated labels of letters,
//! digits and inner hyphens, ending in a 2–24 letter top-level domain.

use super::{Pattern, PiiKind, accept_all};

const LABEL: &str = "[A-Za-z0-9](?:[A-Za-z0-9-]{0,61}[A-Za-z0-9])?";

pub(super) fn pattern() -> Result<Pattern, regex::Error> {
    let core = format!(r"[A-Za-z0-9._%+-]{{1,64}}@{LABEL}(?:\.{LABEL})*\.[A-Za-z]{{2,24}}");
    Pattern::new(PiiKind::Email, &core, accept_all)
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

    fn email(text: &str) -> Vec<(PiiKind, &str)> {
        vec![(PiiKind::Email, text)]
    }

    #[test]
    fn generated_emails_are_found() {
        let mut rng = Rng::new(40);
        for _ in 0..50 {
            let e = synthetic::email(&mut rng);
            assert_eq!(kinds_and_text(&format!("mail <{e}> today")), email(&e));
        }
    }

    #[test]
    fn common_forms() {
        for e in [
            "test.user+tag@example.com",
            "a_b%c-d@mail.example.org",
            "x@example.co.in",
        ] {
            assert_eq!(kinds_and_text(e), email(e), "{e}");
        }
    }

    #[test]
    fn sentence_punctuation_is_not_part_of_the_email() {
        assert_eq!(
            kinds_and_text("write to sample.1@example.com."),
            email("sample.1@example.com")
        );
        assert_eq!(
            kinds_and_text("ईमेल:test@example.com।"),
            email("test@example.com")
        );
    }

    #[test]
    fn not_emails() {
        for text in ["user@localhost", "@example.com", "user@", "user@example.c"] {
            assert_eq!(kinds_and_text(text), vec![], "{text}");
        }
    }

    #[test]
    fn phone_in_the_local_part_loses_to_the_longer_email() {
        let text = "9876543210@upi.example.com";
        assert_eq!(kinds_and_text(text), email(text));
    }
}
