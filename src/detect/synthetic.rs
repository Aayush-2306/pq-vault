//! Synthetic PII for tests and benchmarks. Never real data.
//!
//! - Aadhaar and phone digits are random, with valid checksums/shapes.
//! - Cards use the public test prefixes 4111 and 5555.
//! - Emails use the reserved `example.com` / `example.org` domains.
//!
//! The generator is a tiny seeded xorshift so runs are reproducible. It is not
//! cryptographic and must never be used for keys.

use super::aadhaar::verhoeff_check_digit;
use super::card::luhn_check_digit;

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
}
