//! Deterministic Rust PII scrubber (F1B Capa 1 + custom Capa 2 dictionary terms).

use std::sync::OnceLock;

use regex::Regex;
use serde::{Deserialize, Serialize};

/// Category of PII match detected by the deterministic scrubber.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
pub enum PiiKind {
    Dni,
    Nie,
    Cif,
    Iban,
    SpanishSs,
    CreditCard,
    Email,
    Phone,
    CustomDictionary,
}

impl PiiKind {
    const fn placeholder(self) -> &'static str {
        match self {
            Self::Dni => "[REDACTED:DNI]",
            Self::Nie => "[REDACTED:NIE]",
            Self::Cif => "[REDACTED:CIF]",
            Self::Iban => "[REDACTED:IBAN]",
            Self::SpanishSs => "[REDACTED:SS]",
            Self::CreditCard => "[REDACTED:CARD]",
            Self::Email => "[REDACTED:EMAIL]",
            Self::Phone => "[REDACTED:PHONE]",
            Self::CustomDictionary => "[REDACTED:CUSTOM]",
        }
    }

    const fn priority(self) -> u8 {
        match self {
            Self::Iban => 9,
            Self::CreditCard => 8,
            Self::SpanishSs => 7,
            Self::Dni => 6,
            Self::Nie => 5,
            Self::Cif => 4,
            Self::Email => 3,
            Self::CustomDictionary => 2,
            Self::Phone => 1,
        }
    }
}

/// Redaction match metadata (never exposes the raw value in logs).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct PiiMatch {
    pub kind: PiiKind,
    pub start: usize,
    pub end: usize,
}

/// Output of scrubbing text for PII.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ScrubResult {
    pub scrubbed: String,
    pub matches: Vec<PiiMatch>,
}

impl ScrubResult {
    pub fn has_pii(&self) -> bool {
        !self.matches.is_empty()
    }
}

const DNI_LETTERS: &[u8; 23] = b"TRWAGMYFPDXBNJZSQVHLCKE";
const CIF_LETTERS: &[u8; 10] = b"JABCDEFGHI";

fn compact_alnum(input: &str) -> String {
    input
        .chars()
        .filter(|ch| !matches!(ch, ' ' | '-' | '/'))
        .collect::<String>()
        .to_ascii_uppercase()
}

/// Validates Spanish DNI (8 digits + exact mod-23 control letter).
pub fn is_valid_dni(candidate: &str) -> bool {
    let s = compact_alnum(candidate);
    let b = s.as_bytes();
    if b.len() != 9 || !b[..8].iter().all(u8::is_ascii_digit) || !b[8].is_ascii_alphabetic() {
        return false;
    }
    let Ok(num) = s[..8].parse::<usize>() else {
        return false;
    };
    DNI_LETTERS[num % 23] == b[8]
}

/// Validates Spanish NIE (`X`/`Y`/`Z` + 7 digits + exact mod-23 control letter).
pub fn is_valid_nie(candidate: &str) -> bool {
    let s = compact_alnum(candidate);
    let b = s.as_bytes();
    if b.len() != 9 || !b[1..8].iter().all(u8::is_ascii_digit) || !b[8].is_ascii_alphabetic() {
        return false;
    }
    let prefix = match b[0] {
        b'X' => 0usize,
        b'Y' => 10_000_000usize,
        b'Z' => 20_000_000usize,
        _ => return false,
    };
    let Ok(tail) = s[1..8].parse::<usize>() else {
        return false;
    };
    DNI_LETTERS[(prefix + tail) % 23] == b[8]
}

/// Validates Spanish CIF structure and control digit/letter.
pub fn is_valid_cif(candidate: &str) -> bool {
    let s = compact_alnum(candidate);
    let b = s.as_bytes();
    if b.len() != 9 || !b[1..8].iter().all(u8::is_ascii_digit) {
        return false;
    }
    let org = b[0];
    if !b"ABCDEFGHJKLMNPQRSUVW".contains(&org) {
        return false;
    }
    let mut sum_even = 0u32;
    let mut sum_odd = 0u32;
    for (idx, &digit_byte) in b[1..8].iter().enumerate() {
        let d = u32::from(digit_byte - b'0');
        if idx % 2 == 0 {
            let doubled = d * 2;
            sum_even += (doubled / 10) + (doubled % 10);
        } else {
            sum_odd += d;
        }
    }
    let unit = (sum_even + sum_odd) % 10;
    let ctrl_digit = if unit == 0 { 0u8 } else { (10 - unit) as u8 };
    let expected_digit_byte = b'0' + ctrl_digit;
    let expected_letter_byte = CIF_LETTERS[ctrl_digit as usize];
    let actual = b[8];

    if b"NPQRSW".contains(&org) {
        actual == expected_letter_byte
    } else if b"ABEH".contains(&org) {
        actual == expected_digit_byte
    } else {
        actual == expected_digit_byte || actual == expected_letter_byte
    }
}

/// Validates IBAN via ISO 7064 mod-97 == 1.
pub fn is_valid_iban(candidate: &str) -> bool {
    let s = compact_alnum(candidate);
    let b = s.as_bytes();
    if !(15..=34).contains(&b.len()) {
        return false;
    }
    if !b[0].is_ascii_alphabetic()
        || !b[1].is_ascii_alphabetic()
        || !b[2].is_ascii_digit()
        || !b[3].is_ascii_digit()
        || !b[4..].iter().all(u8::is_ascii_alphanumeric)
    {
        return false;
    }
    let mut rem = 0u32;
    for &ch in b[4..].iter().chain(&b[..4]) {
        if ch.is_ascii_digit() {
            rem = (rem * 10 + u32::from(ch - b'0')) % 97;
        } else {
            let val = u32::from(ch - b'A') + 10;
            rem = (rem * 100 + val) % 97;
        }
    }
    rem == 1
}

/// Validates Spanish Social Security number (province `01..=53` + mod-97).
pub fn is_valid_spanish_ss(candidate: &str) -> bool {
    let s = compact_alnum(candidate);
    let b = s.as_bytes();
    if b.len() != 12 || !b.iter().all(u8::is_ascii_digit) {
        return false;
    }
    let Ok(province) = s[..2].parse::<u64>() else {
        return false;
    };
    if !(1..=53).contains(&province) {
        return false;
    }
    let Ok(number) = s[2..10].parse::<u64>() else {
        return false;
    };
    let Ok(control) = s[10..12].parse::<u64>() else {
        return false;
    };
    let base = if number < 10_000_000 {
        province * 10_000_000 + number
    } else {
        province * 100_000_000 + number
    };
    base % 97 == control
}

/// Validates payment card PAN via Luhn checksum.
pub fn is_valid_luhn_card(candidate: &str) -> bool {
    let digits: String = candidate
        .chars()
        .filter(|ch| !matches!(ch, ' ' | '-'))
        .collect();
    if !(13..=19).contains(&digits.len()) || !digits.bytes().all(|b| b.is_ascii_digit()) {
        return false;
    }
    let mut sum = 0u32;
    let mut double = false;
    for &b in digits.as_bytes().iter().rev() {
        let mut d = u32::from(b - b'0');
        if double {
            d *= 2;
            if d > 9 {
                d -= 9;
            }
        }
        sum += d;
        double = !double;
    }
    sum.is_multiple_of(10)
}

fn iban_regex() -> &'static Regex {
    static RE: OnceLock<Regex> = OnceLock::new();
    RE.get_or_init(|| {
        Regex::new(
            r"\b[A-Za-z]{2}\d{2}(?:[A-Za-z0-9]{11,30}|(?:[ -][A-Za-z0-9]{4}){2,7}(?:[ -][A-Za-z0-9]{1,4})?)\b",
        )
        .expect("static iban regex is valid")
    })
}

fn card_regex() -> &'static Regex {
    static RE: OnceLock<Regex> = OnceLock::new();
    RE.get_or_init(|| Regex::new(r"\b\d(?:[ -]?\d){12,18}\b").expect("static card regex is valid"))
}

fn ss_regex() -> &'static Regex {
    static RE: OnceLock<Regex> = OnceLock::new();
    RE.get_or_init(|| {
        Regex::new(r"\b\d{2}[ -/]?\d{8}[ -/]?\d{2}\b").expect("static ss regex is valid")
    })
}

fn dni_regex() -> &'static Regex {
    static RE: OnceLock<Regex> = OnceLock::new();
    RE.get_or_init(|| Regex::new(r"\b\d{8}[ -]?[A-Za-z]\b").expect("static dni regex is valid"))
}

fn nie_regex() -> &'static Regex {
    static RE: OnceLock<Regex> = OnceLock::new();
    RE.get_or_init(|| {
        Regex::new(r"\b[XYZxyz][ -]?\d{7}[ -]?[A-Za-z]\b").expect("static nie regex is valid")
    })
}

fn cif_regex() -> &'static Regex {
    static RE: OnceLock<Regex> = OnceLock::new();
    RE.get_or_init(|| {
        Regex::new(r"\b[ABCDEFGHJKLMNPQRSUVWabcdefghjklmnpqrsuvw][ -]?\d{7}[ -]?[0-9A-Ja-j]\b")
            .expect("static cif regex is valid")
    })
}

fn email_regex() -> &'static Regex {
    static RE: OnceLock<Regex> = OnceLock::new();
    RE.get_or_init(|| {
        Regex::new(r"(?i)\b[a-z0-9._%+\-]+@[a-z0-9.\-]+\.[a-z]{2,}\b")
            .expect("static email regex is valid")
    })
}

fn phone_regex() -> &'static Regex {
    static RE: OnceLock<Regex> = OnceLock::new();
    RE.get_or_init(|| {
        Regex::new(
            r"(?:\+34[ -]?[6789](?:[ -]?\d){8}|\+44[ -]?\d(?:[ -]?\d){9}|\+1[ -]?\(?\d{3}\)?[ -]?\d{3}[ -]?\d{4})\b",
        )
        .expect("static phone regex is valid")
    })
}

fn collect_custom_matches(input: &str, custom_terms: &[String], out: &mut Vec<PiiMatch>) {
    for term in custom_terms {
        let trimmed = term.trim();
        if trimmed.is_empty() {
            continue;
        }
        let pattern = format!("(?i){}", regex::escape(trimmed));
        if let Ok(re) = Regex::new(&pattern) {
            for m in re.find_iter(input) {
                out.push(PiiMatch {
                    kind: PiiKind::CustomDictionary,
                    start: m.start(),
                    end: m.end(),
                });
            }
        }
    }
}

fn find_valid_iban_end(raw: &str) -> Option<usize> {
    let mut candidate = raw;
    loop {
        if is_valid_iban(candidate) {
            return Some(candidate.len());
        }
        let sep_idx = candidate.rfind([' ', '-'])?;
        let tail = &candidate[sep_idx + 1..];
        if tail.is_empty() || tail.len() > 4 || !tail.bytes().all(|b| b.is_ascii_alphanumeric()) {
            return None;
        }
        candidate = &candidate[..sep_idx];
        let alnum_len = candidate
            .bytes()
            .filter(|b| b.is_ascii_alphanumeric())
            .count();
        if alnum_len < 15 {
            return None;
        }
    }
}

/// Runs all deterministic PII detectors plus optional Capa 2 custom dictionary terms.
pub fn scrub_pii(input: &str, custom_terms: &[String]) -> ScrubResult {
    let mut candidates = Vec::new();

    let mut iban_pos = 0;
    while iban_pos < input.len() {
        let Some(m) = iban_regex().find_at(input, iban_pos) else {
            break;
        };
        if let Some(valid_len) = find_valid_iban_end(m.as_str()) {
            let end = m.start() + valid_len;
            candidates.push(PiiMatch {
                kind: PiiKind::Iban,
                start: m.start(),
                end,
            });
            iban_pos = end;
        } else {
            let mut next = m.start().saturating_add(4).min(input.len());
            while next < input.len() && !input.is_char_boundary(next) {
                next += 1;
            }
            iban_pos = next.max(m.start().saturating_add(1));
        }
    }
    for m in card_regex().find_iter(input) {
        if is_valid_luhn_card(m.as_str()) {
            candidates.push(PiiMatch {
                kind: PiiKind::CreditCard,
                start: m.start(),
                end: m.end(),
            });
        }
    }
    for m in ss_regex().find_iter(input) {
        if is_valid_spanish_ss(m.as_str()) {
            candidates.push(PiiMatch {
                kind: PiiKind::SpanishSs,
                start: m.start(),
                end: m.end(),
            });
        }
    }
    for m in dni_regex().find_iter(input) {
        if is_valid_dni(m.as_str()) {
            candidates.push(PiiMatch {
                kind: PiiKind::Dni,
                start: m.start(),
                end: m.end(),
            });
        }
    }
    for m in nie_regex().find_iter(input) {
        if is_valid_nie(m.as_str()) {
            candidates.push(PiiMatch {
                kind: PiiKind::Nie,
                start: m.start(),
                end: m.end(),
            });
        }
    }
    for m in cif_regex().find_iter(input) {
        if is_valid_cif(m.as_str()) {
            candidates.push(PiiMatch {
                kind: PiiKind::Cif,
                start: m.start(),
                end: m.end(),
            });
        }
    }
    for m in email_regex().find_iter(input) {
        candidates.push(PiiMatch {
            kind: PiiKind::Email,
            start: m.start(),
            end: m.end(),
        });
    }
    for m in phone_regex().find_iter(input) {
        candidates.push(PiiMatch {
            kind: PiiKind::Phone,
            start: m.start(),
            end: m.end(),
        });
    }
    collect_custom_matches(input, custom_terms, &mut candidates);

    // Select non-overlapping spans: prefer highest priority, then longest, then earliest start.
    candidates.sort_by(|a, b| {
        b.kind
            .priority()
            .cmp(&a.kind.priority())
            .then_with(|| (b.end - b.start).cmp(&(a.end - a.start)))
            .then_with(|| a.start.cmp(&b.start))
    });

    let mut selected: Vec<PiiMatch> = Vec::new();
    for cand in candidates {
        let overlaps = selected
            .iter()
            .any(|s| cand.start < s.end && cand.end > s.start);
        if !overlaps {
            selected.push(cand);
        }
    }
    selected.sort_by_key(|m| m.start);

    let mut scrubbed = String::with_capacity(input.len());
    let mut cursor = 0;
    for m in &selected {
        scrubbed.push_str(&input[cursor..m.start]);
        scrubbed.push_str(m.kind.placeholder());
        cursor = m.end;
    }
    scrubbed.push_str(&input[cursor..]);

    ScrubResult {
        scrubbed,
        matches: selected,
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn rejects_malformed_inputs_and_handles_clean_text() {
        assert!(!is_valid_dni("1234567"));
        assert!(!is_valid_nie("A1234567L"));
        assert!(!is_valid_cif("X12345674"));
        assert!(!is_valid_cif("P28000000"));
        assert!(!is_valid_iban("ES91"));
        assert!(!is_valid_spanish_ss("001234567800"));
        assert!(!is_valid_luhn_card("123456"));

        let clean = scrub_pii("No sensitive data here.", &["   ".to_owned()]);
        assert!(!clean.has_pii());
        assert_eq!(clean.scrubbed, "No sensitive data here.");
    }

    #[test]
    fn cif_letter_only_and_either_branches() {
        // P-prefix expects letter control, C-prefix allows digit or letter
        // Digits 1234567 -> control digit 4 -> letter D
        assert!(is_valid_cif("P1234567D"));
        assert!(!is_valid_cif("P12345674"));
        assert!(is_valid_cif("C12345674"));
        assert!(is_valid_cif("C1234567D"));
    }

    #[test]
    fn unicode_custom_term_matching_is_case_insensitive() {
        let res = scrub_pii("Contrato con JOSÉ García", &["josé".to_owned()]);
        assert!(res.has_pii());
        assert!(!res.scrubbed.contains("JOSÉ"));
        assert!(res.scrubbed.contains("[REDACTED:CUSTOM]"));
    }

    #[test]
    fn space_grouped_iban_does_not_swallow_trailing_prose_words() {
        let es = scrub_pii("Cuenta ES87 0049 1500 2000 0000 4409 y contacto", &[]);
        assert_eq!(es.matches.len(), 1);
        assert_eq!(es.matches[0].kind, PiiKind::Iban);
        assert_eq!(es.scrubbed, "Cuenta [REDACTED:IBAN] y contacto");

        let en = scrub_pii("Account ES87 0049 1500 2000 0000 4409 and email", &[]);
        assert_eq!(en.matches.len(), 1);
        assert_eq!(en.matches[0].kind, PiiKind::Iban);
        assert_eq!(en.scrubbed, "Account [REDACTED:IBAN] and email");

        let two_words = scrub_pii("IBAN ES87 0049 1500 2000 0000 4409 pago con tarjeta", &[]);
        assert_eq!(two_words.matches.len(), 1);
        assert_eq!(two_words.matches[0].kind, PiiKind::Iban);
        assert_eq!(two_words.scrubbed, "IBAN [REDACTED:IBAN] pago con tarjeta");
    }

    #[test]
    fn iban_cursor_prevents_fake_prefix_and_back_to_back_bypass() {
        let fake_prefix = scrub_pii("Ref AA00 1111 2222 ES91 2100 0418 4502 0005 1332", &[]);
        assert!(fake_prefix.has_pii());
        assert_eq!(fake_prefix.matches.len(), 1);
        assert_eq!(fake_prefix.matches[0].kind, PiiKind::Iban);
        assert_eq!(fake_prefix.scrubbed, "Ref AA00 1111 2222 [REDACTED:IBAN]");

        let pair = scrub_pii(
            "Transfer ES87 0049 1500 2000 0000 4409 from ES91 2100 0418 4502 0005 1332",
            &[],
        );
        assert_eq!(pair.matches.len(), 2);
        assert!(pair.matches.iter().all(|m| m.kind == PiiKind::Iban));
        assert_eq!(
            pair.scrubbed,
            "Transfer [REDACTED:IBAN] from [REDACTED:IBAN]"
        );
    }
}
