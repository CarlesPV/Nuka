//! ISO 639-1 LanguagePack registry and fail-closed `cloud_byo` verification metadata.

use crate::LanguageCode;
use serde::{Deserialize, Serialize};

/// Metadata descriptor for a supported or candidate language pack.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct LanguagePack {
    pub code: LanguageCode,
    pub iso639_1: &'static str,
    pub pii_ner_verified: bool,
    pub supports_zwj_script: bool,
}

impl LanguagePack {
    /// Looks up a language pack from the static v5.4.0 registry.
    pub fn lookup(code: LanguageCode) -> Self {
        Self {
            code,
            iso639_1: code.as_iso639_1(),
            pii_ner_verified: code.is_pii_ner_verified(),
            supports_zwj_script: false,
        }
    }

    /// Parses an ISO 639-1 tag (case-insensitive); unknown tags map to `Und` (fail-closed).
    pub fn from_iso639_1(tag: &str) -> Self {
        let code = match tag.trim().to_ascii_lowercase().as_str() {
            "es" => LanguageCode::Es,
            "en" => LanguageCode::En,
            "fr" => LanguageCode::Fr,
            "de" => LanguageCode::De,
            "it" => LanguageCode::It,
            "pt" => LanguageCode::Pt,
            "ca" => LanguageCode::Ca,
            "eu" => LanguageCode::Eu,
            "gl" => LanguageCode::Gl,
            _ => LanguageCode::Und,
        };
        Self::lookup(code)
    }

    /// Returns true only when this language pack has verified PII NER for `cloud_byo`.
    pub fn allows_cloud_byo(&self) -> bool {
        self.pii_ner_verified && self.code.is_pii_ner_verified()
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn parses_all_known_codes_case_insensitively() {
        for (tag, expected) in [
            ("es", LanguageCode::Es),
            (" EN ", LanguageCode::En),
            ("Fr", LanguageCode::Fr),
            ("de", LanguageCode::De),
            ("it", LanguageCode::It),
            ("pt", LanguageCode::Pt),
            ("ca", LanguageCode::Ca),
            ("eu", LanguageCode::Eu),
            ("gl", LanguageCode::Gl),
            ("zz", LanguageCode::Und),
        ] {
            let pack = LanguagePack::from_iso639_1(tag);
            assert_eq!(pack.code, expected);
            assert_eq!(pack.iso639_1, expected.as_iso639_1());
        }
    }
}
