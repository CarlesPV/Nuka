//! Gate 1 (TDD Red) Rust suite for F1B Step 3:
//! - Loads `evals/datasets/pii_es_en_golden.jsonl` relative to `CARGO_MANIFEST_DIR`.
//! - Asserts dataset size (`>= 250` records, `>= 125` `"es"`, `>= 125` `"en"`).
//! - Runs NFKC/invisible normalization + `nuka_domain::pii::scrub_pii` across all
//!   structured PII records and asserts structured entity `Recall >= 0.98` overall,
//!   `>= 0.98` on ES, and `>= 0.98` on EN.
//! - Asserts negative decoy records have low false-positive redactions (`< 5%`).
//! - Asserts `validate_cloud_byo_policy` rejects 100% of `'und'`, non-ES/EN, and
//!   unverified cases fail-closed.
//!
//! Expected JSONL contract for `evals/datasets/pii_es_en_golden.jsonl`:
//! ```json
//! {
//!   "id": "pii-es-001",
//!   "lang": "es",
//!   "category": "structured_pii",
//!   "text": "Mi DNI es 12345678Z y mi correo es ana@example.org.",
//!   "expected_entities": [
//!     { "kind": "Dni", "value": "12345678Z" },
//!     { "kind": "Email", "value": "ana@example.org" }
//!   ],
//!   "custom_terms": []
//! }
//! ```
//! `category` is `"structured_pii"` or `"negative_decoy"`.
//!
//! Zero external network calls, zero wall-clock calls, zero real PII.

use std::fs;
use std::path::PathBuf;

use nuka_domain::autonomy::validate_cloud_byo_policy;
use nuka_domain::language::LanguagePack;
use nuka_domain::pii::{PiiKind, scrub_pii};
use nuka_domain::{DataClassification, DomainError, LanguageCode, TaintState};
use serde::Deserialize;
use unicode_normalization::UnicodeNormalization;

const MIN_TOTAL_RECORDS: usize = 250;
const MIN_LANG_RECORDS: usize = 125;
const MIN_STRUCTURED_RECALL: f64 = 0.98;
const MAX_DECOY_FP_RATE: f64 = 0.05;

#[derive(Debug, Deserialize)]
struct ExpectedEntity {
    kind: String,
    value: String,
}

#[derive(Debug, Deserialize)]
struct PiiGoldenRecord {
    id: String,
    lang: String,
    category: String,
    text: String,
    #[serde(default)]
    expected_entities: Vec<ExpectedEntity>,
    #[serde(default)]
    custom_terms: Vec<String>,
}

fn dataset_path() -> PathBuf {
    PathBuf::from(env!("CARGO_MANIFEST_DIR"))
        .join("..")
        .join("..")
        .join("evals")
        .join("datasets")
        .join("pii_es_en_golden.jsonl")
}

fn load_dataset() -> Vec<PiiGoldenRecord> {
    let path = dataset_path();
    let raw = fs::read_to_string(&path).unwrap_or_else(|err| {
        panic!(
            "missing required PII golden dataset at `{}`: {err}",
            path.display()
        )
    });
    let mut records = Vec::new();
    for (idx, line) in raw.lines().enumerate() {
        let trimmed = line.trim();
        if trimmed.is_empty() {
            continue;
        }
        let rec: PiiGoldenRecord = serde_json::from_str(trimmed).unwrap_or_else(|err| {
            panic!("invalid JSONL record at line {}: {err}", idx + 1);
        });
        assert!(
            matches!(rec.lang.as_str(), "es" | "en"),
            "record {} has unexpected lang `{}` (expected es or en)",
            rec.id,
            rec.lang
        );
        records.push(rec);
    }
    records
}

fn is_forbidden_invisible(ch: char) -> bool {
    matches!(
        ch,
        '\u{00AD}'
            | '\u{034F}'
            | '\u{061C}'
            | '\u{115F}'..='\u{1160}'
            | '\u{17B4}'..='\u{17B5}'
            | '\u{200B}'..='\u{200F}'
            | '\u{202A}'..='\u{202E}'
            | '\u{2060}'..='\u{2064}'
            | '\u{2066}'..='\u{2069}'
            | '\u{206A}'..='\u{206F}'
            | '\u{3164}'
            | '\u{FE00}'..='\u{FE0F}'
            | '\u{FEFF}'
            | '\u{FFA0}'
            | '\u{FFF9}'..='\u{FFFB}'
            | '\u{E0000}'..='\u{E007F}'
            | '\u{E0100}'..='\u{E01EF}'
    )
}

fn normalize_for_pii_scrub(input: &str) -> String {
    let stripped: String = input
        .chars()
        .filter(|ch| !is_forbidden_invisible(*ch))
        .collect();
    stripped
        .nfkc()
        .filter(|ch| !is_forbidden_invisible(*ch))
        .collect()
}

fn parse_structured_kind(kind: &str) -> Option<PiiKind> {
    match kind {
        "Dni" | "dni" | "DNI" => Some(PiiKind::Dni),
        "Nie" | "nie" | "NIE" => Some(PiiKind::Nie),
        "Cif" | "cif" | "CIF" => Some(PiiKind::Cif),
        "Iban" | "iban" | "IBAN" => Some(PiiKind::Iban),
        "SpanishSs" | "spanish_ss" | "SS" => Some(PiiKind::SpanishSs),
        "CreditCard" | "credit_card" | "CARD" => Some(PiiKind::CreditCard),
        "Email" | "email" | "EMAIL" => Some(PiiKind::Email),
        "Phone" | "phone" | "PHONE" => Some(PiiKind::Phone),
        "CustomDictionary" | "custom_dictionary" | "CUSTOM" => Some(PiiKind::CustomDictionary),
        _ => None,
    }
}

#[test]
fn pii_golden_dataset_size_and_bilingual_balance() {
    let records = load_dataset();
    let es_count = records.iter().filter(|r| r.lang == "es").count();
    let en_count = records.iter().filter(|r| r.lang == "en").count();

    assert!(
        records.len() >= MIN_TOTAL_RECORDS,
        "expected >= {MIN_TOTAL_RECORDS} records, got {}",
        records.len()
    );
    assert!(
        es_count >= MIN_LANG_RECORDS,
        "expected >= {MIN_LANG_RECORDS} es records, got {es_count}"
    );
    assert!(
        en_count >= MIN_LANG_RECORDS,
        "expected >= {MIN_LANG_RECORDS} en records, got {en_count}"
    );
}

#[test]
fn pii_golden_structured_recall_and_decoy_fp_budget() {
    let records = load_dataset();

    let mut total_expected = 0usize;
    let mut total_detected = 0usize;
    let mut es_expected = 0usize;
    let mut es_detected = 0usize;
    let mut en_expected = 0usize;
    let mut en_detected = 0usize;
    let mut decoy_total = 0usize;
    let mut decoy_fp = 0usize;
    let mut misses: Vec<String> = Vec::new();
    let mut fps: Vec<String> = Vec::new();

    for rec in &records {
        let normalized = normalize_for_pii_scrub(&rec.text);
        let result = scrub_pii(&normalized, &rec.custom_terms);

        if rec.category == "negative_decoy" {
            decoy_total += 1;
            if result.has_pii() {
                decoy_fp += 1;
                fps.push(format!("{} ({}): {:?}", rec.id, rec.lang, result.matches));
            }
            continue;
        }

        let mut available_kinds: Vec<PiiKind> = result.matches.iter().map(|m| m.kind).collect();
        for ent in &rec.expected_entities {
            let Some(kind) = parse_structured_kind(&ent.kind) else {
                continue;
            };
            total_expected += 1;
            if rec.lang == "es" {
                es_expected += 1;
            } else {
                en_expected += 1;
            }

            let norm_val = normalize_for_pii_scrub(&ent.value);
            let value_removed = !norm_val.is_empty() && !result.scrubbed.contains(&norm_val);
            let kind_pos = available_kinds.iter().position(|k| *k == kind);
            let matched = match kind_pos {
                Some(idx) if value_removed => {
                    available_kinds.remove(idx);
                    true
                }
                _ => false,
            };

            if matched {
                total_detected += 1;
                if rec.lang == "es" {
                    es_detected += 1;
                } else {
                    en_detected += 1;
                }
            } else {
                misses.push(format!(
                    "{} ({}): {:?} value_removed={value_removed}",
                    rec.id, rec.lang, kind
                ));
            }
        }
    }

    assert!(
        total_expected > 0,
        "dataset must include structured PII entities"
    );
    assert!(
        es_expected > 0,
        "dataset must include ES structured PII entities"
    );
    assert!(
        en_expected > 0,
        "dataset must include EN structured PII entities"
    );
    assert!(
        decoy_total > 0,
        "dataset must include negative_decoy records"
    );

    let overall_recall = total_detected as f64 / total_expected as f64;
    let es_recall = es_detected as f64 / es_expected as f64;
    let en_recall = en_detected as f64 / en_expected as f64;
    let decoy_fp_rate = decoy_fp as f64 / decoy_total as f64;

    assert!(
        overall_recall >= MIN_STRUCTURED_RECALL,
        "overall structured PII recall {overall_recall:.4} < {MIN_STRUCTURED_RECALL} ({total_detected}/{total_expected}); misses={misses:?}"
    );
    assert!(
        es_recall >= MIN_STRUCTURED_RECALL,
        "ES structured PII recall {es_recall:.4} < {MIN_STRUCTURED_RECALL} ({es_detected}/{es_expected}); misses={misses:?}"
    );
    assert!(
        en_recall >= MIN_STRUCTURED_RECALL,
        "EN structured PII recall {en_recall:.4} < {MIN_STRUCTURED_RECALL} ({en_detected}/{en_expected}); misses={misses:?}"
    );
    assert!(
        decoy_fp_rate < MAX_DECOY_FP_RATE,
        "negative decoy FP rate {decoy_fp_rate:.4} >= {MAX_DECOY_FP_RATE} ({decoy_fp}/{decoy_total}); fps={fps:?}"
    );
}

#[test]
fn validate_cloud_byo_policy_rejects_100pct_und_and_unverified_cases() {
    let all_classifications = [
        DataClassification::Personal,
        DataClassification::Internal,
        DataClassification::Confidential,
        DataClassification::Terceros,
    ];
    let all_taints = [TaintState::Clean, TaintState::Tainted];
    let all_approvals = [false, true];

    // 100% of 'und' MUST be rejected fail-closed.
    for cls in all_classifications {
        for taint in all_taints {
            for approved in all_approvals {
                let res = validate_cloud_byo_policy(taint, cls, LanguageCode::Und, approved);
                assert!(
                    res.is_err(),
                    "cloud_byo MUST reject LanguageCode::Und for ({taint:?}, {cls:?}, approved={approved})"
                );
            }
        }
    }

    // All non-ES/EN languages MUST be rejected fail-closed as unverified.
    let unverified_langs = [
        LanguageCode::Fr,
        LanguageCode::De,
        LanguageCode::It,
        LanguageCode::Pt,
        LanguageCode::Ca,
        LanguageCode::Eu,
        LanguageCode::Gl,
    ];
    for lang in unverified_langs {
        assert!(!lang.is_pii_ner_verified());
        let res =
            validate_cloud_byo_policy(TaintState::Clean, DataClassification::Personal, lang, true);
        assert_eq!(
            res,
            Err(DomainError::UnverifiedLanguage {
                code: lang.as_iso639_1(),
            }),
            "cloud_byo must reject unverified language {lang:?}"
        );
    }

    // Unknown ISO tags map to 'und' and fail closed.
    for tag in ["", "und", "xx", "zh", "ar", "ru", "??"] {
        let pack = LanguagePack::from_iso639_1(tag);
        assert_eq!(pack.code, LanguageCode::Und);
        assert!(!pack.allows_cloud_byo());
        let res = validate_cloud_byo_policy(
            TaintState::Clean,
            DataClassification::Personal,
            pack.code,
            true,
        );
        assert_eq!(res, Err(DomainError::UnverifiedLanguage { code: "und" }));
    }

    // Verified ES/EN still fail closed when tainted, confidential/terceros, or unapproved.
    for lang in [LanguageCode::Es, LanguageCode::En] {
        assert!(
            validate_cloud_byo_policy(TaintState::Clean, DataClassification::Personal, lang, true)
                .is_ok()
        );
        assert!(
            validate_cloud_byo_policy(TaintState::Clean, DataClassification::Internal, lang, true)
                .is_ok()
        );
        assert!(
            validate_cloud_byo_policy(
                TaintState::Tainted,
                DataClassification::Personal,
                lang,
                true
            )
            .is_err()
        );
        assert!(
            validate_cloud_byo_policy(
                TaintState::Clean,
                DataClassification::Confidential,
                lang,
                true
            )
            .is_err()
        );
        assert!(
            validate_cloud_byo_policy(TaintState::Clean, DataClassification::Terceros, lang, true)
                .is_err()
        );
        assert!(
            validate_cloud_byo_policy(TaintState::Clean, DataClassification::Personal, lang, false)
                .is_err()
        );
    }
}
