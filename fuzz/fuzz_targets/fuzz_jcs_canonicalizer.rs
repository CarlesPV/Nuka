#![no_main]

use libfuzzer_sys::fuzz_target;
use nuka_domain::jcs::{
    MAX_SAFE_JCS_INT, canonicalize_jcs_no_float, parse_json_no_float, sha256_jcs_no_float_hex,
    validate_no_float,
};
use serde_json::Value;

fn has_forbidden_number(value: &Value) -> bool {
    match value {
        Value::Null | Value::Bool(_) | Value::String(_) => false,
        Value::Number(num) => {
            if num.is_f64() {
                return true;
            }
            if let Some(i) = num.as_i64() {
                return !(-MAX_SAFE_JCS_INT..=MAX_SAFE_JCS_INT).contains(&i);
            }
            if let Some(u) = num.as_u64() {
                return u > MAX_SAFE_JCS_INT as u64;
            }
            true
        }
        Value::Array(items) => items.iter().any(has_forbidden_number),
        Value::Object(map) => map.values().any(has_forbidden_number),
    }
}

/// Independent check for any raw JSON number token outside strings containing `.`, `e`, or `E`.
fn has_raw_float_or_exp_outside_strings(input: &str) -> bool {
    let bytes = input.as_bytes();
    let mut i = 0;
    let mut in_str = false;
    let mut esc = false;
    while i < bytes.len() {
        let b = bytes[i];
        if in_str {
            if esc {
                esc = false;
            } else if b == b'\\' {
                esc = true;
            } else if b == b'"' {
                in_str = false;
            }
            i += 1;
            continue;
        }
        if b == b'"' {
            in_str = true;
            i += 1;
            continue;
        }
        if b == b'-' || b.is_ascii_digit() {
            while i < bytes.len() {
                let nb = bytes[i];
                if nb == b'.' || nb == b'e' || nb == b'E' {
                    return true;
                }
                if nb == b'-' || nb == b'+' || nb.is_ascii_digit() {
                    i += 1;
                } else {
                    break;
                }
            }
            continue;
        }
        i += 1;
    }
    false
}

fuzz_target!(|data: &[u8]| {
    if data.len() > 64 * 1024 {
        return;
    }

    if let Ok(raw_value) = serde_json::from_slice::<Value>(data) {
        let validation = validate_no_float(&raw_value);
        if has_forbidden_number(&raw_value) {
            assert!(
                validation.is_err(),
                "validate_no_float must reject floats and unsafe I-JSON integers"
            );
        } else {
            assert!(validation.is_ok());
            let canon = canonicalize_jcs_no_float(&raw_value)
                .expect("validated value must canonicalize cleanly");
            let canon_str =
                std::str::from_utf8(&canon).expect("JCS canonical bytes must be valid UTF-8");
            let reparsed =
                parse_json_no_float(canon_str).expect("canonical JCS output must re-parse cleanly");
            let canon2 = canonicalize_jcs_no_float(&reparsed)
                .expect("re-parsed canonical JCS must canonicalize cleanly");
            assert_eq!(canon, canon2, "JCS canonicalization must be idempotent");
        }
    }

    if let Ok(text) = std::str::from_utf8(data) {
        let res = parse_json_no_float(text);
        if has_raw_float_or_exp_outside_strings(text) {
            assert!(
                res.is_err(),
                "parse_json_no_float must reject raw float/exponent tokens outside strings"
            );
        }
        if let Ok(parsed) = res {
            assert!(
                !has_forbidden_number(&parsed),
                "parse_json_no_float accepted a forbidden float or out-of-range integer"
            );
            let canon = canonicalize_jcs_no_float(&parsed)
                .expect("parsed JCS value must canonicalize cleanly");
            let digest1 =
                sha256_jcs_no_float_hex(&parsed).expect("parsed JCS value must hash cleanly");
            assert_eq!(digest1.len(), 64);
            assert!(
                digest1
                    .bytes()
                    .all(|b| matches!(b, b'0'..=b'9' | b'a'..=b'f'))
            );

            let canon_str =
                std::str::from_utf8(&canon).expect("JCS canonical output must be valid UTF-8");
            let reparsed = parse_json_no_float(canon_str)
                .expect("canonical JCS text must re-parse under strict parser");
            let digest2 = sha256_jcs_no_float_hex(&reparsed)
                .expect("re-parsed canonical value must hash cleanly");
            assert_eq!(
                digest1, digest2,
                "JCS SHA-256 digest must be stable across re-parse"
            );

            // Duplicate JSON object key injection wrapping valid canonical output must fail closed.
            let dup_payload = format!(r#"{{"dup":{canon_str},"dup":0}}"#);
            assert!(
                parse_json_no_float(&dup_payload).is_err(),
                "parse_json_no_float must reject duplicate JSON object keys"
            );
        }
    }
});
