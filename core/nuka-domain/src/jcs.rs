//! RFC 8785 JSON Canonicalization Scheme (JCS) with strict zero-float enforcement.

use crate::DomainError;
use serde_json::Value;
use sha2::{Digest, Sha256};

/// Recursively verifies that a JSON value contains zero floating-point numbers.
pub fn validate_no_float(value: &Value) -> Result<(), DomainError> {
    match value {
        Value::Null | Value::Bool(_) | Value::String(_) => Ok(()),
        Value::Number(num) => {
            if num.is_f64() {
                Err(DomainError::JcsError(
                    "floating-point numbers are forbidden in RFC 8785 JCS payloads".to_owned(),
                ))
            } else {
                Ok(())
            }
        }
        Value::Array(items) => {
            for item in items {
                validate_no_float(item)?;
            }
            Ok(())
        }
        Value::Object(map) => {
            for val in map.values() {
                validate_no_float(val)?;
            }
            Ok(())
        }
    }
}

/// Rejects any raw JSON number token outside strings containing `.`, `e`, or `E`.
fn reject_raw_float_tokens(input: &str) -> Result<(), DomainError> {
    let bytes = input.as_bytes();
    let mut i = 0;
    let mut in_string = false;
    let mut escaped = false;

    while i < bytes.len() {
        let b = bytes[i];
        if in_string {
            if escaped {
                escaped = false;
            } else if b == b'\\' {
                escaped = true;
            } else if b == b'"' {
                in_string = false;
            }
            i += 1;
            continue;
        }

        if b == b'"' {
            in_string = true;
            i += 1;
            continue;
        }

        if b == b'-' || b.is_ascii_digit() {
            while i < bytes.len() {
                let nb = bytes[i];
                if nb == b'.' || nb == b'e' || nb == b'E' {
                    return Err(DomainError::JcsError(
                        "floating-point or exponent literal forbidden in JCS JSON".to_owned(),
                    ));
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

    Ok(())
}

/// Parses raw JSON text while rejecting any float literal (including `1.0`, `1.5`, `1e2`).
pub fn parse_json_no_float(input: &str) -> Result<Value, DomainError> {
    reject_raw_float_tokens(input)?;
    let value: Value =
        serde_json::from_str(input).map_err(|e| DomainError::JcsError(e.to_string()))?;
    validate_no_float(&value)?;
    Ok(value)
}

/// Produces canonical RFC 8785 JCS UTF-8 bytes after rejecting all floats.
pub fn canonicalize_jcs_no_float(value: &Value) -> Result<Vec<u8>, DomainError> {
    validate_no_float(value)?;
    serde_json_canonicalizer::to_string(value)
        .map(String::into_bytes)
        .map_err(|e| DomainError::JcsError(e.to_string()))
}

/// Computes lowercase hex SHA-256 over the canonical RFC 8785 JCS bytes (0-float).
pub fn sha256_jcs_no_float_hex(value: &Value) -> Result<String, DomainError> {
    let bytes = canonicalize_jcs_no_float(value)?;
    let digest = Sha256::digest(&bytes);
    Ok(hex::encode(digest))
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::json;

    #[test]
    fn allows_floats_inside_strings_only() {
        let v = parse_json_no_float(r#"{"version":"1.5e2","escaped":"a\"1.0\"","n":42}"#).unwrap();
        assert_eq!(v["version"], "1.5e2");
        assert_eq!(v["n"], 42);
    }

    #[test]
    fn rejects_invalid_json_and_zero_float() {
        assert!(parse_json_no_float("not json").is_err());
        assert!(parse_json_no_float(r#"{"x":0.0}"#).is_err());
        assert!(parse_json_no_float(r#"{"x":-1E0}"#).is_err());
        assert!(validate_no_float(&json!({"arr": [1, 2, {"bad": 2.75}]})).is_err());
    }
}
