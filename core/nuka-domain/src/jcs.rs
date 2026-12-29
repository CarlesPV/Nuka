//! RFC 8785 JSON Canonicalization Scheme (JCS) with strict zero-float enforcement.

use std::fmt;

use crate::DomainError;
use serde::de::{self, Deserialize, Deserializer, MapAccess, SeqAccess, Visitor};
use serde_json::{Map, Value};
use sha2::{Digest, Sha256};

/// Maximum exact integer magnitude in IEEE-754 double / RFC 7493 I-JSON (`2^53 - 1`).
/// `serde_json_canonicalizer` converts integers via `f64`, so rejecting integers outside
/// `-(2^53 - 1)..=(2^53 - 1)` prevents silent precision loss and SHA-256 hash collisions.
pub const MAX_SAFE_JCS_INT: i64 = (1i64 << 53) - 1;

/// Recursively verifies that a JSON value contains zero floating-point numbers and that
/// all integer values fall within the exact RFC 7493 I-JSON safe range `-(2^53 - 1)..=(2^53 - 1)`.
pub fn validate_no_float(value: &Value) -> Result<(), DomainError> {
    match value {
        Value::Null | Value::Bool(_) | Value::String(_) => Ok(()),
        Value::Number(num) => {
            if num.is_f64() {
                return Err(DomainError::JcsError(
                    "floating-point numbers are forbidden in RFC 8785 JCS payloads".to_owned(),
                ));
            }
            if let Some(i) = num.as_i64() {
                if !(-MAX_SAFE_JCS_INT..=MAX_SAFE_JCS_INT).contains(&i) {
                    return Err(DomainError::JcsError(
                        "integer outside exact RFC 7493 I-JSON safe range (-(2^53-1)..=(2^53-1))"
                            .to_owned(),
                    ));
                }
                return Ok(());
            }
            if let Some(u) = num.as_u64() {
                if u > MAX_SAFE_JCS_INT as u64 {
                    return Err(DomainError::JcsError(
                        "unsigned integer outside exact RFC 7493 I-JSON safe range (<= 2^53-1)"
                            .to_owned(),
                    ));
                }
                return Ok(());
            }
            Err(DomainError::JcsError(
                "unsupported JSON number representation in RFC 8785 JCS payload".to_owned(),
            ))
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

/// Deserializer wrapper over `serde_json::Value` that rejects duplicate object keys fail-closed.
struct UniqueKeyValue(Value);

impl<'de> Deserialize<'de> for UniqueKeyValue {
    fn deserialize<D>(deserializer: D) -> Result<Self, D::Error>
    where
        D: Deserializer<'de>,
    {
        struct UniqueKeyVisitor;

        impl<'de> Visitor<'de> for UniqueKeyVisitor {
            type Value = UniqueKeyValue;

            fn expecting(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
                formatter.write_str("any valid JSON value with unique object keys")
            }

            fn visit_bool<E>(self, v: bool) -> Result<Self::Value, E> {
                Ok(UniqueKeyValue(Value::Bool(v)))
            }

            fn visit_i64<E>(self, v: i64) -> Result<Self::Value, E> {
                Ok(UniqueKeyValue(Value::Number(v.into())))
            }

            fn visit_u64<E>(self, v: u64) -> Result<Self::Value, E> {
                Ok(UniqueKeyValue(Value::Number(v.into())))
            }

            fn visit_f64<E>(self, v: f64) -> Result<Self::Value, E>
            where
                E: de::Error,
            {
                serde_json::Number::from_f64(v)
                    .map(|n| UniqueKeyValue(Value::Number(n)))
                    .ok_or_else(|| de::Error::custom("non-finite JSON float"))
            }

            fn visit_str<E>(self, v: &str) -> Result<Self::Value, E> {
                Ok(UniqueKeyValue(Value::String(v.to_owned())))
            }

            fn visit_string<E>(self, v: String) -> Result<Self::Value, E> {
                Ok(UniqueKeyValue(Value::String(v)))
            }

            fn visit_none<E>(self) -> Result<Self::Value, E> {
                Ok(UniqueKeyValue(Value::Null))
            }

            fn visit_unit<E>(self) -> Result<Self::Value, E> {
                Ok(UniqueKeyValue(Value::Null))
            }

            fn visit_seq<A>(self, mut seq: A) -> Result<Self::Value, A::Error>
            where
                A: SeqAccess<'de>,
            {
                let mut items = Vec::new();
                while let Some(elem) = seq.next_element::<UniqueKeyValue>()? {
                    items.push(elem.0);
                }
                Ok(UniqueKeyValue(Value::Array(items)))
            }

            fn visit_map<A>(self, mut access: A) -> Result<Self::Value, A::Error>
            where
                A: MapAccess<'de>,
            {
                let mut map = Map::new();
                while let Some((key, val)) = access.next_entry::<String, UniqueKeyValue>()? {
                    if map.contains_key(&key) {
                        return Err(de::Error::custom(
                            "duplicate JSON object key forbidden in JCS",
                        ));
                    }
                    map.insert(key, val.0);
                }
                Ok(UniqueKeyValue(Value::Object(map)))
            }
        }

        deserializer.deserialize_any(UniqueKeyVisitor)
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

/// Parses raw JSON text while rejecting float literals (including `1.0`, `1.5`, `1e2`),
/// integers outside `-(2^53 - 1)..=(2^53 - 1)`, and duplicate JSON object keys.
pub fn parse_json_no_float(input: &str) -> Result<Value, DomainError> {
    reject_raw_float_tokens(input)?;
    let UniqueKeyValue(value) = serde_json::from_str::<UniqueKeyValue>(input)
        .map_err(|e| DomainError::JcsError(e.to_string()))?;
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

    #[test]
    fn rejects_integers_outside_ijson_safe_range_and_duplicate_keys() {
        // Exact safe boundaries (+/- (2^53 - 1)) must succeed
        assert!(validate_no_float(&json!({"max": 9_007_199_254_740_991i64})).is_ok());
        assert!(validate_no_float(&json!({"min": -9_007_199_254_740_991i64})).is_ok());

        // Outside +/- (2^53 - 1) must fail closed to prevent f64 precision loss / SHA-256 collision
        assert!(validate_no_float(&json!({"over": 9_007_199_254_740_992i64})).is_err());
        assert!(validate_no_float(&json!({"under": -9_007_199_254_740_992i64})).is_err());
        assert!(validate_no_float(&json!({"u64max": u64::MAX})).is_err());
        assert!(canonicalize_jcs_no_float(&json!({"over": 9_007_199_254_740_993i64})).is_err());
        assert!(parse_json_no_float(r#"{"over":9007199254740992}"#).is_err());

        // Duplicate keys at root or nested inside arrays/objects must fail closed
        assert!(parse_json_no_float(r#"{"to":"safe@ok.test","to":"evil@attacker.test"}"#).is_err());
        assert!(parse_json_no_float(r#"{"items":[{"a":1,"a":2}]}"#).is_err());
    }
}
