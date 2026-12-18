//! Canonical JSON: sorted keys, no whitespace, arrays keep their order.
//!
//! Two rules from spec §2.3 are enforced by [`validate`], not by the serializer:
//! floats are forbidden (money is integer cents) and object keys must be ASCII.

use std::fmt;

use serde_json::Value;

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum CanonicalError {
    /// A floating point number at `path`.
    FloatingPoint(String),
    /// A non-ASCII object key at `path`.
    NonAsciiKey(String),
}

impl fmt::Display for CanonicalError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::FloatingPoint(path) => write!(f, "floating point number at {path}"),
            Self::NonAsciiKey(path) => write!(f, "non-ASCII object key at {path}"),
        }
    }
}

impl std::error::Error for CanonicalError {}

/// RFC 8785-style canonical form for documents that may contain floats
/// (DeductionDesk packets carry `confidence`). Object keys must still be ASCII.
pub fn canonical_jcs(value: &Value) -> Result<String, JcsError> {
    check_ascii_keys(value, "$")?;
    Ok(canonical_string(value))
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum JcsError {
    NonAsciiKey(String),
}

impl fmt::Display for JcsError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::NonAsciiKey(path) => write!(f, "non-ASCII object key at {path}"),
        }
    }
}

impl std::error::Error for JcsError {}

fn check_ascii_keys(value: &Value, path: &str) -> Result<(), JcsError> {
    match value {
        Value::Array(items) => {
            for (index, item) in items.iter().enumerate() {
                check_ascii_keys(item, &format!("{path}[{index}]"))?;
            }
        }
        Value::Object(map) => {
            for (key, item) in map {
                if !key.is_ascii() {
                    return Err(JcsError::NonAsciiKey(format!("{path}.{key}")));
                }
                check_ascii_keys(item, &format!("{path}.{key}"))?;
            }
        }
        _ => {}
    }
    Ok(())
}

/// Sorted keys, no whitespace, arrays in their original order.
pub fn canonical_string(value: &Value) -> String {
    let mut out = String::new();
    write_value(value, &mut out);
    out
}

/// UTF-8 bytes of [`canonical_string`] — what is hashed and signed.
pub fn canonical_bytes(value: &Value) -> Vec<u8> {
    canonical_string(value).into_bytes()
}

/// Drop top-level members **before** serialisation, then canonicalise.
pub fn canonical_bytes_without(value: &Value, skip: &[&str]) -> Vec<u8> {
    let mut clone = value.clone();
    if let Value::Object(map) = &mut clone {
        for member in skip {
            map.remove(*member);
        }
    }
    canonical_bytes(&clone)
}

/// Reject floats and non-ASCII keys, with a path to the offending value.
pub fn validate(value: &Value) -> Result<(), CanonicalError> {
    validate_at(value, "$")
}

fn write_value(value: &Value, out: &mut String) {
    match value {
        Value::Null => out.push_str("null"),
        Value::Bool(true) => out.push_str("true"),
        Value::Bool(false) => out.push_str("false"),
        Value::Number(number) => out.push_str(&number.to_string()),
        Value::String(text) => out.push_str(&serde_json::to_string(text).expect("string")),
        Value::Array(items) => {
            out.push('[');
            for (index, item) in items.iter().enumerate() {
                if index > 0 {
                    out.push(',');
                }
                write_value(item, out);
            }
            out.push(']');
        }
        Value::Object(map) => {
            let mut keys: Vec<&String> = map.keys().collect();
            keys.sort();
            out.push('{');
            for (index, key) in keys.into_iter().enumerate() {
                if index > 0 {
                    out.push(',');
                }
                out.push_str(&serde_json::to_string(key).expect("key"));
                out.push(':');
                write_value(&map[key], out);
            }
            out.push('}');
        }
    }
}

fn validate_at(value: &Value, path: &str) -> Result<(), CanonicalError> {
    match value {
        Value::Number(number) if !number.is_i64() && !number.is_u64() => {
            Err(CanonicalError::FloatingPoint(path.to_string()))
        }
        Value::Array(items) => {
            for (index, item) in items.iter().enumerate() {
                validate_at(item, &format!("{path}[{index}]"))?;
            }
            Ok(())
        }
        Value::Object(map) => {
            for (key, item) in map {
                if !key.is_ascii() {
                    return Err(CanonicalError::NonAsciiKey(format!("{path}.{key}")));
                }
                validate_at(item, &format!("{path}.{key}"))?;
            }
            Ok(())
        }
        _ => Ok(()),
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::json;

    #[test]
    fn sorts_keys_recursively_and_keeps_array_order() {
        let value = json!({"b": [{"z": 1, "a": 2}], "a": 1});
        assert_eq!(canonical_string(&value), r#"{"a":1,"b":[{"a":2,"z":1}]}"#);
    }

    #[test]
    fn does_not_escape_unicode_but_rejects_it_as_a_key() {
        let value = json!({"name": "Дмитрий"});
        assert_eq!(canonical_string(&value), r#"{"name":"Дмитрий"}"#);
        assert!(matches!(
            validate(&json!({"имя": "x"})),
            Err(CanonicalError::NonAsciiKey(_))
        ));
    }

    #[test]
    fn rejects_floats_with_a_path() {
        let error = validate(&json!({"intent": {"amount": 1.5}})).unwrap_err();
        assert_eq!(
            error,
            CanonicalError::FloatingPoint("$.intent.amount".into())
        );
        assert!(error.to_string().contains("$.intent.amount"));
    }

    #[test]
    fn jcs_allows_floats_but_still_rejects_non_ascii_keys() {
        assert_eq!(
            canonical_jcs(&json!({"b": 1.5, "a": 2})).unwrap(),
            r#"{"a":2,"b":1.5}"#
        );
        assert!(matches!(
            canonical_jcs(&json!({"имя": 1})),
            Err(JcsError::NonAsciiKey(_))
        ));
    }

    #[test]
    fn drops_top_level_members_before_serialising() {
        let value = json!({"b": 1, "issued_at": "x", "proof": {"hash": "y"}});
        assert_eq!(
            String::from_utf8(canonical_bytes_without(&value, &["issued_at", "proof"])).unwrap(),
            r#"{"b":1}"#
        );
    }
}
