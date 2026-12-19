//! Closed public JWK structural validation shared with the schema format gate.

use serde_json::{Map, Value};

use crate::{CanonicalError, Result};

pub fn validate_public_jwk(value: &Value) -> Result<()> {
    let object = value.as_object().ok_or_else(|| {
        CanonicalError::Protocol("session_public_key must encode a JSON object".to_owned())
    })?;
    let kty = required_non_empty_string(object, "kty")?;
    let allowed = match kty {
        "OKP" => {
            let crv = required_non_empty_string(object, "crv")?;
            if crv != "Ed25519" || required_base64url_member(object, "x")?.len() != 32 {
                return Err(CanonicalError::Protocol(
                    "session OKP JWK must be an Ed25519 key with a 32-byte x coordinate".to_owned(),
                ));
            }
            &[
                "kty", "crv", "x", "use", "key_ops", "alg", "kid", "x5u", "x5c", "x5t", "x5t#S256",
            ][..]
        }
        "EC" => {
            let crv = required_non_empty_string(object, "crv")?;
            let expected_len = match crv {
                "P-256" => 32,
                "P-384" => 48,
                "P-521" => 66,
                _ => {
                    return Err(CanonicalError::Protocol(format!(
                        "unsupported session EC JWK curve: {crv}"
                    )));
                }
            };
            if required_base64url_member(object, "x")?.len() != expected_len
                || required_base64url_member(object, "y")?.len() != expected_len
            {
                return Err(CanonicalError::Protocol(format!(
                    "session EC JWK {crv} coordinates have the wrong length"
                )));
            }
            &[
                "kty", "crv", "x", "y", "use", "key_ops", "alg", "kid", "x5u", "x5c", "x5t",
                "x5t#S256",
            ][..]
        }
        "RSA" => {
            let n = required_base64url_member(object, "n")?;
            let e = required_base64url_member(object, "e")?;
            if n.len() < 256
                || n[0] == 0
                || n[n.len() - 1] & 1 == 0
                || (n.len() == 256 && n[0] < 128)
                || !(1..=8).contains(&e.len())
                || e[0] == 0
                || e == [1]
                || e[e.len() - 1] & 1 == 0
            {
                return Err(CanonicalError::Protocol(
                    "session RSA JWK must use at least a 2048-bit modulus and a bounded exponent"
                        .to_owned(),
                ));
            }
            &[
                "kty", "n", "e", "use", "key_ops", "alg", "kid", "x5u", "x5c", "x5t", "x5t#S256",
            ][..]
        }
        _ => {
            return Err(CanonicalError::Protocol(format!(
                "unsupported session public JWK kty: {kty}"
            )));
        }
    };
    if let Some(member) = object
        .keys()
        .find(|member| !allowed.contains(&member.as_str()))
    {
        return Err(CanonicalError::Protocol(format!(
            "unsupported or private session public JWK member: {member}"
        )));
    }
    for member in ["use", "alg", "kid", "x5u", "x5t", "x5t#S256"] {
        if object.contains_key(member) {
            required_non_empty_string(object, member)?;
        }
    }
    for member in ["key_ops", "x5c"] {
        if let Some(value) = object.get(member) {
            let values = value.as_array().ok_or_else(|| {
                CanonicalError::Protocol(format!("session public JWK {member} must be an array"))
            })?;
            if values
                .iter()
                .any(|value| value.as_str().is_none_or(str::is_empty))
            {
                return Err(CanonicalError::Protocol(format!(
                    "session public JWK {member} must contain only non-empty strings"
                )));
            }
        }
    }
    Ok(())
}

fn required_non_empty_string<'a>(object: &'a Map<String, Value>, member: &str) -> Result<&'a str> {
    object
        .get(member)
        .and_then(Value::as_str)
        .filter(|value| !value.is_empty())
        .ok_or_else(|| {
            CanonicalError::Protocol(format!(
                "session public JWK {member} must be a non-empty string"
            ))
        })
}

fn required_base64url_member(object: &Map<String, Value>, member: &str) -> Result<Vec<u8>> {
    let value = required_non_empty_string(object, member)?;
    let bytes = crate::base64url_decode(value).map_err(|_| {
        CanonicalError::Protocol(format!(
            "session public JWK {member} must be canonical unpadded Base64URL"
        ))
    })?;
    if crate::base64url_encode(&bytes) != value {
        return Err(CanonicalError::Protocol(format!(
            "session public JWK {member} has noncanonical encoding bits"
        )));
    }
    Ok(bytes)
}

/// Validate the exact RFC 8785 public JWK string carried on the wire.
pub fn validate_canonical_public_jwk(value: &str) -> Result<()> {
    if value.chars().take(4097).count() > 4096 {
        return Err(CanonicalError::Protocol(
            "public JWK exceeds 4096 characters".into(),
        ));
    }
    let parsed = crate::parse_json_rejecting_duplicate_keys(value.as_bytes())?;
    validate_public_jwk(&parsed)?;
    if crate::canonical_json_bytes(&parsed)? != value.as_bytes() {
        return Err(CanonicalError::Protocol(
            "public JWK is not the exact canonical JSON string".to_owned(),
        ));
    }
    Ok(())
}
