//! Shared error types, strict closed-object helpers, and key material decoders.

use std::collections::BTreeSet;

use arkret_canonical::{
    MAX_CANONICAL_JSON_BODY_INGRESS_BYTES, base64url_decode, base64url_encode,
    decode_ed25519_multibase, parse_json_rejecting_duplicate_keys_within, sha256_digest,
    validate_canonical_value,
};
use arkret_signatures::PublicKeyMaterial;
use ed25519_dalek::SigningKey;
use serde_json::{Map, Value};

pub type Result<T> = std::result::Result<T, ValidatorError>;

#[derive(Debug, thiserror::Error)]
pub enum ValidatorError {
    #[error("CLI usage error: {0}")]
    CliUsage(String),

    #[error("I/O error: {0}")]
    Io(#[from] std::io::Error),

    #[error("canonical encoding error: {0}")]
    Canonical(#[from] arkret_canonical::CanonicalError),

    #[error("identifier validation error: {0}")]
    Identifier(#[from] arkret_identifiers::IdentifierError),

    #[error("wire validation error: {0}")]
    Wire(#[from] arkret_wire::WireError),

    #[error("schema validation error: {0}")]
    Schema(#[from] arkret_schema::SchemaError),

    #[error("event draft validation error: {0}")]
    EventDraft(#[from] arkret_event_draft::EventDraftError),

    #[error("signature error: {0}")]
    Signature(#[from] arkret_signatures::Error),

    #[error("identity verification error: {0}")]
    Identity(#[from] arkret_identity::IdentityError),

    #[error("HTTP client error: {0}")]
    Http(#[from] arkret_http_client::Error),

    #[error("JSON serialization error: {0}")]
    Json(#[from] serde_json::Error),

    #[error("{0}")]
    Protocol(String),
}

pub(crate) fn parse_strict_json_document(bytes: &[u8]) -> Result<Value> {
    let document =
        parse_json_rejecting_duplicate_keys_within(bytes, MAX_CANONICAL_JSON_BODY_INGRESS_BYTES)?;
    validate_canonical_value(&document)?;
    Ok(document)
}

pub(crate) fn ensure_closed_object<'a>(
    document: &'a Value,
    context: &str,
    allowed_keys: &[&str],
) -> Result<&'a Map<String, Value>> {
    let object = document
        .as_object()
        .ok_or_else(|| ValidatorError::Protocol(format!("{context} must be a JSON object")))?;
    let allowed: BTreeSet<&str> = allowed_keys.iter().copied().collect();
    for key in object.keys() {
        if !allowed.contains(key.as_str()) {
            return Err(ValidatorError::Protocol(format!(
                "schema_violation: {context} contains undeclared field '{key}'"
            )));
        }
    }
    Ok(object)
}

pub(crate) fn is_lowercase_hex_of_len(input: &str, expected_len: usize) -> bool {
    input.len() == expected_len
        && input
            .bytes()
            .all(|byte| byte.is_ascii_digit() || matches!(byte, b'a'..=b'f'))
}

pub(crate) fn is_non_zero_sha256_digest(input: &str) -> bool {
    let Some(hex_part) = input.strip_prefix("sha256:") else {
        return false;
    };
    is_lowercase_hex_of_len(hex_part, 64) && hex_part.bytes().any(|byte| byte != b'0')
}

pub(crate) fn is_non_zero_git_sha40(input: &str) -> bool {
    is_lowercase_hex_of_len(input, 40) && input.bytes().any(|byte| byte != b'0')
}

pub(crate) fn compute_file_sha256_digest(path: &std::path::Path) -> Result<String> {
    let bytes = std::fs::read(path)?;
    Ok(sha256_digest(&bytes))
}

pub(crate) fn parse_canonical_timestamp_str(raw: &str) -> Result<arkret_canonical::Timestamp> {
    arkret_canonical::validate_timestamp_canonical(raw)?;
    raw.parse::<arkret_canonical::Timestamp>().map_err(|err| {
        ValidatorError::Protocol(format!("invalid canonical timestamp '{raw}': {err}"))
    })
}

/// Parse an Ed25519 public key supplied on the CLI or in a bundle file.
///
/// Accepts:
/// - `did:key:z6Mk...` (with or without `#fragment`)
/// - `z6Mk...` multibase base58btc Ed25519 public key
/// - 64-character hex string (32 raw RFC 8032 public key bytes)
/// - 43-character unpadded Base64URL string (32 raw RFC 8032 public key bytes)
/// - JSON OKP Ed25519 JWK object
pub fn parse_public_key_argument(raw: &str) -> Result<PublicKeyMaterial> {
    let trimmed = raw.trim();
    if trimmed.is_empty() {
        return Err(ValidatorError::CliUsage(
            "public key argument must not be empty".to_owned(),
        ));
    }
    if trimmed.starts_with('{') {
        let jwk = parse_strict_json_document(trimmed.as_bytes())?;
        let material = PublicKeyMaterial::Jwk { value: jwk };
        material.ed25519_bytes()?;
        return Ok(material);
    }
    if let Some(after_did_key) = trimmed.strip_prefix("did:key:") {
        let multibase = after_did_key
            .split('#')
            .next()
            .unwrap_or(after_did_key)
            .to_owned();
        decode_ed25519_multibase(&multibase)?;
        return Ok(PublicKeyMaterial::Ed25519Multibase { value: multibase });
    }
    if trimmed.starts_with('z') && decode_ed25519_multibase(trimmed).is_ok() {
        return Ok(PublicKeyMaterial::Ed25519Multibase {
            value: trimmed.to_owned(),
        });
    }
    if trimmed.len() == 64 && trimmed.bytes().all(|byte| byte.is_ascii_hexdigit()) {
        let bytes = hex::decode(trimmed).map_err(|error| {
            ValidatorError::CliUsage(format!("invalid hex Ed25519 public key: {error}"))
        })?;
        let material = PublicKeyMaterial::Ed25519Raw { bytes };
        material.ed25519_bytes()?;
        return Ok(material);
    }
    let decoded = base64url_decode(trimmed).map_err(|error| {
        ValidatorError::CliUsage(format!(
            "unsupported public key encoding (expected multibase, 64-hex, 43-char base64url, or JWK): {error}"
        ))
    })?;
    if decoded.len() != 32 || base64url_encode(&decoded) != trimmed {
        return Err(ValidatorError::CliUsage(
            "Ed25519 base64url public key must decode to 32 canonical unpadded bytes".to_owned(),
        ));
    }
    Ok(PublicKeyMaterial::Ed25519Raw { bytes: decoded })
}

/// Parse an Ed25519 32-byte signing key seed from hex, unpadded base64url, or JSON key file text.
pub fn parse_signing_key_argument(raw: &str) -> Result<SigningKey> {
    let trimmed = raw.trim();
    if trimmed.is_empty() {
        return Err(ValidatorError::CliUsage(
            "signing key seed must not be empty".to_owned(),
        ));
    }
    if trimmed.starts_with('{') {
        let doc = parse_strict_json_document(trimmed.as_bytes())?;
        let obj = doc.as_object().ok_or_else(|| {
            ValidatorError::CliUsage("JSON signing key file must be an object".to_owned())
        })?;
        for field in [
            "private_seed_hex",
            "seed_hex",
            "private_key_base64url",
            "seed_base64url",
            "d",
        ] {
            if let Some(val) = obj.get(field).and_then(Value::as_str) {
                return parse_signing_key_argument(val);
            }
        }
        return Err(ValidatorError::CliUsage(
            "JSON signing key file must carry private_seed_hex, private_key_base64url, or JWK d"
                .to_owned(),
        ));
    }
    if trimmed.len() == 64 && trimmed.bytes().all(|byte| byte.is_ascii_hexdigit()) {
        let decoded = hex::decode(trimmed).map_err(|error| {
            ValidatorError::CliUsage(format!("invalid hex Ed25519 seed: {error}"))
        })?;
        let seed: [u8; 32] = decoded.try_into().map_err(|_| {
            ValidatorError::CliUsage("Ed25519 signing seed must be 32 bytes".to_owned())
        })?;
        return Ok(SigningKey::from_bytes(&seed));
    }
    let decoded = base64url_decode(trimmed).map_err(|error| {
        ValidatorError::CliUsage(format!("invalid Ed25519 signing seed: {error}"))
    })?;
    if decoded.len() != 32 || base64url_encode(&decoded) != trimmed {
        return Err(ValidatorError::CliUsage(
            "Ed25519 base64url signing seed must be 32 canonical unpadded bytes".to_owned(),
        ));
    }
    let seed: [u8; 32] = decoded
        .try_into()
        .map_err(|_| ValidatorError::CliUsage("Ed25519 seed must be 32 bytes".to_owned()))?;
    Ok(SigningKey::from_bytes(&seed))
}
