//! RFC 8785 JCS canonicalization, strict canonical verification, and digesting.

use arkret_canonical::{
    CanonicalError, DigestSuite, MAX_CANONICAL_JSON_INGRESS_BYTES, canonical_json_value_bytes,
    digest, parse_canonical_json, parse_json_rejecting_duplicate_keys_within, sha256_digest,
    validate_canonical_value,
};
use serde::{Deserialize, Serialize};

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct JcsVerdict {
    pub canonical: bool,
    pub input_was_canonical: bool,
    pub byte_length: usize,
    pub digest_suite: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub digest: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub canonical_json: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub error_class: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub error_message: Option<String>,
}

fn classify_canonical_error(error: &CanonicalError, raw_len: usize) -> &'static str {
    if raw_len > MAX_CANONICAL_JSON_INGRESS_BYTES {
        return "payload_too_large";
    }
    match error {
        CanonicalError::DuplicateObjectKey(_) => "duplicate_object_key",
        CanonicalError::NonCanonicalNumber => "non_canonical_number",
        CanonicalError::NonCanonicalString(msg) => {
            if msg.contains("FEFF") || msg.contains("BOM") {
                "feff_injection"
            } else {
                "non_nfc_string"
            }
        }
        CanonicalError::CanonicalJson(_) => "malformed_json",
        CanonicalError::Protocol(msg) => {
            if msg.contains("structure_depth_exceeded") {
                "structure_depth_exceeded"
            } else if msg.contains("exceeding the v1 ingress maximum") {
                "payload_too_large"
            } else if msg.contains("not byte-for-byte canonical") {
                "non_canonical_bytes"
            } else {
                "protocol_violation"
            }
        }
        _ => "canonical_error",
    }
}

fn compute_suite_digest(suite: DigestSuite, canonical_bytes: &[u8]) -> String {
    match suite {
        DigestSuite::Sha256 => sha256_digest(canonical_bytes),
        DigestSuite::Blake3 => digest(DigestSuite::Blake3, canonical_bytes),
    }
}

/// Evaluate raw bytes under the Arkret v1 RFC 8785 JCS profile.
///
/// When `verify_canonical` is `true`, the input bytes must already be
/// byte-for-byte canonical JCS (`<= 1 MiB`, depth `<= 64`, no BOM or `U+FEFF`,
/// no duplicate keys at any depth, NFC strings, integer-only safe numbers,
/// UTF-16 sorted keys, and zero extraneous whitespace).
///
/// When `verify_canonical` is `false`, duplicate keys, BOM/`U+FEFF`, non-NFC
/// strings, floats, `> 64` depth, and `> 1 MiB` payloads are still rejected
/// without repair, and the canonical JCS serialization + digest are returned.
pub fn evaluate_jcs(input_bytes: &[u8], verify_canonical: bool, suite: DigestSuite) -> JcsVerdict {
    if verify_canonical {
        match parse_canonical_json(input_bytes) {
            Ok(parsed) => match canonical_json_value_bytes(&parsed) {
                Ok(canonical_bytes) => {
                    let computed = compute_suite_digest(suite, &canonical_bytes);
                    let canonical_text = String::from_utf8(canonical_bytes.clone()).ok();
                    JcsVerdict {
                        canonical: true,
                        input_was_canonical: true,
                        byte_length: canonical_bytes.len(),
                        digest_suite: suite.as_str().to_owned(),
                        digest: Some(computed),
                        canonical_json: canonical_text,
                        error_class: None,
                        error_message: None,
                    }
                }
                Err(error) => JcsVerdict {
                    canonical: false,
                    input_was_canonical: false,
                    byte_length: input_bytes.len(),
                    digest_suite: suite.as_str().to_owned(),
                    digest: None,
                    canonical_json: None,
                    error_class: Some(classify_canonical_error(&error, input_bytes.len()).into()),
                    error_message: Some(error.to_string()),
                },
            },
            Err(error) => JcsVerdict {
                canonical: false,
                input_was_canonical: false,
                byte_length: input_bytes.len(),
                digest_suite: suite.as_str().to_owned(),
                digest: None,
                canonical_json: None,
                error_class: Some(classify_canonical_error(&error, input_bytes.len()).into()),
                error_message: Some(error.to_string()),
            },
        }
    } else {
        let parsed = match parse_json_rejecting_duplicate_keys_within(
            input_bytes,
            MAX_CANONICAL_JSON_INGRESS_BYTES,
        ) {
            Ok(parsed) => parsed,
            Err(error) => {
                return JcsVerdict {
                    canonical: false,
                    input_was_canonical: false,
                    byte_length: input_bytes.len(),
                    digest_suite: suite.as_str().to_owned(),
                    digest: None,
                    canonical_json: None,
                    error_class: Some(classify_canonical_error(&error, input_bytes.len()).into()),
                    error_message: Some(error.to_string()),
                };
            }
        };
        if let Err(error) = validate_canonical_value(&parsed) {
            return JcsVerdict {
                canonical: false,
                input_was_canonical: false,
                byte_length: input_bytes.len(),
                digest_suite: suite.as_str().to_owned(),
                digest: None,
                canonical_json: None,
                error_class: Some(classify_canonical_error(&error, input_bytes.len()).into()),
                error_message: Some(error.to_string()),
            };
        }
        match canonical_json_value_bytes(&parsed) {
            Ok(canonical_bytes) => {
                let was_canonical = canonical_bytes.as_slice() == input_bytes;
                let computed = compute_suite_digest(suite, &canonical_bytes);
                let canonical_text = String::from_utf8(canonical_bytes.clone()).ok();
                JcsVerdict {
                    canonical: true,
                    input_was_canonical: was_canonical,
                    byte_length: canonical_bytes.len(),
                    digest_suite: suite.as_str().to_owned(),
                    digest: Some(computed),
                    canonical_json: canonical_text,
                    error_class: None,
                    error_message: None,
                }
            }
            Err(error) => JcsVerdict {
                canonical: false,
                input_was_canonical: false,
                byte_length: input_bytes.len(),
                digest_suite: suite.as_str().to_owned(),
                digest: None,
                canonical_json: None,
                error_class: Some(classify_canonical_error(&error, input_bytes.len()).into()),
                error_message: Some(error.to_string()),
            },
        }
    }
}
