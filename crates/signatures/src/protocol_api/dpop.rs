//! DPoP helper types for session-grant issuance and self-surface requests.

use arkret_canonical::Timestamp;
use ed25519_dalek::{Signature, Signer, SigningKey, VerifyingKey};
use serde::{Deserialize, Serialize};
use serde_json::{Value, json};
use uuid::Uuid;

use super::jwk::JsonWebKey;
use crate::{Error, Result};

pub const DPOP_PROOF_TYP: &str = "dpop+jwt";
pub const DPOP_PROOF_ALG: &str = "Ed25519";

/// Symmetric NumericDate bound shared by HTTP verifiers and post-wait checks.
pub const DPOP_IAT_WINDOW: jiff::SignedDuration = jiff::SignedDuration::from_millis(
    -arkret_wire::ProtocolTimeToleranceScenario::Dpop
        .rule()
        .min_delta_ms
        .expect("registered DPoP lower bound"),
);

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct VerifiedDpopClaims {
    pub jti: String,
    pub htm: String,
    pub htu: String,
    pub iat: i64,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub ath: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub nonce: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    /// Signed assertion only. The operation must compare this to the frozen
    /// request digest before consuming a challenge or applying any effect.
    pub canonical_request_digest: Option<arkret_wire::Hash>,
}

impl VerifiedDpopClaims {
    /// Exclusive replay retention bound covering the final acceptable whole Unix second.
    pub fn replay_until(&self, accepted_at: Timestamp) -> Option<Timestamp> {
        let rule = arkret_wire::ProtocolTimeToleranceScenario::Dpop.rule();
        let last = self
            .iat
            .checked_add(DPOP_IAT_WINDOW.as_secs())?
            .checked_add(1)?;
        let floor =
            accepted_at.checked_add(jiff::SignedDuration::from_millis(rule.replay_floor_ms?))?;
        Some(floor.max(Timestamp::from_parts(last, 0)?))
    }
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct VerifiedDpopProof {
    pub jkt: String,
    pub claims: VerifiedDpopClaims,
    pub public_jwk: JsonWebKey,
}

#[derive(Clone)]
pub struct DpopVerificationRequest<'a> {
    pub proof_jwt: &'a str,
    pub method: &'a str,
    pub htu: &'a str,
    pub access_token: Option<&'a str>,
    pub expected_nonce: Option<&'a str>,
    pub now: Timestamp,
    pub max_age: jiff::SignedDuration,
    pub max_future_skew: jiff::SignedDuration,
}

impl std::fmt::Debug for DpopVerificationRequest<'_> {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("DpopVerificationRequest")
            .field("method", &self.method)
            .finish_non_exhaustive()
    }
}

#[derive(Clone, Debug, PartialEq, Eq, thiserror::Error)]
pub enum DpopVerificationError {
    #[error("DPoP proof is not a compact JWS")]
    Malformed,
    #[error("DPoP proof segment is not valid base64url JSON")]
    InvalidJson,
    #[error("DPoP proof typ is not dpop+jwt")]
    InvalidType,
    #[error("DPoP proof alg is not Ed25519")]
    InvalidAlgorithm,
    #[error("DPoP critical headers are unsupported")]
    UnsupportedCriticalHeader,
    #[error("DPoP proof header is missing a valid Ed25519 public JWK")]
    InvalidJwk,
    #[error("DPoP proof signature is invalid")]
    SignatureInvalid,
    #[error("DPoP proof is missing claim {0}")]
    MissingClaim(&'static str),
    #[error("DPoP htm does not match the request method")]
    MethodMismatch,
    #[error("DPoP htu is not an absolute HTTP(S) URI")]
    InvalidTargetUri,
    #[error("DPoP htu does not match the request URI")]
    TargetUriMismatch,
    #[error("DPoP iat is outside the accepted freshness window")]
    IssuedAtOutOfRange,
    #[error("DPoP ath is required for the presented access token")]
    MissingAccessTokenHash,
    #[error("DPoP ath does not match the presented access token")]
    AccessTokenHashMismatch,
    #[error("DPoP nonce is required for this request")]
    MissingNonce,
    #[error("DPoP nonce does not match the server challenge")]
    NonceMismatch,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct DpopProtectedHeader {
    typ: String,
    alg: String,
    jwk: JsonWebKey,
}

pub fn canonicalize_dpop_htu(input: &str) -> std::result::Result<String, DpopVerificationError> {
    let raw = input.split(['?', '#']).next().unwrap_or_default();
    let (authority, path) = raw
        .split_once("://")
        .map(|(_, rest)| rest.split_at(rest.find('/').unwrap_or(rest.len())))
        .ok_or(DpopVerificationError::InvalidTargetUri)?;
    if authority.is_empty()
        || authority.contains('@')
        || raw.contains('\\')
        || raw
            .bytes()
            .any(|b| b.is_ascii_whitespace() || b.is_ascii_control())
    {
        return Err(DpopVerificationError::InvalidTargetUri);
    }
    let mut uri = url::Url::parse(input).map_err(|_| DpopVerificationError::InvalidTargetUri)?;
    if !matches!(uri.scheme(), "http" | "https")
        || uri.host_str().is_none()
        || (!path.is_empty() && path != uri.path())
        || !uri.username().is_empty()
        || uri.password().is_some()
    {
        return Err(DpopVerificationError::InvalidTargetUri);
    }
    uri.set_query(None);
    uri.set_fragment(None);
    Ok(uri.to_string())
}

fn valid_method(method: &str) -> bool {
    !method.is_empty()
        && method.bytes().all(|b| {
            b.is_ascii_uppercase()
                || b.is_ascii_digit()
                || b"!#$%&'*+-.^_`|".contains(&b)
                || b == 126
        })
}

fn parse_dpop_json(segment: &str) -> std::result::Result<Value, DpopVerificationError> {
    let bytes = arkret_canonical::base64url_decode(segment)
        .map_err(|_| DpopVerificationError::InvalidJson)?;
    arkret_canonical::canonical::parse_json_rejecting_duplicate_keys(&bytes)
        .and_then(|value| {
            arkret_canonical::canonical::validate_canonical_value(&value)?;
            Ok(value)
        })
        .map_err(|_| DpopVerificationError::InvalidJson)
}

pub fn verify_dpop_proof(
    request: &DpopVerificationRequest<'_>,
) -> std::result::Result<VerifiedDpopProof, DpopVerificationError> {
    let mut parts = request.proof_jwt.trim().split('.');
    let (Some(header_b64), Some(payload_b64), Some(signature_b64), None) =
        (parts.next(), parts.next(), parts.next(), parts.next())
    else {
        return Err(DpopVerificationError::Malformed);
    };
    // Reject oversized compact segments before any base64 allocation.
    let max_segment = (arkret_canonical::MAX_CANONICAL_JSON_INGRESS_BYTES * 4).div_ceil(3);
    if header_b64.len() > max_segment || payload_b64.len() > max_segment {
        return Err(DpopVerificationError::InvalidJson);
    }
    if signature_b64.len() != 86 {
        return Err(DpopVerificationError::SignatureInvalid);
    }
    let header_value = parse_dpop_json(header_b64)?;
    if header_value.get("crit").is_some() {
        return Err(DpopVerificationError::UnsupportedCriticalHeader);
    }
    let header: DpopProtectedHeader =
        serde_json::from_value(header_value).map_err(|_| DpopVerificationError::InvalidJson)?;
    if header.typ != DPOP_PROOF_TYP {
        return Err(DpopVerificationError::InvalidType);
    }
    if header.alg != DPOP_PROOF_ALG {
        return Err(DpopVerificationError::InvalidAlgorithm);
    }
    let x = header
        .jwk
        .ed25519_x_for_verification()
        .ok_or(DpopVerificationError::InvalidJwk)?;
    let key_bytes: [u8; 32] = arkret_canonical::base64url_decode(x.as_str())
        .map_err(|_| DpopVerificationError::InvalidJwk)?
        .try_into()
        .map_err(|_| DpopVerificationError::InvalidJwk)?;
    let verifying_key =
        VerifyingKey::from_bytes(&key_bytes).map_err(|_| DpopVerificationError::InvalidJwk)?;
    let signature_bytes: [u8; 64] = arkret_canonical::base64url_decode(signature_b64)
        .map_err(|_| DpopVerificationError::SignatureInvalid)?
        .try_into()
        .map_err(|_| DpopVerificationError::SignatureInvalid)?;
    verifying_key
        .verify_strict(
            format!("{header_b64}.{payload_b64}").as_bytes(),
            &Signature::from_bytes(&signature_bytes),
        )
        .map_err(|_| DpopVerificationError::SignatureInvalid)?;

    let claims: VerifiedDpopClaims = serde_json::from_value(parse_dpop_json(payload_b64)?)
        .map_err(|_| DpopVerificationError::InvalidJson)?;
    for (name, value) in [
        ("jti", claims.jti.as_str()),
        ("htm", claims.htm.as_str()),
        ("htu", claims.htu.as_str()),
    ] {
        if value.trim().is_empty() {
            return Err(DpopVerificationError::MissingClaim(name));
        }
    }
    use subtle::ConstantTimeEq;
    if claims.htu.contains(['?', '#']) {
        return Err(DpopVerificationError::InvalidTargetUri);
    }
    if !valid_method(&claims.htm) || claims.htm != request.method {
        return Err(DpopVerificationError::MethodMismatch);
    }
    let expected_htu = canonicalize_dpop_htu(request.htu)?;
    let actual_htu = canonicalize_dpop_htu(&claims.htu)?;
    if actual_htu != expected_htu {
        return Err(DpopVerificationError::TargetUriMismatch);
    }
    let issued_at =
        Timestamp::from_parts(claims.iat, 0).ok_or(DpopVerificationError::IssuedAtOutOfRange)?;
    // DPoP NumericDate uses integer seconds at both ends. Retaining jti
    // longer cannot enlarge the registered acceptance window.
    let now = Timestamp::from_parts(request.now.as_second(), 0)
        .ok_or(DpopVerificationError::IssuedAtOutOfRange)?;
    if !arkret_wire::ProtocolTimeToleranceScenario::Dpop.accepts_at(issued_at, now)
        || now - issued_at > request.max_age
        || issued_at - now > request.max_future_skew
    {
        return Err(DpopVerificationError::IssuedAtOutOfRange);
    }
    if let Some(access_token) = request.access_token {
        let actual = claims
            .ath
            .as_deref()
            .ok_or(DpopVerificationError::MissingAccessTokenHash)?;
        if !bool::from(
            actual
                .as_bytes()
                .ct_eq(dpop_access_token_hash(access_token).as_bytes()),
        ) {
            return Err(DpopVerificationError::AccessTokenHashMismatch);
        }
    } else if claims.ath.is_some() {
        return Err(DpopVerificationError::AccessTokenHashMismatch);
    }
    if let Some(expected_nonce) = request.expected_nonce {
        let actual = claims
            .nonce
            .as_deref()
            .ok_or(DpopVerificationError::MissingNonce)?;
        if !bool::from(actual.as_bytes().ct_eq(expected_nonce.as_bytes())) {
            return Err(DpopVerificationError::NonceMismatch);
        }
    } else if claims.nonce.is_some() {
        return Err(DpopVerificationError::NonceMismatch);
    }

    let jkt = dpop_jwk_thumbprint(&header.jwk).map_err(|_| DpopVerificationError::InvalidJwk)?;
    Ok(VerifiedDpopProof {
        jkt,
        claims,
        public_jwk: header.jwk,
    })
}

#[derive(Clone, PartialEq, Eq)]
pub struct DpopProofRequest {
    pub method: String,
    pub htu: String,
    pub access_token: Option<String>,
    pub nonce: Option<String>,
    pub canonical_request_digest: Option<arkret_wire::Hash>,
    pub issued_at: Timestamp,
    pub jti: String,
}

impl std::fmt::Debug for DpopProofRequest {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("DpopProofRequest")
            .field("method", &self.method)
            .finish_non_exhaustive()
    }
}

impl Drop for DpopProofRequest {
    fn drop(&mut self) {
        use zeroize::Zeroize;
        self.access_token.zeroize();
    }
}

impl DpopProofRequest {
    pub fn new(method: impl Into<String>, htu: impl Into<String>) -> Self {
        Self {
            method: method.into(),
            htu: htu.into(),
            access_token: None,
            nonce: None,
            canonical_request_digest: None,
            issued_at: Timestamp::now(),
            jti: format!("urn:uuid:{}", Uuid::now_v7()),
        }
    }

    pub fn access_token(mut self, access_token: impl Into<String>) -> Self {
        use zeroize::Zeroize;
        self.access_token.zeroize();
        self.access_token = Some(access_token.into());
        self
    }

    /// Bind the holder to the frozen recovery completion body, including expiry probes.
    pub fn canonical_request_digest(mut self, digest: arkret_wire::Hash) -> Self {
        self.canonical_request_digest = Some(digest);
        self
    }

    pub fn nonce(mut self, nonce: impl Into<String>) -> Self {
        self.nonce = Some(nonce.into());
        self
    }

    pub fn issued_at(mut self, issued_at: Timestamp) -> Self {
        self.issued_at = issued_at;
        self
    }

    pub fn jti(mut self, jti: impl Into<String>) -> Self {
        self.jti = jti.into();
        self
    }
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct DpopProof {
    pub proof_jwt: String,
    pub header_value: String,
    pub public_jwk: JsonWebKey,
    pub jkt: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub ath: Option<String>,
}

pub fn dpop_access_token_hash(access_token: &str) -> String {
    arkret_canonical::canonical::sha256_base64url(access_token.as_bytes())
}

pub fn dpop_jwk_thumbprint(jwk: &JsonWebKey) -> Result<String> {
    let (crv, x) = jwk
        .ed25519_thumbprint_members()
        .ok_or_else(|| Error::Protocol("DPoP public JWK must be an Ed25519 key".to_owned()))?;
    let thumbprint_object = json!({
        "crv": crv,
        "kty": "OKP",
        "x": x,
    });
    let bytes = arkret_canonical::canonical::canonical_json_bytes(&thumbprint_object)?;
    Ok(arkret_canonical::canonical::sha256_base64url(bytes))
}

pub fn build_dpop_proof(request: &DpopProofRequest, signing_key: &SigningKey) -> Result<DpopProof> {
    if !valid_method(&request.method) {
        return Err(Error::Protocol("invalid DPoP method".to_owned()));
    }
    let htu = canonicalize_dpop_htu(&request.htu).map_err(|e| Error::Protocol(e.to_string()))?;
    if request.jti.trim().is_empty() {
        return Err(Error::Protocol("invalid DPoP jti".to_owned()));
    }

    let public_jwk = JsonWebKey::from_ed25519_verifying_key(&signing_key.verifying_key());
    let jkt = dpop_jwk_thumbprint(&public_jwk)?;
    let ath = request.access_token.as_deref().map(dpop_access_token_hash);

    let header = json!({
        "alg": DPOP_PROOF_ALG,
        "jwk": public_jwk,
        "typ": DPOP_PROOF_TYP,
    });
    let mut claims = serde_json::Map::new();
    claims.insert("htm".to_owned(), Value::String(request.method.clone()));
    claims.insert("htu".to_owned(), Value::String(htu));
    claims.insert(
        "iat".to_owned(),
        Value::Number(serde_json::Number::from(request.issued_at.as_second())),
    );
    claims.insert("jti".to_owned(), Value::String(request.jti.clone()));
    if let Some(ath) = &ath {
        claims.insert("ath".to_owned(), Value::String(ath.clone()));
    }
    if let Some(digest) = &request.canonical_request_digest {
        claims.insert(
            "canonical_request_digest".into(),
            Value::String(digest.to_string()),
        );
    }
    if let Some(nonce) = &request.nonce {
        claims.insert("nonce".to_owned(), Value::String(nonce.clone()));
    }

    let header_b64 = arkret_canonical::base64url_encode(
        arkret_canonical::canonical::canonical_json_bytes(&header)?,
    );
    let payload_b64 = arkret_canonical::base64url_encode(
        arkret_canonical::canonical::canonical_json_bytes(&Value::Object(claims))?,
    );
    let signing_input = format!("{header_b64}.{payload_b64}");
    let signature = signing_key.sign(signing_input.as_bytes());
    let proof_jwt = format!(
        "{signing_input}.{}",
        arkret_canonical::base64url_encode(signature.to_bytes())
    );

    Ok(DpopProof {
        header_value: proof_jwt.clone(),
        proof_jwt,
        public_jwk,
        jkt,
        ath,
    })
}

#[cfg(test)]
mod tests {

    use super::*;

    fn signing_key() -> SigningKey {
        SigningKey::from_bytes(&[7_u8; 32])
    }

    #[test]
    fn rejects_duplicate_members_and_non_normalized_strings() {
        for bytes in [
            br#"{"jti":"one","jti":"two"}"#.as_slice(),
            br#"{"jwk":{"x":"one","x":"two"}}"#.as_slice(),
            br#"{"jti":"e\u0301"}"#.as_slice(),
        ] {
            assert_eq!(
                parse_dpop_json(&arkret_canonical::base64url_encode(bytes)),
                Err(DpopVerificationError::InvalidJson)
            );
        }
    }

    #[test]
    fn access_token_hash_is_base64url_sha256() {
        let expected = "bSv8AUcFSz0K2drI0GtvZb95JwN4SY-KIMuH228H47Y";
        assert_eq!(dpop_access_token_hash("grant-token"), expected);
        assert_ne!(
            dpop_access_token_hash("grant-token"),
            dpop_access_token_hash("other-token")
        );
    }

    #[test]
    fn opaque_fixture_verifies_real_signature_and_hashes_exact_ascii_credential() {
        let fixture = arkret_schema_conformance::spec_json_artifact(
            "fixtures/session-grant-issuance-fixture.json",
        )
        .unwrap();
        let row = &fixture["dpop_kat"];
        let secret =
            arkret_identifiers::SessionGrantSecret::new(row["session_grant"].as_str().unwrap())
                .unwrap();
        assert_eq!(
            dpop_access_token_hash(secret.as_str()),
            row["expected_ath"].as_str().unwrap()
        );
        let decoded = arkret_canonical::base64url_decode(secret.as_str()).unwrap();
        assert_ne!(
            dpop_access_token_hash(secret.as_str()),
            arkret_canonical::canonical::sha256_base64url(decoded)
        );
        let request = DpopVerificationRequest {
            proof_jwt: row["proof_jwt"].as_str().unwrap(),
            method: row["method"].as_str().unwrap(),
            htu: row["uri"].as_str().unwrap(),
            access_token: Some(secret.as_str()),
            expected_nonce: row["nonce"].as_str(),
            now: Timestamp::from_parts(row["iat"].as_i64().unwrap(), 0).unwrap(),
            max_age: jiff::SignedDuration::from_secs(30),
            max_future_skew: jiff::SignedDuration::from_secs(30),
        };
        let verified = verify_dpop_proof(&request).unwrap();
        assert_eq!(
            verified.jkt,
            fixture["accepted_vectors"][0]["metadata"]["cnf_jkt"]
                .as_str()
                .unwrap()
        );
        let earliest = request.now - jiff::SignedDuration::from_secs(30);
        for (seconds, accepted) in [(-31, false), (-30, true), (30, true), (31, false)] {
            let check = DpopVerificationRequest {
                now: request.now
                    + jiff::SignedDuration::from_secs(seconds)
                    + jiff::SignedDuration::from_millis(999),
                max_age: jiff::SignedDuration::from_secs(300),
                max_future_skew: jiff::SignedDuration::from_secs(300),
                ..request.clone()
            };
            assert_eq!(verify_dpop_proof(&check).is_ok(), accepted);
        }
        assert_eq!(
            verified.claims.replay_until(earliest),
            Some(earliest + jiff::SignedDuration::from_secs(61))
        );
        assert_eq!(
            verified.claims.replay_until(request.now),
            Some(request.now + jiff::SignedDuration::from_secs(60))
        );
        let other = arkret_identifiers::SessionGrantSecret::from_bytes([9; 32]);
        assert_eq!(
            verify_dpop_proof(&DpopVerificationRequest {
                access_token: Some(other.as_str()),
                ..request.clone()
            }),
            Err(DpopVerificationError::AccessTokenHashMismatch)
        );
        assert_eq!(
            verify_dpop_proof(&DpopVerificationRequest {
                htu: "https://other-issuer.example/_arkret/self/account",
                ..request
            }),
            Err(DpopVerificationError::TargetUriMismatch)
        );
    }

    #[test]
    fn dpop_proof_binds_method_htu_key_and_access_token() {
        let key = signing_key();
        let request = DpopProofRequest::new("POST", "https://arkret.example/_arkret/self/events")
            .access_token("grant-token")
            .nonce("server-nonce")
            .issued_at(Timestamp::from_parts(1_780_000_000, 0).unwrap())
            .jti("urn:uuid:01970000-0000-7000-8000-000000000001");

        let proof = build_dpop_proof(&request, &key).unwrap();
        let expected_ath = dpop_access_token_hash("grant-token");
        assert_eq!(proof.proof_jwt, proof.header_value);
        assert_eq!(proof.ath.as_deref(), Some(expected_ath.as_str()));
        assert_eq!(proof.jkt, dpop_jwk_thumbprint(&proof.public_jwk).unwrap());

        let parts: Vec<&str> = proof.proof_jwt.split('.').collect();
        assert_eq!(parts.len(), 3);
        let header: Value =
            serde_json::from_slice(&arkret_canonical::base64url_decode(parts[0]).unwrap()).unwrap();
        let payload: Value =
            serde_json::from_slice(&arkret_canonical::base64url_decode(parts[1]).unwrap()).unwrap();

        assert_eq!(header["typ"], DPOP_PROOF_TYP);
        assert_eq!(header["alg"], DPOP_PROOF_ALG);
        assert_eq!(header["jwk"]["kty"], "OKP");
        assert_eq!(header["jwk"]["crv"], "Ed25519");
        assert_eq!(payload["htm"], "POST");
        assert_eq!(payload["htu"], "https://arkret.example/_arkret/self/events");
        assert_eq!(payload["ath"], dpop_access_token_hash("grant-token"));
        assert_eq!(payload["nonce"], "server-nonce");
        assert!(payload.get("canonical_request_digest").is_none());
    }

    #[test]
    fn verifier_rejects_signed_algorithm_aliases_without_skipping_signature_verification() {
        let key = signing_key();
        let now = Timestamp::from_parts(1_780_000_000, 0).unwrap();
        let proof = build_dpop_proof(
            &DpopProofRequest::new("GET", "https://account.example/_arkret/self/account")
                .issued_at(now)
                .jti("algorithm-proof"),
            &key,
        )
        .unwrap();
        let request = DpopVerificationRequest {
            proof_jwt: &proof.proof_jwt,
            method: "GET",
            htu: "https://account.example/_arkret/self/account",
            access_token: None,
            expected_nonce: None,
            now,
            max_age: jiff::SignedDuration::from_secs(30),
            max_future_skew: jiff::SignedDuration::from_secs(30),
        };
        verify_dpop_proof(&request).unwrap();
        let parts = proof.proof_jwt.split('.').collect::<Vec<_>>();
        let original: Value =
            serde_json::from_slice(&arkret_canonical::base64url_decode(parts[0]).unwrap()).unwrap();
        assert_eq!(original["alg"], "Ed25519");
        for algorithm in ["EdDSA", "ES256", "none", "ML-DSA-65"] {
            let mut header = original.clone();
            header["alg"] = json!(algorithm);
            let header = arkret_canonical::base64url_encode(
                arkret_canonical::canonical_json_bytes(&header).unwrap(),
            );
            let signing_input = format!("{header}.{}", parts[1]);
            let signature = key.sign(signing_input.as_bytes());
            let jwt = format!(
                "{signing_input}.{}",
                arkret_canonical::base64url_encode(signature.to_bytes())
            );
            assert_eq!(
                verify_dpop_proof(&DpopVerificationRequest {
                    proof_jwt: &jwt,
                    ..request.clone()
                }),
                Err(DpopVerificationError::InvalidAlgorithm),
                "{algorithm}"
            );
        }
        let mut signature = arkret_canonical::base64url_decode(parts[2]).unwrap();
        signature[0] ^= 1;
        let jwt = format!(
            "{}.{}.{}",
            parts[0],
            parts[1],
            arkret_canonical::base64url_encode(signature)
        );
        assert_eq!(
            verify_dpop_proof(&DpopVerificationRequest {
                proof_jwt: &jwt,
                ..request
            }),
            Err(DpopVerificationError::SignatureInvalid)
        );
    }

    #[test]
    fn verifier_checks_full_target_and_access_token() {
        let key = signing_key();
        let now = Timestamp::from_parts(1_780_000_000, 0).unwrap();
        let proof = build_dpop_proof(
            &DpopProofRequest::new(
                "POST",
                "https://Account.Example/_arkret/self/events?ignored=1#fragment",
            )
            .access_token("grant-token")
            .nonce("server-nonce")
            .issued_at(now)
            .jti("proof-1"),
            &key,
        )
        .unwrap();
        let request = DpopVerificationRequest {
            proof_jwt: &proof.proof_jwt,
            method: "POST",
            htu: "https://account.example/_arkret/self/events",
            access_token: Some("grant-token"),
            expected_nonce: Some("server-nonce"),
            now,
            max_age: jiff::SignedDuration::from_secs(300),
            max_future_skew: jiff::SignedDuration::from_secs(30),
        };
        let verified = verify_dpop_proof(&request).unwrap();
        assert_eq!(verified.jkt, proof.jkt);

        assert_eq!(
            verify_dpop_proof(&DpopVerificationRequest {
                access_token: None,
                ..request.clone()
            }),
            Err(DpopVerificationError::AccessTokenHashMismatch)
        );
        assert_eq!(
            verify_dpop_proof(&DpopVerificationRequest {
                expected_nonce: None,
                ..request.clone()
            }),
            Err(DpopVerificationError::NonceMismatch)
        );
        let wrong_nonce = DpopVerificationRequest {
            expected_nonce: Some("different-nonce"),
            ..request.clone()
        };
        assert_eq!(
            verify_dpop_proof(&wrong_nonce),
            Err(DpopVerificationError::NonceMismatch)
        );

        let wrong_origin = DpopVerificationRequest {
            htu: "https://other.example/_arkret/self/events",
            ..request
        };
        assert_eq!(
            verify_dpop_proof(&wrong_origin),
            Err(DpopVerificationError::TargetUriMismatch)
        );
    }

    #[test]
    fn verifier_rejects_stale_proof() {
        let key = signing_key();
        let now = Timestamp::from_parts(1_780_000_000, 0).unwrap();
        let proof = build_dpop_proof(
            &DpopProofRequest::new("GET", "https://account.example/_arkret/self")
                .issued_at(now - jiff::SignedDuration::from_secs(301))
                .jti("proof-2"),
            &key,
        )
        .unwrap();
        let error = verify_dpop_proof(&DpopVerificationRequest {
            proof_jwt: &proof.proof_jwt,
            method: "GET",
            htu: "https://account.example/_arkret/self",
            access_token: None,
            expected_nonce: None,
            now,
            max_age: jiff::SignedDuration::from_secs(300),
            max_future_skew: jiff::SignedDuration::from_secs(30),
        })
        .unwrap_err();
        assert_eq!(error, DpopVerificationError::IssuedAtOutOfRange);
    }
}
