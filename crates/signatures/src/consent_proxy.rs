//! Request-bound HTTP 200 responses for read-only Consent proxy commands.
//! Adapters enforce one occurrence of each header and possession of a live, single-use request.
use arkret_wire::DidUrl;
use ed25519_dalek::{Signer, SigningKey};

use crate::http_signature::{
    ContentDigest, ContentDigestAlgorithm, HTTP_SIGNATURE_MAX_LIFETIME_SECONDS, SignatureError,
    SignatureVerificationPolicy, encode_signature_b64, fresh_transport_nonce,
    parse_consent_read_input, parse_signature_header,
};

pub(crate) const COVERED: &str = r#"("@status" "signature";req "content-digest")"#;

pub struct ConsentReadHeaders {
    pub content_digest: String,
    pub signature_input: String,
    pub signature: String,
}

fn base(request: &str, digest: &str, params: &str) -> Result<String, SignatureError> {
    let request = request.trim_matches([' ', '\t']);
    if request.is_empty() || !request.is_ascii() || request.contains(['\r', '\n']) {
        return Err(SignatureError::MalformedSignatureInput);
    }
    Ok(format!(
        "\"@status\": 200\n\"signature\";req: {request}\n\"content-digest\": {digest}\n\"@signature-params\": {params}"
    ))
}

impl ConsentReadHeaders {
    /// Bind the original authenticated Signature header and the exact canonical response bytes.
    pub fn sign(
        request_signature: &str,
        body: &[u8],
        created: i64,
        method: &DidUrl,
        key: &SigningKey,
    ) -> Result<Self, SignatureError> {
        let expires = created
            .checked_add(HTTP_SIGNATURE_MAX_LIFETIME_SECONDS)
            .ok_or(SignatureError::MalformedSignatureInput)?;
        let nonce = fresh_transport_nonce()?;
        let signature_input = format!(
            r#"sig1={COVERED};created={created};expires={expires};nonce="{nonce}";keyid="{}";alg="ed25519""#,
            method.as_str()
        );
        let parsed = parse_consent_read_input(&signature_input)?;
        if parsed.key_id != method.as_str() {
            return Err(SignatureError::MalformedSignatureInput);
        }
        let content_digest =
            ContentDigest::compute(body, ContentDigestAlgorithm::Sha256).wire_value;
        let sig =
            key.sign(base(request_signature, &content_digest, &parsed.params_value)?.as_bytes());
        Ok(Self {
            content_digest,
            signature_input,
            signature: format!("sig1=:{}:", encode_signature_b64(&sig.to_bytes())),
        })
    }

    /// Parsed metadata for the replay store. Only consume after verifying the response.
    pub fn input(&self) -> Result<crate::http_signature::SignatureInput, SignatureError> {
        parse_consent_read_input(&self.signature_input)
    }

    /// An untrusted hint. The caller must resolve it only in the independently verified current
    /// governor.
    pub fn method(&self) -> Result<DidUrl, SignatureError> {
        DidUrl::new(self.input()?.key_id)
            .map_err(|_| SignatureError::InvalidSignatureInputParameter("keyid"))
    }

    /// Returns the response nonce for the caller's replay fence. Business bindings
    /// and the monotonic read budget remain separate, mandatory checks.
    pub fn verify(
        &self,
        request_signature: &str,
        body: &[u8],
        now: i64,
        method: &DidUrl,
        key: &crate::PublicKeyMaterial,
    ) -> Result<String, SignatureError> {
        let parsed = self.input()?;
        if parsed.algorithm != "ed25519" || parsed.key_id != method.as_str() {
            return Err(SignatureError::MalformedSignatureInput);
        }
        SignatureVerificationPolicy::new(Vec::new())
            .validate(&parsed, Some(&self.content_digest), now)
            .map_err(|_| SignatureError::MalformedSignatureInput)?;
        let digest = ContentDigest::compute(body, ContentDigestAlgorithm::Sha256).wire_value;
        if self.content_digest != digest {
            return Err(SignatureError::ContentDigestMismatch);
        }
        let signature = parse_signature_header(&self.signature, &parsed.label)?;
        let bytes = base(request_signature, &digest, &parsed.params_value)?;
        if !crate::verify_detached_ed25519_signature(
            key,
            bytes.as_bytes(),
            &arkret_canonical::base64url_encode(signature),
        ) {
            return Err(SignatureError::SignatureInvalid);
        }
        Ok(parsed.nonce)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn read_response_is_bound_to_request_and_exact_bytes() {
        let key = SigningKey::from_bytes(&[37; 32]);
        let method = DidUrl::new("did:web:authority.example#service").unwrap();
        let public = crate::PublicKeyMaterial::Ed25519Raw {
            bytes: key.verifying_key().to_bytes().to_vec(),
        };
        let mut h = ConsentReadHeaders::sign("sig1=:AQ==:", b"{}", 100, &method, &key).unwrap();
        assert_eq!(h.method().unwrap(), method);
        assert_eq!(
            h.input().unwrap().nonce,
            h.verify("sig1=:AQ==:", b"{}", 100, &method, &public)
                .unwrap()
        );
        for (request, body, at, expected) in [
            ("sig1=:AQ==:", b"{}".as_slice(), 70, true),
            ("sig1=:AQ==:", b"{}", 130, true),
            ("sig1=:AQ==:", b"{}", 131, false),
            ("sig1=:Ag==:", b"{}", 100, false),
            ("sig1=:AQ==:", b"{ }", 100, false),
        ] {
            assert_eq!(
                h.verify(request, body, at, &method, &public).is_ok(),
                expected
            );
        }
        h.signature_input = h.signature_input.replace(";req", "");
        assert!(
            h.verify("sig1=:AQ==:", b"{}", 100, &method, &public)
                .is_err()
        );
    }
}
