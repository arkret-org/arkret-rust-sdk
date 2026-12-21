//! Deployment-private RFC 9421 profile for a Station and its delegated Account
//! Authority. This is not a public operation. Both keys come from local trust,
//! never from a request. Only HTTP 200 responses have an authenticated body.
use ed25519_dalek::{Signature, Signer, SigningKey, VerifyingKey};

use crate::http_signature::{
    ContentDigest, ContentDigestAlgorithm, SignatureError, encode_signature_b64,
    fresh_transport_nonce, parse_signature_header,
};

/// One instance of each field is required. Adapters must reject duplicate headers.
pub struct Fields {
    pub content_digest: String,
    pub signature_input: String,
    pub signature: String,
}
impl Fields {
    pub fn headers(&self) -> [(&'static str, &str); 3] {
        [
            ("content-digest", &self.content_digest),
            ("signature-input", &self.signature_input),
            ("signature", &self.signature),
        ]
    }
}

enum Message<'a> {
    Request {
        path: &'a str,
        authorization: &'a str,
    },
    Response {
        request_signature: &'a str,
    },
}
impl Message<'_> {
    fn parameters(&self, created: i64, nonce: &str) -> Result<String, SignatureError> {
        let (covered, key) = match self {
            Self::Request { .. } => (
                r#""@method" "@path" "authorization" "content-digest""#,
                "station-signing",
            ),
            Self::Response { .. } => (
                r#""@status" "signature";req "content-digest""#,
                "account-authority",
            ),
        };
        let expires = created
            .checked_add(30)
            .ok_or(SignatureError::MalformedSignatureInput)?;
        Ok(format!(
            r#"({covered});created={created};expires={expires};nonce="{nonce}";keyid="{key}";alg="ed25519""#
        ))
    }

    fn base(&self, digest: &str, params: &str) -> Result<String, SignatureError> {
        let head = match self {
            Self::Request {
                path,
                authorization,
            } if path.starts_with('/')
                && !path.contains(['\r', '\n', '?', '#'])
                && authorization.starts_with("Bearer ")
                && !authorization.contains(['\r', '\n', ',']) =>
            {
                format!("\"@method\": POST\n\"@path\": {path}\n\"authorization\": {authorization}")
            }
            Self::Response { request_signature }
                if !request_signature.contains(['\r', '\n', ',']) =>
            {
                format!("\"@status\": 200\n\"signature\";req: {request_signature}")
            }
            _ => return Err(SignatureError::MalformedSignatureInput),
        };
        Ok(format!(
            "{head}\n\"content-digest\": {digest}\n\"@signature-params\": {params}"
        ))
    }

    fn sign(self, body: &[u8], created: i64, key: &SigningKey) -> Result<Fields, SignatureError> {
        let content_digest =
            ContentDigest::compute(body, ContentDigestAlgorithm::Sha256).wire_value;
        let params = self.parameters(created, &fresh_transport_nonce()?)?;
        let signature = key.sign(self.base(&content_digest, &params)?.as_bytes());
        Ok(Fields {
            content_digest,
            signature_input: format!("sig1={params}"),
            signature: format!("sig1=:{}:", encode_signature_b64(&signature.to_bytes())),
        })
    }

    fn verify(
        self,
        fields: &Fields,
        body: &[u8],
        now: i64,
        key: &VerifyingKey,
    ) -> Result<String, SignatureError> {
        // Recover just the two variables, then require the complete fixed
        // serialization. No extensions, alternate components or extra labels.
        let malformed = || SignatureError::MalformedSignatureInput;
        let input = &fields.signature_input;
        let created = input
            .split_once(";created=")
            .and_then(|(_, v)| v.split_once(';'))
            .and_then(|(v, _)| v.parse::<i64>().ok())
            .ok_or_else(malformed)?;
        let nonce = input
            .split_once(";nonce=\"")
            .and_then(|(_, v)| v.split_once('"'))
            .map(|(v, _)| v)
            .ok_or_else(malformed)?;
        if nonce.len() != 22
            || !arkret_canonical::base64url_decode(nonce)
                .is_ok_and(|v| v.len() == 16 && arkret_canonical::base64url_encode(&v) == nonce)
            || now.abs_diff(created) > 30
        {
            return Err(malformed());
        }
        let params = self.parameters(created, nonce)?;
        if *input != format!("sig1={params}") {
            return Err(malformed());
        }
        let digest = ContentDigest::compute(body, ContentDigestAlgorithm::Sha256).wire_value;
        if digest != fields.content_digest {
            return Err(SignatureError::ContentDigestMismatch);
        }
        let bytes = parse_signature_header(&fields.signature, "sig1")?;
        if fields.signature != format!("sig1=:{}:", encode_signature_b64(&bytes)) {
            return Err(malformed());
        }
        let signature =
            Signature::from_slice(&bytes).map_err(|_| SignatureError::InvalidSignatureLength)?;
        crate::native_ed25519_key(key.as_bytes())
            .map_err(|_| SignatureError::InvalidPublicKey)?
            .verify_strict(self.base(&digest, &params)?.as_bytes(), &signature)
            .map_err(|_| SignatureError::SignatureInvalid)?;
        Ok(nonce.to_owned())
    }
}

/// Sign a fresh delivery of the exact request body.
pub fn sign_request(
    path: &str,
    authorization: &str,
    body: &[u8],
    created: i64,
    key: &SigningKey,
) -> Result<Fields, SignatureError> {
    Message::Request {
        path,
        authorization,
    }
    .sign(body, created, key)
}
/// The receiver must atomically consume the returned nonce for at least 61 seconds.
pub fn verify_request(
    fields: &Fields,
    path: &str,
    authorization: &str,
    body: &[u8],
    now: i64,
    key: &VerifyingKey,
) -> Result<String, SignatureError> {
    Message::Request {
        path,
        authorization,
    }
    .verify(fields, body, now, key)
}
/// Bind the full response to the verified request's unique Signature field.
pub fn sign_response(
    request_signature: &str,
    body: &[u8],
    created: i64,
    key: &SigningKey,
) -> Result<Fields, SignatureError> {
    Message::Response { request_signature }.sign(body, created, key)
}
/// Verify before deserializing or caching. Each client delivery uses a fresh request signature.
pub fn verify_response(
    fields: &Fields,
    request_signature: &str,
    body: &[u8],
    now: i64,
    key: &VerifyingKey,
) -> Result<(), SignatureError> {
    Message::Response { request_signature }
        .verify(fields, body, now, key)
        .map(drop)
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn binds_exact_delivery_and_complete_response() {
        let station = SigningKey::from_bytes(&[1; 32]);
        let aa = SigningKey::from_bytes(&[2; 32]);
        let make =
            || sign_request("/mount/read", "Bearer example", b"opaque", 100, &station).unwrap();
        let request = make();
        let check = |path, auth, bytes: &[u8], now| {
            verify_request(&request, path, auth, bytes, now, &station.verifying_key())
        };
        assert!(check("/mount/read", "Bearer example", b"opaque", 100).is_ok());
        assert!(check("/read", "Bearer example", b"opaque", 100).is_err());
        assert!(check("/mount/read", "Bearer other", b"opaque", 100).is_err());
        assert!(check("/mount/read", "Bearer example", b"changed", 100).is_err());
        assert!(check("/mount/read", "Bearer example", b"opaque", 131).is_err());
        let mut fields = sign_response(&request.signature, b"anchor", 101, &aa).unwrap();
        let verify = |fields: &Fields, sig: &str, body: &[u8], now| {
            verify_response(fields, sig, body, now, &aa.verifying_key())
        };
        assert!(verify(&fields, &request.signature, b"anchor", 101).is_ok());
        assert!(verify(&fields, &make().signature, b"anchor", 101).is_err());
        assert!(verify(&fields, &request.signature, b"other", 101).is_err());
        assert!(verify(&fields, &request.signature, b"anchor", 132).is_err());
        assert!(
            verify_response(
                &fields,
                &request.signature,
                b"anchor",
                101,
                &station.verifying_key()
            )
            .is_err()
        );
        fields.signature_input.push_str(",sig2=()");
        assert!(verify(&fields, &request.signature, b"anchor", 101).is_err());
    }
}
