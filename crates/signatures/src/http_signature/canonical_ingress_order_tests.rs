use super::*;
fn verify(
    headers: Vec<(&str, String)>,
    body: &[u8],
    encoded: bool,
) -> Result<VerifiedHttpMessageSignature, HttpMessageVerificationError> {
    verify_signed_canonical_json_message(
        "POST",
        "https://provider.example/notify",
        "provider.example",
        "/notify",
        headers,
        encoded,
        body,
        &SigningKey::from_bytes(&[22; 32]).verifying_key(),
        &SignatureVerificationPolicy::for_scenario(
            HttpSignatureScenario::ServiceToServiceV1,
            &["content-digest", "provider-id"],
        )
        .unwrap(),
        1_800_000_000,
    )
}
#[test]
fn malformed_input_precedes_digest_and_json() {
    let headers = vec![
        ("signature-input", "invalid".to_owned()),
        ("signature", "invalid".to_owned()),
        (
            "content-digest",
            ContentDigest::compute(b"{}", ContentDigestAlgorithm::Sha256).wire_value,
        ),
    ];
    assert_eq!(
        verify(headers, b"{ }", false).unwrap_err(),
        HttpMessageVerificationError::Signature(SignatureError::MalformedSignatureInput)
    );
}
#[test]
fn digest_repetition_members_algorithms_and_missing_are_refused_before_parse() {
    let digest = ContentDigest::compute(b"{}", ContentDigestAlgorithm::Sha256).wire_value;
    for values in [
        vec![digest.clone(), digest.clone()],
        vec![format!("{digest}, {digest}")],
        vec![digest.replace("sha-256", "sha-512")],
    ] {
        let headers = values.iter().map(|v| ("Content-Digest", v));
        assert_eq!(
            verify_http_content_digest(headers, b"{}", true).unwrap_err(),
            HttpMessageVerificationError::Signature(SignatureError::MalformedContentDigest)
        );
    }
    assert_eq!(
        verify_http_content_digest(Vec::<(&str, &str)>::new(), b"{}", true).unwrap_err(),
        HttpMessageVerificationError::MissingHeader("Content-Digest")
    );
    assert!(
        verify_http_content_digest(Vec::<(&str, &str)>::new(), b"", false)
            .unwrap()
            .is_none()
    );
}
#[test]
fn canonical_message_signature_still_uses_original_bytes_and_encoding_is_first() {
    let body = b"{\"ok\":true}";
    let key = SigningKey::from_bytes(&[22; 32]);
    let digest = ContentDigest::compute(body, ContentDigestAlgorithm::Sha256).wire_value;
    let mut headers = vec![
        ("content-digest", digest.clone()),
        (
            "source-service-id",
            "ak:did_core:web:provider.example".to_owned(),
        ),
        (
            "destination-service-id",
            "ak:did_core:web:receiver.example".to_owned(),
        ),
        ("provider-id", "mimi://provider.example".to_owned()),
    ];
    let signed = sign_http_message_for_scenario(
        &SignedRequestParts {
            method: "POST".into(),
            target_uri: "https://provider.example/notify".into(),
            authority: "provider.example".into(),
            path: "/notify".into(),
            headers: headers
                .iter()
                .map(|(k, v)| (k.to_string(), v.clone()))
                .collect(),
            body_digest: Some(digest),
        },
        HttpSignatureScenario::ServiceToServiceV1,
        &["content-digest", "provider-id"],
        "sig1",
        "did:web:provider.example#key",
        1_800_000_000,
        &key,
    )
    .unwrap();
    headers.push(("signature-input", signed.signature_input_header));
    headers.push(("signature", signed.signature_header));
    let mut noncanonical = headers.clone();
    noncanonical[0].1 = ContentDigest::compute(b"{ }", ContentDigestAlgorithm::Sha256).wire_value;
    assert!(matches!(
        verify(noncanonical, b"{ }", false),
        Err(HttpMessageVerificationError::NonCanonicalJson(_))
    ));
    verify(headers.clone(), body, false).unwrap();
    assert_eq!(
        verify(headers.clone(), b" {\"ok\":true}", false).unwrap_err(),
        HttpMessageVerificationError::Signature(SignatureError::ContentDigestMismatch)
    );
    assert_eq!(
        verify(headers, b"not json", true).unwrap_err(),
        HttpMessageVerificationError::ContentEncodingNotAllowed
    );
}

#[test]
fn content_encoding_header_cannot_be_hidden_by_false_adapter_flag() {
    assert_eq!(
        verify(vec![("Content-Encoding", "identity".into())], b"{}", false).unwrap_err(),
        HttpMessageVerificationError::ContentEncodingNotAllowed
    );
}
