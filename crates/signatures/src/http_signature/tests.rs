use super::*;

/// Build the floria test fixture: same seed + same component set
/// the floria notify test uses (see floria/src/auth.rs::sign_request).
const TEST_SEED: [u8; 32] = [1u8; 32];

fn floria_signature_input(created: i64, expires: i64) -> String {
    format!(
        "sig1=(\"@method\" \"@target-uri\" \"@authority\" \"content-digest\" \
         \"source-service-id\" \"destination-service-id\");\
         created={created};expires={expires};\
         nonce=\"AAECAwQFBgcICQoLDA0ODw\";keyid=\"did:webvh:z6mkfixture:sync.example.com#push\";alg=\"ed25519\""
    )
}

#[test]
fn parse_signature_input_handles_floria_fixture() {
    let header = floria_signature_input(1_715_990_000, 1_715_990_300);
    let parsed = parse_signature_input(&header).expect("parses");
    assert_eq!(parsed.label, "sig1");
    assert_eq!(parsed.created, 1_715_990_000);
    assert_eq!(parsed.expires, 1_715_990_300);
    assert_eq!(parsed.key_id, "did:webvh:z6mkfixture:sync.example.com#push");
    assert_eq!(parsed.algorithm, "ed25519");
    assert_eq!(parsed.covered_components.len(), 6);
    assert_eq!(parsed.covered_components[0], Component::Method);
    assert_eq!(parsed.covered_components[1], Component::TargetUri);
    assert_eq!(parsed.covered_components[2], Component::Authority);
    assert_eq!(
        parsed.covered_components[3],
        Component::Header("content-digest".to_owned())
    );
    assert_eq!(
        parsed.covered_components[4],
        Component::Header("source-service-id".to_owned())
    );
    // covers_all check
    assert!(parsed.covers_all(&[
        Component::Method,
        Component::TargetUri,
        Component::Authority,
        Component::Header("content-digest".to_owned()),
    ]));
    assert!(!parsed.covers_all(&[Component::Header("x-nope".to_owned())]));
}

#[test]
fn signature_policy_enforces_digest_components_and_time_window() {
    let policy = SignatureVerificationPolicy::service_ingest();
    let now = 1_715_990_010;
    let valid = parse_signature_input(&floria_signature_input(now - 1, now + 30)).unwrap();
    policy
        .validate(
            &valid,
            Some("sha-256=:AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA=:"),
            now,
        )
        .expect("valid policy input passes");
    let too_old = parse_signature_input(&floria_signature_input(now - 31, now + 1)).unwrap();
    assert_eq!(
        policy.validate(&too_old, Some("sha-256=:x=:"), now),
        Err(SignaturePolicyError::CreatedTooOld)
    );

    let missing_digest = parse_signature_input(
        "sig1=(\"@method\" \"@target-uri\" \"@authority\");created=1715990000;expires=1715990030;nonce=\"AAECAwQFBgcICQoLDA0ODw\";keyid=\"did:webvh:z6mkfixture:sync.example.com#push\";alg=\"ed25519\"",
    )
    .unwrap();
    assert_eq!(
        policy.validate(&missing_digest, Some("sha-256=:x=:"), now),
        Err(SignaturePolicyError::MissingRequiredCoveredComponent)
    );
    assert_eq!(
        policy.validate(&valid, None, now),
        Err(SignaturePolicyError::MissingContentDigest)
    );

    let future = parse_signature_input(&floria_signature_input(now + 40, now + 70)).unwrap();
    assert_eq!(
        policy.validate(&future, Some("sha-256=:x=:"), now),
        Err(SignaturePolicyError::CreatedInFuture)
    );
    let expired = parse_signature_input(&floria_signature_input(now - 300, now - 40)).unwrap();
    assert_eq!(
        policy.validate(&expired, Some("sha-256=:x=:"), now),
        Err(SignaturePolicyError::Expired)
    );
    let just_expired = parse_signature_input(&floria_signature_input(now - 30, now - 1)).unwrap();
    assert_eq!(
        policy.validate(&just_expired, Some("sha-256=:x=:"), now),
        Err(SignaturePolicyError::Expired)
    );
    let at_expiry = parse_signature_input(&floria_signature_input(now - 30, now)).unwrap();
    assert_eq!(
        policy.validate(&at_expiry, Some("sha-256=:x=:"), now),
        Err(SignaturePolicyError::Expired)
    );
    let zero_lifetime = parse_signature_input(&floria_signature_input(now, now)).unwrap();
    assert_eq!(
        policy.validate(&zero_lifetime, Some("sha-256=:x=:"), now - 1),
        Err(SignaturePolicyError::InvalidValidityWindow)
    );
    let too_long = parse_signature_input(&floria_signature_input(now - 1, now + 301)).unwrap();
    assert_eq!(
        policy.validate(&too_long, Some("sha-256=:x=:"), now),
        Err(SignaturePolicyError::InvalidValidityWindow)
    );
}

#[test]
fn generated_service_scenario_owns_components_and_freshness() {
    let policy = SignatureVerificationPolicy::for_scenario(
        HttpSignatureScenario::ServiceToServiceV1,
        &[
            "content-digest",
            "source-trust-domain",
            "destination-trust-domain",
        ],
    )
    .unwrap();
    let now = 1_715_990_010;
    let input = parse_signature_input(
        "sig1=(\"@method\" \"@target-uri\" \"@authority\" \"source-service-id\" \"destination-service-id\" \"source-trust-domain\" \"destination-trust-domain\" \"content-digest\");created=1715990010;expires=1715990310;nonce=\"AAECAwQFBgcICQoLDA0ODw\";keyid=\"did:web:source.example#key\";alg=\"ed25519\"",
    )
    .unwrap();
    policy
        .validate(&input, Some("sha-256=:x=:"), now)
        .expect("generated service scenario accepts its registered boundary");
    assert_eq!(
        SignatureVerificationPolicy::for_scenario(
            HttpSignatureScenario::ServiceToServiceV1,
            &["x-unregistered"],
        ),
        Err(SignaturePolicyError::UnregisteredConditionalComponent(
            "x-unregistered".to_owned()
        ))
    );
}

#[test]
fn formats_minimal_signature_headers_for_external_signers() {
    let input = format_signature_input_component_list(
        "sig1",
        &[
            Component::Method,
            Component::TargetUri,
            Component::Header("Content-Digest".to_owned()),
        ],
    )
    .unwrap();
    assert_eq!(
        input,
        "sig1=(\"@method\" \"@target-uri\" \"content-digest\")"
    );

    let signature = format_signature_header("sig1", "YWJjZA==").unwrap();
    assert_eq!(signature, "sig1=:YWJjZA==:");

    assert_eq!(
        format_signature_input_component_list("bad label", &[Component::Method]),
        Err(SignatureError::MalformedSignatureInput)
    );
    assert_eq!(
        format_signature_input_component_list("sig1", &[]),
        Err(SignatureError::EmptyCoveredComponents)
    );
    assert_eq!(
        format_signature_header("sig1", "bad:signature"),
        Err(SignatureError::MalformedSignatureHeader("sig1".to_owned()))
    );
}

#[test]
fn canonical_message_matches_floria_known_good_vector() {
    // Reconstruct the exact signing string floria's sign_request
    // helper produces for a fixed (method, target-uri, authority,
    // digest, did) tuple. Locking this byte-for-byte is what
    // proves the SDK can verify floria-produced signatures.
    let created = 1_715_990_000_i64;
    let expires = 1_715_990_300_i64;
    let input_header = floria_signature_input(created, expires);
    let signature_input = parse_signature_input(&input_header).unwrap();

    let body = br#"{"hello":"world"}"#;
    let digest = ContentDigest::compute(body, ContentDigestAlgorithm::Sha256);

    let req = SignedRequestParts {
        method: "POST".to_owned(),
        target_uri: "http://127.0.0.1/_arkret/edge/push/notify".to_owned(),
        authority: "127.0.0.1".to_owned(),
        path: "/_arkret/edge/push/notify".to_owned(),
        headers: vec![
            (
                "source-service-id".to_owned(),
                "did:webvh:z6mkfixture:sync.example.com".to_owned(),
            ),
            (
                "destination-service-id".to_owned(),
                "did:webvh:z6mkfixture:push.example.com".to_owned(),
            ),
        ],
        body_digest: Some(digest.wire_value.clone()),
    };

    let message = canonical_message(&req, &signature_input).unwrap();
    let text = String::from_utf8(message).unwrap();
    let expected = format!(
        "\"@method\": POST\n\
         \"@target-uri\": http://127.0.0.1/_arkret/edge/push/notify\n\
         \"@authority\": 127.0.0.1\n\
         \"content-digest\": {digest_val}\n\
         \"source-service-id\": did:webvh:z6mkfixture:sync.example.com\n\
         \"destination-service-id\": did:webvh:z6mkfixture:push.example.com\n\
         \"@signature-params\": ({components});created={created};expires={expires};nonce=\"AAECAwQFBgcICQoLDA0ODw\";keyid=\"did:webvh:z6mkfixture:sync.example.com#push\";alg=\"ed25519\"",
        digest_val = digest.wire_value,
        components = "\"@method\" \"@target-uri\" \"@authority\" \"content-digest\" \"source-service-id\" \"destination-service-id\"",
    );
    assert_eq!(text, expected);
}

#[test]
fn method_component_preserves_extension_method_case() {
    let input = parse_signature_input(
        "sig1=(\"@method\");created=1;expires=2;nonce=\"AAECAwQFBgcICQoLDA0ODw\";keyid=\"k\";alg=\"ed25519\"",
    )
    .unwrap();
    let request = SignedRequestParts {
        method: "mIxEd".to_owned(),
        target_uri: "https://example.test/".to_owned(),
        authority: "example.test".to_owned(),
        path: "/".to_owned(),
        headers: Vec::new(),
        body_digest: None,
    };

    assert_eq!(
        canonical_message(&request, &input).unwrap(),
        b"\"@method\": mIxEd\n\"@signature-params\": (\"@method\");created=1;expires=2;nonce=\"AAECAwQFBgcICQoLDA0ODw\";keyid=\"k\";alg=\"ed25519\""
    );
}

#[test]
fn sign_then_verify_round_trip_succeeds() {
    let signing_key = signing_key_from_seed(&TEST_SEED);
    let public_key = signing_key.verifying_key();

    let input_header = floria_signature_input(1_700_000_000, 1_700_000_300);
    let signature_input = parse_signature_input(&input_header).unwrap();

    let body = br#"{"op":"ping"}"#;
    let digest = ContentDigest::compute(body, ContentDigestAlgorithm::Sha256);
    let req = SignedRequestParts {
        method: "POST".to_owned(),
        target_uri: "https://push.example/_arkret/edge/push/notify".to_owned(),
        authority: "push.example".to_owned(),
        path: "/_arkret/edge/push/notify".to_owned(),
        headers: vec![
            (
                "source-service-id".to_owned(),
                "did:webvh:z6mkfixture:sync.example.com".to_owned(),
            ),
            (
                "destination-service-id".to_owned(),
                "did:webvh:z6mkfixture:push.example.com".to_owned(),
            ),
        ],
        body_digest: Some(digest.wire_value.clone()),
    };

    let message = canonical_message(&req, &signature_input).unwrap();
    let signature_b64 = sign_message(&message, &signing_key);

    verify_signature(&message, &signature_b64, &public_key).expect("verifies");

    // And the body digest re-verifies against the body.
    let parsed_digest = ContentDigest::parse(&digest.wire_value).unwrap();
    verify_content_digest(&parsed_digest, body).expect("digest matches");
}

#[test]
fn scenario_signer_owns_headers_and_rejects_body_tampering() {
    let signing_key = signing_key_from_seed(&TEST_SEED);
    let body = br#"{"op":"peer"}"#;
    let digest = ContentDigest::compute(body, ContentDigestAlgorithm::Sha256);
    let request = SignedRequestParts {
        method: "POST".to_owned(),
        target_uri: "https://station.example/_arkret/peer/invites".to_owned(),
        authority: "station.example".to_owned(),
        path: "/_arkret/peer/invites".to_owned(),
        headers: vec![
            ("source-service-id".to_owned(), "source".to_owned()),
            (
                "destination-service-id".to_owned(),
                "destination".to_owned(),
            ),
            (
                "source-trust-domain".to_owned(),
                "ak:trust_domain:source.example".to_owned(),
            ),
            (
                "destination-trust-domain".to_owned(),
                "ak:trust_domain:destination.example".to_owned(),
            ),
        ],
        body_digest: Some(digest.wire_value.clone()),
    };
    let created = 1_715_990_000;
    let sign = || {
        sign_http_message_for_scenario(
            &request,
            HttpSignatureScenario::ServiceToServiceV1,
            &[
                "content-digest",
                "source-trust-domain",
                "destination-trust-domain",
            ],
            "sig1",
            "did:web:auth.example#account-authority",
            created,
            &signing_key,
        )
        .unwrap()
    };
    let signed = sign();
    assert_ne!(signed.signature_input_header, sign().signature_input_header);
    let input = &signed.signature_input_header;
    let parsed = parse_signature_input(input).unwrap();
    for invalid in ["", "AAECAwQFBgcICQoLDA0ODx", "AAECAwQFBgcICQoLDA0ODw=="] {
        assert!(parse_signature_input(&input.replace(&parsed.nonce, invalid)).is_err());
    }
    let parameter = format!(r#";nonce="{}""#, parsed.nonce);
    assert!(parse_signature_input(&input.replace(&parameter, "")).is_err());
    assert!(parse_signature_input(&format!("{input}{parameter}")).is_err());
    let headers = vec![
        ("Signature-Input", signed.signature_input_header.as_str()),
        ("Signature", signed.signature_header.as_str()),
        ("Content-Digest", digest.wire_value.as_str()),
        ("Source-Service-ID", "source"),
        ("Destination-Service-ID", "destination"),
        ("Source-Trust-Domain", "ak:trust_domain:source.example"),
        (
            "Destination-Trust-Domain",
            "ak:trust_domain:destination.example",
        ),
    ];
    let policy = SignatureVerificationPolicy::for_scenario(
        HttpSignatureScenario::ServiceToServiceV1,
        &[
            "content-digest",
            "source-trust-domain",
            "destination-trust-domain",
        ],
    )
    .unwrap();
    let verified = verify_signed_http_message(
        "POST",
        &request.target_uri,
        &request.authority,
        &request.path,
        headers.clone(),
        body,
        &signing_key.verifying_key(),
        &policy,
        created,
    )
    .unwrap();
    assert_eq!(verified.canonical_message, signed.canonical_message);
    for (method, path) in [
        ("GET", request.path.as_str()),
        ("POST", "/_arkret/peer/contacts"),
    ] {
        let target = format!("https://station.example{path}");
        assert!(matches!(
            verify_signed_http_message(
                method,
                &target,
                &request.authority,
                path,
                headers.clone(),
                body,
                &signing_key.verifying_key(),
                &policy,
                created,
            ),
            Err(HttpMessageVerificationError::Signature(
                SignatureError::SignatureInvalid
            ))
        ));
    }
    assert!(
        verify_signed_http_message(
            "POST",
            &request.target_uri,
            &request.authority,
            &request.path,
            headers,
            br#"{"op":"tampered"}"#,
            &signing_key.verifying_key(),
            &policy,
            created,
        )
        .is_err()
    );
}

#[test]
fn verify_signed_http_message_checks_headers_body_and_signature() {
    let signing_key = signing_key_from_seed(&TEST_SEED);
    let public_key = signing_key.verifying_key();
    let now = 1_715_990_010;
    let input_header = floria_signature_input(now - 1, now + 30);
    let signature_input = parse_signature_input(&input_header).unwrap();
    let body = br#"{"op":"notify"}"#;
    let digest = ContentDigest::compute(body, ContentDigestAlgorithm::Sha256);
    let req = SignedRequestParts {
        method: "POST".to_owned(),
        target_uri: "https://push.example/_arkret/edge/push/notify".to_owned(),
        authority: "push.example".to_owned(),
        path: "/_arkret/edge/push/notify".to_owned(),
        headers: vec![
            (
                "source-service-id".to_owned(),
                "did:webvh:z6mkfixture:sync.example.com".to_owned(),
            ),
            (
                "destination-service-id".to_owned(),
                "did:webvh:z6mkfixture:push.example.com".to_owned(),
            ),
        ],
        body_digest: Some(digest.wire_value.clone()),
    };
    let message = canonical_message(&req, &signature_input).unwrap();
    let signature = sign_message(&message, &signing_key);
    let signature_header = format!("sig1=:{signature}:");
    let headers = vec![
        ("Signature-Input", input_header.as_str()),
        ("Signature", signature_header.as_str()),
        ("Content-Digest", digest.wire_value.as_str()),
        (
            "Source-Service-ID",
            "did:webvh:z6mkfixture:sync.example.com",
        ),
        (
            "Destination-Service-ID",
            "did:webvh:z6mkfixture:push.example.com",
        ),
    ];

    let verified = verify_signed_http_message(
        "POST",
        "https://push.example/_arkret/edge/push/notify",
        "push.example",
        "/_arkret/edge/push/notify",
        headers.clone(),
        body,
        &public_key,
        &SignatureVerificationPolicy::service_ingest(),
        now,
    )
    .unwrap();
    assert_eq!(
        verified.signature_input.key_id,
        "did:webvh:z6mkfixture:sync.example.com#push"
    );
    assert_eq!(
        verified.content_digest.unwrap().wire_value,
        digest.wire_value
    );

    let err = verify_signed_http_message(
        "POST",
        "https://push.example/_arkret/edge/push/notify",
        "push.example",
        "/_arkret/edge/push/notify",
        headers,
        br#"{"op":"tampered"}"#,
        &public_key,
        &SignatureVerificationPolicy::service_ingest(),
        now,
    )
    .unwrap_err();
    assert_eq!(
        err,
        HttpMessageVerificationError::Signature(SignatureError::ContentDigestMismatch)
    );
}

#[test]
fn signed_json_preflight_rejects_content_encoding_and_noncanonical_bytes() {
    assert_eq!(
        validate_signed_canonical_json_body(true, br#"{"ok":true}"#).unwrap_err(),
        HttpMessageVerificationError::ContentEncodingNotAllowed
    );
    for body in [
        br#"{ "ok": true }"#.as_slice(),
        br#"{"text":"e\u0301"}"#.as_slice(),
        br#"{"text":"\u0061"}"#.as_slice(),
    ] {
        assert!(matches!(
            validate_signed_canonical_json_body(false, body),
            Err(HttpMessageVerificationError::NonCanonicalJson(_))
        ));
    }
    validate_signed_canonical_json_body(false, "{\"text\":\"é\"}".as_bytes()).unwrap();
}

#[test]
fn signed_operation_can_carry_an_event_and_independent_evidence() {
    let field = "a".repeat(600_000);
    let body = format!(r#"{{"event":"{field}","evidence":"{field}"}}"#);
    assert!(body.len() > arkret_wire::MAX_EVENT_ENVELOPE_BYTES);
    validate_signed_canonical_json_body(false, body.as_bytes()).unwrap();
    assert!(
        arkret_wire::WireBodyClass::EventEnvelope
            .admit_canonical(body.as_bytes())
            .is_err()
    );
    let limit = arkret_wire::MAX_OPERATION_CANONICAL_BODY_BYTES;
    let mut oversized = vec![b'a'; limit + 1];
    oversized[0] = b'"';
    oversized[limit] = b'"';
    assert!(validate_signed_canonical_json_body(false, &oversized).is_err());
}

#[test]
fn tampered_signature_is_rejected() {
    let signing_key = signing_key_from_seed(&TEST_SEED);
    let public_key = signing_key.verifying_key();
    let input =
        parse_signature_input(&floria_signature_input(1_700_000_000, 1_700_000_300)).unwrap();
    let req = SignedRequestParts {
        method: "POST".to_owned(),
        target_uri: "https://push.example/".to_owned(),
        authority: "push.example".to_owned(),
        path: "/".to_owned(),
        headers: vec![
            (
                "source-service-id".to_owned(),
                "did:webvh:z6mkfixture:sync.example.com".to_owned(),
            ),
            (
                "destination-service-id".to_owned(),
                "did:webvh:z6mkfixture:push.example.com".to_owned(),
            ),
        ],
        body_digest: Some(ContentDigest::compute(b"{}", ContentDigestAlgorithm::Sha256).wire_value),
    };
    let message = canonical_message(&req, &input).unwrap();
    let signature_b64 = sign_message(&message, &signing_key);

    // Flip one byte of the signature payload (decode, mutate,
    // re-encode) and confirm verification fails with the precise
    // SignatureInvalid variant rather than InvalidSignatureBase64.
    let mut raw = decode_signature_b64(&signature_b64).unwrap();
    raw[0] ^= 0xff;
    let tampered = encode_signature_b64(&raw);
    assert_eq!(
        verify_signature(&message, &tampered, &public_key),
        Err(SignatureError::SignatureInvalid)
    );

    // Tampering the message body (different digest) also fails.
    let other_req = SignedRequestParts {
        body_digest: Some(
            ContentDigest::compute(b"different", ContentDigestAlgorithm::Sha256).wire_value,
        ),
        ..req
    };
    let other_message = canonical_message(&other_req, &input).unwrap();
    assert_eq!(
        verify_signature(&other_message, &signature_b64, &public_key),
        Err(SignatureError::SignatureInvalid)
    );
}

#[test]
fn unknown_covered_component_returns_error_not_panic() {
    let header = "sig1=(\"@bogus-derived\");created=1;expires=2;nonce=\"AAECAwQFBgcICQoLDA0ODw\";keyid=\"k\";alg=\"ed25519\"";
    assert!(
        matches!(parse_signature_input(header), Err(SignatureError::UnknownCoveredComponent(name)) if name == "@bogus-derived")
    );
}

#[test]
fn structured_field_duplicates_invalid_components_and_injection_fail_closed() {
    let canonical = r#"sig1=("@method" "content-digest");created=1;expires=2;nonce="AAECAwQFBgcICQoLDA0ODw";keyid="k";alg="ed25519""#;
    for invalid in [
        canonical.replace("\"@method\"", "\"@method\" \"@method\""),
        canonical.replace("\"@method\"", "@method"),
        canonical.replace("\"@method\"", "\"@query-param\""),
        canonical.replace("keyid=\"k\"", "keyid=k"),
        format!("{canonical};created=3"),
        format!("{canonical};alg=\"ed25519\""),
        format!("{canonical};extension=?0;extension=?1"),
        format!("{canonical}\r\n"),
    ] {
        assert!(
            parse_signature_input(&invalid).is_err(),
            "accepted {invalid}"
        );
    }
    let query = canonical.replace("\"@method\"", "\"@query\"");
    assert_eq!(
        parse_signature_input(&query).unwrap().covered_components[0],
        Component::Query
    );
    let whitespace = canonical
        .replace(
            "\"@method\" \"content-digest\"",
            " \"@method\"  \"content-digest\" ",
        )
        .replace(";expires=2", "; expires=002");
    assert_eq!(
        parse_signature_input(&whitespace).unwrap(),
        parse_signature_input(canonical).unwrap()
    );
    let with_extension = format!("{canonical};tag=\"a;b\"");
    assert!(parse_signature_input(&with_extension).is_ok());
    let parsed = parse_signature_input(canonical).unwrap();
    let req = SignedRequestParts {
        method: "GET\r\nfoo: bar".into(),
        target_uri: "https://example.com".into(),
        authority: "example.com".into(),
        path: "/".into(),
        headers: vec![],
        body_digest: Some("sha-256=:YWJjZA==:".into()),
    };
    assert!(canonical_message(&req, &parsed).is_err());
    let raw = base64_standard_encode([0xABu8; 64]);
    assert!(parse_signature_header(&format!("sig1=:{raw}:, sig1=:{raw}:"), "sig1").is_err());
}

#[test]
fn parse_signature_input_rejects_missing_required_params() {
    // Missing `created` → MissingSignatureInputParameter("created").
    let header =
        "sig1=(\"@method\");expires=2;nonce=\"AAECAwQFBgcICQoLDA0ODw\";keyid=\"k\";alg=\"ed25519\"";
    let err = parse_signature_input(header).unwrap_err();
    assert_eq!(
        err,
        SignatureError::MissingSignatureInputParameter("created")
    );

    let header =
        "sig1=(\"@method\");created=1;expires=2;nonce=\"AAECAwQFBgcICQoLDA0ODw\";keyid=\"k\"";
    let err = parse_signature_input(header).unwrap_err();
    assert_eq!(err, SignatureError::MissingSignatureInputParameter("alg"));

    // Empty covered components → EmptyCoveredComponents.
    let header2 =
        "sig1=();created=1;expires=2;nonce=\"AAECAwQFBgcICQoLDA0ODw\";keyid=\"k\";alg=\"ed25519\"";
    let err2 = parse_signature_input(header2).unwrap_err();
    assert_eq!(err2, SignatureError::EmptyCoveredComponents);

    // Missing `=` after label → MalformedSignatureInput.
    let header3 = "sig1(\"@method\");created=1";
    let err3 = parse_signature_input(header3).unwrap_err();
    assert_eq!(err3, SignatureError::MalformedSignatureInput);
}

#[test]
fn parse_signature_header_finds_label_among_multiple() {
    let raw = base64_standard_encode([0xABu8; 64]);
    let header = format!("siga=:{raw}:, sigb=:{raw}:");
    let bytes = parse_signature_header(&header, "sigb").unwrap();
    assert_eq!(bytes.len(), 64);

    let missing = parse_signature_header(&header, "sigc").unwrap_err();
    assert!(matches!(
        missing,
        SignatureError::MalformedSignatureHeader(ref l) if l == "sigc"
    ));
}

#[test]
fn content_digest_round_trip_and_mismatch_detected() {
    let body = b"hello world";
    let digest = ContentDigest::compute(body, ContentDigestAlgorithm::Sha256);
    assert!(digest.wire_value.starts_with("sha-256=:"));
    let parsed = ContentDigest::parse(&digest.wire_value).unwrap();
    assert_eq!(parsed.algorithm, ContentDigestAlgorithm::Sha256);
    assert_eq!(parsed.digest.len(), 32);
    verify_content_digest(&parsed, body).expect("matches");
    let err = verify_content_digest(&parsed, b"different body").unwrap_err();
    assert_eq!(err, SignatureError::ContentDigestMismatch);

    for unsupported in ["sha512=:abc:", "sha-512=:abc:", "md5=:abc:"] {
        let error = ContentDigest::parse(unsupported).unwrap_err();
        assert_eq!(error, SignatureError::MalformedContentDigest);
    }
}
