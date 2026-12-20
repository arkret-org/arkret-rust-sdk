use super::*;

fn did(name: &str) -> Did {
    Did::new(format!("did:webvh:z6mkfixture:{name}.example")).unwrap()
}

#[test]
fn relationship_fragments_resolve_only_against_the_document_subject() {
    let mut doc = W3cDidDocument::new(did("alice"), "key-1", "z6Mkfixture");
    let full = format!("{}#key-1", doc.id);
    doc.raw_properties
        .insert("assertionMethod".into(), serde_json::json!([full]));
    let expected = normalized_did_document_digest(&doc).unwrap();
    doc.raw_properties
        .insert("assertionMethod".into(), serde_json::json!(["#key-1"]));
    assert_eq!(normalized_did_document_digest(&doc).unwrap(), expected);
    for invalid in [
        serde_json::json!(["#key-1", full]),
        serde_json::json!(["#unknown"]),
        serde_json::json!([format!("{}#key-1", did("bob"))]),
    ] {
        doc.raw_properties.insert("assertionMethod".into(), invalid);
        assert!(normalized_did_document_digest(&doc).is_err());
    }
}

#[test]
fn did_webvh_v1_method_marker_is_closed() {
    validate_did_webvh_v1_method(&serde_json::json!({
        "method": DID_WEBVH_V1_METHOD
    }))
    .unwrap();
    assert!(
        validate_did_webvh_v1_method(&serde_json::json!({
            "method": "did:webvh:2.0"
        }))
        .is_err()
    );
}

#[test]
fn w3c_and_normalized_boundaries_reject_other_representations() {
    let raw = w3c_alice_value();
    let document: W3cDidDocument = serde_json::from_value(raw.clone()).unwrap();
    let projection = normalized_did_document(&document).unwrap();
    let canonical: NormalizedDidDocument = serde_json::from_value(projection.clone()).unwrap();
    assert_eq!(
        normalized_did_document(&canonical.to_w3c().unwrap()).unwrap(),
        projection
    );
    assert!(serde_json::from_value::<W3cDidDocument>(projection).is_err());
    assert!(serde_json::from_value::<NormalizedDidDocument>(raw.clone()).is_err());
    for invalid in [serde_json::json!({"#key-1":"z6Mkfixture"}), Value::Null] {
        let mut mixed = raw.clone();
        mixed["verificationMethod"] = invalid;
        assert!(serde_json::from_value::<W3cDidDocument>(mixed).is_err());
    }
    let constructed = W3cDidDocument::new(did("alice"), "key-1", "z6Mkfixture");
    assert!(serde_json::to_value(constructed).unwrap()["verificationMethod"].is_array());
}

#[test]
fn did_document_preserves_relationships_and_allows_empty_verification_methods() {
    let value = serde_json::json!({
        "@context": ["https://www.w3.org/ns/did/v1"],
        "id": "did:webvh:z6mkfixture:alice.example",
        "capabilityDelegation": [
            "did:webvh:z6mkfixture:alice.example#invalid-device-authority"
        ],
        "service": [{
            "id": "did:webvh:z6mkfixture:alice.example#station",
            "type": "ArkretService",
            "service_kind": "station",
            "serviceEndpoint": "https://principal.example/"
        }],
        "x-vendor": {"preserve": true}
    });
    let document: W3cDidDocument = serde_json::from_value(value.clone()).unwrap();
    assert!(document.verification_methods.is_empty());
    document.validate().unwrap();
    assert_eq!(serde_json::to_value(document).unwrap(), value);
}

#[test]
fn did_document_preserves_canonical_normalized_projection() {
    let value = serde_json::json!({
        "did": "did:webvh:z6mkfixture:alice.example",
        "contexts": ["https://www.w3.org/ns/did/v1"],
        "controller_dids": [],
        "also_known_as": ["acct:alice@example.test"],
        "verification_methods": [{
            "verification_method": "did:webvh:z6mkfixture:alice.example#key-1",
            "controller_did": "did:webvh:z6mkfixture:alice.example",
            "verification_method_suite": "Multikey",
            "public_key_material": {"publicKeyMultibase": "z6Mkfixture"},
            "extensions": []
        }],
        "authentication": [],
        "assertion_methods": [{
            "verification_method": "did:webvh:z6mkfixture:alice.example#key-1"
        }],
        "key_agreements": [],
        "capability_invocations": [],
        "capability_delegations": [],
        "services": [],
        "metadata": {},
        "extensions": []
    });
    let document: NormalizedDidDocument = serde_json::from_value(value.clone()).unwrap();
    assert_eq!(document.id.as_str(), "did:webvh:z6mkfixture:alice.example");
    assert_eq!(
        document
            .verification_methods
            .get("did:webvh:z6mkfixture:alice.example#key-1"),
        Some(&"z6Mkfixture".to_owned())
    );
    assert_eq!(document.also_known_as, vec!["acct:alice@example.test"]);
    document.validate().unwrap();
    assert_eq!(serde_json::to_value(document).unwrap(), value);
}

#[test]
fn normalized_document_digest_matches_registered_kat_and_ignores_convenience_metadata() {
    let value = serde_json::json!({
        "did": "did:web:alice.example",
        "contexts": ["https://www.w3.org/ns/did/v1"],
        "controller_dids": [],
        "also_known_as": ["acct:alice@example.com"],
        "verification_methods": [{
            "verification_method": "did:web:alice.example#key-1",
            "controller_did": "did:web:alice.example",
            "verification_method_suite": "Multikey",
            "public_key_material": {
                "publicKeyMultibase": "z6MkfixtureAlicePublicKey1111111111111111111"
            },
            "extensions": []
        }],
        "authentication": [{
            "verification_method": "did:web:alice.example#key-1"
        }],
        "assertion_methods": [{
            "verification_method": "did:web:alice.example#key-1"
        }],
        "key_agreements": [],
        "capability_invocations": [],
        "capability_delegations": [],
        "services": [{
            "uri": "did:web:alice.example#station",
            "protocol_names": ["ArkretService"],
            "endpoint": "https://ps.alice.example/",
            "extensions": [{"name": "service_kind", "value": "station"}]
        }],
        "metadata": {"primary_handle": "alice:example.com"},
        "extensions": []
    });
    let document: NormalizedDidDocument = serde_json::from_value(value).unwrap();
    let digest = normalized_did_document_digest(&document).unwrap();
    assert_eq!(
        digest.as_ref(),
        "sha256:68a4ea500665b1c0cccd8b2d84efc0952751576024c3f574cc8e4622ae517a7e"
    );

    let mut without_alias = normalized_did_document(&document).unwrap();
    without_alias
        .as_object_mut()
        .unwrap()
        .remove("also_known_as");
    // These registered deletion preimages test digest sensitivity. They
    // are not normalized-document inputs that may omit required members.
    assert_eq!(
        arkret_canonical::canonical_sha256(&without_alias).unwrap(),
        "sha256:d34d2ef57520899cc87f1cc0ad60f3682f4a93d7703e357426d6830d97f73d54"
    );
    without_alias["metadata"]
        .as_object_mut()
        .unwrap()
        .remove("primary_handle");
    assert_eq!(
        arkret_canonical::canonical_sha256(&without_alias).unwrap(),
        "sha256:037eb484864b3bafb857255825359908e735c4444de5950a3c3856f18e1da69d"
    );
}

#[test]
fn raw_w3c_document_projects_to_the_same_registered_preimage() {
    let document: W3cDidDocument = serde_json::from_value(serde_json::json!({
        "@context": ["https://www.w3.org/ns/did/v1"],
        "id": "did:web:alice.example",
        "alsoKnownAs": ["acct:alice@example.com"],
        "verificationMethod": [{
            "id": "did:web:alice.example#key-1",
            "controller": "did:web:alice.example",
            "type": "Multikey",
            "publicKeyMultibase": "z6MkfixtureAlicePublicKey1111111111111111111"
        }],
        "authentication": ["did:web:alice.example#key-1"],
        "assertionMethod": ["did:web:alice.example#key-1"],
        "service": [{
            "id": "did:web:alice.example#station",
            "type": "ArkretService",
            "serviceEndpoint": "https://ps.alice.example/",
            "service_kind": "station"
        }],
        "metadata": {"primary_handle": "alice:example.com"},
        "updated": "2026-08-01T00:00:00Z"
    }))
    .unwrap();
    assert_eq!(
        normalized_did_document_digest(&document).unwrap().as_ref(),
        "sha256:68a4ea500665b1c0cccd8b2d84efc0952751576024c3f574cc8e4622ae517a7e"
    );
}

fn w3c_alice_value() -> Value {
    serde_json::json!({
        "@context": ["https://www.w3.org/ns/did/v1"],
        "id": "did:web:alice.example",
        "alsoKnownAs": ["acct:alice@example.com"],
        "verificationMethod": [{
            "id": "did:web:alice.example#key-1",
            "controller": "did:web:alice.example",
            "type": "Multikey",
            "publicKeyMultibase": "z6MkfixtureAlicePublicKey1111111111111111111"
        }],
        "authentication": ["did:web:alice.example#key-1"],
        "assertionMethod": ["did:web:alice.example#key-1"],
        "service": [{
            "id": "did:web:alice.example#station",
            "type": "ArkretService",
            "serviceEndpoint": "https://ps.alice.example/",
            "service_kind": "station"
        }],
        "metadata": {"primary_handle": "alice:example.com"},
        "updated": "2026-08-01T00:00:00Z"
    })
}

#[test]
fn constructed_document_equals_itself_after_serde_round_trip() {
    let original = W3cDidDocument::new(did("alice"), "key-1", "z6MkfixtureAlice");
    let restored: W3cDidDocument =
        serde_json::from_value(serde_json::to_value(&original).unwrap()).unwrap();
    // Deserialization re-materializes the wire members as retained raw
    // input; that representational difference is not a semantic one.
    assert_ne!(restored.raw_properties, original.raw_properties);
    assert_eq!(restored, original);
    assert_eq!(original, restored);
}

#[test]
fn raw_w3c_document_equals_itself_after_serde_round_trip() {
    let original: W3cDidDocument = serde_json::from_value(w3c_alice_value()).unwrap();
    let restored: W3cDidDocument =
        serde_json::from_value(serde_json::to_value(&original).unwrap()).unwrap();
    assert_eq!(restored, original);
}

#[test]
fn raw_w3c_and_normalized_projection_forms_of_one_document_are_equal() {
    let raw: W3cDidDocument = serde_json::from_value(w3c_alice_value()).unwrap();
    let projection: NormalizedDidDocument =
        serde_json::from_value(normalized_did_document(&raw).unwrap()).unwrap();
    assert_ne!(projection.raw_properties, raw.raw_properties);
    assert_eq!(&*projection, &raw);
    assert_eq!(
        normalized_did_document_digest(&projection).unwrap(),
        normalized_did_document_digest(&raw).unwrap()
    );
}

#[test]
fn documents_with_different_projection_members_are_not_equal() {
    let base: W3cDidDocument = serde_json::from_value(w3c_alice_value()).unwrap();

    let mut other_key = w3c_alice_value();
    other_key["verificationMethod"][0]["publicKeyMultibase"] =
        serde_json::json!("z6MkfixtureAttackerPublicKey22222222222222222");
    let other_key: W3cDidDocument = serde_json::from_value(other_key).unwrap();
    assert_ne!(other_key, base);

    let mut other_service = w3c_alice_value();
    other_service["service"][0]["serviceEndpoint"] = serde_json::json!("https://attacker.example/");
    let other_service: W3cDidDocument = serde_json::from_value(other_service).unwrap();
    assert_ne!(other_service, base);

    let mut fewer_relationships = w3c_alice_value();
    fewer_relationships
        .as_object_mut()
        .unwrap()
        .remove("authentication");
    let fewer_relationships: W3cDidDocument = serde_json::from_value(fewer_relationships).unwrap();
    assert_ne!(fewer_relationships, base);

    // Unknown extensions are bound losslessly by the projection.
    let mut extension = w3c_alice_value();
    extension["x-vendor"] = serde_json::json!({"preserve": true});
    let extension: W3cDidDocument = serde_json::from_value(extension).unwrap();
    assert_ne!(extension, base);

    let mut other_primary_handle = w3c_alice_value();
    other_primary_handle["metadata"]["primary_handle"] = serde_json::json!("mallory:example.com");
    let other_primary_handle: W3cDidDocument =
        serde_json::from_value(other_primary_handle).unwrap();
    assert_ne!(other_primary_handle, base);

    let constructed = W3cDidDocument::new(did("alice"), "key-1", "z6MkfixtureAlice");
    let mut rotated = constructed.clone();
    rotated
        .verification_methods
        .insert("key-1".to_owned(), "z6MkfixtureRotated".to_owned());
    assert_ne!(rotated, constructed);
}

#[test]
fn resolver_convenience_update_time_is_outside_document_equality() {
    let base: W3cDidDocument = serde_json::from_value(w3c_alice_value()).unwrap();
    let mut later = w3c_alice_value();
    later["updated"] = serde_json::json!("2030-01-01T00:00:00Z");
    let later: W3cDidDocument = serde_json::from_value(later).unwrap();
    assert_ne!(later.updated_at, base.updated_at);
    assert_eq!(later, base);
}

#[test]
fn unprojectable_document_is_only_equal_to_an_identical_unprojectable_document() {
    let mut invalid = w3c_alice_value();
    invalid["authentication"] = serde_json::json!(["did:web:alice.example#missing"]);
    let invalid: W3cDidDocument = serde_json::from_value(invalid).unwrap();
    assert!(normalized_did_document(&invalid).is_err());
    assert_eq!(invalid, invalid.clone());

    let valid: W3cDidDocument = serde_json::from_value(w3c_alice_value()).unwrap();
    assert_ne!(invalid, valid);
    assert_ne!(valid, invalid);

    let mut other_invalid = invalid.clone();
    other_invalid.updated_at = None;
    assert_ne!(other_invalid, invalid);
}

#[test]
fn did_document_helpers_cover_sdk_usage() {
    let mut document = W3cDidDocument::new(did("alice"), "key-1", "pub");
    document.also_known_as = vec![
        "@alice:example".to_owned(),
        "https://example.test/users/alice".to_owned(),
    ];

    assert_eq!(document.method(), "webvh");
    assert_eq!(
        document
            .verification_methods
            .get(&format!("{}#key-1", document.id)),
        Some(&"pub".to_owned())
    );
    assert_eq!(document.handles(), vec!["@alice:example"]);
}

#[test]
fn did_web_url_supports_encoded_ports_and_paths() {
    let did = Did::new("did:web:example.test%3A8443:users:alice").unwrap();
    assert_eq!(
        did_web_document_url(&did).unwrap(),
        "https://example.test:8443/users/alice/did.json"
    );
}
