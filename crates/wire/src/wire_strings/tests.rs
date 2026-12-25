use super::*;

#[test]
fn claim_request_token_bounds_apply_in_both_directions() {
    #[derive(serde::Serialize, serde::Deserialize)]
    struct Claim(#[serde(with = "claim_request_token")] Base64UrlString);

    for (length, accepted) in [(21, false), (22, true), (128, true), (129, false)] {
        let value = "A".repeat(length);
        assert_eq!(
            serde_json::from_value::<Claim>(serde_json::json!(value)).is_ok(),
            accepted
        );
        assert_eq!(
            serde_json::to_value(Claim(Base64UrlString::new(value).unwrap())).is_ok(),
            accepted
        );
    }
}

#[test]
fn device_method_binds_both_controller_and_endpoint() {
    let principal = crate::DidCoreId::new("ak:did_core:web:member.example").unwrap();
    let device = crate::DeviceId::new("ak:device:0192d1a2-2210-728a-a89f-984dba8e3461").unwrap();
    let method = DidUrl::new(format!("did:web:member.example#{device}")).unwrap();
    assert!(method.binds_device(&principal, &device));

    let foreign = DidUrl::new(format!("did:web:other.example#{device}")).unwrap();
    assert!(!foreign.binds_device(&principal, &device));
    let other =
        DidUrl::new("did:web:member.example#ak:device:0192d1a2-2210-728a-a89f-984dba8e3462")
            .unwrap();
    assert!(!other.binds_device(&principal, &device));
}

#[test]
fn audit_reason_text_enforces_unicode_and_length_profile() {
    assert!(AuditReasonText::new("审计说明\n第二行").is_ok());
    assert!(AuditReasonText::new("x".repeat(1024)).is_ok());
    assert!(AuditReasonText::new("").is_err());
    assert!(AuditReasonText::new("x".repeat(1025)).is_err());
    assert!(AuditReasonText::new("cafe\u{301}").is_err());
    assert!(AuditReasonText::new("bad\rreason").is_err());
}

#[test]
fn open_profile_and_feature_refs_validate_shape_without_closing_the_registry() {
    let profile = ProfileRef::new("vendor.profile.future_mode.v42").unwrap();
    assert_eq!(profile.as_str(), "vendor.profile.future_mode.v42");
    assert!(ProfileRef::new("Vendor.profile.v1").is_err());
    assert!(ProfileRef::new("ak.profile.missing_version").is_err());

    let feature = FeatureRef::new("example.vendor.future_mode.v7").unwrap();
    assert_eq!(feature.as_str(), "example.vendor.future_mode.v7");
    assert!(FeatureRef::new("ak.feature.future_mode").is_err());
    assert!(FeatureRef::new("single.future_mode.v1").is_err());
}

#[test]
fn authorization_ref_accepts_only_the_schema_union() {
    for value in [
        "ak:grant:AdIAmf-J5rIPxEomGXwJblJdhNg-TllVN8uRTI85EUIM",
        "ak:event:AdIAmf-J5rIPxEomGXwJblJdhNg-TllVN8uRTI85EUIM",
        "did:web:alice.example#managed-controller",
        crate::AuthoritySourceId::DIRECT_CONVERSATION_PARTICIPANT_V1,
        crate::AuthoritySourceId::DIRECT_CONVERSATION_REPAIR_V1,
    ] {
        assert!(AuthorizationRef::new(value).is_ok(), "{value}");
    }
    for value in [
        crate::AuthoritySourceId::SIDECAR_HOME_BOOTSTRAP_V1,
        "ak:grant:not-a-uuid",
        "did:web:alice.example",
        "future.authorization.source.v1",
    ] {
        assert!(AuthorizationRef::new(value).is_err(), "{value}");
    }
}

#[test]
fn non_empty_wire_strings_reject_empty_input() {
    assert!(serde_json::from_str::<NonEmptyString>(r#"""#).is_err());
    assert!(serde_json::from_str::<MlsGroupId>(r#"""#).is_err());
    assert!(MimiInteropProfileId::new("").is_err());
    assert!(ContentProfileId::new("").is_err());
    assert!(OpaqueLocalId::new("").is_err());
    assert!(OpaqueLocalId::new("contains a space").is_err());
    assert!(OpaqueLocalId::new("a".repeat(129)).is_err());
    assert!(OpaqueLocalId::new("approval:request-1").is_ok());
    assert!(MimiRoomUri::new("mimi://").is_err());
    assert!(MimiRoomUri::new("https://example.test/room").is_err());
    assert!(MimiUri::new("mimi://provider.example").is_ok());
    assert!(DidUrl::new("did:webvh:z6mkfixture:alice.example").is_err());
    assert!(DidUrl::new("did:webvh:z6mkfixture:alice.example#device-1").is_ok());
    assert!(Base64UrlString::new("").is_err());
    assert!(Base64UrlString::new("YWJjZA==").is_err());
    assert!(Base64UrlString::new("YWJjZA").is_ok());
    assert!(DidKey::new("did:key:z6MkpTHR8VNsBxYAAWHut2Geadd9jSwuVkhY7g94pVQyG98x").is_ok());
    assert!(DidKey::new("did:web:example.test#device").is_err());
    assert!(serde_json::from_str::<NonEmptyJsonObject>("{}").is_err());
    assert!(ProtocolKind::new("ak.secret.request").is_ok());
    assert!(ProtocolKind::new("ak.key..request").is_err());
    assert!(ProtocolKind::new("ak.Key.request").is_err());
    assert!(ProtocolKind::new("vendor.key.request").is_err());
}

/// `common-fields.md` §2.1: the `ak:` lexical space belongs exclusively to
/// `typed_object_id` and `responsibility_did`. An `opaque_correlation`
/// carrier that borrows the prefix mints an unregistered typed id, so the
/// constructor rejects it instead of shipping the value.
#[test]
fn opaque_local_id_rejects_the_typed_id_lexical_space() {
    for value in [
        "ak:pushreg:0196419b-0000-7000-8000-000000000001",
        "ak:approval:request-1",
        "ak:",
    ] {
        assert!(OpaqueLocalId::new(value).is_err(), "{value}");
    }
    for value in [
        "pairing_request:0196419b-0000-7000-8000-000000000001",
        "akx:still-fine",
        "ak.not-a-typed-id",
    ] {
        assert!(OpaqueLocalId::new(value).is_ok(), "{value}");
    }
}

/// `zh/extensions/mimi-interop.md` §4: the room URI is a typed-result subject
/// source, so every non-canonical spelling is rejected rather than
/// normalized — two spellings would each own a "first accepted binding".
#[test]
fn mimi_room_uri_accepts_only_the_canonical_form() {
    for value in [
        "mimi://mimi.example.com/rooms/01JSMIMI",
        "mimi://mimi.example.com:8443/rooms/01JSMIMI",
        "mimi://xn--80ak6aa92e.example/rooms/a%2Fb",
        "mimi://provider/rooms/a-b_c.d~e",
    ] {
        assert!(MimiRoomUri::new(value).is_ok(), "{value}");
    }
    for value in [
        "mimi://MIMI.example.com/rooms/r",
        "mimi://mimi.example.com",
        "mimi://mimi.example.com/",
        "mimi://mimi.example.com/rooms/",
        "mimi://mimi.example.com//rooms",
        "mimi://mimi.example.com/rooms/r?x=1",
        "mimi://mimi.example.com/rooms/r#f",
        "mimi://user@mimi.example.com/rooms/r",
        "mimi://mimi.example.com:0443/rooms/r",
        "mimi://mimi.example.com:443/rooms/r",
        "mimi://mimi.example.com:70000/rooms/r",
        "mimi://mimi.example.com/rooms/./r",
        "mimi://mimi.example.com/rooms/../r",
        "mimi://mimi.example.com/rooms/a%2fb",
        "mimi://mimi.example.com/rooms/%41",
        "mimi://-bad.example/rooms/r",
    ] {
        assert!(MimiRoomUri::new(value).is_err(), "{value}");
    }
    let long = format!("mimi://mimi.example.com/{}", "a".repeat(500));
    assert!(long.len() > 512);
    assert!(MimiRoomUri::new(long).is_err());
}

#[test]
fn non_empty_wire_strings_round_trip_as_strings() {
    const GROUP_ID: &str = "QjKOSorlqs3IquY7OikTUTy_Z0mMiL0X2mK4jAOT4R4";
    let group_id = MlsGroupId::new(GROUP_ID).unwrap();
    assert_eq!(
        serde_json::to_string(&group_id).unwrap(),
        format!("\"{GROUP_ID}\"")
    );
    assert_eq!(
        serde_json::from_str::<MlsGroupId>(&format!("\"{GROUP_ID}\"")).unwrap(),
        group_id
    );
    // The pre-2218 reversible encoding, every other length, and non-zero pad bits fail closed.
    for rejected in [
        "",
        "Z3JvdXA",
        "YWs6cmVhbG06QWMxYUNLOGFRZG5rWUltdmRIM0RGanE0akRDUDE5OHBYWVdDR3pHdVZ5ajU",
        "QjKOSorlqs3IquY7OikTUTy_Z0mMiL0X2mK4jAOT4R",
        "QjKOSorlqs3IquY7OikTUTy_Z0mMiL0X2mK4jAOT4R4=",
        "QjKOSorlqs3IquY7OikTUTy/Z0mMiL0X2mK4jAOT4R4",
        "QjKOSorlqs3IquY7OikTUTy_Z0mMiL0X2mK4jAOT4R5",
        "QjKOSorlqs3IquY7OikTUTy_Z0mMiL0X2mK4jAOT4R_",
    ] {
        assert!(MlsGroupId::new(rejected).is_err(), "{rejected}");
        assert!(
            serde_json::from_str::<MlsGroupId>(&format!("\"{rejected}\"")).is_err(),
            "{rejected}"
        );
    }
    let local_id = OpaqueLocalId::new("request:request-1").unwrap();
    assert_eq!(
        serde_json::from_str::<OpaqueLocalId>(&serde_json::to_string(&local_id).unwrap()).unwrap(),
        local_id
    );
}

/// DID URL samples that MUST be accepted, matching
/// `common-ids.schema.json#/$defs/did_url`.
const DID_URL_ACCEPTED: &[&str] = &[
    "did:webvh:z6mkfixture:alice.example#device-1",
    "did:web:alice.example#key.1",
    "did:key:z6MkrJVnaZkeFzdQyMZu1cgjg7k1pZZ6pvBQ7XJPt4swbTQ2#z6MkrJVnaZkeFzdQyMZu1cgjg7k1pZZ6pvBQ7XJPt4swbTQ2",
    "did:webvh:z6mkfixture:alice.example#ak:device:0198c4d2-af00-7000-8000-aabbccddeeff",
    "did:webvh:z6mkfixture:alice.example#ak_device_signing_v1",
    "did:webvh:example.test:orgs:org1#k1",
    "did:key2:abc#k",
    "did:webvh:example.test%3A443:tenant1#k1",
];

/// DID URL samples that MUST be rejected.
const DID_URL_REJECTED: &[&str] = &[
    // Bare DIDs carry no verification-method fragment.
    "did:webvh:z6mkfixture:alice.example",
    "did:key:z6MkrJVnaZkeFzdQyMZu1cgjg7k1pZZ6pvBQ7XJPt4swbTQ2",
    "did:webvh:example.test/tenant1#k1",
    "did:web:example.test\\path#k1",
    "did:web:example.test\"#k1",
    "did:web:é#k1",
    "did:webvh:{SCID}:example.test#k1",
    "did:web:example.com?service=files",
    "did:web:example.com?service=files#key-1",
    // Empty fragment / empty identifier.
    "did:web:example.com#",
    "did:web:#key-1",
    // Missing or malformed scheme, method or method-specific identifier.
    "#key-1",
    "did:web#key-1",
    "did::abc#k",
    "did:WEB:example.com#key-1",
    "did:web-vh:example.com#key-1",
    "not-a-did",
    "",
    "did:",
    "ak:device:0198c4d2-af00-7000-8000-aabbccddeeff",
    "example.com#key-1",
    // Whitespace anywhere.
    "did:web:exa mple.com#key-1",
    "did:web:example.com#key 1",
    // A second `#` lands in the fragment and fails the fragment charset.
    "did:web:example.com#a#b",
    // Fragments use only ASCII alphanumerics and . _ : -.
    "did:web:example.com#key/1",
    "did:web:example.com#key%201",
];

#[test]
fn did_url_accepts_every_spec_conformant_sample() {
    for sample in DID_URL_ACCEPTED {
        let parsed =
            DidUrl::new(*sample).unwrap_or_else(|error| panic!("{sample:?} rejected: {error}"));
        assert_eq!(parsed.as_str(), *sample, "round-trip changed {sample:?}");
    }
}

#[test]
fn did_url_rejects_every_non_conformant_sample() {
    for sample in DID_URL_REJECTED {
        assert!(
            DidUrl::new(*sample).is_err(),
            "{sample:?} must be rejected by DidUrl"
        );
    }
}

#[test]
fn did_url_serde_round_trips_accepted_samples() {
    for sample in DID_URL_ACCEPTED {
        let encoded = format!("\"{sample}\"");
        let decoded = serde_json::from_str::<DidUrl>(&encoded)
            .unwrap_or_else(|error| panic!("{sample:?} failed to deserialize: {error}"));
        assert_eq!(decoded.as_str(), *sample);
        assert_eq!(
            serde_json::to_string(&decoded).unwrap(),
            encoded,
            "serialization changed {sample:?}"
        );
    }
}

#[test]
fn did_url_serde_rejects_non_conformant_samples() {
    for sample in DID_URL_REJECTED {
        let encoded = format!("\"{sample}\"");
        assert!(
            serde_json::from_str::<DidUrl>(&encoded).is_err(),
            "{sample:?} must fail to deserialize"
        );
    }
}

#[test]
fn did_and_did_url_value_domains_are_disjoint() {
    use arkret_identifiers::Did;

    // Every accepted DID URL carries a fragment, so it is never a bare DID.
    for sample in DID_URL_ACCEPTED {
        assert!(
            DidUrl::new(*sample).is_ok(),
            "{sample:?} must be a valid DID URL"
        );
        assert!(
            Did::new(*sample).is_err(),
            "{sample:?} must not be a valid DID"
        );
    }

    // Every bare DID is rejected by `DidUrl` for lack of a fragment.
    const BARE_DIDS: &[&str] = &[
        "did:web:x",
        "did:webvh:z6mkfixture:alice.example",
        "did:key:z6MkrJVnaZkeFzdQyMZu1cgjg7k1pZZ6pvBQ7XJPt4swbTQ2",
        "did:webvh:example.test:orgs:org1",
        "did:webvh:example.test:tenant1",
    ];
    for sample in BARE_DIDS {
        assert!(Did::new(*sample).is_ok(), "{sample:?} must be a valid DID");
        assert!(
            DidUrl::new(*sample).is_err(),
            "{sample:?} must not be a valid DID URL"
        );
    }

    // The two headline cases, spelled out.
    assert!(Did::new("did:web:x#key-1").is_err());
    assert!(DidUrl::new("did:web:x#key-1").is_ok());
    assert!(Did::new("did:web:x").is_ok());
    assert!(DidUrl::new("did:web:x").is_err());
}

// The owned operands are the point: this case exists to exercise the
// `DidUrl`/`String` `PartialEq` impls in both directions. Taking clippy's
// "compare against the borrow instead" advice would silently collapse each
// of those two lines into a duplicate of the `&str` case above it and drop
// the impl from coverage.
#[allow(clippy::cmp_owned)]
#[test]
fn did_url_compares_against_string_types_in_both_directions() {
    let did_url = DidUrl::new("did:webvh:z6mkfixture:alice.example#device-1").unwrap();
    let owned = String::from("did:webvh:z6mkfixture:alice.example#device-1");
    let other = "did:webvh:z6mkfixture:alice.example#device-2";

    // DidUrl on the left.
    assert!(did_url == *"did:webvh:z6mkfixture:alice.example#device-1");
    assert!(did_url == "did:webvh:z6mkfixture:alice.example#device-1");
    assert!(did_url == owned);
    assert!(did_url != *other);
    assert!(did_url != other);
    assert!(did_url != String::from(other));

    // DidUrl on the right.
    assert!(*"did:webvh:z6mkfixture:alice.example#device-1" == did_url);
    assert!("did:webvh:z6mkfixture:alice.example#device-1" == did_url);
    assert!(owned == did_url);
    assert!(*other != did_url);
    assert!(other != did_url);
    assert!(String::from(other) != did_url);
}

#[test]
fn did_reference_lengths_follow_common_ids() {
    let url = format!("did:web:{}#k", "a".repeat(512 - "did:web:#k".len()));
    assert!(DidUrl::new(&url).is_ok());
    assert!(DidUrl::new(format!("{url}x")).is_err());
    let key = format!("did:key:z{}", "a".repeat(2048 - "did:key:z".len()));
    assert!(DidKey::new(&key).is_ok());
    assert!(DidKey::new(format!("{key}x")).is_err());
}

#[test]
fn wire_carriers_match_shared_tagged_digest_terminal_sextet_fixture() {
    let fixture: serde_json::Value = serde_json::from_str(include_str!(
        "../../../../../arkret/spec/v1/artifacts/fixtures/tagged-digest-terminal-sextet-fixture.json"
    ))
    .unwrap();

    for case in fixture["cases"].as_array().unwrap() {
        let case_id = case["case_id"].as_str().unwrap();
        let token = case["token"].as_str().unwrap();
        if let Some(typed_event_id) = case
            .get("typed_event_id")
            .and_then(serde_json::Value::as_str)
        {
            assert!(crate::EventId::new(typed_event_id).is_ok(), "{case_id}");
            assert!(
                crate::SignerEvidenceRef::new(format!("ak:signer_evidence:{token}")).is_ok(),
                "{case_id}"
            );
            assert!(
                crate::EndpointBundleRef::new(format!("ak:endpoint_bundle:{token}")).is_ok(),
                "{case_id}"
            );
        }
        if let Some(typed_blob_ref) = case
            .get("typed_blob_ref")
            .and_then(serde_json::Value::as_str)
        {
            assert!(crate::BlobRef::new(typed_blob_ref).is_ok(), "{case_id}");
        }
    }

    for case in fixture["negative_cases"].as_array().unwrap() {
        let case_id = case["case_id"].as_str().unwrap();
        let carrier_kind = case["carrier_kind"].as_str().unwrap();
        let input = case["input"].as_str().unwrap();
        match carrier_kind {
            "suite_tagged_33_byte" => {
                if input.starts_with("ak:event:") {
                    assert!(crate::EventId::new(input).is_err(), "{case_id}");
                } else if input.starts_with("ak:blob:") {
                    assert!(crate::BlobRef::new(input).is_err(), "{case_id}");
                } else if input.starts_with("ak:signer_evidence:") {
                    assert!(crate::SignerEvidenceRef::new(input).is_err(), "{case_id}");
                } else {
                    panic!("unexpected suite_tagged_33_byte prefix in {case_id}: {input}");
                }
            }
            "raw_32_byte_base64url" => {
                let peer = case["canonical_peer"].as_str().unwrap();
                assert!(MlsGroupId::new(peer).is_ok(), "{case_id}");
                assert!(MlsGroupId::new(input).is_err(), "{case_id}");
            }
            "organization_registration_challenge_32_byte" => {
                let peer = case["canonical_peer"].as_str().unwrap();
                assert!(
                    crate::OrganizationRegistrationChallengeId::new(peer).is_ok(),
                    "{case_id}"
                );
                assert!(
                    crate::OrganizationRegistrationChallengeId::new(input).is_err(),
                    "{case_id}"
                );
            }
            "raw_64_byte_base64url" => {
                let peer = case["canonical_peer"].as_str().unwrap();
                assert!(
                    arkret_canonical::serde_helpers::signature_64::valid(peer),
                    "{case_id}"
                );
                assert!(
                    !arkret_canonical::serde_helpers::signature_64::valid(input),
                    "{case_id}"
                );
            }
            "raw_19_byte_base64url" => {
                let peer = case["canonical_peer"].as_str().unwrap();
                assert!(
                    arkret_identifiers::is_canonical_base64url_19(peer),
                    "{case_id}"
                );
                assert!(
                    !arkret_identifiers::is_canonical_base64url_19(input),
                    "{case_id}"
                );
            }
            other => panic!("unexpected carrier_kind {other} in {case_id}"),
        }
    }
}
