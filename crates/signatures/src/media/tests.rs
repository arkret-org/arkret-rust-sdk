use arkret_models_collaboration::objects::media::CallMediaParticipantBinding;
use ed25519_dalek::{Signer, SigningKey};

use super::*;

const ISSUER_KID: &str = "did:webvh:z6mkfixturemedia:media.example#media-token";

fn did(name: &str) -> Did {
    Did::new(format!("did:webvh:z6mkfixture{name}:{name}.example")).unwrap()
}

fn actor(name: &str) -> DidCoreId {
    DidCoreId::new(format!("ak:did_core:webvh:z6mkfixture{name}")).unwrap()
}

fn issuer_key() -> SigningKey {
    SigningKey::from_bytes(&[11u8; 32])
}

/// Anchor set carrying the issuer verifying key under [`ISSUER_KID`].
fn anchors_with_issuer_key(key: &SigningKey) -> MediaServiceAnchors {
    MediaServiceAnchors::new([(actor("media"), did("media"))])
        .unwrap()
        .with_keys([(ISSUER_KID.to_owned(), key.verifying_key())])
        .unwrap()
}

fn token_request() -> CallMediaTokenExchangeRequestBody {
    call_media_token_exchange(
        ScopeRef::realm(
            arkret_wire::RealmId::new("ak:realm:AVxu7KCm9qmiOqakDKBXUia9rbZ3NBurP875XbqG1rbs")
                .unwrap(),
        ),
        CallId::new("ak:call:AVxshP1cCAeTx94DZvt3ODhEjNR9Da4hbdzLBzwPU-T1").unwrap(),
        ActorId::service(actor("alice")),
        EndpointId::Device {
            device_id: arkret_wire::DeviceId::new("ak:device:01904100-0000-7000-8000-000000000005")
                .unwrap(),
        },
        "fra-1",
        arkret_models_collaboration::call_invitation::CallMediaJoinContext::Voluntary(
            arkret_models_collaboration::call_invitation::CallVoluntaryJoinContext {
                kind:
                    arkret_models_collaboration::call_invitation::CallVoluntaryJoinKind::Voluntary,
                created_at: arkret_canonical::canonical::normalize_timestamp_canonical(
                    Timestamp::now(),
                ),
                expires_at: arkret_canonical::canonical::normalize_timestamp_canonical(
                    Timestamp::now() + jiff::SignedDuration::from_secs(30),
                ),
                nonce: arkret_canonical::base64url_encode([18u8; 32]),
                proof: Some(
                    arkret_models_collaboration::call_invitation::CallVoluntaryJoinProof {
                        verification_method: arkret_wire::DidUrl::new(
                            "did:webvh:z6mkfixturealice:alice.example#device",
                        )
                        .unwrap(),
                        signature: "test-unused-intent-proof".to_owned(),
                    },
                ),
            },
        ),
    )
}

#[test]
fn voluntary_proof_is_optional_only_at_authenticated_admission_boundary() {
    use arkret_models_collaboration::call_invitation::CallMediaJoinContext;
    let mut request = token_request();
    let CallMediaJoinContext::Voluntary(intent) = &mut request.join_context else {
        panic!("voluntary fixture")
    };
    intent.proof = None;
    let value = serde_json::to_value(&request).unwrap();
    assert!(value["join_context"].get("proof").is_none());
    assert!(serde_json::from_value::<CallMediaTokenExchangeRequestBody>(value.clone()).is_ok());
    let mut null = value;
    null["join_context"]["proof"] = serde_json::Value::Null;
    assert!(serde_json::from_value::<CallMediaTokenExchangeRequestBody>(null).is_err());
    assert!(request.requires_voluntary_proof(&actor("other"), [], Timestamp::now()));
    request.actor_id = ActorId::account(arkret_wire::AccountId::new(actor("alice"), actor("home")));
    assert!(!request.requires_voluntary_proof(&actor("home"), [], Timestamp::now()));
    assert!(request.requires_voluntary_proof(&actor("other"), [], Timestamp::now()));
    assert!(crate::call_invitation::sign_call_voluntary_join(&mut request, &issuer_key()).is_err());
}

#[test]
fn home_relay_preserves_the_voluntary_signature_input() {
    use arkret_models_collaboration::call_invitation::voluntary_join_signing_input_from_value;
    use arkret_models_collaboration::objects::media::PeerCallMediaTokenRequestBody;
    let absent = serde_json::to_value(token_request()).unwrap();
    let mut empty = absent.clone();
    empty["delegated_grant_ids"] = serde_json::json!([]);
    assert_ne!(
        voluntary_join_signing_input_from_value(&absent).unwrap(),
        voluntary_join_signing_input_from_value(&empty).unwrap()
    );
    for request in [absent, empty] {
        let relay = serde_json::json!({
            "nonce": arkret_canonical::base64url_encode([2; 32]),
            "endpoint_signer":{"verification_method":"did:web:alice.example#key","public_key_base64url":arkret_canonical::base64url_encode([2;32])},
            "request": request,
        });
        let dto: PeerCallMediaTokenRequestBody = serde_json::from_value(relay.clone()).unwrap();
        assert_eq!(serde_json::to_value(dto).unwrap(), relay);
    }
}

/// Build an unsigned outcome (placeholder signatures); callers sign it via
/// [`sign_outcome`] after any field tampering.
fn token_outcome(
    request: &CallMediaTokenExchangeRequestBody,
    expires_at: Timestamp,
) -> CallMediaTokenExchangeResponseBody {
    let identity = "ak:rtc_participant:0198c2f4-0000-7000-8000-000000000000".to_owned();
    CallMediaTokenExchangeResponseBody {
        scope_ref: request.scope_ref.clone(),
        call_id: request.call_id.clone(),
        actor_id: request.actor_id.clone(),
        endpoint: request.endpoint.clone(),
        focus_handle: request.focus_handle.clone(),
        backend_kind: MediaBackendKind::Livekit,
        connect_url: "wss://livekit-fra.example.com".to_owned(),
        backend_token: MediaBackendToken::Opaque("opaque-backend-token".to_owned()),
        participant_id: identity,
        participant_binding: CallMediaParticipantBinding {
            signature: String::new(),
            issuer_kid: arkret_wire::DidUrl::new(ISSUER_KID).unwrap(),
            expires_at,
        },
        expires_at,
        media: request.invitation_media(),
    }
}

/// Sign the participant binding over the spec signing_input with `key`,
/// mutating `outcome` in place. Call this AFTER any tampering so the
/// signature covers the (possibly tampered) authoritative fields.
fn sign_outcome(outcome: &mut CallMediaTokenExchangeResponseBody, key: &SigningKey) {
    let input =
        participant_binding_signing_input(&ParticipantBindingContext::from_outcome(outcome))
            .unwrap();
    outcome.participant_binding.signature =
        arkret_canonical::base64url::base64url_encode(key.sign(&input).to_bytes());
}

/// A fully signed, verifiable outcome over the request and issuer key.
fn signed_outcome(
    request: &CallMediaTokenExchangeRequestBody,
    key: &SigningKey,
    expires_at: Timestamp,
) -> CallMediaTokenExchangeResponseBody {
    let mut outcome = token_outcome(request, expires_at);
    sign_outcome(&mut outcome, key);
    outcome
}

#[test]
fn normative_current_bindings_verify_original_keys_and_reject_tuple_substitution() {
    use arkret_models_collaboration::events_payloads::call::CallRosterCurrentValue;
    let fixture =
        arkret_schema_conformance::spec_json_artifact("fixtures/call-current-fixture.json")
            .expect("pinned Call fixture must be available");
    let realm = serde_json::from_value(fixture["request_context"]["stream_ref"].clone()).unwrap();
    let call = serde_json::from_value(fixture["request_context"]["call_id"].clone()).unwrap();
    for checkpoint in fixture["checkpoints"].as_array().unwrap() {
        for row in checkpoint["current_state_entries"].as_array().unwrap() {
            if row["selector"]["kind"] != "call_roster" {
                continue;
            }
            let roster: CallRosterCurrentValue =
                serde_json::from_value(row["value"].clone()).unwrap();
            verify_call_roster_bindings(&realm, &call, &roster).unwrap();
            if roster.entries.is_empty() {
                continue;
            }
            let original = serde_json::to_value(&roster).unwrap();
            for (pointer, value) in [
                (
                    "/entries/0/participant_signing_key/public_key_base64url",
                    serde_json::json!(arkret_canonical::base64url_encode([42; 32])),
                ),
                (
                    "/entries/0/value/participant/actor_id/account_id/station_id",
                    serde_json::json!("ak:did_core:web:other.example"),
                ),
                (
                    "/entries/0/value/participant/endpoint/device_id",
                    serde_json::json!("ak:device:01964137-0000-7000-8000-000000000099"),
                ),
                (
                    "/entries/0/value/participant/participant_id",
                    serde_json::json!("ak:rtc_participant:01964137-0000-7000-8000-000000000099"),
                ),
                (
                    "/entries/0/value/participant/focus_handle",
                    serde_json::json!("wrong-focus"),
                ),
                (
                    "/entries/0/value/participant/media/screen_share_enabled",
                    serde_json::json!(true),
                ),
                (
                    "/entries/0/value/participant/participant_binding/expires_at",
                    serde_json::json!("2026-09-20T01:00:00.000Z"),
                ),
                (
                    "/entries/0/value/participant/participant_binding/issuer_kid",
                    serde_json::json!("did:web:media.example#wrong"),
                ),
            ] {
                let mut changed = original.clone();
                *changed.pointer_mut(pointer).unwrap() = value;
                let roster = serde_json::from_value(changed).unwrap();
                assert!(
                    verify_call_roster_bindings(&realm, &call, &roster).is_err(),
                    "{pointer}"
                );
            }
            let wrong_call = CallId::from_event_id(&arkret_wire::EventId::from_digest(
                arkret_canonical::DigestSuite::Sha256,
                [99; 32],
            ));
            assert!(verify_call_roster_bindings(&realm, &wrong_call, &roster).is_err());
        }
    }
}

#[test]
fn media_token_outcome_roundtrips_and_verifies() {
    let request = token_request();
    let key = issuer_key();
    let now = Timestamp::now();
    let expires_at = now + jiff::SignedDuration::from_mins(5);
    let outcome = signed_outcome(&request, &key, expires_at);

    // Wire roundtrip: request + outcome survive a JSON round-trip.
    let request_json = serde_json::to_string(&request).unwrap();
    let request_back: CallMediaTokenExchangeRequestBody =
        serde_json::from_str(&request_json).unwrap();
    assert_eq!(request_back.focus_handle, "fra-1");
    let outcome_json = serde_json::to_string(&outcome).unwrap();
    let outcome_back: CallMediaTokenExchangeResponseBody =
        serde_json::from_str(&outcome_json).unwrap();
    assert_eq!(outcome_back.participant_id, outcome.participant_id);

    let anchors = anchors_with_issuer_key(&key);
    let verified = verify_call_media_token_outcome(&request, &outcome, &anchors, now).unwrap();
    assert_eq!(verified.issuer_did, did("media"));
    assert_eq!(verified.participant_id, outcome.participant_id);

    // Anchor: the signing input is label-prefixed (`media-service-binding.md`
    // §3). coland's cross-implementation lock asserts byte equality against
    // this same function.
    let signing_input =
        participant_binding_signing_input(&ParticipantBindingContext::from_outcome(&outcome))
            .unwrap();
    assert!(signing_input.starts_with(b"ak.media.participant_binding.v1\n"));
}

#[test]
fn media_token_outcome_rejects_backend_shape_mismatch() {
    let request = token_request();
    let key = issuer_key();
    let now = Timestamp::now();
    let outcome = signed_outcome(&request, &key, now + jiff::SignedDuration::from_mins(5));
    let mut wire = serde_json::to_value(outcome).unwrap();

    wire["backend_kind"] = serde_json::json!("arkret_native");
    assert!(serde_json::from_value::<CallMediaTokenExchangeResponseBody>(wire.clone()).is_err());

    wire["backend_token"] = serde_json::json!({
        "verification_method": ISSUER_KID,
        "payload": {
            "call_id": request.call_id,
            "focus_handle": request.focus_handle,
            "participant_id": "ak:rtc_participant:0198c2f4-0000-7000-8000-000000000000",
            "issued_at": "2026-08-16T00:00:00.000Z",
            "expires_at": "2026-08-16T00:05:00.000Z",
            "media": {"audio_enabled": true, "video_enabled": true, "screen_share_enabled": false}
        },
        "signature": "AA"
    });
    assert!(serde_json::from_value::<CallMediaTokenExchangeResponseBody>(wire.clone()).is_err());
    wire["backend_token"]["payload"]["issued_at"] =
        serde_json::to_value(arkret_canonical::format_timestamp_canonical(now)).unwrap();
    wire["backend_token"]["payload"]["expires_at"] = wire["expires_at"].clone();
    wire["backend_token"]["payload"]["media"] = wire["media"].clone();
    wire["backend_token"]["signature"] = serde_json::json!(arkret_canonical::base64url_encode(
        key.sign(&canonical_json_bytes(&wire["backend_token"]["payload"]).unwrap())
            .to_bytes()
    ));
    assert!(serde_json::from_value::<CallMediaTokenExchangeResponseBody>(wire).is_ok());
}

#[test]
fn media_token_rejects_unanchored_issuer() {
    let request = token_request();
    let key = issuer_key();
    let now = Timestamp::now();
    let outcome = signed_outcome(&request, &key, now + jiff::SignedDuration::from_mins(5));

    // Issuer DID not in the anchor set.
    let anchors = MediaServiceAnchors::new([(actor("other"), did("other"))]).unwrap();
    assert!(
        anchors
            .clone()
            .with_keys([(ISSUER_KID.to_owned(), key.verifying_key())])
            .is_err()
    );
    let err = verify_call_media_token_outcome(&request, &outcome, &anchors, now).unwrap_err();
    assert!(err.to_string().contains("token_issuer_unauthorised"));

    // Empty anchor set is fail-closed.
    let empty = MediaServiceAnchors::default();
    assert!(verify_call_media_token_outcome(&request, &outcome, &empty, now).is_err());
}

#[test]
fn media_token_verifies_signatures_and_rejects_tampering() {
    let request = token_request();
    let key = issuer_key();
    let now = Timestamp::now();
    let expires_at = now + jiff::SignedDuration::from_mins(5);
    let anchors = anchors_with_issuer_key(&key);

    // A correctly signed outcome verifies.
    let good = signed_outcome(&request, &key, expires_at);
    assert!(verify_call_media_token_outcome(&request, &good, &anchors, now).is_ok());

    // Anchor DID present but no verifying key registered → fail closed.
    let keyless = MediaServiceAnchors::new([(actor("media"), did("media"))]).unwrap();
    let err = verify_call_media_token_outcome(&request, &good, &keyless, now).unwrap_err();
    assert!(err.to_string().contains("token_issuer_unauthorised"));

    // A different issuer key produces a signature that does not verify.
    let other = SigningKey::from_bytes(&[22u8; 32]);
    let wrong_key = signed_outcome(&request, &other, expires_at);
    let err = verify_call_media_token_outcome(&request, &wrong_key, &anchors, now).unwrap_err();
    assert!(err.to_string().contains("token_issuer_unauthorised"));

    // Tamper each of the nine authoritative fields AFTER signing → the
    // recomputed signing_input no longer matches the signature.
    // participant_id has one carrier; changing it invalidates the signature.
    let mut t_identity = signed_outcome(&request, &key, expires_at);

    t_identity.participant_id = "ak:rtc_participant:tampered".to_owned();
    assert!(
        verify_call_media_token_outcome(&request, &t_identity, &anchors, now)
            .unwrap_err()
            .to_string()
            .contains("token_issuer_unauthorised")
    );

    // expires_at: re-sign would change it; here we move it within TTL but
    // do NOT re-sign, so the signature over the old expires_at fails.
    let mut t_expiry = signed_outcome(&request, &key, expires_at);
    t_expiry.participant_binding.expires_at = expires_at - jiff::SignedDuration::from_secs(30);
    t_expiry.expires_at = t_expiry.participant_binding.expires_at;
    assert!(
        verify_call_media_token_outcome(&request, &t_expiry, &anchors, now)
            .unwrap_err()
            .to_string()
            .contains("token_issuer_unauthorised")
    );

    // A binding signed by a non-anchored key fails as token_issuer_unauthorised.
    let mut t_sig = signed_outcome(&request, &key, expires_at);
    t_sig.participant_binding.signature = signed_outcome(&request, &other, expires_at)
        .participant_binding
        .signature;
    let err = verify_call_media_token_outcome(&request, &t_sig, &anchors, now).unwrap_err();
    assert!(err.to_string().contains("token_issuer_unauthorised"));
    assert!(err.to_string().contains("participant_binding"));
}

#[test]
fn media_token_rejects_ttl_over_ceiling_and_tuple_mismatch() {
    let request = token_request();
    let key = issuer_key();
    let now = Timestamp::now();
    let anchors = anchors_with_issuer_key(&key);

    // Remaining TTL exceeds the verifier allowance.
    let long = signed_outcome(&request, &key, now + jiff::SignedDuration::from_mins(20));
    assert!(verify_call_media_token_outcome(&request, &long, &anchors, now).is_err());

    // Focus mismatch in the binding tuple (re-signed so the failure is the
    // structural tuple check, not the signature).
    let mut tampered = token_outcome(&request, now + jiff::SignedDuration::from_mins(5));
    tampered.focus_handle = "fra-2".to_owned();
    sign_outcome(&mut tampered, &key);
    let err = verify_call_media_token_outcome(&request, &tampered, &anchors, now).unwrap_err();
    assert!(err.to_string().contains("participant_binding_invalid"));

    // Tampering the sole participant_id carrier invalidates the signature.
    let mut id_mismatch = signed_outcome(&request, &key, now + jiff::SignedDuration::from_mins(5));
    id_mismatch.participant_id = "ak:rtc_participant:elsewhere".to_owned();
    assert!(verify_call_media_token_outcome(&request, &id_mismatch, &anchors, now).is_err());
}
#[test]
fn complete_account_device_and_media_are_directly_signed() {
    let mut request = token_request();
    request.actor_id = ActorId::account(arkret_wire::AccountId::new(
        actor("alice"),
        actor("station_a"),
    ));
    let key = issuer_key();
    let now = Timestamp::now();
    let anchors = anchors_with_issuer_key(&key);
    let accepted = signed_outcome(&request, &key, now + jiff::SignedDuration::from_mins(5));
    verify_call_media_token_outcome(&request, &accepted, &anchors, now).unwrap();
    let mut wrong_request = request.clone();
    wrong_request.actor_id = ActorId::account(arkret_wire::AccountId::new(
        actor("alice"),
        actor("station_b"),
    ));
    let mut changed = accepted.clone();
    changed.actor_id = wrong_request.actor_id.clone();
    assert!(verify_call_media_token_outcome(&wrong_request, &changed, &anchors, now).is_err());
    let mut media = accepted.clone();
    media.media.screen = true;
    assert!(verify_call_media_token_outcome(&request, &media, &anchors, now).is_err());
    let mut device = accepted;
    device.endpoint = EndpointId::Device {
        device_id: arkret_wire::DeviceId::new("ak:device:01904100-0000-7000-8000-00000000000a")
            .unwrap(),
    };
    wrong_request = request;
    wrong_request.endpoint = device.endpoint.clone();
    assert!(verify_call_media_token_outcome(&wrong_request, &device, &anchors, now).is_err());
}

#[test]
fn compact_binding_rejects_retired_fields_and_preserves_exact_account() {
    let mut request = token_request();
    request.actor_id = ActorId::account(arkret_wire::AccountId::new(
        actor("alice"),
        actor("station_a"),
    ));
    let key = issuer_key();
    let now = Timestamp::now();
    let outcome = signed_outcome(&request, &key, now + jiff::SignedDuration::from_mins(5));
    let anchors = anchors_with_issuer_key(&key);
    verify_call_media_token_outcome(&request, &outcome, &anchors, now).unwrap();
    let compact = serde_json::to_value(&outcome.participant_binding).unwrap();
    assert_eq!(compact.as_object().unwrap().len(), 3);
    assert!(compact.get("subject_binding_digest").is_none());
    for field in [
        "subject_binding_digest",
        "scheme",
        "issued_at",
        "realm_id",
        "call_id",
        "focus_handle",
        "actor_id",
        "device_id",
        "participant_id",
    ] {
        let mut old = compact.clone();
        old[field] = serde_json::json!("retired");
        assert!(serde_json::from_value::<CallMediaParticipantBinding>(old).is_err());
    }
    request.actor_id = ActorId::account(arkret_wire::AccountId::new(
        actor("alice"),
        actor("station_b"),
    ));
    assert!(verify_call_media_token_outcome(&request, &outcome, &anchors, now).is_err());
}

#[test]
fn token_ttl_ceiling_does_not_round_down_fractional_seconds() {
    let now = Timestamp::now();
    assert!(validate_token_ttl(now, now + jiff::SignedDuration::from_millis(630000)).is_ok());
    assert!(validate_token_ttl(now, now + jiff::SignedDuration::from_millis(630001)).is_err());
    assert!(validate_token_ttl(now, now).is_err());
    assert!(validate_token_ttl(now, now + jiff::SignedDuration::from_millis(1)).is_ok());
}

#[test]
fn direct_media_focus_carriers_are_checked_before_signing_and_verification() {
    let key = issuer_key();
    let anchors = anchors_with_issuer_key(&key);
    let now = arkret_canonical::normalize_timestamp_canonical(Timestamp::now());
    for literal in [
        " ".to_owned(),
        "é".to_owned(),
        "🦀".repeat(64),
        String::new(),
        "ak:focus:invalid".into(),
        "🦀".repeat(65),
    ] {
        let mut request = token_request();
        let arkret_models_collaboration::call_invitation::CallMediaJoinContext::Voluntary(intent) =
            &mut request.join_context
        else {
            panic!("voluntary fixture")
        };
        intent.created_at = now;
        intent.expires_at = now + jiff::SignedDuration::from_secs(30);
        request.focus_handle = literal.clone();
        let mut outcome = token_outcome(&request, now + jiff::SignedDuration::from_secs(30));
        let fields = ParticipantBindingContext::from_outcome(&outcome);
        let input = participant_binding_signing_input(&fields);
        let profile_valid =
            arkret_wire::validate_bounded_non_typed_identifier(&literal, 64).is_ok();
        let valid = profile_valid && arkret_canonical::canonical::is_nfc(&literal);
        assert_eq!(input.is_ok(), valid);
        assert_eq!(request.voluntary_join_signing_bytes().is_ok(), valid);
        assert_eq!(request.validate_join_context_at(now).is_ok(), profile_valid);
        if profile_valid && !arkret_canonical::canonical::is_nfc(&literal) {
            assert_eq!(request.focus_handle, literal);
            assert!(input.unwrap_err().to_string().contains("Unicode NFC"));
            assert!(verify_call_media_token_outcome(&request, &outcome, &anchors, now).is_err());
            continue;
        }
        if valid {
            let input = input.unwrap();
            let value: serde_json::Value =
                serde_json::from_slice(&input[ParticipantBinding::SCHEMA.len() + 1..]).unwrap();
            assert_eq!(value["focus_handle"], literal);
        }
        // Sign directly to prove the verifier rejects malformed profiles even
        // when the signature and all request/outcome coordinates match.
        let mut raw = ParticipantBinding::SCHEMA.as_bytes().to_vec();
        raw.push(10);
        raw.extend(canonical_json_bytes(&fields).unwrap());
        outcome.participant_binding.signature =
            arkret_canonical::base64url_encode(key.sign(&raw).to_bytes());
        assert_eq!(
            verify_call_media_token_outcome(&request, &outcome, &anchors, now).is_ok(),
            valid
        );
        let mut raw_request = serde_json::to_value(&request).unwrap();
        assert_eq!(
            arkret_models_collaboration::call_invitation::voluntary_join_signing_input_from_value(
                &raw_request
            )
            .is_ok(),
            valid
        );
        raw_request["focus_handle"] = serde_json::Value::Null;
        assert!(
            arkret_models_collaboration::call_invitation::voluntary_join_signing_input_from_value(
                &raw_request
            )
            .is_err()
        );
    }
}
