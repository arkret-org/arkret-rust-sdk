use std::fs;
use std::path::PathBuf;

use arkret_canonical as canonical;
use arkret_canonical::Timestamp;
use arkret_models_applet::{
    AppletBotAuthoringRequestBasis, AppletDidMethodVersionEvidence, AppletEndpointAuth,
    AppletEndpointEntry, AppletEndpointMethod, AppletInstallIntent, AppletInstallPlan,
    AppletInstallPrepareRequestBody, AppletManagedActorAuthoringRequest, AppletManagedActorPurpose,
    AppletNamespaceDomain, AppletNamespaceEntry, AppletPackage, AppletPingResponseBody,
    AppletRegistrationEpochEvidence, AppletRegistrationEpochTranscript, AppletRegistrationPayload,
    AppletTransactionResponseBody, AppletWireNamespaces, DetachedProof, E2eeEffect,
    HttpMessageSignatureAlgorithm, WebhookSignaturePolicy, WidgetEffect,
};
use arkret_models_identity::W3cDidDocument;
use arkret_schema_conformance::ProtocolSchemaRegistry;
use arkret_wire::{
    ActorId, AppletId, CommittedEventRef, Did, DidCoreId, DidUrl, Event, EventId, Hash,
    PayloadSignature, PayloadSigner, ProducerEventProof, RealmId, Result as WireResult, ScopeRef,
    StreamCommitId, StreamRef,
};
use serde_json::{Value, json};

struct StubSigner {
    did: Did,
    verification_method: DidUrl,
}

impl PayloadSigner for StubSigner {
    fn signer_did(&self) -> &Did {
        &self.did
    }

    fn verification_method_id(&self) -> &DidUrl {
        &self.verification_method
    }

    fn sign_raw(&self, bytes: &[u8]) -> WireResult<[u8; 64]> {
        let mut sig = [0; 64];
        sig.copy_from_slice(canonical::sha256_digest(bytes).as_bytes().get(7..).unwrap());
        Ok(sig)
    }

    fn sign_payload(&self, canonical_bytes: &[u8]) -> WireResult<PayloadSignature> {
        let payload_digest = Hash::new(canonical::sha256_digest(canonical_bytes))?;
        Ok(PayloadSignature {
            verification_method: self.verification_method.clone(),
            payload_digest: payload_digest.clone(),
            created_at: canonical_now(),
            signature: "A".repeat(86),
        })
    }
}

fn did(name: &str) -> Did {
    Did::new(format!("did:webvh:{name}:{name}.example")).unwrap()
}

fn actor(name: &str) -> DidCoreId {
    DidCoreId::new(format!("ak:did_core:webvh:{name}")).unwrap()
}

fn principal(name: &str) -> DidCoreId {
    DidCoreId::new(format!("ak:did_core:webvh:{name}")).unwrap()
}

fn service(name: &str) -> DidCoreId {
    DidCoreId::new(format!("ak:did_core:webvh:{name}")).unwrap()
}

fn realm() -> RealmId {
    RealmId::new("ak:realm:AY789mrKRCQEVlbVgiTgLdjVO5oCMJiUCrF-D-JlRNxI").unwrap()
}

fn sample_epoch() -> Hash {
    Hash::new(format!("sha256:{}", "bb".repeat(32))).unwrap()
}

fn canonical_now() -> Timestamp {
    Timestamp::from_millisecond(Timestamp::now().as_millisecond())
        .ok()
        .unwrap()
}

/// Attach the one structural-only producer proof the wire contract requires of
/// every caller-signed Event embedded in an authoring basis or bundle.
fn with_caller_proof(mut event: Event, verification_method: &DidUrl) -> Event {
    let event_digest = Hash::new(
        event
            .event_digest_with_digest_suite(arkret_canonical::DigestSuite::Sha256)
            .unwrap(),
    )
    .unwrap();
    let signature = arkret_wire::test_support::structural_only_event_signature(&event_digest);
    event.producer_proof = Some(ProducerEventProof {
        verification_method: verification_method.clone(),
        created_at: event.created_at,
        domain: None,
        audience: None,
        proof_purpose: None,
        signature: Some(signature),
    });
    event
}

fn governance_station_id() -> DidCoreId {
    actor("station")
}

fn committed_ref(stream_ref: StreamRef, seed: u8, stream_position: u64) -> CommittedEventRef {
    CommittedEventRef {
        event_id: EventId::from_digest(arkret_canonical::DigestSuite::Sha256, [seed; 32]),
        commit_id: StreamCommitId::from_digest([seed.wrapping_add(1); 32]),
        stream_ref,
        stream_position,
    }
}

fn sample_epoch_evidence(service_id: &DidCoreId) -> AppletRegistrationEpochEvidence {
    let document = W3cDidDocument::new(
        did(service_id.as_str().rsplit(':').next().unwrap()),
        "key-1",
        "z6MkrJVnaZkeF7EsnJQ9xQY4bqG9tbeFqTzL7uTVs11FwUjT",
    );
    AppletRegistrationEpochEvidence::from_did_document(
        &document,
        AppletDidMethodVersionEvidence::versioned(
            "did:webvh",
            Some("QmSdkAppletTestVersion1".to_owned()),
            None,
        )
        .unwrap(),
    )
    .unwrap()
}

fn sample_wire_registration() -> AppletRegistrationPayload {
    let mut package = package_with_required_fields();
    let evidence = sample_epoch_evidence(&package.service_id);
    package.stamp_registration_epoch(&evidence).unwrap();
    package.stamp_package_digest().unwrap();
    package.proof = Some(DetachedProof {
        verification_method: DidUrl::new("did:webvh:z6mkfixture:alice.example#key-1").unwrap(),
        created_at: canonical_now(),
        domain: None,
        audience: None,
        signature: arkret_canonical::base64url_encode([1u8; 64]),
    });
    package.to_registration(&evidence, None).unwrap()
}

#[test]
fn exclusive_namespace_claims_conflict_only_within_the_same_domain() {
    let exclusive_pattern = AppletWireNamespaces {
        realms: vec![AppletNamespaceEntry::exclusive("slack:workspace:channel:*")],
        ..Default::default()
    };
    let exclusive_concrete = AppletWireNamespaces {
        realms: vec![AppletNamespaceEntry::exclusive(
            "slack:workspace:channel:u1",
        )],
        ..Default::default()
    };
    let conflicts = exclusive_pattern.conflicts_with(&exclusive_concrete);
    assert_eq!(conflicts.len(), 1);
    assert_eq!(conflicts[0].domain, AppletNamespaceDomain::Realms);

    let shared_pattern = AppletWireNamespaces {
        realms: vec![AppletNamespaceEntry::shared("slack:workspace:channel:*")],
        ..Default::default()
    };
    let shared_concrete = AppletWireNamespaces {
        realms: vec![AppletNamespaceEntry::shared("slack:workspace:channel:u1")],
        ..Default::default()
    };
    assert!(shared_pattern.conflicts_with(&shared_concrete).is_empty());

    let realm_only = AppletWireNamespaces {
        realms: vec![AppletNamespaceEntry::exclusive("slack:team:*")],
        ..Default::default()
    };
    assert!(exclusive_pattern.conflicts_with(&realm_only).is_empty());
}

fn package_with_required_fields() -> AppletPackage {
    let mut package = AppletPackage::new(
        "applet_pkg_todo",
        AppletId::new("ak:applet:01904100-0000-7000-8000-aaaaaaaaaaaa").unwrap(),
        service("slackbridge"),
        did("slackbridge"),
        principal("alice"),
        "https://applet.example/cx",
        vec!["slack".to_owned()],
        AppletWireNamespaces {
            realms: vec![AppletNamespaceEntry::exclusive("slack:workspace:channel:*")],
            handles: vec![],
        },
    );
    package.requested_scopes = vec!["ak.message.create".to_owned()];
    package.endpoint_policy.endpoints.push(AppletEndpointEntry {
        method: AppletEndpointMethod::Post,
        path: "/_arkret/edge/applet/transactions".to_owned(),
        authentication_kind: Some(AppletEndpointAuth::WebhookSignature),
        description: None,
        extra: Default::default(),
    });
    package.webhook_signature_policy = WebhookSignaturePolicy::http_message_signature(
        DidUrl::new(format!("{}#key-1", did("slackbridge"))).unwrap(),
        vec![HttpMessageSignatureAlgorithm::Ed25519],
    );
    package
}

fn stamp_and_sign_test_package(package: &mut AppletPackage) {
    package.stamp_package_digest().unwrap();
    let verification_method = package.webhook_signature_policy.key_ref.clone();
    let signer = StubSigner {
        did: did("slackbridge"),
        verification_method: verification_method.clone(),
    };
    package.sign(&signer, &verification_method).unwrap();
}

fn finalized_package_with_required_fields() -> AppletPackage {
    let mut package = package_with_required_fields();
    let evidence = sample_epoch_evidence(&package.service_id);
    package.stamp_registration_epoch(&evidence).unwrap();
    stamp_and_sign_test_package(&mut package);
    package
}
#[test]
fn wire_registration_round_trips_with_the_exact_package_proof() {
    let registration = sample_wire_registration();
    let value = serde_json::to_value(&registration).unwrap();
    assert!(value.get("kind").is_none());
    let round_trip: AppletRegistrationPayload = serde_json::from_value(value).unwrap();
    assert_eq!(round_trip.applet_id, registration.applet_id);
    assert_eq!(round_trip.namespaces.realms, registration.namespaces.realms);
    assert_eq!(round_trip.proof, registration.proof);
}

#[test]
fn wire_registration_rejects_missing_and_recursively_unknown_fields() {
    let value = serde_json::to_value(sample_wire_registration()).unwrap();

    let mut missing_claimed_profiles = value.clone();
    missing_claimed_profiles
        .as_object_mut()
        .unwrap()
        .remove("claimed_profiles");
    assert!(serde_json::from_value::<AppletRegistrationPayload>(missing_claimed_profiles).is_err());

    let mut unknown_top_level = value.clone();
    unknown_top_level["unknown_member"] = json!(true);
    assert!(serde_json::from_value::<AppletRegistrationPayload>(unknown_top_level).is_err());

    let mut unknown_manifest = value.clone();
    unknown_manifest["manifest"]["unknown_member"] = json!(true);
    assert!(serde_json::from_value::<AppletRegistrationPayload>(unknown_manifest).is_err());

    let mut old_event_digest_proof = value;
    let proof = old_event_digest_proof["proof"].as_object_mut().unwrap();
    assert!(!proof.contains_key("payload_digest"));
    let digest = json!(sample_epoch());
    proof.insert("event_digest".to_owned(), digest);
    assert!(serde_json::from_value::<AppletRegistrationPayload>(old_event_digest_proof).is_err());
}

#[test]
fn applet_package_derives_registration_and_rejects_stale_epoch() {
    let mut package = package_with_required_fields();
    let evidence = sample_epoch_evidence(&package.service_id);
    package.stamp_registration_epoch(&evidence).unwrap();
    assert!(package.validate().is_err());

    package.stamp_package_digest().unwrap();
    package.proof = Some(DetachedProof {
        verification_method: DidUrl::new("did:webvh:z6mkfixture:alice.example#key-1").unwrap(),
        created_at: Timestamp::now(),
        domain: None,
        audience: None,
        signature: arkret_canonical::base64url_encode([1u8; 64]),
    });
    package.validate().unwrap();
    package.validate_with_epoch_evidence(&evidence).unwrap();
    let mut carried_payload = package.clone();
    carried_payload.proof.as_mut().unwrap().signature = "header.payload.signature".to_owned();
    assert!(carried_payload.validate().is_err());

    let registration = package.to_registration(&evidence, None).unwrap();
    assert_eq!(registration.registration_epoch, package.registration_epoch);
    assert_eq!(registration.namespaces, package.namespaces);
    assert_eq!(registration.manifest.registration_epoch_evidence, evidence);
    let registration_value = serde_json::to_value(&registration).unwrap();
    arkret_schema_conformance::event_payload_validator_catalog()
        .unwrap()
        .validate_payload("ak.applet.registration", &registration_value)
        .unwrap();

    let mut stale = package;
    stale.base_url = "https://other.example/cx".to_owned();
    assert!(stale.validate().is_err());
    assert!(stale.validate_with_epoch_evidence(&evidence).is_err());
}

#[test]
fn applet_package_rejects_invalid_extensions_and_missing_base_profile() {
    let mut package = package_with_required_fields();
    assert!(
        package
            .endpoint_policy
            .extra
            .insert("unexpected".to_owned(), Value::Bool(true))
            .is_err()
    );

    let mut missing_profile = package_with_required_fields();
    missing_profile.claimed_profiles = vec!["ak.profile.applet_bridge.v1".to_owned()];
    let evidence = sample_epoch_evidence(&missing_profile.service_id);
    missing_profile.stamp_registration_epoch(&evidence).unwrap();
    missing_profile.stamp_package_digest().unwrap();
    assert!(missing_profile.validate().is_err());
}

#[test]
fn applet_package_rejects_install_evidence_as_an_unknown_member() {
    let package = finalized_package_with_required_fields();
    let evidence = sample_epoch_evidence(&package.service_id);
    let mut value = serde_json::to_value(&package).unwrap();
    value["registration_epoch_evidence"] = serde_json::to_value(evidence).unwrap();
    assert!(serde_json::from_value::<AppletPackage>(value).is_err());

    let mut malformed_id = serde_json::to_value(package).unwrap();
    malformed_id["applet_id"] = json!("did:web:malformed-applet.example");
    assert!(serde_json::from_value::<AppletPackage>(malformed_id).is_err());
}

#[test]
fn closed_registration_transcript_and_namespace_carriers_reject_unknown_members() {
    let package = package_with_required_fields();
    let evidence = sample_epoch_evidence(&package.service_id);
    let transcript = AppletRegistrationEpochTranscript::from_package(&package, &evidence).unwrap();

    let mut root_unknown = serde_json::to_value(&transcript).unwrap();
    root_unknown["unknown"] = json!(true);
    assert!(serde_json::from_value::<AppletRegistrationEpochTranscript>(root_unknown).is_err());

    let mut nested_unknown = serde_json::to_value(&transcript).unwrap();
    nested_unknown["derived_registration"]["namespaces"]["realms"][0]["unknown"] = json!(true);
    assert!(serde_json::from_value::<AppletRegistrationEpochTranscript>(nested_unknown).is_err());

    let mut policy_unknown = serde_json::to_value(transcript).unwrap();
    policy_unknown["security_policy"]["unknown"] = json!(true);
    assert!(serde_json::from_value::<AppletRegistrationEpochTranscript>(policy_unknown).is_err());
}

#[test]
fn closed_applet_edge_outcomes_reject_unknown_members() {
    let ping = json!({
        "ok": true,
        "applet_id": "ak:applet:01904100-0000-7000-8000-aaaaaaaaaaaa",
        "service_id": service("slackbridge"),
        "protocol_version": "1",
        "unknown": true
    });
    assert!(serde_json::from_value::<AppletPingResponseBody>(ping).is_err());

    let transaction = json!({"ok": true, "rejected": [], "unknown": true});
    assert!(serde_json::from_value::<AppletTransactionResponseBody>(transaction).is_err());
}

#[test]
fn applet_ping_consumes_protocol_version_bootstrap() {
    let base = json!({
        "applet_id": "ak:applet:01904100-0000-7000-8000-aaaaaaaaaaaa",
        "service_id": service("slackbridge"),
        "protocol_version": "1.0"
    });
    serde_json::from_value::<AppletPingResponseBody>(base.clone()).unwrap();

    let mut unsupported = base.clone();
    unsupported["protocol_version"] = json!("2.0");
    let error = serde_json::from_value::<AppletPingResponseBody>(unsupported).unwrap_err();
    assert!(error.to_string().contains("unsupported_protocol_version"));

    for malformed in [json!("1.0.0"), json!(1), json!(null)] {
        let mut value = base.clone();
        value["protocol_version"] = malformed;
        let error = serde_json::from_value::<AppletPingResponseBody>(value).unwrap_err();
        if error.to_string().contains("1.0.0") {
            assert!(error.to_string().contains("schema_violation"));
        }
    }
}

#[test]
fn epoch_method_version_rules_follow_the_active_v1_adapters() {
    assert!(
        AppletDidMethodVersionEvidence::versioned("did:web", Some("synthetic".to_owned()), None)
            .is_err()
    );
    assert!(
        AppletDidMethodVersionEvidence::versioned("did:key", None, Some(Timestamp::now())).is_err()
    );
    assert!(AppletDidMethodVersionEvidence::versioned("did:webvh", None, None).is_err());
    assert!(
        AppletDidMethodVersionEvidence::versioned(
            "did:webvh",
            Some("ak:event:typed".to_owned()),
            None
        )
        .is_err()
    );
    for invalid in [
        json!({"method": "did:web", "unversioned_refetch_performed": true}),
        json!({"method": "did:webvh", "unversioned_refetch_performed": true}),
        json!({"method": "did:webvh", "version_id": "1-Qm", "unversioned_refetch_performed": true}),
        json!({"method": "did:webvh", "version_created_at": "2026-01-01T00:00:00Z", "unversioned_refetch_performed": false}),
        json!({"method": "did:key", "version_created_at": "2026-01-01T00:00:00.000Z", "unversioned_refetch_performed": false}),
    ] {
        assert!(
            serde_json::from_value::<AppletDidMethodVersionEvidence>(invalid.clone()).is_err(),
            "{invalid}"
        );
    }
    serde_json::from_value::<AppletDidMethodVersionEvidence>(json!({
        "method": "did:webvh",
        "version_created_at": "2026-01-01T00:00:00.000Z",
        "unversioned_refetch_performed": false
    }))
    .unwrap();

    let webvh_did = Did::new("did:webvh:z6mkfixture:applet.example".to_owned()).unwrap();
    let wrong_method = AppletDidMethodVersionEvidence::versioned(
        "did:key",
        Some("synthetic-did-sha256:abc".to_owned()),
        None,
    )
    .unwrap();
    assert!(wrong_method.validate_for_did(&webvh_did).is_err());
}

#[test]
fn registration_epoch_evidence_rejects_rotation_swap_and_empty_key_set() {
    let mut package = package_with_required_fields();
    let did = did("slackbridge");
    let key_ref = package.webhook_signature_policy.key_ref.to_string();
    let old_document = W3cDidDocument::new(
        did.clone(),
        key_ref.clone(),
        r#"{"crv":"Ed25519","kty":"OKP","x":"old"}"#,
    );
    let method_version = AppletDidMethodVersionEvidence::versioned(
        "did:webvh",
        Some("QmSdkAppletRotationVersion1".to_owned()),
        None,
    )
    .unwrap();
    let old_evidence =
        AppletRegistrationEpochEvidence::from_did_document(&old_document, method_version.clone())
            .unwrap();
    old_evidence
        .validate_against_did_document(&old_document)
        .unwrap();
    package.stamp_registration_epoch(&old_evidence).unwrap();
    stamp_and_sign_test_package(&mut package);
    package.validate_with_epoch_evidence(&old_evidence).unwrap();
    let old_epoch = package.registration_epoch.clone();

    let rotated_document = W3cDidDocument::new(
        did,
        key_ref,
        r#"{"crv":"Ed25519","kty":"OKP","x":"rotated"}"#,
    );
    assert!(
        old_evidence
            .validate_against_did_document(&rotated_document)
            .is_err()
    );
    let rotated_evidence = AppletRegistrationEpochEvidence::from_did_document(
        &rotated_document,
        AppletDidMethodVersionEvidence::versioned(
            "did:webvh",
            Some("QmSdkAppletRotationVersion2".to_owned()),
            None,
        )
        .unwrap(),
    )
    .unwrap();
    assert!(
        package
            .validate_with_epoch_evidence(&rotated_evidence)
            .is_err()
    );
    package.stamp_registration_epoch(&rotated_evidence).unwrap();
    stamp_and_sign_test_package(&mut package);
    assert_ne!(package.registration_epoch, old_epoch);
    package
        .validate_with_epoch_evidence(&rotated_evidence)
        .unwrap();

    let mut keyless_document = rotated_document;
    keyless_document.verification_methods.clear();
    assert!(
        AppletRegistrationEpochEvidence::from_did_document(&keyless_document, method_version,)
            .is_err()
    );
    let mut empty_keys = rotated_evidence;
    empty_keys.accepted_signing_keys.clear();
    assert!(
        empty_keys
            .validate_against_did_document(&keyless_document)
            .is_err()
    );
    assert!(package.validate_with_epoch_evidence(&empty_keys).is_err());
}

#[test]
fn registration_epoch_evidence_rejects_deactivated_and_swapped_did() {
    let package = package_with_required_fields();
    let mut document = W3cDidDocument::new(
        did("slackbridge"),
        package.webhook_signature_policy.key_ref.to_string(),
        r#"{"crv":"Ed25519","kty":"OKP","x":"active"}"#,
    );
    let method_version = AppletDidMethodVersionEvidence::versioned(
        "did:webvh",
        Some("QmSdkAppletDeactivationVersion1".to_owned()),
        None,
    )
    .unwrap();
    let active_evidence =
        AppletRegistrationEpochEvidence::from_did_document(&document, method_version.clone())
            .unwrap();
    document
        .raw_properties
        .insert("deactivated".to_owned(), json!(true));
    assert!(
        active_evidence
            .validate_against_did_document(&document)
            .is_err()
    );
    assert!(AppletRegistrationEpochEvidence::from_did_document(&document, method_version).is_err());

    let other_document = W3cDidDocument::new(
        did("other-service"),
        "#key-1",
        r#"{"crv":"Ed25519","kty":"OKP","x":"other"}"#,
    );
    let swapped = AppletRegistrationEpochEvidence::from_did_document(
        &other_document,
        AppletDidMethodVersionEvidence::versioned(
            "did:webvh",
            Some("QmSdkAppletOtherVersion1".to_owned()),
            None,
        )
        .unwrap(),
    )
    .unwrap();
    assert!(package.validate_with_epoch_evidence(&swapped).is_err());
    assert!(
        active_evidence
            .validate_against_did_document(&other_document)
            .is_err()
    );
}

/// `applet-registration-epoch-evidence.schema.json`: `accepted_signing_keys`
/// is `minItems: 1` / `uniqueItems: true`, and `did` is only a bare
/// `did:webvh` or `did:key` bound to `method_version_evidence.method`.
#[test]
fn registration_epoch_evidence_wire_enforces_the_closed_schema_shape() {
    let evidence = sample_epoch_evidence(&service("slackbridge"));
    let valid = serde_json::to_value(&evidence).unwrap();
    validate_fragment(
        "applet-registration-epoch-evidence.schema.json",
        "#",
        &valid,
    );
    assert_eq!(
        serde_json::from_value::<AppletRegistrationEpochEvidence>(valid.clone()).unwrap(),
        evidence
    );

    let mut empty_keys = valid.clone();
    empty_keys["accepted_signing_keys"] = json!([]);
    let mut duplicate_keys = valid.clone();
    let key = valid["accepted_signing_keys"][0].clone();
    duplicate_keys["accepted_signing_keys"] = json!([key.clone(), key]);
    let mut current_snapshot_did = valid.clone();
    current_snapshot_did["did"] = json!("did:web:slackbridge.example");
    let mut method_mismatch = valid.clone();
    method_mismatch["did"] = json!("did:key:z6MkrJVnaZkeF7EsnJQ9xQY4bqG9tbeFqTzL7uTVs11FwUjT");
    let mut webvh_without_host = valid;
    webvh_without_host["did"] = json!("did:webvh:slackbridge");
    for (label, value) in [
        ("empty accepted_signing_keys", empty_keys),
        ("duplicate accepted_signing_keys", duplicate_keys),
        ("did:web current snapshot", current_snapshot_did),
        (
            "did method differs from method_version_evidence",
            method_mismatch,
        ),
        ("did:webvh without a host segment", webvh_without_host),
    ] {
        assert!(
            serde_json::from_value::<AppletRegistrationEpochEvidence>(value).is_err(),
            "{label} must not deserialize"
        );
    }
}

#[test]
fn install_plan_digest_binds_the_full_preview_and_scope_round_trips() {
    let plan = AppletInstallPlan {
        service_id: service("slackbridge"),
        schema: "ak.schema.applet_install_plan.v1".to_owned(),
        applet_id: AppletId::new("ak:applet:01904100-0000-7000-8000-aaaaaaaaaaaa").unwrap(),
        package_digest: sample_epoch(),
        registration_epoch: sample_epoch(),
        effective_scope: ScopeRef::Realm { realm_id: realm() },
        requested_scopes: vec!["ak.message.create".to_owned()],
        approved_scopes: vec![],
        denied_scopes: vec![],
        planned_events: vec![],
        namespace_conflicts: vec![],
        e2ee_effect: E2eeEffect {
            mls_join_required: false,
            plaintext_access: "none".to_owned(),
            authorization_refs: None,
        },
        widget_effect: WidgetEffect {
            widget_allowed: false,
            policy_event_ref: None,
        },
        warnings: vec![],
    };

    let value = serde_json::to_value(&plan).unwrap();
    assert_eq!(value["effective_scope"]["kind"], "realm");
    let round_trip: AppletInstallPlan = serde_json::from_value(value.clone()).unwrap();
    assert_eq!(round_trip.effective_scope.realm_id(), Some(&realm()));

    let reference = EventId::from_digest(canonical::DigestSuite::Sha256, [106; 32]);
    let mut digests = std::collections::BTreeSet::new();
    let mut invalid_null = value.clone();
    invalid_null["widget_effect"]["policy_event_id"] = Value::Null;
    assert!(serde_json::from_value::<AppletInstallPlan>(invalid_null).is_err());
    for policy in [None, Some(json!(reference))] {
        let mut original = value.clone();
        if let Some(policy) = policy {
            original["widget_effect"]["policy_event_id"] = policy;
        }
        validate_fragment(
            "applet-install-plan.schema.json",
            "#/$defs/widget_effect",
            &original["widget_effect"],
        );
        let decoded: AppletInstallPlan = serde_json::from_value(original.clone()).unwrap();
        assert_eq!(serde_json::to_value(&decoded).unwrap(), original);
        assert_eq!(
            canonical::canonical_json_bytes(&decoded).unwrap(),
            canonical::canonical_json_bytes(&original).unwrap(),
        );
        let expected = Hash::new(canonical::canonical_sha256(&original).unwrap()).unwrap();
        assert_eq!(decoded.compute_plan_digest().unwrap(), expected);
        assert!(digests.insert(expected));
    }
    assert_eq!(digests.len(), 2);

    let mut echo = value.clone();
    echo["plan_digest"] = json!(plan.compute_plan_digest().unwrap());
    assert!(serde_json::from_value::<AppletInstallPlan>(echo).is_err());
    let mut invalid_id = value;
    invalid_id["plan_id"] = json!("plan_1");
    assert!(serde_json::from_value::<AppletInstallPlan>(invalid_id).is_err());
}

#[test]
fn committed_applet_refs_preserve_independent_realm_and_sidecar_streams() {
    let realm_id = realm();
    let realm_ref = committed_ref(StreamRef::Realm { realm_id }, 7, 4);
    let sidecar_ref = committed_ref(
        StreamRef::Realm {
            realm_id: RealmId::new("ak:realm:AZEvldDJcWI9IRHqP2BMibDDfc59Ax_LwrbsrQmeD6Ml")
                .unwrap(),
        },
        9,
        2,
    );

    let e2ee = E2eeEffect {
        mls_join_required: true,
        plaintext_access: "none".to_owned(),
        authorization_refs: Some(vec![realm_ref.event_id.clone()]),
    };
    let widget = WidgetEffect {
        widget_allowed: true,
        policy_event_ref: Some(sidecar_ref.event_id.clone()),
    };
    let e2ee_wire = serde_json::to_value(e2ee).unwrap();
    let widget_wire = serde_json::to_value(widget).unwrap();

    assert_eq!(
        e2ee_wire["authorization_event_ids"][0],
        json!(realm_ref.event_id)
    );
    assert_eq!(widget_wire["policy_event_id"], json!(sidecar_ref.event_id));
    assert!(
        serde_json::from_value::<WidgetEffect>(json!({
            "widget_allowed": true,
            "policy_event_id": sidecar_ref,
        }))
        .is_err()
    );

    let outcome = AppletTransactionResponseBody::Accepted {
        committed_event_refs: vec![realm_ref],
        retry_after_ms: None,
    };
    let outcome_wire = serde_json::to_value(outcome).unwrap();
    assert_eq!(
        outcome_wire["committed_event_refs"][0]["stream_ref"]["kind"],
        "realm"
    );
}

#[test]
fn transaction_outcome_requires_commit_refs_and_closed_rejections() {
    let event_id =
        arkret_wire::EventId::from_digest(arkret_canonical::DigestSuite::Sha256, [7; 32]);
    let env_digest = format!("sha256:{}", "a".repeat(64));

    assert!(
        serde_json::from_value::<AppletTransactionResponseBody>(json!({"status": "accepted"}))
            .is_err()
    );
    let accepted: AppletTransactionResponseBody =
        serde_json::from_value(json!({"status": "accepted", "committed_event_refs": []})).unwrap();
    assert_eq!(
        serde_json::to_value(accepted).unwrap(),
        json!({"status": "accepted", "committed_event_refs": []})
    );
    assert!(
        serde_json::from_value::<AppletTransactionResponseBody>(json!({
            "status": "accepted",
            "committed_event_refs": [],
            "rejections": [{"envelope_digest": env_digest, "reason_code": "proof_invalid"}],
        }))
        .is_err()
    );

    // Partial requires both committed_event_refs and non-empty rejections.
    assert!(
        serde_json::from_value::<AppletTransactionResponseBody>(json!({
            "status": "partial",
            "committed_event_refs": [],
        }))
        .is_err()
    );
    assert!(
        serde_json::from_value::<AppletTransactionResponseBody>(json!({
            "status": "partial",
            "committed_event_refs": [],
            "rejections": [],
        }))
        .is_err()
    );
    let partial: AppletTransactionResponseBody = serde_json::from_value(json!({
        "status": "partial",
        "committed_event_refs": [],
        "rejections": [{"envelope_digest": env_digest, "reason_code": "signal_class_denied"}],
    }))
    .unwrap();
    assert_eq!(partial.rejections().len(), 1);

    // Rejected forbids committed_event_refs and requires non-empty rejections.
    assert!(
        serde_json::from_value::<AppletTransactionResponseBody>(json!({
            "status": "rejected",
            "retry_after_ms": 1000,
        }))
        .is_err()
    );
    let rejected: AppletTransactionResponseBody = serde_json::from_value(json!({
        "status": "rejected",
        "rejections": [
            {"event_id": event_id, "reason_code": "queue_full", "retry_after_ms": 1000},
            {"envelope_digest": env_digest, "reason_code": "queue_full", "retry_after_ms": 1000},
        ],
        "retry_after_ms": 1000,
    }))
    .unwrap();
    assert_eq!(rejected.rejections().len(), 2);
    assert!(
        serde_json::from_value::<AppletTransactionResponseBody>(json!({
            "status": "rejected",
            "committed_event_refs": [],
            "rejections": [{"envelope_digest": env_digest, "reason_code": "proof_invalid"}],
        }))
        .is_err()
    );

    // Rejection item branch XOR and closed reason codes.
    assert!(
        serde_json::from_value::<arkret_models_applet::AppletEventRejection>(json!({
            "event_id": event_id,
            "envelope_digest": env_digest,
            "reason_code": "queue_full",
            "retry_after_ms": 500,
        }))
        .is_err()
    );
    assert!(
        serde_json::from_value::<arkret_models_applet::AppletEventRejection>(json!({
            "event_id": event_id,
            "reason_code": "proof_invalid",
        }))
        .is_err()
    );
    assert!(
        serde_json::from_value::<arkret_models_applet::AppletEventRejection>(json!({
            "envelope_digest": env_digest,
            "reason_code": "invalid_membership_transition",
        }))
        .is_err()
    );
    assert!(
        serde_json::from_value::<arkret_models_applet::AppletEventRejection>(json!({
            "envelope_digest": env_digest,
            "reason_code": "queue_full",
        }))
        .is_err()
    );
    assert!(
        serde_json::from_value::<arkret_models_applet::AppletEventRejection>(json!({
            "envelope_digest": env_digest,
            "reason_code": "proof_invalid",
            "retry_after_ms": 500,
        }))
        .is_err()
    );
}

/// One fully signed `Create` install request, plus the managed-actor bundle
/// beside it.
///
/// Two suites need the byte-identical committed request: the carrier test
/// below, and the authoring-context conformance test that replays it as the
/// `committed_request` an Applet persists.
fn sample_authoring_request() -> AppletManagedActorAuthoringRequest {
    let admin_key = DidUrl::new(format!("{}#admin-key", did("admin"))).unwrap();
    let scope = ScopeRef::Realm { realm_id: realm() };
    let package = finalized_package_with_required_fields();
    let install_actor_id = ActorId::account(arkret_wire::AccountId::new(
        actor("admin"),
        actor("station"),
    ));
    let requested_at = canonical_now();
    let requested_expires_at = requested_at + jiff::SignedDuration::from_mins(5);
    let registration_epoch_evidence = sample_epoch_evidence(&package.service_id);
    let registration_event = with_caller_proof(
        arkret_wire::test_support::raw_event(
            "ak.applet.registration",
            scope.clone(),
            actor("admin"),
            actor("station"),
            // The spec binds this payload to the package-derived registration
            // payload byte for byte, so the fixture derives it rather than
            // hand-rolling a second spelling.
            serde_json::to_value(
                package
                    .to_registration(&registration_epoch_evidence, None)
                    .unwrap(),
            )
            .unwrap(),
        )
        .unwrap(),
        &admin_key,
    );
    let capability_grant_event = with_caller_proof(
        arkret_wire::test_support::raw_event(
            "ak.capability.grant",
            scope.clone(),
            actor("admin"),
            actor("station"),
            json!({"grant": {
                "schema": "ak.schema.capability.v1",
                "realm_id": realm(),
                "issuer_id": install_actor_id,
                "subject": ActorId::account(arkret_wire::AccountId::new(actor("bot"), actor("station"))),
                "actions": ["ak.message.create"],
                "resources": [{"kind": "*"}],
                "issued_at": arkret_canonical::format_timestamp_canonical(requested_at),
                "issuer_authority_refs": [{
                    "kind": "realm_root",
                    "realm_id": realm(),
                    "authority_event_id":
                        EventId::from_digest(arkret_canonical::DigestSuite::Sha256, [0x11; 32]),
                    "authority_generation": "1"
                }]
            }}),
        )
        .unwrap(),
        &admin_key,
    );
    let basis = AppletBotAuthoringRequestBasis {
        schema: AppletBotAuthoringRequestBasis::SCHEMA.into(),
        purpose: AppletManagedActorPurpose::ProvisionBot,
        target_station_id: actor("station"),
        applet_id: package.applet_id.clone(),
        service_id: package.service_id.clone(),
        display_name: Some("Applet Bot".into()),
        registration_event_ref: registration_event.event_id,
        authorization_ref: arkret_wire::GrantId::from_event_id(&capability_grant_event.event_id),
        registration_epoch_evidence,
        package_digest: package.package_digest.unwrap(),
        effective_scope: scope,
        request_id: "ak:request:01904100-0000-7000-8000-aaaaaaaaaaaa"
            .parse()
            .unwrap(),
    };
    let signer = StubSigner {
        did: did("station"),
        verification_method: DidUrl::new(format!("{}#authority-key", did("station"))).unwrap(),
    };

    AppletManagedActorAuthoringRequest::sign_bot(
        basis,
        governance_station_id(),
        requested_at,
        requested_expires_at,
        &signer,
    )
    .unwrap()
}

#[test]
fn signed_bot_basis_binds_the_digest_and_rejects_retired_proof_members() {
    let request = sample_authoring_request();
    request.validate_bindings().unwrap();
    let bytes = request.proof_binding_bytes().unwrap();
    assert!(bytes.starts_with(
        format!("{}\n", AppletManagedActorAuthoringRequest::PROOF_CONTEXT).as_bytes()
    ));
    let mut wire = json!(request);
    assert!(wire["proof"].get("payload_digest").is_none());
    wire["proof"]["payload_digest"] = json!(request.payload_digest().unwrap());
    assert!(serde_json::from_value::<AppletManagedActorAuthoringRequest>(wire).is_err());
}

#[test]
fn signed_bot_basis_checks_display_names() {
    use arkret_models_applet::AppletBotAuthoringRequestBasis;
    let sample = sample_authoring_request();
    let mut basis = sample.basis.bot().unwrap().clone();
    for (name, valid) in [
        ("é🚀".repeat(128), true),
        ("a".repeat(257), false),
        (" ".into(), false),
        ("a\n".into(), false),
        ("e\u{301}".into(), false),
        ("a\u{2028}b".into(), false),
        ("a\u{2029}b".into(), false),
        ("\u{feff}x".into(), false),
        ("x\u{2068}".into(), false),
    ] {
        basis.display_name = Some(name);
        assert_eq!(basis.validate().is_ok(), valid);
        assert_eq!(
            serde_json::from_value::<AppletBotAuthoringRequestBasis>(json!(basis)).is_ok(),
            valid
        );
    }
}

fn preview_request(package: AppletPackage) -> AppletInstallPrepareRequestBody {
    let scope = ScopeRef::Realm { realm_id: realm() };
    let authority_ref = EventId::from_digest(arkret_canonical::DigestSuite::Sha256, [43; 32]);
    AppletInstallPrepareRequestBody {
        install_intent: AppletInstallIntent {
            schema: "ak.schema.applet_install_intent.v1".to_owned(),
            target_station_id: actor("station"),
            install_actor_id: ActorId::account(arkret_wire::AccountId::new(
                actor("admin"),
                actor("station"),
            )),
            applet_id: package.applet_id.clone(),
            service_id: package.service_id.clone(),
            package_digest: package.package_digest.clone().unwrap(),
            effective_scope: scope,
            approval_request: arkret_models_applet::AppletApprovalRequest {
                approve_actions: vec!["ak.message.create".to_owned()],
                ghost_actor_mode: arkret_models_applet::AppletGhostActorMode::Disallowed,
                delegated_native_actors_allowed: false,
                e2ee_join_allowed: false,
                widget_allowed: false,
            },
            actor_policy: None,
            e2ee_policy: None,
            widget_policy: None,
            expected_registration_epoch: package.registration_epoch.clone(),
            expected_commit_id: None,
            issued_at: package.created_at,
            authority_ref,
            capability_grants: vec![arkret_models_applet::InstallCapabilityGrantIntent {
                actions: vec!["ak.message.create".to_owned()],
                constraints: Default::default(),
            }],
        },
        applet_package: package,
    }
}

#[test]
fn install_preview_preserves_explicit_ghost_permissions_without_implying_lookup() {
    use arkret_models_kernel::governance::grant_constraint::{
        GhostChannelBinding, GrantConstraint, IssuerAuthorityRef,
    };
    let resolve = arkret_wire::CapabilityActionId::REALM_GHOST_RESOLVE.to_owned();
    let message = "ak.message.create".to_owned();
    let mut package = package_with_required_fields();
    package.requested_scopes.push(resolve.clone());
    package
        .stamp_registration_epoch(&sample_epoch_evidence(&package.service_id))
        .unwrap();
    stamp_and_sign_test_package(&mut package);
    let mut request = preview_request(package);
    let package = &request.applet_package;
    let intent = &mut request.install_intent;
    intent
        .approval_request
        .approve_actions
        .push(resolve.clone());
    let authority = IssuerAuthorityRef::Grant {
        grant_id: arkret_wire::GrantId::from_event_id(&intent.authority_ref),
    };
    let root = IssuerAuthorityRef::RealmRoot {
        realm_id: realm(),
        authority_event_ref: intent.authority_ref.clone(),
        authority_generation: 1,
    };
    let mut binding = GrantConstraint::applet_authority(
        intent.applet_id.clone(),
        ActorId::service(intent.service_id.clone()),
        intent.expected_registration_epoch.clone(),
    );
    let namespace =
        serde_json::from_value(json!({"protocol":"slack","external_instance_id":"T123"})).unwrap();
    binding.allowed_channel_bindings = Some(vec![GhostChannelBinding {
        protocol: "slack".into(),
        external_instance_id: "T123".into(),
        external_location_id: "C42".into(),
        strand_id: arkret_wire::StrandId::from_event_id(&intent.authority_ref),
    }]);
    intent.capability_grants[0].constraints = vec![binding.clone()].into();
    let (scopes, events) = intent.project_grants(package, authority.clone()).unwrap();
    assert_eq!(scopes[0].constraints, [binding.clone()]);
    assert_eq!(
        serde_json::to_value(&events[0]).unwrap()["payload"]["grant"]["constraints"],
        json!([binding])
    );

    intent.capability_grants[0].actions = vec![resolve.clone()];
    assert!(intent.validate_for(package).is_err());
    binding.ghost_external_namespace = Some(namespace);
    intent.capability_grants[0].constraints = vec![binding.clone()].into();
    assert!(intent.validate_for(package).is_err());
    binding.allowed_channel_bindings = None;
    binding.ghost_lookup_namespaces = Some(vec![binding.ghost_external_namespace.take().unwrap()]);
    intent.capability_grants[0].constraints = vec![binding.clone()].into();
    assert!(intent.project_grants(package, root).is_err());
    let (scopes, events) = intent.project_grants(package, authority.clone()).unwrap();
    assert_eq!(scopes[0].constraints, [binding.clone()]);
    assert_eq!(
        serde_json::to_value(&events[0]).unwrap()["payload"]["grant"]["constraints"],
        json!([binding])
    );
    for actions in [vec![message.clone()], vec![message, resolve.clone()]] {
        intent.capability_grants[0].actions = actions;
        assert!(intent.validate_for(package).is_err());
    }
    intent.capability_grants[0].actions = vec![resolve];
    for control in [
        GrantConstraint::authority_control(0, true),
        GrantConstraint::authority_control(1, false),
    ] {
        intent.capability_grants[0].constraints = vec![binding.clone(), control].into();
        assert!(intent.project_grants(package, authority.clone()).is_err());
    }
    intent.capability_grants[0].constraints = vec![
        binding.clone(),
        GrantConstraint::authority_control(0, false),
    ]
    .into();
    intent.project_grants(package, authority).unwrap();
    let mut conflicting = binding.clone();
    conflicting.ghost_lookup_namespaces.as_mut().unwrap()[0].external_instance_id = "T999".into();
    intent.capability_grants[0].constraints = vec![binding, conflicting].into();
    assert!(intent.validate_for(package).is_err());
}

#[test]
fn install_preview_has_only_package_and_unsigned_intent() {
    let request = preview_request(finalized_package_with_required_fields());
    let authority_ref = request.install_intent.authority_ref.clone();
    let authority =
        arkret_models_kernel::governance::grant_constraint::IssuerAuthorityRef::RealmRoot {
            realm_id: realm(),
            authority_event_ref: authority_ref,
            authority_generation: 1,
        };
    let intent = &request.install_intent;
    let (scopes, events) = intent
        .project_grants(&request.applet_package, authority.clone())
        .unwrap();
    assert_eq!(scopes.len(), 1);
    assert_eq!(scopes[0].constraints.len(), 1);
    assert_eq!(events.len(), 1);
    let projection = serde_json::to_value(
        intent
            .planned_registration(&request.applet_package)
            .unwrap(),
    )
    .unwrap();
    assert_eq!(
        projection["payload"].get("expected_commit_id"),
        Some(&Value::Null)
    );
    assert!(
        projection["payload"]["manifest"]
            .get("registration_epoch_evidence")
            .is_none()
    );
    let mut duplicate_approval = intent.clone();
    duplicate_approval
        .approval_request
        .approve_actions
        .push("ak.message.create".into());
    assert!(
        duplicate_approval
            .validate_for(&request.applet_package)
            .is_err()
    );
    let mut update = intent.clone();
    let commit = StreamCommitId::from_digest([45; 32]);
    update.expected_commit_id = Some(commit.clone());
    let update_projection = serde_json::to_value(
        update
            .planned_registration(&request.applet_package)
            .unwrap(),
    )
    .unwrap();
    assert_eq!(
        update_projection["payload"]["expected_commit_id"],
        serde_json::to_value(commit).unwrap()
    );
    let mut second = update.capability_grants[0].clone();
    second.constraints.make_present().push(
        arkret_models_kernel::governance::grant_constraint::GrantConstraint::authority_control(
            1, false,
        ),
    );
    update.capability_grants.push(second);
    let first = update
        .project_grants(&request.applet_package, authority.clone())
        .unwrap();
    assert_eq!(first.0.len(), 2);
    assert_eq!(first.1.len(), 2);
    update.capability_grants.reverse();
    let reversed = update
        .project_grants(&request.applet_package, authority.clone())
        .unwrap();
    assert_eq!(
        arkret_canonical::canonical_json_bytes(&first).unwrap(),
        arkret_canonical::canonical_json_bytes(&reversed).unwrap()
    );
    let mut repeated = intent.clone();
    repeated.capability_grants[0].constraints = vec![scopes[0].constraints[0].clone(); 2].into();
    repeated.capability_grants[0]
        .actions
        .push("ak.message.create".into());
    let (_, normalized) = repeated
        .project_grants(&request.applet_package, authority)
        .unwrap();
    assert_eq!(
        serde_json::to_value(normalized).unwrap(),
        serde_json::to_value(events).unwrap()
    );
    repeated
        .capability_grants
        .push(intent.capability_grants[0].clone());
    assert!(repeated.validate_for(&request.applet_package).is_err());
    repeated.capability_grants.pop();
    repeated.capability_grants[0].constraints.make_present()[0].registration_epoch =
        Some(intent.package_digest.clone());
    assert!(repeated.validate_for(&request.applet_package).is_err());
    let mut missing = serde_json::to_value(&request).unwrap();
    missing["install_intent"]
        .as_object_mut()
        .unwrap()
        .remove("expected_commit_id");
    assert!(serde_json::from_value::<AppletInstallPrepareRequestBody>(missing).is_err());
    let value = serde_json::to_value(request).unwrap();
    assert!(
        value["applet_package"]
            .get("registration_epoch_evidence")
            .is_none()
    );
    assert!(value["install_intent"].get("purpose").is_none());
    for retired in ["install_applet", "install_service"] {
        let mut old = value.clone();
        old["install_intent"]["purpose"] = json!(retired);
        assert!(serde_json::from_value::<AppletInstallPrepareRequestBody>(old).is_err());
    }
    serde_json::from_value::<AppletInstallPrepareRequestBody>(value.clone())
        .unwrap()
        .install_intent
        .validate_for(&serde_json::from_value(value["applet_package"].clone()).unwrap())
        .unwrap();

    for station in ["station", "other-station"] {
        let install_actor =
            ActorId::account(arkret_wire::AccountId::new(actor("admin"), actor(station)));
        let mut scoped = value.clone();
        scoped["install_intent"]["install_actor_id"] = json!(install_actor);
        let decoded = serde_json::from_value::<AppletInstallPrepareRequestBody>(scoped).unwrap();
        assert_eq!(decoded.install_intent.install_actor_id, install_actor);
    }
    let mut bare_installer = value.clone();
    bare_installer["install_intent"]["install_actor_id"] = json!(actor("admin"));
    assert!(serde_json::from_value::<AppletInstallPrepareRequestBody>(bare_installer).is_err());

    let mut old_sibling = value.clone();
    old_sibling["registration_epoch_evidence"] = json!({});
    assert!(serde_json::from_value::<AppletInstallPrepareRequestBody>(old_sibling).is_err());

    let mut wrong_basis_schema = value.clone();
    wrong_basis_schema["install_intent"]["schema"] = json!("ak.schema.other.v1");
    assert!(serde_json::from_value::<AppletInstallPrepareRequestBody>(wrong_basis_schema).is_err());

    let mut malformed_applet_id = value;
    malformed_applet_id["install_intent"]["applet_id"] = json!("applet-local-id");
    assert!(
        serde_json::from_value::<AppletInstallPrepareRequestBody>(malformed_applet_id).is_err()
    );
}

#[test]
fn authoring_request_signing_is_byte_identical_for_exact_basis_replay() {
    let request = sample_authoring_request();
    let basis = request.basis.bot().unwrap().clone();
    let signer = StubSigner {
        did: did("station"),
        verification_method: DidUrl::new(format!("{}#authority-key", did("station"))).unwrap(),
    };
    let sign = || {
        AppletManagedActorAuthoringRequest::sign_bot(
            basis.clone(),
            governance_station_id(),
            request.issued_at,
            request.expires_at,
            &signer,
        )
        .unwrap()
    };
    assert_eq!(
        canonical::canonical_json_bytes(&sign()).unwrap(),
        canonical::canonical_json_bytes(&sign()).unwrap()
    );
    assert!(
        AppletManagedActorAuthoringRequest::sign_bot(
            basis,
            governance_station_id(),
            request.issued_at,
            request.issued_at + jiff::SignedDuration::from_mins(6),
            &signer
        )
        .is_err()
    );
}

fn artifacts_dir() -> PathBuf {
    arkret_schema_conformance::default_spec_artifacts_dir()
        .expect("the arkret artifacts checkout must be reachable for conformance")
}

fn schema_text(file: &str) -> String {
    let path = artifacts_dir().join("schemas").join(file);
    fs::read_to_string(&path)
        .unwrap_or_else(|error| panic!("failed to read {}: {error}", path.display()))
}

fn registry() -> ProtocolSchemaRegistry {
    arkret_schema_conformance::schema_registry_from_spec_artifacts(artifacts_dir())
        .expect("the spec artifacts must produce a schema registry")
}

/// Validate `value` against one `$defs` fragment of a published schema file.
fn validate_fragment(file: &str, fragment: &str, value: &Value) {
    let mut registry = registry();
    let schema: Value = serde_json::from_str(&schema_text(file)).expect("schema artifact is JSON");
    registry
        .register_reference_document(schema.clone())
        .expect("schema document declares an absolute $id");
    // The registry splits a schema id on `#`, so the lookup key must not
    // contain one; the fragment is stored beside the id, not inside it.
    let schema_id = format!("test:{file}{}", fragment.replace('#', "@"));
    registry
        .register_fragment(schema_id.clone(), schema, fragment)
        .unwrap_or_else(|error| panic!("{file}{fragment}: {error}"));
    registry
        .validate_value(&schema_id, value)
        .unwrap_or_else(|error| panic!("{file}{fragment} rejected the document: {error}"));
}

#[test]
fn package_identity_is_checked_before_digest_or_signature_without_requiring_existing_proof() {
    let signer = StubSigner {
        did: did("slackbridge"),
        verification_method: DidUrl::new(format!("{}#key-1", did("slackbridge"))).unwrap(),
    };
    for literal in [
        " ".to_owned(),
        "é".to_owned(),
        "🦀".repeat(256),
        String::new(),
        "ak:package:invalid".into(),
        "🦀".repeat(257),
    ] {
        let mut package = package_with_required_fields();
        package.package_handle = literal.clone();
        package.package_digest = None;
        package.proof = None;
        let profile_valid =
            arkret_wire::validate_bounded_non_typed_identifier(&literal, 256).is_ok();
        let valid = profile_valid && arkret_canonical::canonical::is_nfc(&literal);
        assert_eq!(package.package_handle, literal);
        assert_eq!(package.compute_package_digest().is_ok(), valid);
        assert_eq!(package.stamp_package_digest().is_ok(), valid);
        assert_eq!(
            package.sign(&signer, &signer.verification_method).is_ok(),
            valid
        );
        if valid {
            assert_eq!(package.package_handle, literal);
            assert_eq!(
                package.package_digest.as_ref().unwrap(),
                &package.compute_package_digest().unwrap()
            );
            assert!(package.proof.is_some());
        } else {
            assert!(package.package_digest.is_none());
            assert!(package.proof.is_none());
        }
    }
}

#[test]
fn advertised_applet_limits_keep_zero_counts_nonzero_bytes_and_non_null_omission() {
    use arkret_models_applet::AppletLimits;
    assert_eq!(
        serde_json::to_value(AppletLimits::default()).unwrap(),
        json!({})
    );
    let value = json!({"max_transaction_event_count":0,"max_payload_bytes":1,"max_transaction_count_per_minute":0});
    let limits: AppletLimits = serde_json::from_value(value.clone()).unwrap();
    assert_eq!(serde_json::to_value(limits).unwrap(), value);
    for field in [
        "max_transaction_event_count",
        "max_payload_bytes",
        "max_transaction_count_per_minute",
    ] {
        for member in [Value::Null, json!(-1), json!(1.5), json!("1")] {
            let mut invalid = json!({});
            invalid[field] = member;
            assert!(serde_json::from_value::<AppletLimits>(invalid).is_err());
        }
    }
    assert!(serde_json::from_value::<AppletLimits>(json!({"max_payload_bytes":0})).is_err());
    assert!(serde_json::from_value::<AppletLimits>(json!({"rate_limit_per_minute":1})).is_err());
    let invalid = AppletLimits {
        max_payload_bytes: Some(0),
        ..AppletLimits::default()
    };
    assert!(serde_json::to_value(invalid).is_err());
}
