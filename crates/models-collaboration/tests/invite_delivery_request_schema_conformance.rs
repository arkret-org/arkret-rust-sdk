//! The private invite delivery body stays member-for-member isomorphic to
//! `invite-delivery-request.schema.json`, including the governance
//! `invite_commit` and the untrusted `authority_locator_hints` array.

use std::path::PathBuf;
use std::{fmt, fs};

use arkret_models_kernel::governance::invite_addressing::InviteDeliveryRequestBody;
use arkret_schema_conformance::{ProtocolSchemaRegistry, schema_registry_from_spec_artifacts};
use serde::Deserialize;
use serde::de::{Deserializer, IgnoredAny, MapAccess, Visitor};
use serde_json::{Value, json};

const SCHEMA_FILE: &str = "invite-delivery-request.schema.json";

fn artifacts_dir() -> PathBuf {
    arkret_schema_conformance::default_spec_artifacts_dir()
        .expect("the arkret artifacts checkout must be reachable")
}

fn schema_text() -> String {
    let path = artifacts_dir().join("schemas").join(SCHEMA_FILE);
    fs::read_to_string(&path)
        .unwrap_or_else(|error| panic!("failed to read {}: {error}", path.display()))
}

fn schema_accepts(value: &Value) -> bool {
    let mut registry: ProtocolSchemaRegistry = schema_registry_from_spec_artifacts(artifacts_dir())
        .expect("the spec artifacts must produce a schema registry");
    let schema: Value = serde_json::from_str(&schema_text()).expect("schema must be valid JSON");
    registry
        .register_reference_document(schema.clone())
        .expect("schema document declares an absolute $id");
    registry.register("test:invite-delivery-request", schema);
    registry
        .validate_value("test:invite-delivery-request", value)
        .is_ok()
}

/// Object member names in document order; `serde_json::Value` would sort them.
struct OrderedKeys(Vec<String>);

impl<'de> Deserialize<'de> for OrderedKeys {
    fn deserialize<D: Deserializer<'de>>(deserializer: D) -> Result<Self, D::Error> {
        struct KeysVisitor;
        impl<'de> Visitor<'de> for KeysVisitor {
            type Value = OrderedKeys;

            fn expecting(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
                formatter.write_str("a JSON object")
            }

            fn visit_map<A: MapAccess<'de>>(self, mut map: A) -> Result<OrderedKeys, A::Error> {
                let mut keys = Vec::new();
                while let Some(key) = map.next_key::<String>()? {
                    map.next_value::<IgnoredAny>()?;
                    keys.push(key);
                }
                Ok(OrderedKeys(keys))
            }
        }
        deserializer.deserialize_map(KeysVisitor)
    }
}

#[derive(Deserialize)]
struct PublishedTopLevel {
    properties: OrderedKeys,
    required: Vec<String>,
}

fn published_top_level() -> PublishedTopLevel {
    serde_json::from_str(&schema_text()).expect("schema top level must parse")
}

/// The spec's approval KAT Event: a real canonical envelope, used here only
/// for the delivery body's shape.
fn invite_event() -> Value {
    let path = artifacts_dir()
        .join("fixtures")
        .join("approval-signature-kat-fixture.json");
    let fixture: Value = serde_json::from_str(&fs::read_to_string(path).unwrap()).unwrap();
    fixture["event_id_invariance"]["submission_with_evidence"]["event"].clone()
}

fn invite_commit_for(event: &Value) -> Value {
    json!({
        "commit_id": "ak:stream_commit:ARNRmzDi2r78zveOLmoHOb6AephFMwVuGE1fwXmCoeo4",
        "stream_ref": event["scope_ref"],
        "stream_position": 0,
        "previous_commit_id": null,
        "event_id": event["event_id"],
        "governance_generation": "0",
        "authority_ref": event["event_id"],
        "committed_at": "2026-09-20T00:00:00.000Z",
        "signature": {
            "verification_method": "did:web:station.example#authority",
            "created_at": "2026-09-20T00:00:00.000Z",
            "signature": "A".repeat(86)
        }
    })
}

fn hint(service_id: &str, source: &str) -> Value {
    json!({"service_kind": "station", "service_id": service_id, "source": source})
}

fn delivery_body_seed() -> Value {
    let event = invite_event();
    let commit = invite_commit_for(&event);
    json!({
        "schema": "ak.schema.invite_delivery_request.v1",
        "invite_event": event,
        "invite_commit": commit,
        "authority_locator_hints": [
            hint("ak:did_core:web:a.example", "invite"),
            {
                "service_kind": "station",
                "service_id": "ak:did_core:web:b.example",
                "endpoint_url": "https://b.example/_arkret",
                "source": "invite"
            }
        ],
        "invite_address": {
            "account_id": {
                "principal_id": "ak:did_core:web:bob.example",
                "station_id": "ak:did_core:web:station-b.example"
            }
        },
        "introduction_evidence": {"kind": "explicit_address"}
    })
}

fn sdk_parse(value: &Value) -> Result<InviteDeliveryRequestBody, serde_json::Error> {
    serde_json::from_value(value.clone())
}

fn sdk_accepts(value: &Value) -> bool {
    sdk_parse(value).is_ok_and(|body| body.validate_minimal().is_ok())
}

#[test]
fn delivery_body_matches_the_published_schema_member_for_member() {
    let value = delivery_body();
    assert!(schema_accepts(&value), "schema rejected the canonical body");

    let body = sdk_parse(&value).expect("SDK accepts the canonical body");
    body.validate_minimal()
        .expect("canonical body passes wire-local checks");
    let roundtripped = serde_json::to_value(&body).unwrap();
    assert_eq!(roundtripped, value);

    let published = published_top_level();
    let serialized: OrderedKeys =
        serde_json::from_str(&serde_json::to_string(&body).unwrap()).unwrap();
    assert_eq!(
        serialized.0, published.properties.0,
        "SDK member order must be the schema properties order"
    );
    assert_eq!(
        published.required, serialized.0,
        "all required members must be present"
    );
}

#[test]
fn every_required_member_is_required_by_schema_and_sdk() {
    for member in published_top_level().required {
        let mut value = delivery_body();
        value.as_object_mut().unwrap().remove(&member);
        assert!(
            !schema_accepts(&value),
            "schema accepted body without {member}"
        );
        assert!(
            sdk_parse(&value).is_err(),
            "SDK accepted body without {member}"
        );
    }
}

#[test]
fn unknown_members_are_refused_by_schema_and_sdk() {
    let mut value = delivery_body();
    value["authority_bundle"] = json!({});
    assert!(!schema_accepts(&value));
    assert!(sdk_parse(&value).is_err());
}

#[test]
fn invite_commit_must_address_the_invite_event_on_its_realm_stream() {
    let mut other_event = delivery_body();
    other_event["invite_commit"]["event_id"] =
        json!("ak:event:ASo6zC5lXw3GKOieKXlXJYfKoQKng4sYXtvdUAaE9WRC");
    other_event["invite_commit"]["authority_ref"] =
        other_event["invite_commit"]["event_id"].clone();
    assert!(sdk_parse(&other_event).is_ok());
    assert!(!sdk_accepts(&other_event), "commit for another Event");

    let mut private_stream = delivery_body();
    private_stream["invite_commit"]["stream_ref"] = json!({
        "kind": "realm_control",
        "realm_id": private_stream["invite_commit"]["stream_ref"]["realm_id"].clone()
    });
    assert!(sdk_parse(&private_stream).is_ok());
    assert!(
        !sdk_accepts(&private_stream),
        "commit on a private control stream"
    );
}

#[test]
fn authority_locator_hints_follow_the_closed_array_contract() {
    let with_hints = |hints: Value| {
        let mut value = delivery_body();
        value["authority_locator_hints"] = hints;
        value
    };

    let empty = with_hints(json!([]));
    assert!(!schema_accepts(&empty));
    assert!(!sdk_accepts(&empty));

    let nine = with_hints(Value::Array(
        (0..9)
            .map(|index| hint(&format!("ak:did_core:web:s{index}.example"), "invite"))
            .collect(),
    ));
    assert!(!schema_accepts(&nine));
    assert!(!sdk_accepts(&nine));

    let a = hint("ak:did_core:web:a.example", "invite");
    let b = hint("ak:did_core:web:b.example", "directory");

    let exact_duplicate = with_hints(json!([a, a]));
    assert!(!schema_accepts(&exact_duplicate));
    assert!(!sdk_accepts(&exact_duplicate));

    let conflicting = with_hints(json!([a, hint("ak:did_core:web:a.example", "cache")]));
    assert!(!sdk_accepts(&conflicting));

    let reversed = with_hints(json!([b, a]));
    assert!(!sdk_accepts(&reversed));

    let mut insecure = a.clone();
    insecure["endpoint_url"] = json!("http://a.example/_arkret");
    let insecure = with_hints(json!([insecure]));
    assert!(!schema_accepts(&insecure));
    assert!(!sdk_accepts(&insecure));

    let mut retired = a.clone();
    retired["realm_id"] = json!("ak:realm:ATh7OWLLpUdTVYsKdp6rkClScUpjYJlF1Y3byjeyHS8J");
    let retired = with_hints(json!([retired]));
    assert!(!schema_accepts(&retired));
    assert!(sdk_parse(&retired).is_err());

    let sorted = with_hints(json!([a, b]));
    assert!(schema_accepts(&sorted));
    assert!(sdk_accepts(&sorted));
}

#[test]
fn idempotency_is_an_http_header_and_cannot_appear_in_the_body() {
    for key in [
        "",
        "invite-delivery-0001",
        &"k".repeat(256),
        &"k".repeat(257),
    ] {
        let mut invalid = delivery_body();
        invalid["idempotency_key"] = json!(key);
        assert!(!schema_accepts(&invalid));
        assert!(sdk_parse(&invalid).is_err());
    }
    let mut legacy = delivery_body();
    legacy["invite_address"]["service_resolution"] =
        json!({"resolution_url":"https://station-b.example/.well-known/did.json"});
    assert!(!schema_accepts(&legacy));
    assert!(sdk_parse(&legacy).is_err());
}

fn delivery_body() -> Value {
    sign_delivery_body(delivery_body_seed())
}

fn sign_delivery_body(mut value: Value) -> Value {
    use arkret_models_identity::ResolvedSignerKey;
    use arkret_models_kernel::authority_commit::AccountDeviceHistoricalSignerFact;
    use arkret_wire::{CommittedEventRef, CurrentRevision, StreamCommitId};
    let mut event: arkret_wire::Event =
        serde_json::from_value(value["invite_event"].clone()).unwrap();
    let mut commit: arkret_wire::StreamCommit =
        serde_json::from_value(value["invite_commit"].clone()).unwrap();
    let address: arkret_models_kernel::governance::invite_addressing::InviteAddress =
        serde_json::from_value(value["invite_address"].clone()).unwrap();
    let evidence: arkret_models_kernel::governance::invite_addressing::InviteDeliveryEvidence =
        serde_json::from_value(value["introduction_evidence"].clone()).unwrap();
    // This schema case uses an actual device-produced Invite, not the principal-key approval KAT.
    use ed25519_dalek::{Signer as _, SigningKey};
    let device =
        arkret_wire::DeviceId::new("ak:device:0196419b-0000-7000-8000-000000000001").unwrap();
    let controller = event
        .producer_proof
        .as_ref()
        .unwrap()
        .verification_method
        .as_str()
        .split_once('#')
        .unwrap()
        .0
        .to_owned();
    let signing = SigningKey::from_bytes(&[7; 32]);
    let raw = arkret_wire::test_support::raw_event_for_actor_at(
        "ak.invite.create",
        arkret_wire::ScopeRef::Realm {
            realm_id: event.require_realm_id().unwrap(),
        },
        event.actor_id.clone(),
        crate_payload(&event, &address, &evidence),
        event.created_at,
    )
    .unwrap();
    let mut authored = arkret_wire::AuthoredEvent::finalize_with_digest_suite(
        raw,
        arkret_canonical::DigestSuite::Sha256,
    )
    .unwrap();
    let event_digest = arkret_wire::Hash::new(
        authored
            .event()
            .event_digest_with_digest_suite(arkret_canonical::DigestSuite::Sha256)
            .unwrap(),
    )
    .unwrap();
    let mut proof = arkret_wire::ProducerEventProof {
        verification_method: arkret_wire::DidUrl::new(format!("{controller}#{device}")).unwrap(),
        created_at: authored.event().created_at,
        domain: None,
        audience: None,
        proof_purpose: None,
        signature: None,
    };
    let binding = proof
        .canonical_binding_bytes(&event_digest, &authored.event().actor_id)
        .unwrap();
    let signature = signing.sign(&binding);
    signing
        .verifying_key()
        .verify_strict(&binding, &signature)
        .unwrap();
    proof.signature = Some(arkret_canonical::base64url_encode(signature.to_bytes()));
    authored.attach_proof(proof);
    event = authored.into_event();
    commit.event_ref = event.event_id.clone();
    let producer = event.account_device_producer().unwrap().unwrap();
    let bundle_entry = fixture_endpoint_auth_bundle_entry(
        event.actual_signer().as_account_id().unwrap(),
        &producer.device_id,
        &controller,
        &signing,
        commit.committed_at,
    );
    let fact = AccountDeviceHistoricalSignerFact {
        endpoint_bundle_ref: bundle_entry.endpoint_bundle_ref.clone(),
        event_id: event.event_id.clone(),
        actor: event.actual_signer().clone(),
        device_id: producer.device_id,
        verification_method: event
            .producer_proof
            .as_ref()
            .unwrap()
            .verification_method
            .clone(),
        key: ResolvedSignerKey {
            public_key_base64url: arkret_wire::Base64UrlString::new(
                arkret_canonical::base64url_encode(signing.verifying_key().as_bytes()),
            )
            .unwrap(),
            authorization_ref: CommittedEventRef {
                event_id: arkret_wire::EventId::from_digest(
                    arkret_canonical::DigestSuite::Sha256,
                    [8; 32],
                ),
                commit_id: StreamCommitId::from_digest([9; 32]),
                stream_ref: commit.stream_ref.clone(),
                stream_position: 2,
            },
            revision_anchor: CurrentRevision {
                commit_id: StreamCommitId::from_digest([10; 32]),
                stream_position: 3,
            },
            governance_generation: 4,
        },
        accepted_at: commit.committed_at,
    };
    commit.producer_signer_fact_digest = Some(fact.digest().unwrap());
    let unsigned =
        arkret_canonical::canonical::unsigned_value(&commit, &["commit_id", "signature"]).unwrap();
    commit.commit_id = StreamCommitId::from_digest(arkret_canonical::sha256_bytes(
        arkret_canonical::canonical_json_bytes(&unsigned).unwrap(),
    ));
    value["invite_event"] = serde_json::to_value(event).unwrap();
    value["invite_commit"] = serde_json::to_value(commit).unwrap();
    value["producer_signer_fact"] = serde_json::to_value(fact).unwrap();
    value["endpoint_auth_bundles"] = serde_json::to_value(vec![bundle_entry]).unwrap();
    value
}

fn fixture_endpoint_auth_bundle_entry(
    account_id: &arkret_wire::AccountId,
    device_id: &arkret_wire::DeviceId,
    principal_did: &str,
    signing: &ed25519_dalek::SigningKey,
    issued_at: arkret_canonical::Timestamp,
) -> arkret_wire::EndpointAuthBundleEntry {
    let path = artifacts_dir()
        .join("fixtures")
        .join("agent-authority-evidence-fixture.json");
    let fixture: Value = serde_json::from_str(&fs::read_to_string(path).unwrap()).unwrap();
    let mut entry: arkret_wire::EndpointAuthBundleEntry =
        serde_json::from_value(fixture["controller_original"]["endpoint"].clone()).unwrap();
    let key32 = arkret_wire::Base64UrlString::new(arkret_canonical::base64url_encode(
        signing.verifying_key().as_bytes(),
    ))
    .unwrap();
    entry.bundle.account_id = account_id.clone();
    let cert = &mut entry.bundle.generation_entries[0].certificate;
    cert.account_id = account_id.clone();
    cert.anchor_device_id = device_id.clone();
    cert.anchor_signing_key = key32;
    cert.issued_at = issued_at;
    cert.initial_recovery_policy.not_before = issued_at;
    cert.authority_proof.signer_kids =
        vec![arkret_wire::DidUrl::new(format!("{principal_did}#root-1")).unwrap()];
    entry.bundle.capability_certificates.clear();
    entry.endpoint_bundle_ref = entry.bundle.content_ref().unwrap();
    entry.validate_content_address().unwrap();
    entry
}

#[test]
fn invite_fact_presence_and_closed_source_match_the_original_commit_schema() {
    let body = sdk_parse(&delivery_body()).unwrap();
    body.validate_minimal().unwrap();
    let mut mismatched = body.clone();
    mismatched.producer_signer_fact.accepted_at += jiff::SignedDuration::from_secs(1);
    mismatched.validate_minimal().unwrap();
    assert!(
        mismatched
            .producer_signer_fact
            .validate_commit_binding(
                &arkret_wire::CommittedEventFullView {
                    event: mismatched.invite_event.clone(),
                    commit: mismatched.invite_commit.clone(),
                },
                arkret_canonical::DigestSuite::Sha256,
            )
            .is_err(),
        "closed shape cannot replace exact cryptographic admission binding"
    );
    let value = serde_json::to_value(&body).unwrap();
    assert!(schema_accepts(&value));
    let serialized: OrderedKeys =
        serde_json::from_str(&serde_json::to_string(&body).unwrap()).unwrap();
    assert_eq!(serialized.0, published_top_level().properties.0);
    let mut missing = value.clone();
    missing
        .as_object_mut()
        .unwrap()
        .remove("producer_signer_fact");
    assert!(!schema_accepts(&missing));
    assert!(!sdk_accepts(&missing));
    let mut extra = value.clone();
    extra["invite_commit"]
        .as_object_mut()
        .unwrap()
        .remove("producer_signer_fact_digest");
    assert!(!schema_accepts(&extra));
    assert!(!sdk_accepts(&extra));
    let mut null = value.clone();
    null["producer_signer_fact"] = Value::Null;
    assert!(!schema_accepts(&null));
    assert!(sdk_parse(&null).is_err());
    let mut null_digest = value.clone();
    null_digest["invite_commit"]["producer_signer_fact_digest"] = Value::Null;
    assert!(!schema_accepts(&null_digest));
    assert!(sdk_parse(&null_digest).is_err());
    let mut target = value;
    target["producer_signer_fact"]["target"] = json!({});
    assert!(!schema_accepts(&target));
    assert!(sdk_parse(&target).is_err());
}

fn crate_payload(
    event: &arkret_wire::Event,
    address: &arkret_models_kernel::governance::invite_addressing::InviteAddress,
    evidence: &arkret_models_kernel::governance::invite_addressing::InviteDeliveryEvidence,
) -> Value {
    arkret_models_kernel::governance::membership_invite::InviteCreatePayload::new(
        address.account_id.clone(),
        arkret_wire::Hash::new(arkret_canonical::canonical_sha256(evidence).unwrap()).unwrap(),
        event.created_at + jiff::SignedDuration::from_hours(1),
    )
    .to_value()
    .unwrap()
}

#[test]
fn independently_signed_locators_project_to_distinct_private_commitments() {
    use arkret_models_kernel::governance::invite_addressing::{
        IntroductionEvidence, InviteDeliveryEvidence, PrincipalLocator,
    };
    let fixture: Value = serde_json::from_slice(
        &fs::read(artifacts_dir().join("fixtures/invite-new-source-quota-fixture.json")).unwrap(),
    )
    .unwrap();
    let mut previous = None;
    for case in fixture["locator_delivery"]["same_account"]
        .as_array()
        .unwrap()
    {
        let original = &case["original"];
        let mut locator: PrincipalLocator = serde_json::from_value(original.clone()).unwrap();
        assert_eq!(serde_json::to_value(&locator).unwrap(), *original);
        let transcript = locator
            .proof_signing_bytes(&locator.proofs[0].proof)
            .unwrap();
        assert_eq!(
            transcript,
            arkret_wire::native_signing_bytes(
                arkret_wire::ProofContextId::PRINCIPAL_LOCATOR_PROOF_V1,
                &case["transcript"],
            )
            .unwrap()
        );
        let source = IntroductionEvidence::LocatorRef {
            principal_locator: locator.clone(),
        };
        let evidence = source.delivery_evidence().unwrap();
        assert_eq!(serde_json::to_value(&evidence).unwrap(), case["delivery"]);
        let digest = source.delivery_digest().unwrap();
        assert_eq!(
            digest.as_str(),
            case["introduction_evidence_digest"].as_str().unwrap()
        );
        assert_ne!(previous.as_ref(), Some(&digest));
        previous = Some(digest);
        assert!(!format!("{source:?} {evidence:?}").contains("sha256:"));
        assert!(
            serde_json::from_value::<InviteDeliveryEvidence>(serde_json::to_value(source).unwrap())
                .is_err()
        );
        assert!(serde_json::from_value::<IntroductionEvidence>(case["delivery"].clone()).is_err());
        let signature = locator.proofs[0].proof.signature.take().unwrap();
        locator.proofs[0].proof.signature = Some("unexpected.second.encoding".into());
        assert!(locator.delivery_reference().is_err());
        locator.proofs[0].proof.signature = Some(format!("eyJhbGciOiJFZDI1NTE5In0..{signature}"));
        assert!(locator.delivery_reference().is_err());
        locator.proofs[0].proof.signature = Some("AA".into());
        assert!(locator.delivery_reference().is_err());
        locator.proofs[0].proof.signature = Some(signature);
        locator.locator_ref_digest = locator.payload_digest().unwrap();
        assert!(locator.delivery_reference().is_err());
    }
    assert!(previous.is_some());
}

#[test]
fn locator_redispatch_preserves_the_signed_target_without_disclosing_the_original_to_peers() {
    use arkret_models_kernel::governance::invite_addressing::{
        IntroductionEvidence, PrincipalLocator, SelfInviteDispatchRequestBody,
    };
    let fixture: Value = serde_json::from_slice(
        &fs::read(artifacts_dir().join("fixtures/invite-new-source-quota-fixture.json")).unwrap(),
    )
    .unwrap();
    let locator = |i: usize| -> PrincipalLocator {
        serde_json::from_value(fixture["locator_delivery"]["same_account"][i]["original"].clone())
            .unwrap()
    };
    let first = locator(0);
    let other = locator(1);
    assert_eq!(first.account_id, other.account_id);
    let evidence = IntroductionEvidence::LocatorRef {
        principal_locator: first.clone(),
    };
    let mut seed = delivery_body_seed();
    seed["invite_address"] = serde_json::to_value(first.invite_address()).unwrap();
    seed["introduction_evidence"] =
        serde_json::to_value(evidence.delivery_evidence().unwrap()).unwrap();
    let mut peer = sdk_parse(&sign_delivery_body(seed)).unwrap();
    peer.validate_for_submission().unwrap();
    let mut request = SelfInviteDispatchRequestBody {
        schema: peer.schema.clone(),
        invite_address: first.invite_address(),
        introduction_evidence: evidence,
        signed_invite_event: Some(peer.invite_event.clone()),
        invite_id: None,
        service_resolution: None,
    };
    request.validate_minimal().unwrap();
    let alternate = IntroductionEvidence::LocatorRef {
        principal_locator: other,
    };
    request.introduction_evidence = alternate.clone();
    assert!(request.validate_minimal().is_err());
    request.introduction_evidence = IntroductionEvidence::LocatorRef {
        principal_locator: first.clone(),
    };
    request.invite_id = Some(arkret_wire::InviteId::from_event_id(
        &peer.invite_event.event_id,
    ));
    assert!(request.validate_minimal().is_err());
    request.signed_invite_event = None;
    request.validate_minimal().unwrap();
    assert_eq!(
        peer.introduction_evidence,
        request.introduction_evidence.delivery_evidence().unwrap()
    );
    request.service_resolution = Some(first.service_resolution.clone());
    assert!(request.validate_minimal().is_err());
    let peer_json = serde_json::to_string(&peer).unwrap();
    assert!(!peer_json.contains(first.locator_ref_digest.as_str()));
    assert!(!peer_json.contains(first.proofs[0].proof.signature.as_deref().unwrap()));
    let event_json = serde_json::to_string(&peer.invite_event).unwrap();
    assert!(!event_json.contains(first.delivery_reference().unwrap().as_str()));
    peer.introduction_evidence = alternate.delivery_evidence().unwrap();
    assert!(peer.validate_for_submission().is_err());
}

#[test]
fn locator_resolution_floor_and_explicit_clear_are_preserved() {
    use arkret_models_kernel::governance::invite_addressing::{
        InviteLocatorIssueRequestBody, InviteLocatorResolveRequestBody,
    };
    for size in [31, 32, 512, 513] {
        let token = "a".repeat(size);
        let body = InviteLocatorResolveRequestBody::new(&token);
        assert_eq!(body.validate_minimal().is_ok(), (32..=512).contains(&size));
        assert!(!format!("{body:?}").contains(&token));
    }
    let mut value = json!({"display_hint":null});
    let parse =
        |v: &Value| serde_json::from_value::<InviteLocatorIssueRequestBody>(v.clone()).unwrap();
    assert!(parse(&value).validate_minimal().is_err());
    value["replaces_locator_id"] = json!("ak:invite_locator:01964137-0000-7000-8000-000000000001");
    let request = parse(&value);
    request.validate_minimal().unwrap();
    assert_eq!(serde_json::to_value(request).unwrap(), value);
    value.as_object_mut().unwrap().remove("display_hint");
    assert!(parse(&value).display_hint.is_none());
}
