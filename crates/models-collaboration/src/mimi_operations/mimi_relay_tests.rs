use arkret_wire::{AccountId, DidCoreId};
use serde_json::json;

use super::*;

#[test]
fn room_binding_rejects_unknown_fields_at_every_level() {
    use crate::objects::interop::RoomBinding;
    let value = json!({
        "kind":"ak.mimi.room_binding",
        "payload":{
            "profile":"ak.profile.mimi_interop.v1",
            "mimi_room_uri":"mimi://example.com/rooms/example",
            "binding_scope":{
                "realm_id":"ak:realm:Aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa",
                "strand_id":"ak:strand:Aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa"
            },
            "hub_provider_id":"ak:did_core:web:provider.example",
            "local_provider_role":"hub",
            "status":"accepted"
        }
    });
    let body: RoomBinding = serde_json::from_value(value.clone()).unwrap();
    assert_eq!(serde_json::to_value(body).unwrap(), value);
    for target in ["", "/payload", "/payload/binding_scope"] {
        let mut changed = value.clone();
        changed.pointer_mut(target).unwrap()["extension"] = json!(true);
        assert!(serde_json::from_value::<RoomBinding>(changed).is_err());
    }
    for (field, invalid) in [
        ("profile", "ak.profile.calendar_event.v1"),
        ("content_profile", "text/plain"),
    ] {
        let mut changed = value.clone();
        changed["payload"][field] = json!(invalid);
        assert!(serde_json::from_value::<RoomBinding>(changed).is_err());
    }
    let mut missing = value;
    missing["payload"].as_object_mut().unwrap().remove("status");
    assert!(serde_json::from_value::<RoomBinding>(missing).is_err());
}

#[test]
fn mapping_receipt_signs_flat_complete_object_without_proof() {
    let receipt = json!({
        "receipt_kind": "content_mapping_receipt",
        "profile": "ak.profile.mimi_interop.v1",
        "mimi_room_uri": "mimi://example.com/rooms/example",
        "source_format": "application/vnd.arkret.content+json",
        "target_format": "ak.message.create",
        "original_envelope_digest": DIGEST,
        "mapped_operation": "example",
        "mapped_event_id": EVENT,
        "proof": {}
    });
    let bytes = mimi_content_mapping_receipt_signature_bytes(&receipt).unwrap();
    let mut expected = receipt.clone();
    expected.as_object_mut().unwrap().remove("proof");
    expected["context"] = json!("ak.mimi_content_mapping_receipt_proof.v1");
    assert_eq!(
        serde_json::from_slice::<Value>(
            bytes
                .strip_prefix(b"ak.mimi_content_mapping_receipt_proof.v1\n")
                .unwrap()
        )
        .unwrap(),
        expected
    );
    assert!(mimi_content_mapping_receipt_signature_bytes(&expected).is_err());
    let mut changed = receipt;
    changed["x_provider"] = json!("example");
    assert!(mimi_content_mapping_receipt_signature_bytes(&changed).is_err());
    changed.as_object_mut().unwrap().remove("x_provider");
    changed["mapped_operation"] = json!("other");
    assert_ne!(
        bytes,
        mimi_content_mapping_receipt_signature_bytes(&changed).unwrap()
    );
}

const EVENT: &str = "ak:event:Aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa";
const DIGEST: &str = "sha256:1111111111111111111111111111111111111111111111111111111111111111";

fn identifier_query_request_value() -> Value {
    json!({
        "identifiers": [{"kind": "handle", "identifier_commitment": DIGEST}],
        "requester_id": "ak:did_core:web:provider.example",
        "privacy_profile": "private_identifier_query"
    })
}

#[test]
fn identifier_query_request_rejects_proofs_and_unknown_members() {
    let value = identifier_query_request_value();
    let body: MimiIdentifierQueryRequestBody = serde_json::from_value(value.clone()).unwrap();
    body.validate().unwrap();
    assert_eq!(serde_json::to_value(&body).unwrap(), value);

    let mut unknown = value.clone();
    unknown["unregistered"] = json!(true);
    assert!(serde_json::from_value::<MimiIdentifierQueryRequestBody>(unknown).is_err());
    let mut empty = value;
    empty["identifiers"] = json!([]);
    assert!(serde_json::from_value::<MimiIdentifierQueryRequestBody>(empty).is_err());
    let mut empty_proofs = identifier_query_request_value();
    empty_proofs["proofs"] = json!([]);
    assert!(serde_json::from_value::<MimiIdentifierQueryRequestBody>(empty_proofs).is_err());
}

#[test]
fn proxy_download_request_preserves_opaque_and_typed_asset_refs() {
    for asset_ref in [
        "provider-download-1",
        &arkret_wire::BlobRef::from_sha256([0x5d; 32]).to_string(),
    ] {
        let value = json!({
            "asset_ref": asset_ref,
            "requester_id": "ak:did_core:web:provider.example",
            "ohttp_context": {"context_id": "relay-1", "request_digest": DIGEST}
        });
        let body: MimiProxyDownloadRequestBody = serde_json::from_value(value.clone()).unwrap();
        assert_eq!(serde_json::to_value(&body).unwrap(), value);
    }
    let invalid = json!({
        "asset_ref": "",
        "requester_id": "ak:did_core:web:provider.example"
    });
    assert!(serde_json::from_value::<MimiProxyDownloadRequestBody>(invalid).is_err());
}

fn sender() -> Value {
    json!({
        "kind": "account",
        "account_id": {
            "principal_id": "ak:did_core:webvh:z6mksender",
            "station_id": "ak:did_core:web:station.example"
        }
    })
}

fn submit_body_value() -> Value {
    json!({
        "event_submission": {"event":{
            "event_id": EVENT, "kind":"ak.message.create",
            "scope_ref":{"kind":"realm","realm_id":"ak:realm:Aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa"},
            "actor_id":sender(),"created_at":"2026-09-16T00:00:00.000Z","payload":{}
        }},
        "mls_group_id": "QjKOSorlqs3IquY7OikTUTy_Z0mMiL0X2mK4jAOT4R4"
    })
}

fn submit_outcome_value() -> Value {
    json!({
        "delivery": {
            "status": "partial",
            "delivered_to_ids": ["ak:did_core:web:provider.example"]
        },
        "rejections": [{
            "reason_code": "consent_missing",
            "target_ref": "ak:did_core:web:other.example",
            "retry_after_ms": 500
        }],
        "content_mapping_receipt": {
            "receipt_kind": "content_mapping_receipt",
            "profile": "ak.profile.mimi_interop.v1",
            "mimi_room_uri": "mimi://provider.example/rooms/example",
            "source_format": "application/mimi-content",
            "target_format": "ak.message.create",
            "original_envelope_digest": DIGEST,
            "mapped_operation": "example",
            "mapped_event_id": EVENT,
            "proof": {
                "verification_method": "did:web:provider.example#notary-key",
                "payload_digest": DIGEST,
                "created_at": "2026-07-11T00:00:00.000Z",
                "signature": "AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA"
            }
        }
    })
}

#[test]
fn submit_request_round_trips_in_schema_property_order() {
    let body: MimiSubmitMessageRequestBody = serde_json::from_value(submit_body_value()).unwrap();
    assert_eq!(serde_json::to_value(&body).unwrap(), submit_body_value());
}

#[test]
fn resolution_dictionary_must_be_omitted_instead_of_empty_or_null() {
    for supplied in [Value::Null, json!([]), json!([{}, {}, {}])] {
        let mut request = submit_body_value();
        request["producer_service_resolution"] = supplied;
        assert!(serde_json::from_value::<MimiSubmitMessageRequestBody>(request).is_err());
    }
}

#[test]
fn only_original_submission_is_required_for_a_local_device() {
    let mut missing = submit_body_value();
    missing.as_object_mut().unwrap().remove("event_submission");
    assert!(
        serde_json::from_value::<MimiSubmitMessageRequestBody>(missing).is_err(),
        "event_submission must be required"
    );
    let mut minimal = submit_body_value();
    let object = minimal.as_object_mut().unwrap();
    for member in ["mls_group_id"] {
        object.remove(member);
    }
    let body: MimiSubmitMessageRequestBody = serde_json::from_value(minimal.clone()).unwrap();
    assert_eq!(serde_json::to_value(&body).unwrap(), minimal);
}

/// The room's group id is the Arkret scope derivation, so a
/// provider-chosen name has no spelling that parses at all -- there is
/// nothing left for a runtime guard to catch.
#[test]
fn a_provider_chosen_group_name_does_not_parse() {
    for offered in ["mimi-group-1", "ak:realm:borrowed", ""] {
        let mut foreign = submit_body_value();
        foreign
            .as_object_mut()
            .unwrap()
            .insert("mls_group_id".to_owned(), json!(offered));
        assert!(
            serde_json::from_value::<MimiSubmitMessageRequestBody>(foreign).is_err(),
            "{offered} must not parse as an mls_group_id"
        );
    }
}

#[test]
fn submit_request_rejects_unknown_members() {
    let mut extended = submit_body_value();
    extended
        .as_object_mut()
        .unwrap()
        .insert("plaintext".to_owned(), json!("hello"));
    assert!(serde_json::from_value::<MimiSubmitMessageRequestBody>(extended).is_err());
}

#[test]
fn submit_outcome_round_trips_in_schema_property_order() {
    let outcome: MimiSubmitMessageResponseBody =
        serde_json::from_value(submit_outcome_value()).unwrap();
    assert_eq!(outcome.delivery.status, MimiDeliveryStatus::Partial);
    assert_eq!(outcome.rejections.len(), 1);
    outcome.validate().unwrap();
    assert_eq!(
        serde_json::to_value(&outcome).unwrap(),
        submit_outcome_value()
    );
}

#[test]
fn accepted_delivery_requires_a_receipt_and_rejection_omits_it() {
    let mut echoed = submit_outcome_value();
    echoed["event_id"] = json!(EVENT);
    assert!(serde_json::from_value::<MimiSubmitMessageResponseBody>(echoed).is_err());

    let mut missing = submit_outcome_value();
    missing.as_object_mut().unwrap().remove("delivery");
    assert!(serde_json::from_value::<MimiSubmitMessageResponseBody>(missing).is_err());

    for (status, valid) in [("accepted", false), ("partial", false), ("rejected", true)] {
        let outcome: MimiSubmitMessageResponseBody =
            serde_json::from_value(json!({"delivery": {"status": status}})).unwrap();
        assert_eq!(outcome.validate().is_ok(), valid);
    }
}

#[test]
fn accepted_and_rejected_never_carry_the_other_branch_evidence() {
    let mut accepted = submit_outcome_value();
    accepted["delivery"]
        .as_object_mut()
        .unwrap()
        .insert("status".to_owned(), json!("accepted"));
    let outcome: MimiSubmitMessageResponseBody = serde_json::from_value(accepted).unwrap();
    assert!(outcome.validate().is_err());

    let mut rejected = submit_outcome_value();
    rejected["delivery"]
        .as_object_mut()
        .unwrap()
        .insert("status".to_owned(), json!("rejected"));
    let outcome: MimiSubmitMessageResponseBody = serde_json::from_value(rejected).unwrap();
    assert!(outcome.validate().is_err());
}

fn identifier_outcome_value() -> Value {
    json!({
        "matches": [{
            "identifier_commitment": DIGEST,
            "matched": true,
            "mimi_uri": "mimi://provider.example",
            "subject_id": "ak:did_core:web:provider.example"
        }]
    })
}

#[test]
fn identifier_outcome_round_trips_and_rejects_retired_proofs() {
    let outcome: MimiIdentifierQueryResponseBody =
        serde_json::from_value(identifier_outcome_value()).unwrap();
    assert_eq!(outcome.matches.len(), 1);
    assert_eq!(
        serde_json::to_value(&outcome).unwrap(),
        identifier_outcome_value()
    );

    let mut invalid = identifier_outcome_value();
    invalid["proofs"] = json!([]);
    assert!(serde_json::from_value::<MimiIdentifierQueryResponseBody>(invalid).is_err());
}

#[test]
fn identifier_outcome_rejects_retired_has_more() {
    let mut obsolete = identifier_outcome_value();
    obsolete["has_more"] = serde_json::json!(false);
    assert!(serde_json::from_value::<MimiIdentifierQueryResponseBody>(obsolete).is_err());
}

fn proxy_outcome_value() -> Value {
    json!({
        "download_ref": "provider-download-1",
        "download_request_headers": { "content-type": "application/octet-stream" },
        "expires_at": "2026-09-16T00:05:00.000Z"
    })
}

#[test]
fn proxy_download_outcome_round_trips_in_schema_property_order() {
    let outcome: MimiProxyDownloadResponseBody =
        serde_json::from_value(proxy_outcome_value()).unwrap();
    assert_eq!(outcome.download_ref.as_str(), "provider-download-1");
    assert_eq!(outcome.download_request_headers.len(), 1);
    assert!(outcome.expires_at.is_some());
    assert_eq!(
        serde_json::to_value(&outcome).unwrap(),
        proxy_outcome_value()
    );
}

#[test]
fn download_ref_is_the_only_required_proxy_member() {
    let mut missing = proxy_outcome_value();
    missing.as_object_mut().unwrap().remove("download_ref");
    assert!(serde_json::from_value::<MimiProxyDownloadResponseBody>(missing).is_err());

    let minimal = json!({ "download_ref": "provider-download-1" });
    let outcome: MimiProxyDownloadResponseBody = serde_json::from_value(minimal.clone()).unwrap();
    assert_eq!(serde_json::to_value(&outcome).unwrap(), minimal);

    let mut empty_ref = proxy_outcome_value();
    empty_ref
        .as_object_mut()
        .unwrap()
        .insert("download_ref".to_owned(), json!(""));
    assert!(serde_json::from_value::<MimiProxyDownloadResponseBody>(empty_ref).is_err());
}

#[test]
fn proxy_download_header_values_are_non_empty_and_timestamps_canonical() {
    let mut empty_header = proxy_outcome_value();
    empty_header["download_request_headers"]
        .as_object_mut()
        .unwrap()
        .insert("content-type".to_owned(), json!(""));
    assert!(serde_json::from_value::<MimiProxyDownloadResponseBody>(empty_header).is_err());

    let mut loose = proxy_outcome_value();
    loose
        .as_object_mut()
        .unwrap()
        .insert("expires_at".to_owned(), json!("2026-09-16T00:05:00Z"));
    assert!(serde_json::from_value::<MimiProxyDownloadResponseBody>(loose).is_err());
}

#[test]
fn a_sender_actor_id_is_a_complete_actor_identity() {
    let body: MimiSubmitMessageRequestBody = serde_json::from_value(submit_body_value()).unwrap();
    assert_eq!(
        body.event_submission.event.actual_signer().as_account_id(),
        Some(&AccountId::new(
            DidCoreId::new("ak:did_core:webvh:z6mksender").unwrap(),
            DidCoreId::new("ak:did_core:web:station.example").unwrap(),
        ))
    );
}
