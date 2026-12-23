//! Verify independent Realm actor native identity and control possession.
use arkret_canonical::Timestamp;
use arkret_models_applet::RealmActorCreatePayload;
use arkret_wire::{DetachedSignatureContext, ErrorCode};

use crate::{DidVerificationRelationship, Result};
fn rejected(code: ErrorCode, message: &str) -> crate::IdentityError {
    arkret_wire::WireError::Protocol(format!("{}: {message}", code.as_str())).into()
}
pub fn verify_realm_actor_initial_resolution(
    payload: &RealmActorCreatePayload,
    accepted_at: Timestamp,
) -> Result<crate::W3cDidDocument> {
    if !in_creation_window(
        payload.control_signature.created_at,
        accepted_at,
        payload.expires_at,
    ) {
        return Err(rejected(
            ErrorCode::SignatureInvalid,
            "Realm actor creation proof has expired",
        ));
    }
    verify_realm_actor_creation_identity(payload, accepted_at)
}

fn in_creation_window(issued: Timestamp, accepted: Timestamp, expires: Timestamp) -> bool {
    issued <= accepted
        && accepted < expires
        && expires.as_millisecond() - issued.as_millisecond() <= 86_400_000
}

/// Verify a historical original at its accepted cut. Every first admission
/// must use [verify_realm_actor_initial_resolution], including offline approvals.
pub fn verify_realm_actor_creation_identity(
    payload: &RealmActorCreatePayload,
    accepted_at: Timestamp,
) -> Result<crate::W3cDidDocument> {
    payload.validate()?;
    let did = &payload.initial_resolution.did;
    let (receipt, entries, witnesses) = payload.method_history_evidence.webvh_material();
    crate::verify_realm_actor_native_history(
        &payload.actor_id,
        &payload.initial_resolution,
        entries,
        &payload.control_method_kid,
        accepted_at,
    )?;
    let verified = crate::verify_did_webvh_v1_chain_and_witness_records(did, entries, witnesses)
        .map_err(|error| {
            rejected(
                ErrorCode::SignatureInvalid,
                &format!("managed Principal native history does not verify: {error}",),
            )
        })?;
    let terminal = verified.log.raw_entries.last().ok_or_else(|| {
        rejected(
            ErrorCode::SignatureInvalid,
            "managed Principal native history has no terminal entry",
        )
    })?;
    if verified.log.head_version_id != payload.initial_resolution.version_id
        || arkret_canonical::canonical_sha256(terminal)?
            != payload.initial_resolution.method_history_head
    {
        return Err(rejected(
            ErrorCode::SignatureInvalid,
            "managed Principal native terminal differs from its original resolution",
        ));
    }
    let effective = arkret_signatures::webvh::validate_webvh_history_at(did, entries, accepted_at)
        .map_err(|error| {
            rejected(
                ErrorCode::SignatureInvalid,
                &format!("managed Principal original effective history does not verify: {error}",),
            )
        })?;
    // Managed Principals carry an independent operational controller. Human
    // identity-anchor document restrictions do not apply, but no history root
    // may appear in any of their operational DID documents.
    let roots = entries
        .iter()
        .filter_map(|entry| {
            entry
                .pointer("/parameters/updateKeys")
                .and_then(serde_json::Value::as_array)
        })
        .flatten()
        .filter_map(serde_json::Value::as_str)
        .collect::<Vec<_>>();
    for entry in entries {
        let state = entry.get("state").ok_or_else(|| {
            rejected(
                ErrorCode::SignatureInvalid,
                "managed Principal history omits its document",
            )
        })?;
        let document: crate::W3cDidDocument = serde_json::from_value(state.clone())?;
        document.validate()?;
        let encoded = serde_json::to_string(state)?;
        if roots.iter().any(|root| encoded.contains(root)) {
            return Err(rejected(
                ErrorCode::SignatureInvalid,
                "managed Principal operational document exposes a history root",
            ));
        }
    }
    if effective.version_id != payload.initial_resolution.version_id {
        return Err(rejected(
            ErrorCode::SignatureInvalid,
            "managed Principal initial resolution was not effective at its original acceptance",
        ));
    }
    let document: crate::W3cDidDocument = serde_json::from_value(verified.log.head_state)?;
    if arkret_models_identity::normalized_did_document_digest(&document)? != receipt.document_digest
    {
        return Err(rejected(
            ErrorCode::SignatureInvalid,
            "managed Principal method receipt names a different original document",
        ));
    }
    let first = verified.log.entries.first().ok_or_else(|| {
        rejected(
            ErrorCode::SignatureInvalid,
            "managed Principal native history has no inception",
        )
    })?;
    let complete = arkret_models_identity::ResolutionMethodEvidenceBoundary {
        from_method_history_head: arkret_canonical::canonical_sha256(&entries[0])?,
        from_version_id: first.version_id.clone(),
        to_method_history_head: payload.initial_resolution.method_history_head.clone(),
        to_version_id: payload.initial_resolution.version_id.clone(),
    };
    crate::service_resolution_evidence::verify_webvh_history(
        did,
        &document,
        &complete,
        receipt,
        entries,
        witnesses,
        (
            &payload.initial_resolution.method_history_head,
            &payload.initial_resolution.version_id,
        ),
    )
    .map_err(|error| {
        rejected(
            ErrorCode::SignatureInvalid,
            &format!("managed Principal original method receipt does not verify: {error}",),
        )
    })?;
    if verified.log.active_update_keys.len() != 1
        || entries
            .iter()
            .rev()
            .find_map(|entry| {
                entry
                    .pointer("/parameters/nextKeyHashes")
                    .and_then(serde_json::Value::as_array)
            })
            .is_none_or(|keys| keys.len() != 1)
    {
        return Err(rejected(
            ErrorCode::SignatureInvalid,
            "Realm actor requires one active and one committed next native update key",
        ));
    }
    crate::validate_verification_method_relationship(
        &document,
        &payload.control_method_kid,
        &document.id,
        DidVerificationRelationship::AssertionMethod,
    )
    .map_err(|error| rejected(ErrorCode::SignatureInvalid, &error.to_string()))?;
    let key = crate::public_key_material_from_document(&document, &payload.control_method_kid)
        .map_err(|error| rejected(ErrorCode::SignatureInvalid, &error.to_string()))?;
    let control_bytes = key
        .ed25519_bytes()
        .map_err(|error| rejected(ErrorCode::SignatureInvalid, &error.to_string()))?;
    let control_multibase = arkret_canonical::ed25519_pubkey_to_did_key_multibase(&control_bytes);
    let commitment = arkret_signatures::webvh::webvh_next_key_hash_value(&control_multibase);
    if roots.iter().any(|root| *root == control_multibase)
        || entries
            .iter()
            .filter_map(|entry| {
                entry
                    .pointer("/parameters/nextKeyHashes")
                    .and_then(serde_json::Value::as_array)
            })
            .flatten()
            .any(|value| value.as_str() == Some(commitment.as_str()))
    {
        return Err(rejected(
            ErrorCode::SignatureInvalid,
            "Realm actor control key must be distinct from native update keys and commitments",
        ));
    }
    arkret_signatures::detached_object::verify_detached_object_signature(
        &payload.control_signature,
        &payload.creation_transcript(),
        DetachedSignatureContext::RealmActorCreation,
        &key,
    )
    .map_err(|error| rejected(ErrorCode::SignatureInvalid, &error.to_string()))?;
    if !arkret_wire::ProtocolTimeToleranceScenario::ActorControl
        .accepts_at(payload.control_signature.created_at, accepted_at)
    {
        return Err(rejected(
            ErrorCode::SignatureInvalid,
            "Realm actor creation proof is outside its validity interval",
        ));
    }
    crate::validate_realm_actor_content_backup_recipient_for_actor(
        &payload.actor_id,
        &payload.recovery.content_backup_recipient,
        &document,
    )?;
    Ok(document)
}

/// Verify normal control rotation without granting Realm authority. The caller
/// still checks the old-method Event signature, current CAS and live native head.
pub fn verify_realm_actor_control_successor(
    actor: &arkret_wire::ActorId,
    current: &arkret_models_identity::PrincipalResolutionProjection,
    current_method: &arkret_wire::DidUrl,
    payload: &arkret_models_applet::RealmActorControlUpdatePayload,
    accepted_at: Timestamp,
) -> Result<crate::W3cDidDocument> {
    let invalid = |message: &str| rejected(ErrorCode::SignatureInvalid, message);
    payload.method_history_evidence.validate_shape()?;
    let (receipt, entries, witnesses) = payload.method_history_evidence.webvh_material();
    let document = crate::verify_realm_actor_native_history(
        actor,
        &payload.next_resolution,
        entries,
        &payload.next_control_method_kid,
        accepted_at,
    )?;
    let anchor = entries
        .iter()
        .find(|entry| {
            entry.get("versionId").and_then(serde_json::Value::as_str)
                == Some(current.version_id.as_str())
        })
        .ok_or_else(|| invalid("control successor omits the accepted native anchor"))?;
    if Some(&arkret_wire::project_did_to_core_id(&current.did)?) != actor.signing_principal_id()
        || arkret_canonical::canonical_sha256(anchor)? != current.method_history_head
        || payload.next_method_signature.verification_method != payload.next_control_method_kid
        || !arkret_wire::ProtocolTimeToleranceScenario::ActorNextMethod
            .accepts_at(payload.next_method_signature.created_at, accepted_at)
    {
        return Err(invalid(
            "control successor anchor or possession signature differs",
        ));
    }
    let previous: crate::W3cDidDocument = serde_json::from_value(anchor["state"].clone())?;
    if previous.id != current.did {
        return Err(invalid("accepted native anchor DID differs"));
    }
    let old_key = crate::public_key_material_from_document(&previous, current_method)
        .map_err(|error| invalid(&error.to_string()))?;
    crate::validate_verification_method_relationship(
        &document,
        current_method,
        &document.id,
        DidVerificationRelationship::AssertionMethod,
    )
    .map_err(|error| invalid(&error.to_string()))?;
    let retained_key = crate::public_key_material_from_document(&document, current_method)
        .map_err(|error| invalid(&error.to_string()))?;
    if old_key
        .ed25519_bytes()
        .map_err(|error| invalid(&error.to_string()))?
        != retained_key
            .ed25519_bytes()
            .map_err(|error| invalid(&error.to_string()))?
    {
        return Err(invalid(
            "normal rotation must retain the old valid control method until acceptance",
        ));
    }
    crate::service_resolution_evidence::verify_webvh_history(
        &payload.next_resolution.did,
        &document,
        payload.method_history_evidence.boundary(),
        receipt,
        entries,
        witnesses,
        (
            &payload.next_resolution.method_history_head,
            &payload.next_resolution.version_id,
        ),
    )?;
    let transcript = arkret_models_applet::RealmActorControlAcceptanceTranscript {
        actor_id: actor.clone(),
        expected_commit_id: payload.expected_commit_id.clone(),
        next_resolution: payload.next_resolution.clone(),
        method_history_evidence: payload.method_history_evidence.clone(),
        next_control_method_kid: payload.next_control_method_kid.clone(),
    };
    let next_key =
        crate::public_key_material_from_document(&document, &payload.next_control_method_kid)
            .map_err(|error| invalid(&error.to_string()))?;
    arkret_signatures::detached_object::verify_detached_object_signature(
        &payload.next_method_signature,
        &transcript,
        DetachedSignatureContext::RealmActorControlAcceptance,
        &next_key,
    )
    .map_err(|error| invalid(&error.to_string()))?;
    Ok(document)
}

/// Verify the native-key handover and the receiving Service's acceptance.
/// Locked manager/control revisions, registration and governance permission
/// remain obligations of the accepting Realm transaction.
#[allow(clippy::too_many_arguments)]
pub fn verify_realm_actor_manager_successor(
    actor: &arkret_wire::ActorId,
    applet: &arkret_wire::AppletId,
    binding_control: &arkret_models_applet::RealmActorControlValue,
    current_control: &arkret_models_applet::RealmActorControlValue,
    previous_control_method: &arkret_wire::DidUrl,
    payload: &arkret_models_applet::RealmActorManagerChangePayload,
    service_document: &crate::W3cDidDocument,
    accepted_at: Timestamp,
) -> Result<crate::W3cDidDocument> {
    let invalid = |message: &str| rejected(ErrorCode::SignatureInvalid, message);
    payload.method_history_evidence.validate_shape()?;
    let (receipt, entries, witnesses) = payload.method_history_evidence.webvh_material();
    let current = &current_control.resolution;
    let document = crate::verify_realm_actor_native_history(
        actor,
        &payload.next_resolution,
        entries,
        &current_control.control_method_kid,
        accepted_at,
    )?;
    let anchor_index = entries
        .iter()
        .position(|entry| entry["versionId"].as_str() == Some(current.version_id.as_str()))
        .ok_or_else(|| invalid("manager handover omits the accepted control anchor"))?;
    let anchor = &entries[anchor_index];
    let binding_anchor = entries
        .iter()
        .take(anchor_index)
        .find(|entry| {
            entry["versionId"].as_str() == Some(binding_control.resolution.version_id.as_str())
        })
        .ok_or_else(|| invalid("new control must follow the previous manager binding"))?;
    let boundary = payload.method_history_evidence.boundary();
    if current.did != payload.next_resolution.did
        || current.did != binding_control.resolution.did
        || arkret_canonical::canonical_sha256(anchor)? != current.method_history_head
        || arkret_canonical::canonical_sha256(binding_anchor)?
            != binding_control.resolution.method_history_head
        || entries.len() < anchor_index + 3
        || payload.expected_generation == 0
        || payload.expected_generation.checked_add(1) != Some(payload.new_generation)
        || !arkret_wire::ProtocolTimeToleranceScenario::ActorNewService
            .accepts_at(payload.new_service_signature.created_at, accepted_at)
        || arkret_wire::project_did_to_core_id(&service_document.id)? != payload.new_service_id
        || Some(&payload.new_service_id) == actor.signing_principal_id()
    {
        return Err(invalid(
            "manager handover anchor, generations or Service differ",
        ));
    }
    let binding_document: crate::W3cDidDocument =
        serde_json::from_value(binding_anchor["state"].clone())?;
    let current_document: crate::W3cDidDocument = serde_json::from_value(anchor["state"].clone())?;
    let key_bytes = |doc: &crate::W3cDidDocument, method: &arkret_wire::DidUrl| {
        crate::public_key_material_from_document(doc, method)
            .map_err(|error| invalid(&error.to_string()))
            .and_then(|key| key.ed25519_bytes().map_err(crate::IdentityError::from))
    };
    let former_key = key_bytes(&binding_document, &binding_control.control_method_kid)?;
    let current_key = key_bytes(&current_document, &current_control.control_method_kid)?;
    let previous_key = key_bytes(&current_document, previous_control_method)?;
    if former_key == current_key
        || previous_key == current_key
        || key_bytes(&document, &current_control.control_method_kid)? != current_key
    {
        return Err(invalid(
            "manager handover must retain the independently accepted new control key",
        ));
    }
    for method in document.verification_methods.keys() {
        let method = arkret_wire::DidUrl::new(method.clone()).map_err(invalid)?;
        if key_bytes(&document, &method).is_ok_and(|key| key == former_key || key == previous_key) {
            return Err(invalid("manager handover retains a former control key"));
        }
    }
    // The prefix commitment is consumed by a transition signed with the old
    // holder's precommitted key; a subsequent transition consumes the receiving
    // holder's newly committed key. Merely changing the document is insufficient.
    let log = crate::verify_did_webvh_v1_chain(&payload.next_resolution.did, entries)?;
    let mut active = Vec::<String>::new();
    let mut next = Vec::<String>::new();
    let mut prefix_keys = std::collections::BTreeSet::new();
    let mut prefix_commitments = std::collections::BTreeSet::new();
    let mut rotations = 0;
    for (index, entry) in log.entries.iter().enumerate() {
        let previous = active.clone();
        if let Some(value) = entry.parameters.get("updateKeys") {
            active = serde_json::from_value(value.clone())?;
        }
        if let Some(value) = entry.parameters.get("nextKeyHashes") {
            next = serde_json::from_value(value.clone())?;
        }
        if index <= anchor_index {
            prefix_keys.extend(active.iter().cloned());
            prefix_commitments.extend(next.iter().cloned());
        } else if active != previous {
            rotations += 1;
        }
    }
    if rotations < 2
        || active.iter().any(|key| {
            prefix_keys.contains(key)
                || prefix_commitments
                    .contains(&arkret_signatures::webvh::webvh_next_key_hash_value(key))
        })
        || next
            .iter()
            .any(|commitment| prefix_commitments.contains(commitment))
    {
        return Err(invalid(
            "manager handover has not transferred active and next native update authority",
        ));
    }
    crate::service_resolution_evidence::verify_webvh_history(
        &payload.next_resolution.did,
        &document,
        boundary,
        receipt,
        entries,
        witnesses,
        (
            &payload.next_resolution.method_history_head,
            &payload.next_resolution.version_id,
        ),
    )?;
    crate::validate_verification_method_relationship(
        service_document,
        &payload.new_service_signature.verification_method,
        &service_document.id,
        DidVerificationRelationship::AssertionMethod,
    )
    .map_err(|error| invalid(&error.to_string()))?;
    let key = crate::public_key_material_from_document(
        service_document,
        &payload.new_service_signature.verification_method,
    )
    .map_err(|error| invalid(&error.to_string()))?;
    arkret_signatures::detached_object::verify_detached_object_signature(
        &payload.new_service_signature,
        &payload.acceptance_transcript(actor.clone(), applet.clone()),
        DetachedSignatureContext::RealmActorManagerAcceptance,
        &key,
    )
    .map_err(|error| invalid(&error.to_string()))?;
    crate::validate_realm_actor_content_backup_recipient_for_actor(
        actor,
        &payload.next_content_backup_recipient,
        &document,
    )?;
    Ok(document)
}

/// Bind a public archive recipient to an independently authenticated original DID document.
/// This checks no current manager, authorization, inventory or private-key custody.
pub fn validate_realm_actor_content_backup_recipient(
    document: &crate::W3cDidDocument,
    recipient: &arkret_models_crypto::RealmActorContentBackupRecipient,
) -> Result<()> {
    crate::realm_actor_content_backup::validate_recipient_document(recipient, document)
}

/// Read only the named X25519 agreement from an independently authenticated original.
pub fn realm_actor_content_backup_recipient_from_document(
    document: &crate::W3cDidDocument,
    key_agreement_ref: &arkret_wire::DidUrl,
) -> Result<arkret_models_crypto::RealmActorContentBackupRecipient> {
    let encoded = document
        .verification_methods
        .get(key_agreement_ref.as_str())
        .ok_or_else(|| {
            rejected(
                ErrorCode::SignatureInvalid,
                "archive agreement method is absent",
            )
        })?;
    let bytes = arkret_canonical::decode_multibase_base58btc(encoded)
        .map_err(|error| rejected(ErrorCode::SignatureInvalid, &error.to_string()))?;
    if bytes.len() != 34 || bytes[..2] != [0xec, 0x01] {
        return Err(rejected(
            ErrorCode::SignatureInvalid,
            "archive agreement must be canonical X25519 Multikey",
        ));
    }
    let recipient = arkret_models_crypto::RealmActorContentBackupRecipient {
        key_agreement_ref: key_agreement_ref.clone(),
        hpke_suite: arkret_models_crypto::ContentBackupRecipientHpkeSuite::AkHpkeX25519AeadChacha20poly1305V1,
        public_key_base64url: arkret_canonical::base64url_encode(&bytes[2..]),
    };
    validate_realm_actor_content_backup_recipient(document, &recipient)?;
    Ok(recipient)
}

#[test]
fn realm_actor_creation_window_is_exclusive_and_independent_of_authoring() {
    let at = |ms| Timestamp::from_millisecond(ms).unwrap();
    assert!(in_creation_window(at(60000), at(1800000), at(7200000)));
    assert!(in_creation_window(at(0), at(86399999), at(86400000)));
    assert!(!in_creation_window(at(0), at(86400000), at(86400000)));
    assert!(!in_creation_window(at(0), at(86400001), at(86400000)));
    assert!(!in_creation_window(at(0), at(1), at(86400001)));
    assert!(!in_creation_window(at(1), at(0), at(2)));
}

#[test]
fn realm_actor_creation_window_matches_applet_first_admissions() {
    use std::collections::BTreeMap;

    let fixture = arkret_schema_conformance::spec_json_artifact(
        "fixtures/applet-management-source-fixture.json",
    )
    .unwrap();
    let mut cases = BTreeMap::new();
    for case in fixture["cases"].as_array().unwrap() {
        let id = case["case_id"].as_str().unwrap();
        assert!(cases.insert(id, case).is_none(), "duplicate {id}");
    }
    let at = |ms| Timestamp::from_millisecond(ms).unwrap();
    for (id, expected_admission, submissions) in [
        ("last_millisecond", true, 1),
        ("expired", false, 4),
        ("expiry_race", false, 1),
        ("long_window", true, 1),
    ] {
        let case = cases[id];
        let expires = case["given"]["candidate"]["expires_at"].as_i64().unwrap();
        let steps = case["steps"].as_array().unwrap();
        let issued = if id == "long_window" {
            let request_end = case["given"]["authoring_request"]["expires_at"]
                .as_i64()
                .unwrap();
            let author = steps
                .iter()
                .find(|step| step["action"] == "author")
                .unwrap();
            let issued = author["at"].as_i64().unwrap();
            assert!(issued < request_end && request_end < expires);
            issued
        } else {
            0
        };
        let mut count = 0;
        for step in steps
            .iter()
            .filter(|step| step.get("committed_at").is_some())
        {
            let committed = step["committed_at"].as_i64().unwrap();
            if id == "long_window" {
                assert!(
                    committed
                        > case["given"]["authoring_request"]["expires_at"]
                            .as_i64()
                            .unwrap()
                );
            }
            let accepted = in_creation_window(at(issued), at(committed), at(expires));
            assert_eq!(accepted, expected_admission, "{id} at {committed}");
            assert_eq!(accepted, step["expect"].is_array(), "{id} result");
            count += 1;
        }
        assert_eq!(count, submissions, "{id} first admissions");
    }
}
