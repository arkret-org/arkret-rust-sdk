//! Service-endorsed Bot endpoint possession and successor acceptance.
use arkret_canonical::Timestamp;
use arkret_models_applet::{RealmActorCreatePayload, RealmActorUpdatePayload};
use arkret_wire::{DetachedSignatureContext, EventKind, ScopeRef};

use crate::{DidVerificationRelationship, Result};

fn invalid(message: &str) -> crate::IdentityError {
    crate::IdentityError::Protocol(message.into())
}

fn in_creation_window(issued: Timestamp, accepted: Timestamp, expires: Timestamp) -> bool {
    issued <= accepted
        && accepted < expires
        && expires.as_millisecond() - issued.as_millisecond() <= 86_400_000
}

/// The event kind is fixed by the payload being signed.
#[derive(Clone, Copy)]
pub enum RealmActorEndpointOperation<'a> {
    Create(&'a RealmActorCreatePayload),
    Update(&'a RealmActorUpdatePayload),
}

/// Strip the signatures which would otherwise make the possession input cyclic.
pub fn realm_actor_endpoint_possession_input(
    scope: &ScopeRef,
    operation: RealmActorEndpointOperation<'_>,
    device: &arkret_wire::DeviceId,
) -> Result<Vec<u8>> {
    if !matches!(scope, ScopeRef::RealmControl { .. }) {
        return Err(invalid("endpoint proof requires a Bot creation or update"));
    }
    let (kind, mut body) = match operation {
        RealmActorEndpointOperation::Create(value) => {
            (EventKind::RealmActorCreate, serde_json::to_value(value)?)
        }
        RealmActorEndpointOperation::Update(value) => {
            (EventKind::RealmActorUpdate, serde_json::to_value(value)?)
        }
    };
    let fields = body
        .as_object_mut()
        .ok_or_else(|| invalid("invalid endpoint payload"))?;
    fields.remove("new_service_acceptance_signature");
    let endpoints = fields
        .get_mut("active_endpoint_keys")
        .and_then(|keys| keys.as_array_mut())
        .ok_or_else(|| invalid("missing endpoints"))?;
    for key in endpoints {
        key.as_object_mut()
            .ok_or_else(|| invalid("invalid endpoint"))?
            .remove("possession_signature");
    }
    let mut bytes = b"ak.realm_actor_endpoint_possession.v1\n".to_vec();
    #[derive(serde::Serialize)]
    struct Transcript<'a> {
        scope_ref: &'a ScopeRef,
        kind: EventKind,
        device_id: &'a arkret_wire::DeviceId,
        payload: &'a serde_json::Value,
    }
    bytes.extend(arkret_canonical::canonical_json_bytes(&Transcript {
        scope_ref: scope,
        kind,
        device_id: device,
        payload: &body,
    })?);
    Ok(bytes)
}

fn verify_keys(
    scope: &ScopeRef,
    operation: RealmActorEndpointOperation<'_>,
    keys: &[arkret_models_applet::RealmActorEndpointKey],
) -> Result<()> {
    let mut signing = std::collections::BTreeSet::new();
    let mut hpke = std::collections::BTreeSet::new();
    for endpoint in keys {
        let key = arkret_signatures::proof::PublicKeyMaterial::Ed25519Multibase {
            value: endpoint
                .device_public_key_did
                .strip_prefix("did:key:")
                .ok_or_else(|| invalid("invalid endpoint key"))?
                .into(),
        };
        let input = realm_actor_endpoint_possession_input(scope, operation, &endpoint.device_id)?;
        if !signing.insert(&endpoint.device_public_key_did)
            || !hpke.insert(&endpoint.hpke_key)
            || !arkret_signatures::verify_detached_ed25519_signature(
                &key,
                &input,
                &endpoint.possession_signature,
            )
        {
            return Err(invalid("duplicate key or invalid endpoint possession"));
        }
    }
    Ok(())
}

pub fn verify_realm_actor_creation_identity(
    payload: &RealmActorCreatePayload,
    issued: Timestamp,
    accepted: Timestamp,
) -> Result<()> {
    payload.validate()?;
    if !in_creation_window(issued, accepted, payload.expires_at) {
        return Err(invalid("creation outside acceptance window"));
    }
    let realm_id = payload
        .creation_scope
        .realm_id()
        .ok_or_else(|| invalid("missing Realm"))?
        .clone();
    verify_keys(
        &ScopeRef::RealmControl { realm_id },
        RealmActorEndpointOperation::Create(payload),
        &payload.active_endpoint_keys,
    )
}

pub fn verify_realm_actor_update_keys(
    scope: &ScopeRef,
    payload: &RealmActorUpdatePayload,
) -> Result<()> {
    payload.validate()?;
    let keys = match payload {
        RealmActorUpdatePayload::Local {
            active_endpoint_keys: None,
            ..
        } => return Ok(()),
        RealmActorUpdatePayload::Local {
            active_endpoint_keys: Some(keys),
            ..
        }
        | RealmActorUpdatePayload::Transfer {
            active_endpoint_keys: keys,
            ..
        } => keys,
    };
    verify_keys(scope, RealmActorEndpointOperation::Update(payload), keys)
}

/// The caller must independently verify installation, grant and the registration at admission.
pub fn verify_realm_actor_manager_successor(
    actor: &arkret_wire::RealmActorId,
    current: &arkret_models_applet::RealmActorStateValue,
    current_commit: &arkret_wire::StreamCommitId,
    payload: &RealmActorUpdatePayload,
    service_document: &crate::W3cDidDocument,
) -> Result<()> {
    use arkret_models_applet::RealmActorStatusSetPayloadState as Status;
    let RealmActorUpdatePayload::Transfer {
        bot_id,
        expected_commit_id,
        new_service_id,
        next_control_generation,
        new_service_acceptance_signature: signature,
        ..
    } = payload
    else {
        return Err(invalid("missing service change"));
    };
    if bot_id != &actor.bot_id
        || expected_commit_id != current_commit
        || current.owner_status != Status::Paused
        || current.governance_status == Status::Retired
        || new_service_id == &current.service_id
        || current.control_generation.checked_add(1) != Some(*next_control_generation)
        || arkret_wire::project_did_to_core_id(&service_document.id)
            .ok()
            .as_ref()
            != Some(new_service_id)
    {
        return Err(invalid(
            "service transfer does not match the current Bot state",
        ));
    }
    verify_realm_actor_update_keys(
        &ScopeRef::RealmControl {
            realm_id: actor.realm_id.clone(),
        },
        payload,
    )?;
    crate::validate_verification_method_relationship(
        service_document,
        &signature.verification_method,
        &service_document.id,
        DidVerificationRelationship::AssertionMethod,
    )
    .map_err(|error| invalid(&error.to_string()))?;
    let key =
        crate::public_key_material_from_document(service_document, &signature.verification_method)
            .map_err(|error| invalid(&error.to_string()))?;
    arkret_signatures::detached_object::verify_detached_object_signature(
        signature,
        &payload
            .acceptance_transcript()
            .ok_or_else(|| invalid("missing transcript"))?,
        DetachedSignatureContext::RealmActorManagerAcceptance,
        &key,
    )
    .map_err(|error| invalid(&error.to_string()))?;
    Ok(())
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
