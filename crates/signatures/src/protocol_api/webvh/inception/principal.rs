use super::*;

/// Build a same-DID principal transition that explicitly replaces the
/// effective WebVH `portable` value. Enabling portability authorizes only a
/// later successor; it never authorizes a relocation in this transition.
pub fn prepare_principal_portability_update(
    input: &PrincipalRotationInput<'_>,
    portable: bool,
) -> Result<PreparedPrincipalRotation, WebvhInceptionError> {
    let current_root_public_key_multibase = encode_ed25519_pubkey_multibase(
        &SigningKey::from_bytes(input.current_root_seed)
            .verifying_key()
            .to_bytes(),
    );
    validate_principal_did_document_profile(
        input.did,
        input.state,
        &[
            current_root_public_key_multibase.as_str(),
            input.next_root_public_key_multibase,
        ],
    )?;
    prepare_principal_rotation_inner(input, Some(portable))
}

/// Build the first post-create Agent DID update. The complete
/// accepted inception is verified, its controller delegation is retained,
/// and exactly one PCR service binding is added from the create-locked tuple.
pub fn prepare_agent_binding_update(
    input: &AgentBindingUpdateInput<'_>,
) -> Result<PreparedPrincipalRotation, WebvhInceptionError> {
    if input.previous_entries.len() != 1 {
        return Err(WebvhInceptionError::InvalidProof(
            "Agent PCR binding must be the first update after inception".to_owned(),
        ));
    }
    let inception = &input.previous_entries[0];
    let inception_state = inception.get("state").ok_or_else(|| {
        WebvhInceptionError::InvalidProof("Agent inception is missing its DID document".to_owned())
    })?;
    let inception_root = inception
        .pointer("/parameters/updateKeys/0")
        .and_then(Value::as_str)
        .ok_or_else(|| {
            WebvhInceptionError::InvalidProof(
                "Agent inception is missing its active root".to_owned(),
            )
        })?;
    validate_agent_did_document_profile(input.did, inception_state, &[inception_root])?;
    if inception_state
        .get("service")
        .and_then(Value::as_array)
        .is_none_or(|services| services.len() != 2)
        || inception_state
            .pointer("/service/1/serviceEndpoint/controller_did")
            .and_then(Value::as_str)
            != Some(input.controller_principal_id.as_str())
    {
        return Err(WebvhInceptionError::InvalidProof(
            "Agent inception does not contain the expected controller-only delegation".to_owned(),
        ));
    }
    let service_endpoint = inception_state
        .pointer("/service/0/serviceEndpoint")
        .and_then(Value::as_str)
        .ok_or_else(|| {
            WebvhInceptionError::InvalidProof("Agent inception has no Station endpoint".to_owned())
        })?;
    let state = agent_document_value(
        input.did,
        service_endpoint,
        input.controller_principal_id,
        Some(AgentPcrBinding {
            realm_id: input.principal_control_realm_id,
            controller_principal_id: input.controller_principal_id,
            requested_scope_digest: input.requested_scope_digest,
        }),
    )?;
    let current_root_public_key_multibase = encode_ed25519_pubkey_multibase(
        &SigningKey::from_bytes(input.current_root_seed)
            .verifying_key()
            .to_bytes(),
    );
    validate_agent_did_document_profile(
        input.did,
        &state,
        &[
            current_root_public_key_multibase.as_str(),
            input.next_root_public_key_multibase,
        ],
    )?;
    prepare_principal_rotation_inner(
        &PrincipalRotationInput {
            did: input.did,
            local_id: input.local_id,
            previous_entries: input.previous_entries,
            version_created_at: input.version_created_at,
            current_root_seed: input.current_root_seed,
            next_root_public_key_multibase: input.next_root_public_key_multibase,
            state: &state,
        },
        None,
    )
}

pub(super) fn prepare_principal_rotation_inner(
    input: &PrincipalRotationInput<'_>,
    portable: Option<bool>,
) -> Result<PreparedPrincipalRotation, WebvhInceptionError> {
    let did = Did::new(input.did.to_owned())
        .map_err(|error| WebvhInceptionError::InvalidDid(error.to_string()))?;
    if did.method() != "webvh" {
        return Err(WebvhInceptionError::InvalidDid(
            "principal rotation requires did:webvh".to_owned(),
        ));
    }
    let local_id = normalize_local_id(input.local_id).ok_or(WebvhInceptionError::InvalidLocalId)?;
    if !input.did.ends_with(&format!(":{local_id}")) {
        return Err(WebvhInceptionError::InvalidDid(
            "local_id does not match the principal DID".to_owned(),
        ));
    }
    let (previous_entry, activated_roots, _) =
        validate_principal_rotation_history(input.did, input.previous_entries)?;
    let previous_version_id = previous_entry
        .get("versionId")
        .and_then(Value::as_str)
        .ok_or_else(|| {
            WebvhInceptionError::InvalidProof(
                "previous principal entry is missing versionId".to_owned(),
            )
        })?;
    let (previous_sequence, _) = previous_version_id.split_once('-').ok_or_else(|| {
        WebvhInceptionError::InvalidProof(
            "previous principal entry has malformed versionId".to_owned(),
        )
    })?;
    let sequence = previous_sequence
        .parse::<u64>()
        .ok()
        .filter(|value| {
            *value > 0 && !(previous_sequence.len() > 1 && previous_sequence.starts_with('0'))
        })
        .and_then(|value| value.checked_add(1))
        .ok_or_else(|| {
            WebvhInceptionError::InvalidProof(
                "previous principal entry sequence cannot advance".to_owned(),
            )
        })?;
    let parameters = previous_entry
        .get("parameters")
        .and_then(Value::as_object)
        .ok_or_else(|| {
            WebvhInceptionError::InvalidProof(
                "previous principal entry is missing parameters".to_owned(),
            )
        })?;
    if parameters.get("method").and_then(Value::as_str) != Some(WEBVH_METHOD_VERSION) {
        return Err(WebvhInceptionError::InvalidProof(
            "previous principal entry has unsupported method".to_owned(),
        ));
    }
    let scid = parameters
        .get("scid")
        .and_then(Value::as_str)
        .filter(|value| input.did.split(':').nth(2) == Some(*value))
        .ok_or_else(|| {
            WebvhInceptionError::InvalidProof(
                "previous principal entry SCID does not match DID".to_owned(),
            )
        })?;
    let current_signing = SigningKey::from_bytes(input.current_root_seed);
    let current_root_public_key_multibase =
        encode_ed25519_pubkey_multibase(&current_signing.verifying_key().to_bytes());
    if current_root_public_key_multibase == input.next_root_public_key_multibase {
        return Err(WebvhInceptionError::InvalidProof(
            "current and next root keys must be distinct".to_owned(),
        ));
    }
    if activated_roots.contains(input.next_root_public_key_multibase) {
        return Err(WebvhInceptionError::InvalidProof(
            "next principal root was already activated and cannot be reused".to_owned(),
        ));
    }
    let current_commitment = webvh_next_key_hash(&current_root_public_key_multibase)?;
    let previous_next_hashes = parameters
        .get("nextKeyHashes")
        .and_then(Value::as_array)
        .ok_or_else(|| {
            WebvhInceptionError::InvalidProof(
                "previous principal entry is missing nextKeyHashes".to_owned(),
            )
        })?;
    if previous_next_hashes.len() != 1
        || previous_next_hashes[0].as_str() != Some(current_commitment.as_str())
    {
        return Err(WebvhInceptionError::InvalidProof(
            "current root was not uniquely precommitted by the previous entry".to_owned(),
        ));
    }
    let next_root_key_hash = webvh_next_key_hash(input.next_root_public_key_multibase)?;
    // Preserve the protocol's millisecond cut: truncating an Agent binding
    // to seconds can put it before the already accepted PCR genesis.
    let version_created_at = input
        .version_created_at
        .utc_datetime()
        .strftime("%Y-%m-%dT%H:%M:%S%.3fZ")
        .to_string();
    let previous_version_time = previous_entry
        .get("versionTime")
        .and_then(Value::as_str)
        .and_then(|value| value.parse::<Timestamp>().ok())
        .expect("validated history head has a versionTime");
    let canonical_version_time = version_created_at
        .parse::<Timestamp>()
        .expect("canonical RFC3339 timestamp parses");
    if canonical_version_time <= previous_version_time {
        return Err(WebvhInceptionError::InvalidProof(
            "principal rotation versionTime must be later than the previous entry".to_owned(),
        ));
    }
    let mut log_entry = json!({
        "versionId": previous_version_id,
        "versionTime": version_created_at,
        "parameters": {
            "scid": scid,
            "method": WEBVH_METHOD_VERSION,
            "updateKeys": [current_root_public_key_multibase],
            "nextKeyHashes": [next_root_key_hash],
        },
        "state": input.state,
    });
    if let Some(portable) = portable {
        log_entry["parameters"]["portable"] = Value::Bool(portable);
    }
    let version_hash = sha256_multihash_base58btc(&canonical_bytes(&strip_for_hash(
        &log_entry,
        previous_version_id,
    ))?);
    let version_id = format!("{sequence}-{version_hash}");
    if let Value::Object(properties) = &mut log_entry {
        properties.insert("versionId".to_owned(), Value::String(version_id.clone()));
    }
    let current_root_verification_method =
        did_key_verification_method(&current_root_public_key_multibase);
    let proof = build_proof(
        &log_entry,
        &current_signing,
        &current_root_public_key_multibase,
    )?;
    if let Value::Object(properties) = &mut log_entry {
        properties.insert("proof".to_owned(), Value::Array(vec![proof]));
    }
    verify_constructed_webvh_proof(&log_entry).map_err(WebvhInceptionError::InvalidProof)?;
    let previous_event_digest = Hash::new(
        arkret_canonical::canonical::canonical_sha256(previous_entry)
            .map_err(|error| WebvhInceptionError::Canonical(error.to_string()))?,
    )
    .map_err(|error| WebvhInceptionError::Canonical(error.to_string()))?;
    let submit_body = did_submit_body(
        input.did,
        sequence,
        Some(previous_event_digest),
        log_entry.clone(),
    )?;

    Ok(PreparedPrincipalRotation {
        did: did.to_string(),
        local_id,
        version_created_at,
        previous_version_id: previous_version_id.to_owned(),
        version_id,
        log_entry,
        submit_body,
        current_root_public_key_multibase,
        current_root_verification_method,
        next_root_public_key_multibase: input.next_root_public_key_multibase.to_owned(),
        next_root_key_hash,
    })
}
