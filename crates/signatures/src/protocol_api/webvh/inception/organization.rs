use super::*;

/// Inputs for the first Agent DID update, published only after the
/// controller-authored PCR create has been accepted and its Realm id exists.
pub struct AgentBindingUpdateInput<'a> {
    pub did: &'a str,
    pub local_id: &'a str,
    pub previous_entries: &'a [Value],
    pub version_created_at: Timestamp,
    pub current_root_seed: &'a [u8; SECRET_KEY_LENGTH],
    pub next_root_public_key_multibase: &'a str,
    pub controller_principal_id: &'a DidCoreId,
    pub principal_control_realm_id: &'a arkret_wire::RealmId,
    pub requested_scope_digest: &'a Hash,
}

/// Inputs for a client-authored WebVH inception. The client supplies the DID
/// and update public keys plus the signed log proof; the server reconstructs
/// the exact inception entry, verifies the proof locally, and submits the typed
/// DID operation to coland.
pub struct SuppliedPrincipalInceptionInput<'a> {
    pub principal_endpoint: &'a Url,
    pub local_id: &'a str,
    pub also_known_as: &'a [String],
    pub version_created_at: &'a str,
    pub root_public_key_multibase: &'a str,
    pub next_root_public_key_multibase: &'a str,
    pub proof: Value,
}

#[derive(Debug, Clone)]
pub struct SubmittedInception {
    pub did: String,
    pub local_id: String,
    pub version_id: String,
    pub submit_body: DidOperationSubmitRequestBody,
    pub root_verification_method: String,
    pub root_public_key_multibase: String,
    pub next_root_public_key_multibase: String,
    pub next_root_key_hash: String,
    pub key_log_head: String,
    pub document_url: String,
    pub log_url: String,
    pub provider_id: String,
    pub did_document: Value,
    pub did_log: Vec<Value>,
}

/// Prepare a principal `did:webvh` inception entry using a borrowed cold root
/// seed and a caller-supplied next-generation public commitment.
pub fn prepare_principal_inception(
    input: &PrincipalInceptionInput<'_>,
) -> Result<PreparedPrincipalInception, WebvhInceptionError> {
    prepare_principal_inception_with_portability(input, false)
}

/// Publish an organization with an operational control key independent of its
/// native update keys. Registration is a separate challenge-bound ceremony.
pub fn prepare_organization_inception(
    input: &OrganizationInceptionInput<'_>,
) -> Result<PreparedPrincipalInception, WebvhInceptionError> {
    let control_key = encode_ed25519_pubkey_multibase(input.control_public_key);
    prepare_identity_inception(
        input.provider_endpoint,
        input.provider_endpoint,
        input.local_id,
        &[],
        input.version_created_at,
        input.root_seed,
        input.next_root_public_key_multibase,
        None,
        false,
        |did, _endpoint| {
            let method = format!("{did}#organization-control");
            Ok(json!({
                "@context": ["https://www.w3.org/ns/did/v1"], "id": did,
                "verificationMethod": [{"id": method, "type": "Multikey",
                    "controller": did, "publicKeyMultibase": control_key}],
                "authentication": [method], "capabilityInvocation": [method],
            }))
        },
        |did, document, roots| {
            let encoded = serde_json::to_string(document)
                .map_err(|error| WebvhInceptionError::Canonical(error.to_string()))?;
            if roots.iter().any(|root| encoded.contains(*root))
                || document.get("id").and_then(Value::as_str) != Some(did)
            {
                return Err(WebvhInceptionError::InvalidProof(
                    "organization control must be independent from history update keys".into(),
                ));
            }
            Ok(())
        },
    )
}

/// Prepare the PCR-independent Agent DID inception. The returned
/// operation is signed by controller-owned key material and contains no PCR
/// Realm id, so its accepted history head can safely be committed by create.
pub fn prepare_agent_inception(
    input: &AgentInceptionInput<'_>,
) -> Result<PreparedPrincipalInception, WebvhInceptionError> {
    prepare_identity_inception(
        input.principal_endpoint,
        input.principal_endpoint,
        input.local_id,
        &[],
        input.version_created_at,
        input.root_seed,
        input.next_root_public_key_multibase,
        None,
        false,
        |did, service_endpoint| {
            agent_document_value(did, service_endpoint, input.controller_principal_id, None)
        },
        validate_agent_did_document_profile,
    )
}

/// Prepare an Applet-managed Principal with its own operational controller
/// method. The method key is separate from both native history update keys;
/// neither an Agent delegation nor a Device is created by this inception.
pub fn prepare_realm_actor_inception(
    input: &RealmActorInceptionInput<'_>,
) -> Result<PreparedPrincipalInception, WebvhInceptionError> {
    let controller_key = encode_ed25519_pubkey_multibase(input.controller_public_key);
    arkret_models_crypto::validate_native_archive_recipient_public_key(&base64url_encode(
        input.content_backup_public_key,
    ))
    .map_err(|error| WebvhInceptionError::InvalidProof(error.to_string()))?;
    let mut archive_multikey = vec![0xec, 0x01];
    archive_multikey.extend_from_slice(input.content_backup_public_key);
    let archive_multikey = arkret_canonical::encode_multibase_base58btc(archive_multikey);
    prepare_identity_inception(
        input.principal_endpoint,
        input.principal_endpoint,
        input.local_id,
        &[],
        input.version_created_at,
        input.root_seed,
        input.next_root_public_key_multibase,
        None,
        true,
        |did, _endpoint| {
            let method = format!("{did}#managed-controller");
            let archive_method = format!("{did}#content-backup");
            Ok(json!({
                "@context": ["https://www.w3.org/ns/did/v1"],
                "id": did,
                "verificationMethod": [{"id": method, "type": "Multikey", "controller": did,
                    "publicKeyMultibase": controller_key},
                    {"id":archive_method,"type":"Multikey","controller":did,"publicKeyMultibase":archive_multikey}],
                "keyAgreement": [archive_method],
                "authentication": [method],
                "assertionMethod": [method],
                "alsoKnownAs": [],
            }))
        },
        |did, document, roots| {
            let encoded = serde_json::to_string(document)
                .map_err(|error| WebvhInceptionError::Canonical(error.to_string()))?;
            if roots.iter().any(|root| encoded.contains(*root))
                || document.get("id").and_then(Value::as_str) != Some(did)
            {
                return Err(WebvhInceptionError::InvalidProof(
                    "managed Principal controller must be independent from history update keys"
                        .into(),
                ));
            }
            Ok(())
        },
    )
}

/// Prepare a principal inception whose initial effective state permits a later
/// method-native same-SCID relocation.
pub fn prepare_portable_principal_inception(
    input: &PrincipalInceptionInput<'_>,
) -> Result<PreparedPrincipalInception, WebvhInceptionError> {
    prepare_principal_inception_with_portability(input, true)
}

pub(super) fn prepare_principal_inception_with_portability(
    input: &PrincipalInceptionInput<'_>,
    portable: bool,
) -> Result<PreparedPrincipalInception, WebvhInceptionError> {
    prepare_identity_inception(
        input.provider_endpoint,
        input.principal_endpoint,
        input.local_id,
        input.also_known_as,
        input.version_created_at,
        input.root_seed,
        input.next_root_public_key_multibase,
        input.witness_policy,
        portable,
        |did, service_endpoint| {
            principal_document_value(did, input.also_known_as, service_endpoint)
        },
        validate_principal_did_document_profile,
    )
}

#[allow(clippy::too_many_arguments)]
pub(super) fn prepare_identity_inception<F, V>(
    provider_endpoint: &Url,
    principal_endpoint: &Url,
    local_id: &str,
    _also_known_as: &[String],
    version_time_value: Timestamp,
    root_seed: &[u8; SECRET_KEY_LENGTH],
    next_root_public_key_multibase: &str,
    witness_policy: Option<&arkret_models_identity::DidWebvhWitnessPolicy>,
    portable: bool,
    document_builder: F,
    document_validator: V,
) -> Result<PreparedPrincipalInception, WebvhInceptionError>
where
    F: FnOnce(&str, &str) -> Result<Value, WebvhInceptionError>,
    V: Fn(&str, &Value, &[&str]) -> Result<(), WebvhInceptionError>,
{
    let (method_authority, https_authority) = authority_pair(provider_endpoint)?;
    let local_id = normalize_local_id(local_id).ok_or(WebvhInceptionError::InvalidLocalId)?;
    let root_signing = SigningKey::from_bytes(root_seed);
    let root_public_key_multibase =
        encode_ed25519_pubkey_multibase(&root_signing.verifying_key().to_bytes());
    validate_principal_key_separation(&root_public_key_multibase, next_root_public_key_multibase)?;
    let next_root_key_hash = webvh_next_key_hash(next_root_public_key_multibase)?;
    let placeholder_did = webvh_placeholder_did(&method_authority, &local_id);
    let service_endpoint = CanonicalServiceUrl::canonicalize(principal_endpoint.as_str())
        .map_err(|error| WebvhInceptionError::InvalidProof(error.to_string()))?;
    let version_created_at = version_time_value
        .utc_datetime()
        .strftime("%Y-%m-%dT%H:%M:%SZ")
        .to_string();
    let document_skeleton = document_builder(&placeholder_did, service_endpoint.as_str())?;
    document_validator(
        &placeholder_did,
        &document_skeleton,
        &[
            root_public_key_multibase.as_str(),
            next_root_public_key_multibase,
        ],
    )?;
    let witness = witness_policy
        .map(|policy| {
            policy
                .parameter_value()
                .map_err(|error| WebvhInceptionError::InvalidProof(error.to_string()))
        })
        .transpose()?;
    let entry_skeleton = build_webvh_inception_skeleton(&WebvhInceptionSkeletonInput {
        version_created_at: &version_created_at,
        update_keys: std::slice::from_ref(&root_public_key_multibase),
        next_key_hashes: std::slice::from_ref(&next_root_key_hash),
        portable: portable.then_some(true),
        witness: witness.as_ref(),
        state: &document_skeleton,
    });

    let scid = sha256_multihash_base58btc(&canonical_bytes(&entry_skeleton)?);
    let mut log_entry = finalize_webvh_scid_substitution(&entry_skeleton, &scid)
        .map_err(|error| WebvhInceptionError::InvalidProof(error.to_string()))?;
    let version_hash =
        sha256_multihash_base58btc(&canonical_bytes(&strip_for_hash(&log_entry, &scid))?);
    let version_id = format!("1-{version_hash}");
    if let Value::Object(map) = &mut log_entry {
        map.insert("versionId".to_owned(), Value::String(version_id.clone()));
    }

    let did = format_webvh_did(&method_authority, &scid, &local_id);
    let root_verification_method = did_key_verification_method(&root_public_key_multibase);
    let proof = build_proof(&log_entry, &root_signing, &root_public_key_multibase)?;
    if let Value::Object(map) = &mut log_entry {
        map.insert("proof".to_owned(), Value::Array(vec![proof]));
    }
    verify_constructed_webvh_proof(&log_entry).map_err(WebvhInceptionError::InvalidProof)?;
    let submit_body = did_submit_body(&did, 1, None, log_entry.clone())?;
    let document_url = identity_document_url(provider_endpoint, &did)?;
    let log_url = identity_log_url(provider_endpoint, &did)?;

    Ok(PreparedPrincipalInception {
        did,
        method_authority,
        https_authority,
        local_id,
        version_created_at,
        version_id,
        log_entry,
        submit_body,
        root_public_key_multibase,
        root_verification_method,
        next_root_public_key_multibase: next_root_public_key_multibase.to_owned(),
        next_root_key_hash,
        document_url,
        log_url,
    })
}

pub(super) fn validate_principal_rotation_history<'a>(
    did: &str,
    entries: &'a [Value],
) -> Result<(&'a Value, BTreeSet<String>, bool), WebvhInceptionError> {
    if entries.is_empty() {
        return Err(WebvhInceptionError::InvalidProof(
            "principal rotation requires the complete non-empty preceding log".to_owned(),
        ));
    }
    let scid = did.split(':').nth(2).ok_or_else(|| {
        WebvhInceptionError::InvalidDid("did:webvh is missing its SCID".to_owned())
    })?;
    let mut activated_roots = BTreeSet::new();
    let mut previous_version_id: Option<&str> = None;
    let mut previous_next_hash: Option<String> = None;
    let mut previous_version_time: Option<Timestamp> = None;
    let mut effective_portable = false;
    let mut previous_state_id: Option<&str> = None;

    for (index, entry) in entries.iter().enumerate() {
        let sequence = index + 1;
        let version_id = entry
            .get("versionId")
            .and_then(Value::as_str)
            .ok_or_else(|| {
                WebvhInceptionError::InvalidProof(format!(
                    "principal history entry {sequence} is missing versionId"
                ))
            })?;
        if !version_id.starts_with(&format!("{sequence}-")) {
            return Err(WebvhInceptionError::HistoryFork(format!(
                "principal history entry {sequence} has a non-contiguous versionId"
            )));
        }
        let parameters = entry
            .get("parameters")
            .and_then(Value::as_object)
            .ok_or_else(|| {
                WebvhInceptionError::InvalidProof(format!(
                    "principal history entry {sequence} is missing parameters"
                ))
            })?;
        let version_created_at = entry
            .get("versionTime")
            .and_then(Value::as_str)
            .ok_or_else(|| {
                WebvhInceptionError::InvalidProof(format!(
                    "principal history entry {sequence} is missing versionTime"
                ))
            })?
            .parse::<Timestamp>()
            .map_err(|_| {
                WebvhInceptionError::InvalidProof(format!(
                    "principal history entry {sequence} has an invalid versionTime"
                ))
            })?;
        if previous_version_time.is_some_and(|previous| version_created_at <= previous) {
            return Err(WebvhInceptionError::HistoryFork(format!(
                "principal history entry {sequence} versionTime is not strictly increasing"
            )));
        }
        arkret_wire::validate_did_webvh_v1_parameter_names(parameters.keys().map(String::as_str))
            .map_err(|error| WebvhInceptionError::InvalidProof(error.to_string()))?;
        if parameters.get("method").and_then(Value::as_str) != Some(WEBVH_METHOD_VERSION)
            || parameters.get("scid").and_then(Value::as_str) != Some(scid)
        {
            return Err(WebvhInceptionError::InvalidProof(format!(
                "principal history entry {sequence} method or SCID does not match DID"
            )));
        }
        let successor_effective_portable =
            arkret_wire::did_webvh_v1_effective_portable(effective_portable, parameters)
                .map_err(|error| WebvhInceptionError::InvalidProof(error.to_string()))?;
        let state_id = entry
            .pointer("/state/id")
            .and_then(Value::as_str)
            .ok_or_else(|| {
                WebvhInceptionError::InvalidProof(format!(
                    "principal history entry {sequence} is missing its state id"
                ))
            })?;
        let state_did = Did::new(state_id.to_owned())
            .map_err(|error| WebvhInceptionError::InvalidDid(error.to_string()))?;
        if state_did.method() != "webvh" || state_id.split(':').nth(2) != Some(scid) {
            return Err(WebvhInceptionError::InvalidProof(format!(
                "principal history entry {sequence} state id changes method or SCID"
            )));
        }
        if let Some(previous_state_id) = previous_state_id
            && state_id != previous_state_id
        {
            let links_predecessor = entry
                .pointer("/state/alsoKnownAs")
                .and_then(Value::as_array)
                .is_some_and(|aliases| {
                    aliases
                        .iter()
                        .any(|alias| alias.as_str() == Some(previous_state_id))
                });
            if !effective_portable || !links_predecessor {
                return Err(WebvhInceptionError::InvalidProof(format!(
                    "principal history entry {sequence} has an unauthorized portable rename"
                )));
            }
        }
        let update_keys = parameters
            .get("updateKeys")
            .and_then(Value::as_array)
            .ok_or_else(|| {
                WebvhInceptionError::InvalidProof(format!(
                    "principal history entry {sequence} is missing updateKeys"
                ))
            })?;
        if update_keys.len() != 1 {
            return Err(WebvhInceptionError::InvalidProof(format!(
                "principal history entry {sequence} must contain exactly one update key"
            )));
        }
        let update_key = update_keys[0].as_str().ok_or_else(|| {
            WebvhInceptionError::InvalidProof(format!(
                "principal history entry {sequence} update key is not a string"
            ))
        })?;
        decode_ed25519_multibase(update_key).map_err(|error| {
            WebvhInceptionError::InvalidProof(format!(
                "principal history entry {sequence} update key is invalid: {error}"
            ))
        })?;
        if !activated_roots.insert(update_key.to_owned()) {
            return Err(WebvhInceptionError::HistoryFork(
                "principal history reuses an activated root".to_owned(),
            ));
        }
        if let Some(expected_commitment) = previous_next_hash.as_deref() {
            let actual_commitment = webvh_next_key_hash(update_key)?;
            if expected_commitment != actual_commitment {
                return Err(WebvhInceptionError::HistoryFork(format!(
                    "principal history entry {sequence} root was not precommitted by its predecessor"
                )));
            }
        }

        let next_hashes = parameters
            .get("nextKeyHashes")
            .and_then(Value::as_array)
            .ok_or_else(|| {
                WebvhInceptionError::InvalidProof(format!(
                    "principal history entry {sequence} is missing nextKeyHashes"
                ))
            })?;
        if next_hashes.len() != 1 {
            return Err(WebvhInceptionError::InvalidProof(format!(
                "principal history entry {sequence} must contain exactly one next root commitment"
            )));
        }
        previous_next_hash = Some(
            next_hashes[0]
                .as_str()
                .ok_or_else(|| {
                    WebvhInceptionError::InvalidProof(format!(
                        "principal history entry {sequence} next root commitment is not a string"
                    ))
                })?
                .to_owned(),
        );

        let hash_anchor = previous_version_id.unwrap_or(scid);
        let expected_hash =
            sha256_multihash_base58btc(&canonical_bytes(&strip_for_hash(entry, hash_anchor))?);
        if version_id != format!("{sequence}-{expected_hash}") {
            return Err(WebvhInceptionError::HistoryFork(format!(
                "principal history entry {sequence} versionId hash is invalid"
            )));
        }
        verify_constructed_webvh_proof(entry).map_err(WebvhInceptionError::InvalidProof)?;
        previous_version_id = Some(version_id);
        previous_version_time = Some(version_created_at);
        previous_state_id = Some(state_id);
        effective_portable = successor_effective_portable;
    }

    if previous_state_id != Some(did) {
        return Err(WebvhInceptionError::InvalidProof(
            "principal history head id does not match current DID".to_owned(),
        ));
    }

    Ok((
        entries.last().expect("history is non-empty"),
        activated_roots,
        effective_portable,
    ))
}

/// Build one principal rotation after validating the complete preceding log.
/// The builder refuses both an uncommitted current root and any next root that
/// appeared in an earlier `updateKeys` generation.
pub fn prepare_principal_rotation(
    input: &PrincipalRotationInput<'_>,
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
    prepare_principal_rotation_inner(input, None)
}

/// Rotate the native update key of an organization without creating any
/// Principal service bindings or changing its local registration generation.
pub fn prepare_organization_rotation(
    input: &PrincipalRotationInput<'_>,
) -> Result<PreparedPrincipalRotation, WebvhInceptionError> {
    let document: W3cDidDocument = serde_json::from_value(input.state.clone())
        .map_err(|error| WebvhInceptionError::InvalidProof(error.to_string()))?;
    document
        .validate()
        .map_err(|error| WebvhInceptionError::InvalidProof(error.to_string()))?;
    let current_root = encode_ed25519_pubkey_multibase(
        &SigningKey::from_bytes(input.current_root_seed)
            .verifying_key()
            .to_bytes(),
    );
    let encoded = serde_json::to_string(input.state)
        .map_err(|error| WebvhInceptionError::Canonical(error.to_string()))?;
    if document.id.as_str() != input.did
        || [current_root.as_str(), input.next_root_public_key_multibase]
            .iter()
            .any(|root| encoded.contains(*root))
    {
        return Err(WebvhInceptionError::InvalidProof(
            "organization document must retain independent operational control".into(),
        ));
    }
    prepare_principal_rotation_inner(input, None)
}
