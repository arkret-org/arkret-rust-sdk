use super::*;

/// Validate the closed Agent DID document profile. Both the
/// PCR-independent inception (two services) and its first binding successor
/// (three services) are accepted; callers that require one phase must also
/// check the service count and the expected controller/PCR tuple.
pub fn validate_agent_did_document_profile(
    did: &str,
    state: &Value,
    forbidden_root_keys: &[&str],
) -> Result<(), WebvhInceptionError> {
    let object = state.as_object().ok_or_else(|| {
        WebvhInceptionError::InvalidProof("Agent DID document must be an object".to_owned())
    })?;
    let allowed_fields = ["@context", "id", "alsoKnownAs", "service"];
    if object.len() != allowed_fields.len()
        || object
            .keys()
            .any(|field| !allowed_fields.contains(&field.as_str()))
        || object.get("id").and_then(Value::as_str) != Some(did)
        || object.get("@context") != Some(&json!(["https://www.w3.org/ns/did/v1"]))
        || object.get("alsoKnownAs") != Some(&json!([]))
    {
        return Err(WebvhInceptionError::InvalidProof(
            "Agent DID document has fields outside the closed identity profile".to_owned(),
        ));
    }
    let encoded = serde_json::to_string(state)
        .map_err(|error| WebvhInceptionError::Canonical(error.to_string()))?;
    if forbidden_root_keys.iter().any(|key| encoded.contains(*key)) {
        return Err(WebvhInceptionError::InvalidProof(
            "identity root keys must not appear in the Agent DID document".to_owned(),
        ));
    }
    let services = object
        .get("service")
        .and_then(Value::as_array)
        .filter(|services| matches!(services.len(), 2 | 3))
        .ok_or_else(|| {
            WebvhInceptionError::InvalidProof(
                "Agent DID document must contain its two inception services and at most one PCR binding"
                    .to_owned(),
            )
        })?;
    validate_station_document_service(did, &services[0])?;
    let authorization_ref = format!("{did}#managed-controller");
    let controller = services[1].as_object().ok_or_else(|| {
        WebvhInceptionError::InvalidProof(
            "Agent controller delegation must be an object".to_owned(),
        )
    })?;
    let controller_endpoint = controller
        .get("serviceEndpoint")
        .and_then(Value::as_object)
        .ok_or_else(|| {
            WebvhInceptionError::InvalidProof(
                "Agent controller delegation endpoint is invalid".to_owned(),
            )
        })?;
    let expected_purposes = json!([
        "agent_control_authoring",
        "principal_control_realm_bootstrap",
        "principal_control_realm_recovery"
    ]);
    if controller.len() != 3
        || controller.get("id").and_then(Value::as_str) != Some(authorization_ref.as_str())
        || controller.get("type").and_then(Value::as_str)
            != Some("ArkretManagedPrincipalController")
        || controller_endpoint.len() != 2
        || controller_endpoint
            .get("controller_did")
            .and_then(Value::as_str)
            .and_then(|value| DidCoreId::new(value.to_owned()).ok())
            .is_none()
        || controller_endpoint.get("purposes") != Some(&expected_purposes)
    {
        return Err(WebvhInceptionError::InvalidProof(
            "Agent controller delegation is outside the closed profile".to_owned(),
        ));
    }
    if let Some(binding) = services.get(2) {
        let expected_binding_id = format!("{did}#arkret-principal-control-realm");
        let endpoint = binding
            .get("serviceEndpoint")
            .and_then(Value::as_object)
            .ok_or_else(|| {
                WebvhInceptionError::InvalidProof(
                    "Agent PCR binding endpoint is invalid".to_owned(),
                )
            })?;
        if binding.as_object().is_none_or(|value| value.len() != 3)
            || binding.get("id").and_then(Value::as_str) != Some(expected_binding_id.as_str())
            || binding.get("type").and_then(Value::as_str) != Some("ArkretPrincipalControlRealm")
            || endpoint.len() != 4
            || endpoint
                .get("realm_id")
                .and_then(Value::as_str)
                .and_then(|value| arkret_wire::RealmId::new(value.to_owned()).ok())
                .is_none()
            || endpoint.get("controller_did") != controller_endpoint.get("controller_did")
            || endpoint.get("authorization_ref").and_then(Value::as_str)
                != Some(authorization_ref.as_str())
            || endpoint
                .get("requested_scope_digest")
                .and_then(Value::as_str)
                .and_then(|value| Hash::new(value.to_owned()).ok())
                .is_none()
        {
            return Err(WebvhInceptionError::InvalidProof(
                "Agent PCR binding is outside the closed profile".to_owned(),
            ));
        }
    }
    Ok(())
}

/// Validate the two mutually exclusive principal DID-document profiles and
/// ensure no current or caller-known future root key is exposed as a DID Core
/// verification method.
pub fn validate_principal_did_document_profile(
    did: &str,
    state: &Value,
    forbidden_root_keys: &[&str],
) -> Result<(), WebvhInceptionError> {
    let object = state.as_object().ok_or_else(|| {
        WebvhInceptionError::InvalidProof("principal DID document must be an object".to_owned())
    })?;
    if object.get("id").and_then(Value::as_str) != Some(did) {
        return Err(WebvhInceptionError::InvalidProof(
            "principal DID document id mismatch".to_owned(),
        ));
    }
    if [
        "verificationMethod",
        "authentication",
        "assertionMethod",
        "capabilityDelegation",
    ]
    .iter()
    .any(|field| object.contains_key(*field))
    {
        return Err(WebvhInceptionError::InvalidProof(
            "principal DID document is an identity anchor and must not carry device or business authority keys"
                .to_owned(),
        ));
    }
    if forbidden_root_keys
        .iter()
        .any(|key| serde_json::to_string(state).is_ok_and(|document| document.contains(*key)))
    {
        return Err(WebvhInceptionError::InvalidProof(
            "identity root keys must not appear in the principal DID document".to_owned(),
        ));
    }
    let services = object
        .get("service")
        .and_then(Value::as_array)
        .filter(|services| services.len() == 1)
        .ok_or_else(|| {
            WebvhInceptionError::InvalidProof(
                "principal DID document must declare exactly one Station service".to_owned(),
            )
        })?;
    validate_station_document_service(did, &services[0])?;
    Ok(())
}

pub(super) fn validate_principal_key_separation(
    root_public_key_multibase: &str,
    next_root_public_key_multibase: &str,
) -> Result<(), WebvhInceptionError> {
    let named_keys = [
        ("root", root_public_key_multibase),
        ("next root", next_root_public_key_multibase),
    ];
    for (name, key) in &named_keys {
        if !valid_multibase_key(key) {
            return Err(WebvhInceptionError::InvalidProof(format!(
                "{name} key must be an Ed25519 public multikey"
            )));
        }
    }
    if root_public_key_multibase == next_root_public_key_multibase {
        return Err(WebvhInceptionError::InvalidProof(
            "root and next root keys must be distinct".to_owned(),
        ));
    }
    Ok(())
}

pub(super) fn did_key_verification_method(public_key_multibase: &str) -> String {
    format!("did:key:{public_key_multibase}#{public_key_multibase}")
}

/// Compute a did:webvh v1.0 pre-rotation commitment for an Ed25519 public
/// multikey: `base58btc(multihash(sha2-256, UTF8(multikey)))`.
pub fn webvh_next_key_hash(public_key_multibase: &str) -> Result<String, WebvhInceptionError> {
    if !valid_multibase_key(public_key_multibase) {
        return Err(WebvhInceptionError::InvalidProof(
            "next root key must be an Ed25519 public multikey".to_owned(),
        ));
    }
    Ok(webvh_next_key_hash_value(public_key_multibase))
}

pub(super) fn did_submit_body(
    did: &str,
    sequence: u64,
    previous_event_digest: Option<Hash>,
    operation: Value,
) -> Result<DidOperationSubmitRequestBody, WebvhInceptionError> {
    let typed_did = Did::new(did.to_owned())
        .map_err(|error| WebvhInceptionError::InvalidDid(error.to_string()))?;
    let Value::Object(operation) = operation else {
        return Err(WebvhInceptionError::Canonical(
            "did:webvh operation must be a JSON object".to_owned(),
        ));
    };
    Ok(DidOperationSubmitRequestBody {
        did: typed_did,
        did_method: arkret_models_identity::DidMethodName::Webvh,
        sequence: Some(sequence),
        previous_event_digest,
        operation: operation.into_iter().collect(),
    })
}

pub(super) fn identity_document_url(
    endpoint: &Url,
    did: &str,
) -> Result<String, WebvhInceptionError> {
    let mut url = endpoint
        .join("/_arkret/root/identity/document")
        .map_err(WebvhInceptionError::InvalidEndpoint)?;
    url.query_pairs_mut().append_pair("did", did);
    Ok(url.to_string())
}

pub(super) fn identity_log_url(endpoint: &Url, did: &str) -> Result<String, WebvhInceptionError> {
    let mut url = endpoint
        .join("/_arkret/root/identity/log")
        .map_err(WebvhInceptionError::InvalidEndpoint)?;
    url.query_pairs_mut().append_pair("did", did);
    Ok(url.to_string())
}

pub(super) fn build_proof(
    log_entry: &Value,
    update_signing: &SigningKey,
    update_public_key_multibase: &str,
) -> Result<Value, WebvhInceptionError> {
    build_eddsa_jcs_2022_proof(
        log_entry,
        update_signing,
        &did_key_verification_method(update_public_key_multibase),
        DataIntegrityProofPurpose::AssertionMethod,
    )
    .map_err(|error| WebvhInceptionError::InvalidProof(error.to_string()))
}

/// Sign one closed did:webvh v1.0 `did-witness.json` record proof.
///
/// The returned proof binds the exact `versionId` through the same
/// `eddsa-jcs-2022` construction used for controller history entries.
pub fn sign_did_webvh_witness_proof(version_id: &str, witness_seed: &[u8; 32]) -> Value {
    let signing = SigningKey::from_bytes(witness_seed);
    let public_key_multibase = encode_ed25519_pubkey_multibase(&signing.verifying_key().to_bytes());
    let record = json!({
        "versionId": version_id,
        "proof": [],
    });
    build_proof(&record, &signing, &public_key_multibase)
        .expect("fixed witness record and Ed25519 key always produce a proof")
}

/// Self-check one constructed or caller-supplied method-native proof.
///
/// Complete history and witness verification remains centralized in
/// `arkret-identity`; this narrow check prevents a public builder or inception
/// validator from returning an object whose own controller signature is
/// invalid.
pub(super) fn verify_constructed_webvh_proof(entry: &Value) -> Result<(), String> {
    let proof = entry
        .get("proof")
        .and_then(Value::as_array)
        .and_then(|items| items.first())
        .and_then(Value::as_object)
        .ok_or_else(|| "entry must include proof[0]".to_owned())?;
    if proof.get("type").and_then(Value::as_str) != Some("DataIntegrityProof") {
        return Err("proof type must be DataIntegrityProof".to_owned());
    }
    if proof.get("cryptosuite").and_then(Value::as_str) != Some("eddsa-jcs-2022") {
        return Err("proof cryptosuite must be eddsa-jcs-2022".to_owned());
    }
    let verification_method = proof
        .get("verificationMethod")
        .and_then(Value::as_str)
        .unwrap_or_default();
    let public_key_multibase = verification_method
        .rsplit_once('#')
        .map_or(verification_method, |(_, fragment)| fragment);
    let update_keys = entry
        .pointer("/parameters/updateKeys")
        .and_then(Value::as_array)
        .map(|items| items.iter().filter_map(Value::as_str).collect::<Vec<_>>())
        .unwrap_or_default();
    if update_keys.first().copied() != Some(public_key_multibase) {
        return Err("proof verificationMethod must reference updateKeys[0]".to_owned());
    }
    verify_eddsa_jcs_2022_proof(entry, &Value::Object(proof.clone()), public_key_multibase)
        .map_err(|error| error.to_string())
}

/// `base58btc(0x12 0x20 || sha256(bytes))` â€” the sha2-256 multihash, base58btc
/// encoded WITHOUT a multibase prefix, per DIF did:webvh v1.0 (SCIDs and entry
/// hashes are 46-char `Qmâ€¦` strings; multibase `z` applies to keys/signatures
/// only).
pub(super) fn sha256_multihash_base58btc(bytes: &[u8]) -> String {
    arkret_canonical::sha256_multihash_base58btc(bytes)
}

pub(super) fn encode_ed25519_pubkey_multibase(public_key: &[u8; 32]) -> String {
    arkret_canonical::ed25519_pubkey_to_did_key_multibase(public_key)
}

/// Derive the embedded provider authority. Returns (method_authority,
/// https_authority) â€” the first uses `%3A` for ports (DID-syntax safe), the
/// second uses a literal colon (URL-syntax safe).
pub(super) fn authority_pair(endpoint: &Url) -> Result<(String, String), WebvhInceptionError> {
    let host = endpoint
        .host_str()
        .ok_or(WebvhInceptionError::EndpointHostInvalid)?;
    if !host.contains('.') {
        return Err(WebvhInceptionError::EndpointHostInvalid);
    }
    Ok(super::super::skeleton::webvh_authority_pair(
        host,
        endpoint.port(),
    ))
}

/// Apply the embedded-provider local-id profile so the local_id we send is
/// guaranteed accepted on the wire.
pub(super) fn normalize_local_id(value: &str) -> Option<String> {
    let normalized = value.trim().trim_start_matches('@').to_ascii_lowercase();
    let valid = !normalized.is_empty()
        && normalized.len() <= 64
        && !normalized.contains("..")
        && normalized
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'-' | b'_' | b'.'));
    valid.then_some(normalized)
}

pub(super) fn normalize_key_fragment(value: &str) -> Option<String> {
    let normalized = value.trim().trim_start_matches('#').to_owned();
    let valid = !normalized.is_empty()
        && normalized.len() <= 64
        && normalized
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'-' | b'_' | b'.'));
    valid.then_some(normalized)
}

pub(super) fn valid_multibase_key(value: &str) -> bool {
    decode_ed25519_multibase(value).is_ok()
}
