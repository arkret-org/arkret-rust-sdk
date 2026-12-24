use super::*;

/// Inputs for a service's own `did:webvh` self-mint.
///
/// A service DID is the identity of the service itself and carries no
/// device authorization authority. The resulting DID document therefore omits the
/// enrollment-authority service entry.
pub struct ServiceInceptionInput<'a> {
    /// The service's own public base endpoint, e.g. `https://auth.example.com/`.
    /// Drives the DID method authority and the in-document `serviceEndpoint`.
    pub principal_endpoint: &'a Url,
    /// Normalised path segment under `/webvh/<local_id>/did.json`. Service DIDs
    /// conventionally use `"service"`, yielding
    /// `did:webvh:<scid>:<authority>:webvh:service`.
    pub local_id: &'a str,
    /// Optional `alsoKnownAs` entries. Usually empty for a service DID.
    pub also_known_as: &'a [String],
    /// `versionTime` for the inception entry (RFC3339-serialised internally).
    pub version_created_at: Timestamp,
    /// Optional verification-method fragment; defaults to `did-key-1`.
    pub did_key_fragment: Option<&'a str>,
}

/// Inputs for a service DID hosted by a Service Identity Provider.
///
/// `provider_endpoint` determines the did:webvh method authority and read
/// URLs. The signed DID document endpoint and role come exclusively from
/// `registration_key`, so a Provider cannot rewrite them.
pub struct ServiceRegistrationInceptionInput<'a> {
    pub provider_endpoint: &'a Url,
    pub registration_key: &'a ServiceRegistrationKey,
    pub also_known_as: &'a [String],
    pub version_created_at: Timestamp,
    pub did_key_fragment: Option<&'a str>,
}

/// Prepare a `did:webvh` inception entry for a service's own service DID.
///
/// The service-identity counterpart to [`prepare_principal_inception`]: it self-generates
/// the DID + update keypairs and constructs a byte-identical inception via the
/// same SCID / version-hash / `eddsa-jcs-2022` proof machinery, but produces a
/// service-shaped DID document with no device-authorization-authority service
/// entry. Used by a service (e.g. a Station hosting its own webvh log,
/// or an auth server minting against such a host) to bootstrap its own stable
/// service identity without an external minting round-trip.
pub fn prepare_service_inception<R: Rng + ?Sized>(
    rng: &mut R,
    input: &ServiceInceptionInput<'_>,
) -> Result<PreparedInception, WebvhInceptionError> {
    prepare_service_inception_internal(rng, input, ServiceKind::Station, None)
}

/// Prepare a service WebVH inception whose DID assertion key is supplied by
/// the service's durable signing-key custody layer.
///
/// This is the correct primitive when the same service identity signs Arkret
/// credentials or other durable attestations: the resulting DID document publishes the
/// public half of `did_key_seed`, while the WebVH update key remains freshly
/// generated from `rng`. The secret seed is copied into the returned
/// [`PreparedInception`] so its existing zeroization guarantees still apply.
pub fn prepare_service_inception_with_did_key_seed<R: Rng + ?Sized>(
    rng: &mut R,
    input: &ServiceInceptionInput<'_>,
    did_key_seed: &[u8; SECRET_KEY_LENGTH],
) -> Result<PreparedInception, WebvhInceptionError> {
    prepare_service_inception_internal(rng, input, ServiceKind::Station, Some(did_key_seed))
}

/// Prepare an AppletService WebVH inception with a supplied durable assertion key.
///
/// The AppletService role enters the original DID document before SCID derivation,
/// version hashing and the update-key proof. This self-mint does not create a
/// ServiceRegistrationKey or expand the registration operation's allowed roles.
pub fn prepare_applet_service_inception_with_did_key_seed<R: Rng + ?Sized>(
    rng: &mut R,
    input: &ServiceInceptionInput<'_>,
    did_key_seed: &[u8; SECRET_KEY_LENGTH],
) -> Result<PreparedInception, WebvhInceptionError> {
    prepare_service_inception_internal(rng, input, ServiceKind::AppletService, Some(did_key_seed))
}

/// Prepare a PushGateway WebVH inception with a supplied durable assertion key.
///
/// The gateway role is committed before SCID derivation, entry hashing and
/// the update-key proof. This self-mint does not create a ServiceRegistrationKey.
pub fn prepare_push_gateway_inception_with_did_key_seed<R: Rng + ?Sized>(
    rng: &mut R,
    input: &ServiceInceptionInput<'_>,
    did_key_seed: &[u8; SECRET_KEY_LENGTH],
) -> Result<PreparedInception, WebvhInceptionError> {
    prepare_service_inception_internal(rng, input, ServiceKind::PushGateway, Some(did_key_seed))
}

pub fn prepare_service_registration_inception<R: Rng + ?Sized>(
    rng: &mut R,
    input: &ServiceRegistrationInceptionInput<'_>,
) -> Result<PreparedInception, WebvhInceptionError> {
    prepare_service_registration_inception_internal(rng, input, None, &[])
}

pub fn prepare_service_registration_inception_with_did_key_seed<R: Rng + ?Sized>(
    rng: &mut R,
    input: &ServiceRegistrationInceptionInput<'_>,
    did_key_seed: &[u8; SECRET_KEY_LENGTH],
) -> Result<PreparedInception, WebvhInceptionError> {
    prepare_service_registration_inception_internal(rng, input, Some(did_key_seed), &[])
}

/// Include deployment-authorized public assertion keys in the signed inception.
/// These methods share the service controller and do not create another role.
pub fn prepare_service_registration_inception_with_assertion_keys<R: Rng + ?Sized>(
    rng: &mut R,
    input: &ServiceRegistrationInceptionInput<'_>,
    did_key_seed: &[u8; SECRET_KEY_LENGTH],
    assertion_keys: &[(&str, &str)],
) -> Result<PreparedInception, WebvhInceptionError> {
    prepare_service_registration_inception_internal(rng, input, Some(did_key_seed), assertion_keys)
}

pub(super) fn prepare_service_registration_inception_internal<R: Rng + ?Sized>(
    rng: &mut R,
    input: &ServiceRegistrationInceptionInput<'_>,
    supplied_did_key_seed: Option<&[u8; SECRET_KEY_LENGTH]>,
    assertion_keys: &[(&str, &str)],
) -> Result<PreparedInception, WebvhInceptionError> {
    let local_id = service_registration_local_id(input.registration_key)
        .map_err(|error| WebvhInceptionError::InvalidRegistration(error.to_string()))?;
    prepare_service_inception_parts(
        rng,
        input.provider_endpoint,
        input.registration_key.public_base_url(),
        *input.registration_key.service_kind(),
        &local_id,
        input.also_known_as,
        input.version_created_at,
        input.did_key_fragment,
        supplied_did_key_seed,
        assertion_keys,
    )
}

pub(super) fn prepare_service_inception_internal<R: Rng + ?Sized>(
    rng: &mut R,
    input: &ServiceInceptionInput<'_>,
    service_kind: ServiceKind,
    supplied_did_key_seed: Option<&[u8; SECRET_KEY_LENGTH]>,
) -> Result<PreparedInception, WebvhInceptionError> {
    let public_base_url = CanonicalServiceUrl::canonicalize(input.principal_endpoint.as_str())
        .map_err(|error| WebvhInceptionError::InvalidRegistration(error.to_string()))?;
    prepare_service_inception_parts(
        rng,
        input.principal_endpoint,
        &public_base_url,
        service_kind,
        input.local_id,
        input.also_known_as,
        input.version_created_at,
        input.did_key_fragment,
        supplied_did_key_seed,
        &[],
    )
}

#[allow(clippy::too_many_arguments)]
pub(super) fn prepare_service_inception_parts<R: Rng + ?Sized>(
    rng: &mut R,
    provider_endpoint: &Url,
    public_base_url: &CanonicalServiceUrl,
    service_kind: ServiceKind,
    local_id: &str,
    also_known_as: &[String],
    version_created_at: Timestamp,
    did_key_fragment: Option<&str>,
    supplied_did_key_seed: Option<&[u8; SECRET_KEY_LENGTH]>,
    assertion_keys: &[(&str, &str)],
) -> Result<PreparedInception, WebvhInceptionError> {
    let (method_authority, https_authority) = authority_pair(provider_endpoint)?;
    let local_id = normalize_local_id(local_id).ok_or(WebvhInceptionError::InvalidLocalId)?;
    let did_key_seed = supplied_did_key_seed
        .copied()
        .unwrap_or_else(|| random_seed(rng));
    let update_key_seed = random_seed(rng);
    let next_update_key_seed = random_seed(rng);
    let did_signing = SigningKey::from_bytes(&did_key_seed);
    let update_signing = SigningKey::from_bytes(&update_key_seed);
    let next_update_signing = SigningKey::from_bytes(&next_update_key_seed);
    let did_public_key_multibase =
        encode_ed25519_pubkey_multibase(&did_signing.verifying_key().to_bytes());
    let update_public_key_multibase =
        encode_ed25519_pubkey_multibase(&update_signing.verifying_key().to_bytes());
    let next_update_public_key_multibase =
        encode_ed25519_pubkey_multibase(&next_update_signing.verifying_key().to_bytes());
    let next_update_key_hash = webvh_next_key_hash(&next_update_public_key_multibase)?;
    let did_key_fragment = normalize_key_fragment(did_key_fragment.unwrap_or("did-key-1"))
        .ok_or(WebvhInceptionError::InvalidKeyFragment)?;
    let update_key_fragment =
        normalize_key_fragment("update-key-1").ok_or(WebvhInceptionError::InvalidKeyFragment)?;
    let placeholder_did = webvh_placeholder_did(&method_authority, &local_id);
    let placeholder_key_id = format!("{placeholder_did}#{did_key_fragment}");
    let service_endpoint = public_base_url.as_str();
    let version_created_at = version_created_at
        .utc_datetime()
        .strftime("%Y-%m-%dT%H:%M:%SZ")
        .to_string();
    let mut document_skeleton = embedded_webvh_document_value_without_enrollment(
        &placeholder_did,
        &placeholder_key_id,
        &did_public_key_multibase,
        also_known_as,
        service_endpoint,
        service_kind,
    );
    for (fragment, public_key) in assertion_keys {
        let fragment = normalize_key_fragment(fragment)
            .filter(|normalized| normalized == fragment)
            .ok_or(WebvhInceptionError::InvalidKeyFragment)?;
        decode_ed25519_multibase(public_key)
            .map_err(|error| WebvhInceptionError::InvalidRegistration(error.to_string()))?;
        let method_id = format!("{placeholder_did}#{fragment}");
        let methods = document_skeleton["verificationMethod"]
            .as_array_mut()
            .unwrap();
        if methods.iter().any(|method| method["id"] == method_id) {
            return Err(WebvhInceptionError::InvalidRegistration(
                "duplicate service assertion verification method".to_owned(),
            ));
        }
        methods.push(json!({
            "id": method_id,
            "type": "Multikey",
            "controller": placeholder_did,
            "publicKeyMultibase": public_key,
        }));
        document_skeleton["assertionMethod"]
            .as_array_mut()
            .unwrap()
            .push(json!(method_id));
    }
    let entry_skeleton = build_webvh_inception_skeleton(&WebvhInceptionSkeletonInput {
        version_created_at: &version_created_at,
        update_keys: std::slice::from_ref(&update_public_key_multibase),
        next_key_hashes: std::slice::from_ref(&next_update_key_hash),
        portable: Some(true),
        witness: None,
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
    let did_key_id = format!("{did}#{did_key_fragment}");
    let update_key_id = format!("{did}#{update_key_fragment}");
    let proof = build_proof(&log_entry, &update_signing, &update_public_key_multibase)?;
    if let Value::Object(map) = &mut log_entry {
        map.insert("proof".to_owned(), Value::Array(vec![proof]));
    }
    verify_constructed_webvh_proof(&log_entry).map_err(WebvhInceptionError::InvalidProof)?;
    let submit_body = did_submit_body(&did, 1, None, log_entry.clone())?;
    let document_url = identity_document_url(provider_endpoint, &did)?;
    let log_url = identity_log_url(provider_endpoint, &did)?;
    Ok(PreparedInception {
        did,
        method_authority,
        https_authority,
        local_id,
        version_created_at,
        version_id,
        log_entry,
        submit_body,
        did_public_key_multibase,
        update_public_key_multibase,
        next_update_public_key_multibase,
        next_update_key_hash,
        did_key_id,
        update_key_id,
        document_url,
        log_url,
        did_key_seed,
        update_key_seed,
        next_update_key_seed,
    })
}

/// Reconstruct a client-authored principal inception entry, verify its cold
/// root proof, and produce the typed DID operation without receiving secret
/// material.
pub fn prepare_supplied_principal_inception(
    input: &SuppliedPrincipalInceptionInput<'_>,
) -> Result<SubmittedInception, WebvhInceptionError> {
    validate_principal_key_separation(
        input.root_public_key_multibase,
        input.next_root_public_key_multibase,
    )?;
    input.version_created_at.parse::<Timestamp>().map_err(|_| {
        WebvhInceptionError::InvalidProof("version_created_at must be RFC3339".to_owned())
    })?;

    let (method_authority, _https_authority) = authority_pair(input.principal_endpoint)?;
    let local_id = normalize_local_id(input.local_id).ok_or(WebvhInceptionError::InvalidLocalId)?;
    let placeholder_did = webvh_placeholder_did(&method_authority, &local_id);
    let service_endpoint = CanonicalServiceUrl::canonicalize(input.principal_endpoint.as_str())
        .map_err(|error| WebvhInceptionError::InvalidProof(error.to_string()))?;
    let document_skeleton = principal_document_value(
        &placeholder_did,
        input.also_known_as,
        service_endpoint.as_str(),
    )?;
    let next_root_key_hash = webvh_next_key_hash(input.next_root_public_key_multibase)?;
    let root_public_key_multibase = input.root_public_key_multibase.to_owned();
    let entry_skeleton = build_webvh_inception_skeleton(&WebvhInceptionSkeletonInput {
        version_created_at: input.version_created_at,
        update_keys: std::slice::from_ref(&root_public_key_multibase),
        next_key_hashes: std::slice::from_ref(&next_root_key_hash),
        portable: None,
        witness: None,
        state: &document_skeleton,
    });
    let scid = sha256_multihash_base58btc(&canonical_bytes(&entry_skeleton)?);
    let mut log_entry = finalize_webvh_scid_substitution(&entry_skeleton, &scid)
        .map_err(|error| WebvhInceptionError::InvalidProof(error.to_string()))?;
    // The preliminary {SCID} is not a DID URL. Validate the substituted
    // document before signing or accepting the inception proof.
    let did = format_webvh_did(&method_authority, &scid, &local_id);
    validate_principal_did_document_profile(
        &did,
        &log_entry["state"],
        &[
            input.root_public_key_multibase,
            input.next_root_public_key_multibase,
        ],
    )?;
    let version_hash =
        sha256_multihash_base58btc(&canonical_bytes(&strip_for_hash(&log_entry, &scid))?);
    let version_id = format!("1-{version_hash}");
    if let Value::Object(map) = &mut log_entry {
        map.insert("versionId".to_owned(), Value::String(version_id.clone()));
        map.insert("proof".to_owned(), Value::Array(vec![input.proof.clone()]));
    }
    verify_constructed_webvh_proof(&log_entry).map_err(WebvhInceptionError::InvalidProof)?;
    let root_verification_method = did_key_verification_method(input.root_public_key_multibase);
    let submit_body = did_submit_body(&did, 1, None, log_entry.clone())?;
    let document_url = identity_document_url(input.principal_endpoint, &did)?;
    let log_url = identity_log_url(input.principal_endpoint, &did)?;
    let did_document = log_entry
        .get("state")
        .cloned()
        .unwrap_or_else(|| json!({"id": did.clone()}));

    Ok(SubmittedInception {
        did,
        local_id,
        version_id: version_id.clone(),
        submit_body,
        root_verification_method,
        root_public_key_multibase: input.root_public_key_multibase.to_owned(),
        next_root_public_key_multibase: input.next_root_public_key_multibase.to_owned(),
        next_root_key_hash,
        key_log_head: version_id,
        document_url,
        log_url,
        provider_id: "coland.protocol".to_owned(),
        did_document,
        did_log: vec![log_entry],
    })
}

pub(super) fn random_seed<R: Rng + ?Sized>(rng: &mut R) -> [u8; SECRET_KEY_LENGTH] {
    let mut seed = [0u8; SECRET_KEY_LENGTH];
    rng.fill_bytes(&mut seed);
    seed
}

pub(super) fn canonical_bytes(value: &Value) -> Result<Vec<u8>, WebvhInceptionError> {
    arkret_canonical::canonical::canonical_json_bytes(value)
        .map_err(|err| WebvhInceptionError::Canonical(err.to_string()))
}

pub(super) fn embedded_webvh_document_value_without_enrollment(
    did: &str,
    did_key_id: &str,
    did_public_key_multibase: &str,
    also_known_as: &[String],
    service_endpoint: &str,
    service_kind: ServiceKind,
) -> Value {
    let mut verification_methods = vec![json!({
        "id": did_key_id,
        "type": "Multikey",
        "controller": did,
        "publicKeyMultibase": did_public_key_multibase,
    })];
    let authentication = vec![did_key_id.to_owned()];
    let mut assertion_methods = vec![did_key_id.to_owned()];
    if service_kind == ServiceKind::Station {
        let federation_key_id = format!("{did}#federation-fanout-key");
        if federation_key_id != did_key_id {
            verification_methods.push(json!({
                "id": federation_key_id,
                "type": "Multikey",
                "controller": did,
                "publicKeyMultibase": did_public_key_multibase,
            }));
            assertion_methods.push(federation_key_id);
        }
    }
    json!({
        "@context": ["https://www.w3.org/ns/did/v1"],
        "id": did,
        "verificationMethod": verification_methods,
        "authentication": authentication,
        "assertionMethod": assertion_methods,
        "alsoKnownAs": also_known_as,
        "service": [
            {
                "id": format!("{did}#service"),
                "type": "ArkretService",
                "service_kind": service_kind,
                "serviceEndpoint": service_endpoint,
            }
        ],
    })
}

pub(super) fn station_document_service(
    did: &str,
    service_endpoint: &str,
) -> Result<Value, WebvhInceptionError> {
    let endpoint = CanonicalServiceUrl::new(service_endpoint)
        .map_err(|error| WebvhInceptionError::InvalidProof(error.to_string()))?;
    // Keep the skeleton untyped until SCID substitution. The document
    // validator decodes the resulting service as ServiceDidEndpoint.
    Ok(json!({
        "id": format!("{did}#coland"),
        "type": "ArkretService",
        "service_kind": ServiceKind::Station,
        "serviceEndpoint": endpoint,
    }))
}

pub(super) fn validate_station_document_service(
    did: &str,
    value: &Value,
) -> Result<(), WebvhInceptionError> {
    let service: ServiceDidEndpoint = serde_json::from_value(value.clone())
        .map_err(|error| WebvhInceptionError::InvalidProof(error.to_string()))?;
    if service.id != format!("{did}#coland")
        || service.endpoint_type != "ArkretService"
        || service.service_kind != ServiceKind::Station
    {
        return Err(WebvhInceptionError::InvalidProof(
            "principal Station service must use the registered ArkretService station profile"
                .to_owned(),
        ));
    }
    Ok(())
}

pub(super) fn principal_document_value(
    did: &str,
    also_known_as: &[String],
    service_endpoint: &str,
) -> Result<Value, WebvhInceptionError> {
    Ok(json!({
        "@context": ["https://www.w3.org/ns/did/v1"],
        "id": did,
        "alsoKnownAs": also_known_as,
        "service": [station_document_service(did, service_endpoint)?],
    }))
}

pub(super) struct AgentPcrBinding<'a> {
    pub(super) realm_id: &'a arkret_wire::RealmId,
    pub(super) controller_principal_id: &'a DidCoreId,
    pub(super) requested_scope_digest: &'a Hash,
}

pub(super) fn agent_document_value(
    did: &str,
    service_endpoint: &str,
    controller_principal_id: &DidCoreId,
    pcr_binding: Option<AgentPcrBinding<'_>>,
) -> Result<Value, WebvhInceptionError> {
    let authorization_ref = format!("{did}#managed-controller");
    let mut services = vec![
        station_document_service(did, service_endpoint)?,
        json!({
            "id": authorization_ref,
            "type": "ArkretManagedPrincipalController",
            "serviceEndpoint": {
                "controller_did": controller_principal_id,
                "purposes": [
                    "agent_control_authoring",
                    "principal_control_realm_bootstrap",
                    "principal_control_realm_recovery"
                ],
            },
        }),
    ];
    if let Some(binding) = pcr_binding {
        if binding.controller_principal_id != controller_principal_id {
            return Err(WebvhInceptionError::InvalidProof(
                "Agent PCR binding controller does not match inception delegation".to_owned(),
            ));
        }
        services.push(json!({
            "id": format!("{did}#arkret-principal-control-realm"),
            "type": "ArkretPrincipalControlRealm",
            "serviceEndpoint": {
                "realm_id": binding.realm_id,
                "controller_did": controller_principal_id,
                "authorization_ref": format!("{did}#managed-controller"),
                "requested_scope_digest": binding.requested_scope_digest,
            },
        }));
    }
    Ok(json!({
        "@context": ["https://www.w3.org/ns/did/v1"],
        "id": did,
        "alsoKnownAs": [],
        "service": services,
    }))
}
