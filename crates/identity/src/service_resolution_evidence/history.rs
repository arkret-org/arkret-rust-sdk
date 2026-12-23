use super::*;

pub(super) fn verify_synthetic_projection_coordinates(
    projection: &arkret_models_identity::PrincipalResolutionProjection,
    digest: &Hash,
    version_prefix: &str,
) -> Result<()> {
    let digest_hex = digest.as_str().strip_prefix("sha256:").ok_or_else(|| {
        WireError::Protocol("principal resolution digest omits its suite prefix".to_owned())
    })?;
    if projection.method_history_head != digest.as_str()
        || projection.version_id != format!("{version_prefix}{digest_hex}")
    {
        return Err(WireError::Protocol(
            "principal resolution synthetic coordinates do not match the DID method evidence"
                .to_owned(),
        )
        .into());
    }
    Ok(())
}

/// Verify the retained carrier and return the DID document that was effective
/// at `at`. WebVH selection is performed from the complete retained log; it
/// never falls back to the carrier's current head document.
pub fn authenticated_service_document_at(
    resolution: &AuthenticatedServiceResolution,
    expected_service_id: &DidCoreId,
    at: Timestamp,
) -> Result<W3cDidDocument> {
    verify_authenticated_service_resolution_history(resolution, expected_service_id, at)?;
    let did = &resolution.normalized_did_document.id;
    match &resolution.method_history_evidence {
        ResolutionMethodHistoryEvidence::WebvhLog { log_entries, .. } => {
            let point = arkret_signatures::webvh::validate_webvh_history_at(did, log_entries, at)
                .map_err(|error| IdentityError::Protocol(error.to_string()))?;
            serde_json::from_value(point.document).map_err(|error| {
                IdentityError::Protocol(format!("invalid historical WebVH document: {error}"))
            })
        }
        ResolutionMethodHistoryEvidence::DidKeyExpansion { .. } => {
            // The carrier contains the canonical normalized projection. Its
            // relationship members use projection names such as
            // `assertion_methods`, while signature checks consume W3C DID
            // Document relationships. The immutable did:key document was
            // matched against this projection above, so reconstruct its W3C
            // form instead of treating the projection as a raw document.
            Ok(DidKeyResolver::new().resolve_did(did)?.document)
        }
        ResolutionMethodHistoryEvidence::DidWebDocument { .. } => Err(IdentityError::Protocol(
            "mutable did:web cannot be used for historical service key selection".to_owned(),
        )),
    }
}

pub(crate) fn verify_webvh_history(
    did: &Did,
    document: &W3cDidDocument,
    boundary: &ResolutionMethodEvidenceBoundary,
    evidence: &DidBindingEvidenceReceipt,
    log_entries: &[Value],
    witness_records: &[Value],
    (expected_history_head, expected_version_id): (&str, &str),
) -> Result<()> {
    verify_account_webvh_log(
        did,
        document,
        boundary,
        evidence,
        log_entries,
        witness_records,
        (expected_history_head, expected_version_id),
    )
    .map(|_| ())
}

/// Authenticate the complete supplied WebVH log against the independently
/// selected account principal, including every witness and history boundary.
pub fn verify_endpoint_control_history(
    account: &arkret_wire::AccountId,
    history: &ResolutionMethodHistoryEvidence,
) -> Result<crate::VerifiedDidWebvhLog> {
    history.validate_shape().map_err(wire)?;
    let ResolutionMethodHistoryEvidence::WebvhLog {
        boundary,
        evidence,
        log_entries,
        witness_records,
    } = history
    else {
        return Err(IdentityError::Protocol(
            "endpoint control requires WebVH".into(),
        ));
    };
    let last = log_entries
        .last()
        .ok_or_else(|| IdentityError::Protocol("empty endpoint history".into()))?;
    let document: W3cDidDocument = serde_json::from_value(last["state"].clone())?;
    if project_did_to_core_id(&document.id).map_err(|e| IdentityError::Protocol(e.to_string()))?
        != account.principal_id
    {
        return Err(IdentityError::Protocol(
            "wrong endpoint WebVH principal".into(),
        ));
    }
    let log = verify_account_webvh_log(
        &document.id,
        &document,
        boundary,
        evidence,
        log_entries,
        witness_records,
        (&boundary.to_method_history_head, &boundary.to_version_id),
    )?;
    arkret_signatures::webvh::validate_principal_did_document_profile(
        document.id.as_str(),
        &log.head_state,
        &log.active_update_keys
            .iter()
            .map(String::as_str)
            .collect::<Vec<_>>(),
    )
    .map_err(|e| IdentityError::Protocol(e.to_string()))?;
    Ok(log)
}

/// Resolve the method-native root at the signed cut. Neither a business
/// verification method nor the most recently seen root may substitute for it.
pub fn endpoint_update_key_at(
    log: &crate::VerifiedDidWebvhLog,
    method: &arkret_wire::DidUrl,
    at: Timestamp,
) -> Result<arkret_signatures::PublicKeyMaterial> {
    let key = method
        .as_str()
        .strip_prefix("did:key:")
        .and_then(|s| s.split_once('#'))
        .filter(|(did, fragment)| did == fragment)
        .map(|(key, _)| key)
        .ok_or_else(|| {
            IdentityError::Protocol("endpoint root must be a method-native update key".into())
        })?;
    let active = log.entries.iter().take_while(|entry| {
        arkret_wire::ProtocolTimeToleranceScenario::DidRotation
            .accepts_at(entry.version_created_at, at)
    });
    let mut matched = false;
    for entry in active {
        if entry.parameters.get("deactivated").and_then(Value::as_bool) == Some(true) {
            return Err(IdentityError::Protocol("endpoint root deactivated".into()));
        }
        if let Some(keys) = entry.parameters.get("updateKeys").and_then(Value::as_array) {
            matched = keys.iter().any(|value| value.as_str() == Some(key));
        }
    }
    if !matched {
        return Err(IdentityError::Protocol(
            "endpoint root not active at signed cut".into(),
        ));
    }
    Ok(arkret_signatures::PublicKeyMaterial::Ed25519Multibase {
        value: key.to_owned(),
    })
}

pub(super) fn verify_account_webvh_log(
    did: &Did,
    document: &W3cDidDocument,
    boundary: &ResolutionMethodEvidenceBoundary,
    evidence: &DidBindingEvidenceReceipt,
    log_entries: &[Value],
    witness_records: &[Value],
    (expected_history_head, expected_version_id): (&str, &str),
) -> Result<crate::VerifiedDidWebvhLog> {
    if did.method() != "webvh"
        || log_entries.is_empty()
        || log_entries.len() > 4_096
        || witness_records.len() > 4_096
    {
        return Err(IdentityError::Protocol(
            "WebVH signer evidence omits a complete history".to_owned(),
        ));
    }
    let verified = verify_did_webvh_v1_chain_and_witness_records(did, log_entries, witness_records)
        .map_err(|error| IdentityError::Protocol(error.to_string()))?;
    let first_version = version_id(&log_entries[0])?;
    let first_history_head = history_head(&log_entries[0])?;
    let last_version = verified.log.head_version_id.as_str();
    let last_history_head = history_head(
        log_entries
            .last()
            .expect("non-empty WebVH log checked above"),
    )?;
    let method_proof = evidence.method_proofs.first().ok_or_else(|| {
        IdentityError::Protocol("WebVH signer evidence omits its method proof".to_owned())
    })?;
    let expected_witnesses = terminal_witnesses(&verified)?;
    let witness_digest = Hash::new(arkret_canonical::canonical_sha256(&witness_records)?)
        .map_err(|error| IdentityError::Protocol(error.to_string()))?;
    if boundary.from_method_history_head != first_history_head
        || boundary.from_version_id != first_version
        || boundary.to_method_history_head != last_history_head
        || boundary.to_version_id != last_version
        || expected_history_head != last_history_head
        || expected_version_id != last_version
        || evidence.method != "webvh"
        || method_proof.kind != DidBindingMethodProofKind::WebvhLog
        || method_proof.history_head != last_history_head
        || method_proof.witnesses != expected_witnesses
        || method_proof.witness_proofs_digest != witness_digest
    {
        return Err(IdentityError::Protocol(
            "WebVH signer evidence boundary or head mismatch".to_owned(),
        ));
    }
    let head_document: W3cDidDocument = serde_json::from_value(verified.log.head_state.clone())
        .map_err(|error| {
            IdentityError::Protocol(format!("invalid WebVH head document: {error}"))
        })?;
    require_same_document(&head_document, document)?;
    Ok(verified.log)
}

pub(crate) fn terminal_witnesses(
    verified: &crate::VerifiedDidWebvhWitnessLog,
) -> Result<Vec<DidBindingWitness>> {
    let mut witnesses = verified
        .witness_sets
        .iter()
        .filter(|set| set.version_id == verified.log.head_version_id)
        .flat_map(|set| set.verified_witnesses.iter().cloned())
        .map(|id| {
            let witness_did =
                Did::new(id).map_err(|error| IdentityError::Protocol(error.to_string()))?;
            Ok(DidBindingWitness {
                controlling_organization_did: witness_did.clone(),
                witness_did,
            })
        })
        .collect::<Result<Vec<_>>>()?;
    witnesses.sort_by(|left, right| left.witness_did.as_str().cmp(right.witness_did.as_str()));
    Ok(witnesses)
}

pub(super) fn version_id(entry: &Value) -> Result<String> {
    entry
        .get("versionId")
        .and_then(Value::as_str)
        .filter(|value| !value.is_empty())
        .map(ToOwned::to_owned)
        .ok_or_else(|| IdentityError::Protocol("WebVH log entry omits versionId".to_owned()))
}

pub(super) fn history_head(entry: &Value) -> Result<String> {
    Hash::new(arkret_canonical::canonical_sha256(entry)?)
        .map(|digest| digest.as_ref().to_owned())
        .map_err(|error| IdentityError::Protocol(error.to_string()))
}

pub(super) fn require_same_document(
    expected: &W3cDidDocument,
    actual: &W3cDidDocument,
) -> Result<()> {
    let expected = arkret_canonical::canonical_json_bytes(
        &arkret_models_identity::normalized_did_document(expected).map_err(wire)?,
    )
    .map_err(|error| IdentityError::Protocol(error.to_string()))?;
    let actual = arkret_canonical::canonical_json_bytes(
        &arkret_models_identity::normalized_did_document(actual).map_err(wire)?,
    )
    .map_err(|error| IdentityError::Protocol(error.to_string()))?;
    if expected != actual {
        return Err(IdentityError::Protocol(
            "retained normalized DID document does not match method-native history".to_owned(),
        ));
    }
    Ok(())
}

pub(super) fn wire(error: WireError) -> IdentityError {
    IdentityError::Protocol(error.to_string())
}

/// Verify route authority against an independently fetched current method state.
/// The caller must apply its method adapter trust policy to `current`.
pub fn verify_current_service_resolution(
    resolution: &AuthenticatedServiceResolution,
    expected_service_id: &DidCoreId,
    expected_kind: &str,
    current: &crate::ResolvedDid,
    now: Timestamp,
) -> Result<ServiceResolutionProjection> {
    resolution
        .validate_shape(expected_service_id, now)
        .map_err(wire)?;
    if resolution.service_kind != expected_kind {
        return Err(IdentityError::Protocol("service kind mismatch".to_owned()));
    }
    if expected_kind == "station" && resolution.normalized_did_document.id.method() != "webvh" {
        return Err(IdentityError::Protocol(
            "Station identity requires did:webvh".to_owned(),
        ));
    }
    let current_document = &current.document;
    require_same_document(current_document, &resolution.normalized_did_document)?;
    if current_document.id.method() == "web" {
        if !matches!(
            resolution.method_history_evidence,
            ResolutionMethodHistoryEvidence::DidWebDocument { .. }
        ) {
            return Err(IdentityError::Protocol(
                "did:web requires current document evidence".to_owned(),
            ));
        }
    } else {
        let boundary = resolution.method_history_evidence.boundary();
        if current_document.id.method() != "webvh"
            || current.method_evidence.version_id.as_deref()
                != Some(boundary.to_version_id.as_str())
            || current.method_evidence.history_head.as_deref()
                != Some(boundary.to_version_id.as_str())
            || current.method_evidence.proofs.len() != 1
            || !current
                .method_evidence
                .proofs
                .iter()
                .all(|proof| proof.history_head == boundary.to_version_id)
        {
            return Err(IdentityError::Protocol(
                "service native history is not the independently resolved current state".to_owned(),
            ));
        }
        verify_authenticated_service_resolution_history(resolution, expected_service_id, now)?;
    }
    resolution.projection().map_err(wire)
}

/// Require an accepted native state to occur in the fully verified incoming history.
pub fn verify_service_resolution_floor(
    resolution: &AuthenticatedServiceResolution,
    floor: &ServiceMethodState,
) -> Result<()> {
    if resolution.service_id != floor.service_id || resolution.service_kind != floor.service_kind {
        return Err(IdentityError::Protocol(
            "service method state identity mismatch".to_owned(),
        ));
    }
    match &resolution.method_history_evidence {
        ResolutionMethodHistoryEvidence::WebvhLog { log_entries, .. } => {
            verify_authenticated_service_resolution_history(
                resolution,
                &floor.service_id,
                floor.verified_at,
            )?;
            require_webvh_head(
                log_entries,
                &floor.did,
                &floor.version_id,
                &floor.method_history_head,
            )
        }
        ResolutionMethodHistoryEvidence::DidWebDocument { .. }
            if resolution.normalized_did_document.id == floor.did =>
        {
            Ok(())
        }
        _ => Err(IdentityError::Protocol(
            "unsupported service method state transition".to_owned(),
        )),
    }
}

pub(super) fn require_webvh_head(
    entries: &[Value],
    did: &Did,
    version: &str,
    head: &str,
) -> Result<()> {
    for entry in entries.iter().rev() {
        if entry["versionId"].as_str() == Some(version)
            && entry["state"]["id"].as_str() == Some(did.as_str())
            && history_head(entry)? == head
        {
            return Ok(());
        }
    }
    Err(IdentityError::Protocol(
        "service method state rollback or fork".into(),
    ))
}

/// Discover the terminal DID from an old hosting location's native log.
/// This is only a discovery hint: the destination must be independently queried
/// and its current document, complete method evidence and witnesses verified.
pub fn discover_webvh_current_did(expected_core: &DidCoreId, raw_log_bytes: &[u8]) -> Result<Did> {
    discover_webvh_current_log(expected_core, raw_log_bytes).map(|(did, _)| did)
}

/// Return the checked controller chain for witness discovery. This does not
/// authenticate witness coverage or authorize use of the current document.
pub fn discover_webvh_current_log(
    expected_core: &DidCoreId,
    raw_log_bytes: &[u8],
) -> Result<(Did, crate::VerifiedDidWebvhLog)> {
    if raw_log_bytes.len() > crate::DID_WEB_MAX_DOCUMENT_BYTES.saturating_mul(32) {
        return Err(IdentityError::Protocol(
            "DID history exceeds the native log size limit".to_owned(),
        ));
    }
    let mut last = None;
    let mut count = 0;
    for entry in serde_json::Deserializer::from_slice(raw_log_bytes).into_iter::<Value>() {
        count += 1;
        if count > 4096 {
            return Err(IdentityError::Protocol(
                "service DID history exceeds 4096 entries".to_owned(),
            ));
        }
        last = Some(entry.map_err(|error| IdentityError::Protocol(error.to_string()))?);
    }
    let did = last
        .as_ref()
        .and_then(|entry| entry.pointer("/state/id"))
        .and_then(Value::as_str)
        .ok_or_else(|| {
            IdentityError::Protocol("service DID history omits terminal DID".to_owned())
        })?;
    let did = Did::new(did).map_err(|error| IdentityError::Protocol(error.to_string()))?;
    if project_did_to_core_id(&did)? != *expected_core {
        return Err(IdentityError::Protocol(
            "service DID history changed its stable identity".to_owned(),
        ));
    }
    let log = crate::verify_did_webvh_v1_chain_bytes(&did, raw_log_bytes)?;
    Ok((did, log))
}
