use arkret_identity::station_signature::verify_station_signature;
#[cfg(test)]
use arkret_identity::station_signature::verify_station_signature_in_document;
use arkret_models_identity::AuthenticatedServiceResolution;
use arkret_models_kernel::mls_roster_authority::{
    MlsRosterAddSigningKeys, MlsRosterAuthorityManifest, MlsRosterAuthorityReadRequestBody,
    MlsRosterAuthorityReadResponseBody, MlsRosterRecord, MlsRosterSigningKey,
    MlsSelfRosterAuthorityReadResponseBody,
};
use arkret_wire::{ActorId, DidCoreId, DidUrl, EventId, WireError};

/// Original native authority, source signature and RFC path verified together.
/// This is a local effect, never a portable wire proof or caller boolean.
#[derive(Clone, Debug)]
pub struct VerifiedMlsRosterRecoveryRecord {
    record_digest: arkret_wire::Hash,
    public_key_base64url: arkret_wire::Base64UrlString,
}

pub fn verify_mls_roster_recovery_record(
    record: &MlsRosterRecord,
    accepted_base: &arkret_wire::CommittedEventFullView,
    material: &arkret_models_kernel::mls_group_state_material::MlsGroupStateMaterialResponseBody,
    authority: &arkret_identity::realm_authority_chain::VerifiedRealmAuthority,
    keys: &dyn arkret_identity::realm_authority_chain::RealmAuthorityKeyDirectory,
) -> Result<VerifiedMlsRosterRecoveryRecord, WireError> {
    record.validate_shape()?;
    let MlsRosterRecord::Recovery {
        commit_event,
        covering_commit,
        producer_signer_fact,
        recovery_source,
        base_group_info_ref,
        base_ratchet_tree_ref,
    } = record
    else {
        return Err(roster_error(
            "native recovery verifier requires a recovery record",
        ));
    };
    let account = commit_event
        .actual_signer()
        .as_account_id()
        .ok_or_else(|| roster_error("recovery requires an actual Account signer"))?;
    verify_station_signature(
        &account.station_id,
        recovery_source.attestation.attested_at,
        &recovery_source.attestation.signature,
        &recovery_source.signing_payload_bytes()?,
        &recovery_source.origin_resolution,
    )?;
    arkret_identity::account_device_signer_evidence::verify_historical_producer_committed_event(
        &arkret_wire::CommittedEventFullView {
            commit: covering_commit.clone(),
            event: commit_event.clone(),
        },
        producer_signer_fact,
        authority,
        keys,
        arkret_canonical::DigestSuite::Sha256,
    )
    .map_err(roster_error)?;
    authority
        .verify_committed_item(accepted_base, keys)
        .map_err(roster_error)?;
    let payload: arkret_models_crypto::MlsCommitPayload =
        serde_json::from_value(serde_json::to_value(&commit_event.payload)?)
            .map_err(roster_error)?;
    let base_payload = serde_json::to_value(&accepted_base.event.payload)?;
    let (base_group, base_epoch, base_info, base_tree) = match accepted_base.event.kind {
        arkret_wire::EventKind::MlsGenesis => {
            let genesis: arkret_models_kernel::events_payloads::mls::MlsGenesisPayload =
                serde_json::from_value(base_payload)?;
            (
                genesis.mls_group_id()?,
                0,
                genesis.group_info_ref,
                genesis.ratchet_tree_ref,
            )
        }
        arkret_wire::EventKind::MlsCommit => {
            let previous: arkret_models_crypto::MlsCommitPayload =
                serde_json::from_value(base_payload)?;
            (
                previous.mls_group_id()?,
                previous.next_epoch(),
                previous.group_info_ref().clone(),
                previous.ratchet_tree_ref().clone(),
            )
        }
        _ => return Err(roster_error("recovery base is not an MLS state Event")),
    };
    if accepted_base.event.event_id != *payload.base_group_state_ref()
        || accepted_base.event.scope_ref != commit_event.scope_ref
        || accepted_base.commit.stream_ref != covering_commit.stream_ref
        || accepted_base.commit.stream_position >= covering_commit.stream_position
        || base_epoch != payload.base_epoch()
        || base_group != payload.mls_group_id()?
        || &base_info != base_group_info_ref
        || &base_tree != base_ratchet_tree_ref
    {
        return Err(roster_error(
            "recovery base references differ from the original accepted Event",
        ));
    }
    verify_mls_recovery_roster_path(record, material)?;
    Ok(VerifiedMlsRosterRecoveryRecord {
        record_digest: arkret_wire::Hash::new(
            arkret_canonical::canonical_sha256(record).map_err(roster_error)?,
        )
        .map_err(roster_error)?,
        public_key_base64url: arkret_wire::Base64UrlString::new(
            record.recovery_producer_key()?.to_owned(),
        )
        .map_err(roster_error)?,
    })
}

/// Clients supply exact base public material obtained through their authenticated
/// own Station, bound to the independently verified recovery roster references.
/// Native method history is verified by the Station, never inferred here.
pub fn verify_mls_recovery_roster_path(
    record: &MlsRosterRecord,
    material: &arkret_models_kernel::mls_group_state_material::MlsGroupStateMaterialResponseBody,
) -> Result<(), WireError> {
    use arkret_models_kernel::mls_group_state_material::MlsGroupStateMaterialRequestBody;
    record.validate_shape()?;
    let MlsRosterRecord::Recovery {
        commit_event,
        base_group_info_ref,
        base_ratchet_tree_ref,
        ..
    } = record
    else {
        return Err(roster_error(
            "RFC recovery verifier requires a recovery record",
        ));
    };
    let payload: arkret_models_crypto::MlsCommitPayload =
        serde_json::from_value(serde_json::to_value(&commit_event.payload)?)
            .map_err(roster_error)?;
    let request = MlsGroupStateMaterialRequestBody {
        effective_scope: commit_event.scope_ref.clone(),
        epoch: payload.base_epoch(),
        group_state_event_id: payload.base_group_state_ref().clone(),
        caller_actor_id: None,
        target_commit_event_ref: None,
        target_epoch: None,
        group_info_ref: base_group_info_ref.clone(),
        ratchet_tree_ref: base_ratchet_tree_ref.clone(),
        max_response_bytes: None,
    };
    let verified = material.validate_for_request(&request)?;
    let mut public = crate::MlsPublicGroupTracker::from_accepted_external(
        &verified.group_info_bytes,
        &verified.ratchet_tree_bytes,
        request.effective_scope.canonical_mls_group_id()?.as_str(),
        request.epoch,
    )
    .map_err(roster_error)?;
    let current = crate::MlsGovernanceBindingPublicState::new(
        request.effective_scope,
        Some(request.group_state_event_id),
        request.epoch,
        payload.governance_binding().key_access_revision(),
    );
    public
        .process_recovery_external_commit(
            &arkret_canonical::base64url_decode(payload.commit_base64url())
                .map_err(roster_error)?,
            payload
                .recovery_binding()
                .ok_or_else(|| roster_error("recovery binding absent"))?,
            &current,
            payload.governance_binding(),
        )
        .map_err(roster_error)?;
    let MlsRosterRecord::Recovery {
        producer_signer_fact,
        recovery_source,
        ..
    } = record
    else {
        return Err(roster_error("missing recovery source"));
    };
    let replacement = &recovery_source.attestation.replacement;
    if !public.leaves().map_err(roster_error)?.iter().any(|leaf| {
        leaf.actor_id == replacement.actor_id
            && leaf.signature_key.as_str() == replacement.signature_key_base64url
            && leaf.endpoint_auth_bundle_id.as_ref() == producer_signer_fact.user_bundle_id()
    }) {
        return Err(roster_error(
            "recovery leaf differs from the historical producer endpoint",
        ));
    }
    Ok(())
}

/// Winning local tree and authority coordinates for one restricted read.
pub struct MlsRemovalTargetsContext<'a> {
    pub station_id: &'a DidCoreId,
    pub governance_generation: u64,
    pub public_tree_ref: &'a arkret_wire::BlobRef,
    pub epoch: u64,
    pub current_key_access_revision: u64,
    pub covered_key_access_revision: u64,
}

/// Check a projection obtained through an authenticated endpoint against
/// independently obtained current state. It is not portable proof.
/// The caller still checks that every returned leaf is occupied in this tree.
pub fn verify_mls_removal_targets(
    response: &arkret_models_kernel::mls_roster_authority::MlsRemovalTargetsReadResponseBody,
    request: &arkret_models_kernel::mls_roster_authority::MlsRemovalTargetsReadRequestBody,
    expected: &MlsRemovalTargetsContext<'_>,
) -> Result<(), WireError> {
    response.validate_for_request(request)?;
    if &response.governance_station_id != expected.station_id
        || response.governance_generation != expected.governance_generation
        || &response.public_tree_ref != expected.public_tree_ref
        || response.epoch != expected.epoch
        || response.current_key_access_revision != expected.current_key_access_revision
        || response.covered_key_access_revision != expected.covered_key_access_revision
    {
        return Err(WireError::Protocol(
            "stale MLS removal target projection".into(),
        ));
    }
    Ok(())
}

/// Verify the governance Station's signature and exact selector binding for
/// one roster manifest. Page completeness and RFC public-tree matching remain
/// mandatory after all pages are fetched.
pub fn verify_mls_roster_authority_manifest_signature(
    manifest: &MlsRosterAuthorityManifest,
    request: &MlsRosterAuthorityReadRequestBody,
    expected_governance_station: &DidCoreId,
    expected_authority_head_event_ref: &EventId,
    resolution: &AuthenticatedServiceResolution,
) -> Result<(), WireError> {
    manifest.validate_for_request(request)?;
    if &manifest.governance_station_id != expected_governance_station
        || &manifest.authority_head_commit_event_ref != expected_authority_head_event_ref
    {
        return Err(WireError::Protocol(
            "MLS roster signer or authority head differs from accepted current".to_owned(),
        ));
    }
    verify_station_signature(
        &manifest.governance_station_id,
        manifest.issued_at,
        &manifest.signature,
        &manifest.signing_bytes()?,
        resolution,
    )
}

/// Verify transport completeness, the signed full-array digest and both
/// historical Add Station signatures. The caller must still reconcile these
/// records with accepted Commit/Proposal provenance and RFC public tree bytes.
pub fn verify_mls_roster_authority_pages(
    pages: &[MlsRosterAuthorityReadResponseBody],
    request: &MlsRosterAuthorityReadRequestBody,
    expected_governance_station: &DidCoreId,
    expected_authority_head_event_ref: &EventId,
    governance_resolution: &AuthenticatedServiceResolution,
) -> Result<(), WireError> {
    verify_mls_roster_authority_pages_with_recovery(
        pages,
        request,
        expected_governance_station,
        expected_authority_head_event_ref,
        governance_resolution,
        &[],
    )
}

pub fn verify_mls_roster_authority_pages_with_recovery(
    pages: &[MlsRosterAuthorityReadResponseBody],
    request: &MlsRosterAuthorityReadRequestBody,
    expected_governance_station: &DidCoreId,
    expected_authority_head_event_ref: &EventId,
    governance_resolution: &AuthenticatedServiceResolution,
    recoveries: &[VerifiedMlsRosterRecoveryRecord],
) -> Result<(), WireError> {
    let mut recovery_keys = recoveries.iter();
    let first = pages
        .first()
        .ok_or_else(|| WireError::Protocol("MLS roster has no signed pages".to_owned()))?;
    verify_mls_roster_authority_manifest_signature(
        &first.manifest,
        request,
        expected_governance_station,
        expected_authority_head_event_ref,
        governance_resolution,
    )?;
    first.validate_selection(request)?;
    if let Some(installation) = &first.installation {
        verify_station_signature(
            expected_governance_station,
            first.manifest.issued_at,
            &installation.manifest.signature,
            &installation.manifest.signing_bytes()?,
            governance_resolution,
        )?;
    }
    verify_roster_page_set(pages, true, |record| {
        if matches!(record, MlsRosterRecord::Recovery { .. }) {
            checked_recovery_key(
                record,
                recovery_keys
                    .next()
                    .ok_or_else(|| roster_error("native recovery proof is missing"))?,
            )?;
        }
        if let MlsRosterRecord::Add {
            claim_attestation,
            claim_issuer_resolution,
            ..
        } = record
        {
            arkret_identity::keypackage_claim_receipt::verify_keypackage_claim_attestation(
                claim_attestation,
                &claim_attestation.issuer_station_id,
                claim_issuer_resolution,
            )?;
        }
        Ok(())
    })?;
    if recovery_keys.next().is_some() {
        return Err(roster_error("surplus native recovery proof"));
    }
    Ok(())
}

fn verify_roster_page_set(
    pages: &[MlsRosterAuthorityReadResponseBody],
    complete: bool,
    mut verify_add: impl FnMut(&MlsRosterRecord) -> Result<(), WireError>,
) -> Result<(), WireError> {
    let first = pages
        .first()
        .ok_or_else(|| WireError::Protocol("MLS roster has no pages".into()))?;
    let view = first.installation.as_ref().map(|v| &v.manifest);
    let (expected_records, expected_digest) = view.map_or(
        (
            first.manifest.total_record_count,
            &first.manifest.records_digest,
        ),
        |selection| (selection.total_record_count, &selection.records_digest),
    );
    let page_count = first.selected_page_count();
    if pages.len() as u64 > page_count || (complete && pages.len() as u64 != page_count) {
        return Err(WireError::Protocol(
            "MLS roster page count mismatch".to_owned(),
        ));
    }
    let manifest_bytes = arkret_canonical::canonical_json_bytes(&first.manifest)
        .map_err(|error| WireError::Protocol(error.to_string()))?;
    let mut records = Vec::new();
    let mut projected = Vec::new();
    let mut previous_source = None;
    for (index, page) in pages.iter().enumerate() {
        page.validate_continuation()?;
        let response_bytes = arkret_canonical::canonical_json_bytes(page)
            .map_err(|error| WireError::Protocol(error.to_string()))?;
        if page.installation.as_ref().map(|v| &v.manifest) != view
            || page.page_index != index as u64
            || arkret_canonical::canonical_json_bytes(&page.manifest)
                .map_err(|error| WireError::Protocol(error.to_string()))?
                != manifest_bytes
            || page.records.is_empty()
            || page.records.len() > 256
            || response_bytes.len() > 2_097_152
            || (((index + 1) as u64) < page_count) != page.has_more
        {
            return Err(WireError::Protocol(
                "MLS roster page is missing, reordered or from another cut".to_owned(),
            ));
        }
        if let Some(installation) = &page.installation {
            for (source, record) in installation.sources.iter().zip(&page.records) {
                if previous_source.is_some_and(|index| source.record_index <= index) {
                    return Err(roster_error(
                        "MLS installation sources must preserve full roster order",
                    ));
                }
                previous_source = Some(source.record_index);
                projected.push((
                    page.page_index,
                    source.record_index,
                    &source.purpose,
                    record,
                ));
            }
        }
        records.extend(page.records.iter());
    }
    let record_count = records.len() as u64;
    let is_complete = pages.len() as u64 == page_count;
    if (is_complete && record_count != expected_records)
        || (!is_complete && record_count >= expected_records)
    {
        return Err(roster_error("MLS roster record count mismatch"));
    }
    if is_complete {
        let digest = if view.is_some() {
            arkret_canonical::canonical_sha256(&projected)
        } else {
            arkret_canonical::canonical_sha256(&records)
        }
        .map_err(roster_error)?;
        if digest != expected_digest.as_str() {
            return Err(roster_error("MLS roster record digest mismatch"));
        }
    }
    let mut seen_claims = std::collections::BTreeSet::new();
    let mut previous_add: Option<(u64, u64, EventId, u64, ActorId)> = None;
    for (index, record) in records.iter().enumerate() {
        record.validate_shape()?;
        match record {
            MlsRosterRecord::Genesis {
                genesis_event_ref, ..
            } if index == 0 => {
                if genesis_event_ref != &first.manifest.genesis_event_ref {
                    return Err(WireError::Protocol(
                        "MLS roster Genesis differs from signed manifest".to_owned(),
                    ));
                }
            }
            MlsRosterRecord::Add {
                commit_event_ref,
                consumed_proposal_ordinal,
                sender_actor_id,
                claim_attestation,
                commit_stream_position,
                epoch: record_epoch,
                proposal_wire_base64url,
                ..
            } if index > 0 => {
                if !seen_claims.insert(claim_attestation.claim_id.as_str())
                    || sender_actor_id != &claim_attestation.requester_actor_id
                    || claim_attestation.intended_scope != first.manifest.effective_scope
                    || claim_attestation.mls_group_id
                        != first.manifest.effective_scope.canonical_mls_group_id()?
                    || *record_epoch > first.manifest.target_epoch
                {
                    return Err(WireError::Protocol(
                        "MLS roster Add does not belong to signed group cut".to_owned(),
                    ));
                }
                if let Some((position, epoch, commit, ordinal, sender)) = &previous_add
                    && (commit_stream_position < position
                        || (commit_stream_position == position
                            && (commit_event_ref != commit
                                || record_epoch != epoch
                                || consumed_proposal_ordinal <= ordinal
                                || sender_actor_id != sender))
                        || (commit_stream_position > position
                            && (record_epoch <= epoch || commit_event_ref == commit)))
                {
                    return Err(roster_error(
                        "MLS roster Add chronology conflicts with signed order",
                    ));
                }
                verify_mls_claim_add_proposal(proposal_wire_base64url, claim_attestation)?;
                verify_add(record)?;
                previous_add = Some((
                    *commit_stream_position,
                    *record_epoch,
                    commit_event_ref.clone(),
                    *consumed_proposal_ordinal,
                    sender_actor_id.clone(),
                ));
            }
            MlsRosterRecord::Recovery {
                commit_event,
                covering_commit,
                ..
            } if index > 0 => {
                let payload: arkret_models_crypto::MlsCommitPayload =
                    serde_json::from_value(serde_json::to_value(&commit_event.payload)?)
                        .map_err(roster_error)?;
                if commit_event.scope_ref != first.manifest.effective_scope
                    || payload.mls_group_id()?
                        != first.manifest.effective_scope.canonical_mls_group_id()?
                    || payload.next_epoch() > first.manifest.target_epoch
                    || previous_add.as_ref().is_some_and(|(position, epoch, ..)| {
                        covering_commit.stream_position <= *position
                            || payload.next_epoch() <= *epoch
                    })
                {
                    return Err(roster_error(
                        "recovery roster chronology or group cut differs",
                    ));
                }
                verify_add(record)?;
                previous_add = Some((
                    covering_commit.stream_position,
                    payload.next_epoch(),
                    commit_event.event_id.clone(),
                    u64::MAX,
                    commit_event.actor_id.clone(),
                ));
            }
            _ => {
                return Err(WireError::Protocol(
                    "MLS roster Genesis is missing or duplicated".to_owned(),
                ));
            }
        }
    }
    Ok(())
}

/// Bind an RFC Add body to the exact package, Actor and leaf key H signed.
pub fn verify_mls_claim_add_proposal(
    proposal_wire_base64url: &arkret_wire::Base64UrlString,
    claim_attestation: &arkret_wire::KeyPackageClaimAttestation,
) -> Result<(), WireError> {
    let wire = arkret_canonical::base64url_decode(proposal_wire_base64url.as_str())
        .map_err(roster_error)?;
    // RFC 9420 ProposalType::add is a uint16 followed directly by its KeyPackage.
    let package = wire
        .strip_prefix(&[0, 1])
        .ok_or_else(|| roster_error("expected an RFC Add proposal"))?;
    if arkret_canonical::sha256_digest(package) != claim_attestation.keypackage_ref.as_str() {
        return Err(roster_error("RFC Add differs from the claimed KeyPackage"));
    }
    {
        let leaf = crate::verify_add_proposal_leaf_at(&wire, claim_attestation.claimed_at)
            .map_err(roster_error)?;
        if leaf.endpoint_auth_bundle_id != claim_attestation.endpoint_auth_bundle_id
            || leaf.actor_id != claim_attestation.actor_id
            || leaf.leaf_signature_key != claim_attestation.leaf_signature_key_base64url
        {
            return Err(roster_error("RFC leaf differs from the claimed endpoint"));
        }
    }
    Ok(())
}

fn roster_error(error: impl std::fmt::Display) -> WireError {
    WireError::Protocol(error.to_string())
}

fn checked_recovery_key(
    record: &MlsRosterRecord,
    verified: &VerifiedMlsRosterRecoveryRecord,
) -> Result<arkret_models_kernel::mls_roster_authority::MlsRosterRecoverySigningKey, WireError> {
    let MlsRosterRecord::Recovery {
        recovery_source, ..
    } = record
    else {
        return Err(roster_error(
            "recovery proof cannot authorize another record kind",
        ));
    };
    if arkret_canonical::canonical_sha256(record).map_err(roster_error)?
        != verified.record_digest.as_str()
        || verified.public_key_base64url.as_str()
            != recovery_source
                .attestation
                .replacement
                .signature_key_base64url
    {
        return Err(roster_error(
            "native recovery proof binds another original record or key",
        ));
    }
    Ok(
        arkret_models_kernel::mls_roster_authority::MlsRosterRecoverySigningKey {
            record_digest: verified.record_digest.clone(),
            public_key_base64url: verified.public_key_base64url.clone(),
        },
    )
}

fn station_signing_key(
    station: &DidCoreId,
    at: arkret_canonical::Timestamp,
    signature: &arkret_models_crypto::KeyOperationSignature,
    bytes: &[u8],
    resolution: &AuthenticatedServiceResolution,
) -> Result<MlsRosterSigningKey, WireError> {
    verify_station_signature(station, at, signature, bytes, resolution)?;
    let document = arkret_identity::authenticated_service_document_at(resolution, station, at)
        .map_err(roster_error)?;
    let method = DidUrl::new(signature.kid.as_str()).map_err(roster_error)?;
    let public_key = arkret_identity::public_key_material_from_document(&document, &method)
        .map_err(roster_error)?
        .ed25519_bytes()
        .map_err(roster_error)?;
    Ok(MlsRosterSigningKey {
        verification_method: method,
        public_key_base64url: arkret_wire::Base64UrlString::new(
            arkret_canonical::base64url_encode(public_key),
        )
        .map_err(roster_error)?,
    })
}

/// Server-side projection after full historical Station verification. The
/// original signed page and every frozen closure remain unchanged.
pub fn project_mls_self_roster_authority_page(
    page: MlsRosterAuthorityReadResponseBody,
    request: &MlsRosterAuthorityReadRequestBody,
    governance: &DidCoreId,
    expected_head: &EventId,
    resolution: &AuthenticatedServiceResolution,
) -> Result<MlsSelfRosterAuthorityReadResponseBody, WireError> {
    project_mls_self_roster_authority_page_with_recovery(
        page,
        request,
        governance,
        expected_head,
        resolution,
        &[],
    )
}

pub fn project_mls_self_roster_authority_page_with_recovery(
    page: MlsRosterAuthorityReadResponseBody,
    request: &MlsRosterAuthorityReadRequestBody,
    governance: &DidCoreId,
    expected_head: &EventId,
    resolution: &AuthenticatedServiceResolution,
    recoveries: &[VerifiedMlsRosterRecoveryRecord],
) -> Result<MlsSelfRosterAuthorityReadResponseBody, WireError> {
    verify_mls_roster_authority_manifest_signature(
        &page.manifest,
        request,
        governance,
        expected_head,
        resolution,
    )?;
    page.validate_selection(request)?;
    if let Some(installation) = &page.installation {
        verify_station_signature(
            governance,
            page.manifest.issued_at,
            &installation.manifest.signature,
            &installation.manifest.signing_bytes()?,
            resolution,
        )?;
    }
    if page.records.is_empty()
        || page.records.len() > 256
        || page.page_index >= page.selected_page_count()
        || page.has_more != (page.page_index + 1 < page.selected_page_count())
    {
        return Err(roster_error("MLS roster page shape is invalid"));
    }
    let manifest_signing_key = station_signing_key(
        governance,
        page.manifest.issued_at,
        &page.manifest.signature,
        &page.manifest.signing_bytes()?,
        resolution,
    )?;
    let mut add_signing_keys = Vec::new();
    let mut recovery_proofs = recoveries.iter();
    let mut recovery_signing_keys = Vec::new();
    for record in &page.records {
        record.validate_shape()?;
        if matches!(record, MlsRosterRecord::Recovery { .. }) {
            recovery_signing_keys.push(checked_recovery_key(
                record,
                recovery_proofs
                    .next()
                    .ok_or_else(|| roster_error("native recovery proof is missing"))?,
            )?);
        }
        if let MlsRosterRecord::Add {
            claim_attestation: attestation,
            claim_issuer_resolution,
            ..
        } = record
        {
            add_signing_keys.push(MlsRosterAddSigningKeys {
                record_digest: arkret_wire::Hash::new(
                    arkret_canonical::canonical_sha256(record).map_err(roster_error)?,
                )
                .map_err(roster_error)?,
                claim_attestation_signing_key: station_signing_key(
                    &attestation.issuer_station_id,
                    attestation.claimed_at,
                    &attestation.signature,
                    &attestation.signing_bytes()?,
                    claim_issuer_resolution,
                )?,
            });
        }
    }
    if recovery_proofs.next().is_some() {
        return Err(roster_error("surplus native recovery proof"));
    }
    let result = MlsSelfRosterAuthorityReadResponseBody {
        roster: page,
        manifest_signing_key,
        add_signing_keys,
        recovery_signing_keys: (!recovery_signing_keys.is_empty()).then_some(recovery_signing_keys),
    };
    if arkret_canonical::canonical_json_bytes(&result)
        .map_err(roster_error)?
        .len()
        > 2_097_152
    {
        return Err(roster_error(
            "self MLS roster exceeds canonical response budget",
        ));
    }
    Ok(result)
}

fn verify_self_station_signature(
    station: &DidCoreId,
    signature: &arkret_models_crypto::KeyOperationSignature,
    bytes: &[u8],
    key: &MlsRosterSigningKey,
) -> Result<(), WireError> {
    let (did, fragment) = key
        .verification_method
        .as_str()
        .split_once('#')
        .ok_or_else(|| roster_error("MLS signing method lacks fragment"))?;
    if fragment.is_empty()
        || key.verification_method.as_str() != signature.kid.as_str()
        || arkret_wire::project_did_to_core_id(&arkret_wire::Did::new(did).map_err(roster_error)?)
            .map_err(roster_error)?
            != *station
    {
        return Err(roster_error(
            "self MLS signing key differs from original signer",
        ));
    }
    let public = arkret_canonical::base64url_decode(key.public_key_base64url.as_str())
        .map_err(roster_error)?;
    if public.len() != 32
        || arkret_canonical::base64url_encode(&public) != key.public_key_base64url.as_str()
    {
        return Err(roster_error("self MLS key is not canonical Ed25519"));
    }
    let public: [u8; 32] = public
        .try_into()
        .map_err(|_| roster_error("invalid self MLS key length"))?;
    arkret_signatures::keypackages::verify_keypackage_signing_input(
        &public,
        key.verification_method.as_str(),
        bytes,
        signature,
    )
    .map_err(roster_error)
}

/// Ordinary-client verification consumes only the exact authenticated own-
/// Station keys. It independently verifies original signatures and the full
/// ordered transcript, without running any method-native history verifier.
/// Consume selectors returned by the caller's durably authenticated own
/// Station. This is not a portable proof or a native history verifier.
pub fn verify_mls_member_roster_authority_pages(
    pages: &[MlsSelfRosterAuthorityReadResponseBody],
    request: &arkret_models_kernel::mls_roster_authority::MlsMemberRosterAuthorityReadRequestBody,
) -> Result<MlsRosterAuthorityReadRequestBody, WireError> {
    let manifest = &pages
        .first()
        .ok_or_else(|| roster_error("self MLS roster has no pages"))?
        .roster
        .manifest;
    manifest.validate_for_member_request(request)?;
    let peer = request.with_accepted_genesis(manifest.genesis_event_ref.clone());
    verify_mls_self_roster_authority_pages(
        pages,
        &peer,
        &manifest.governance_station_id,
        &manifest.authority_head_commit_event_ref,
    )?;
    Ok(peer)
}

/// A single successful verification of an immutable member roster cut.
/// Borrowing the request and pages prevents replacing either before the
/// subsequent material checks and installation. The caller must still uphold
/// its live authenticated-session fence across the material reads.
pub struct VerifiedMlsMemberRoster<'a> {
    request:
        &'a arkret_models_kernel::mls_roster_authority::MlsMemberRosterAuthorityReadRequestBody,
    pages: &'a [MlsSelfRosterAuthorityReadResponseBody],
    peer_request: MlsRosterAuthorityReadRequestBody,
}

impl<'a> VerifiedMlsMemberRoster<'a> {
    pub fn verify(
        pages: &'a [MlsSelfRosterAuthorityReadResponseBody],
        request: &'a arkret_models_kernel::mls_roster_authority::MlsMemberRosterAuthorityReadRequestBody,
    ) -> Result<Self, WireError> {
        let peer_request = verify_mls_member_roster_authority_pages(pages, request)?;
        Ok(Self {
            request,
            pages,
            peer_request,
        })
    }

    pub fn peer_request(&self) -> &MlsRosterAuthorityReadRequestBody {
        &self.peer_request
    }

    /// Compare the independently verified frozen full history with the exact
    /// foreground installation. The caller must additionally replay the RFC
    /// ancestry to prove the selection's purposes and completeness.
    pub fn verify_frozen_history(&self, history: &Self) -> Result<(), WireError> {
        use std::collections::BTreeMap;
        let foreground = &self.pages[0];
        let original = &history.pages[0];
        let installation = foreground
            .roster
            .installation
            .as_ref()
            .ok_or_else(|| roster_error("MLS foreground has no signed installation"))?;
        if self.request.installation_nonce.is_none()
            || history.request.installation_nonce.is_some()
            || history.request.full_manifest_digest.as_ref()
                != Some(&installation.manifest.full_manifest_digest)
            || original.roster.installation.is_some()
            || foreground.manifest_signing_key != original.manifest_signing_key
            || arkret_canonical::canonical_json_bytes(&foreground.roster.manifest)
                .map_err(roster_error)?
                != arkret_canonical::canonical_json_bytes(&original.roster.manifest)
                    .map_err(roster_error)?
        {
            return Err(roster_error(
                "MLS frozen history differs from the foreground cut",
            ));
        }
        let full_records = history
            .pages
            .iter()
            .flat_map(|page| &page.roster.records)
            .collect::<Vec<_>>();
        let add_keys = history
            .pages
            .iter()
            .flat_map(|page| &page.add_signing_keys)
            .map(|key| (&key.record_digest, key))
            .collect::<BTreeMap<_, _>>();
        let recovery_keys = history
            .pages
            .iter()
            .flat_map(|page| page.recovery_signing_keys.iter().flatten())
            .map(|key| (&key.record_digest, key))
            .collect::<BTreeMap<_, _>>();
        for page in self.pages {
            let view = page
                .roster
                .installation
                .as_ref()
                .ok_or_else(|| roster_error("MLS installation page missing"))?;
            for (source, record) in view.sources.iter().zip(&page.roster.records) {
                let position = usize::try_from(source.record_index).map_err(roster_error)?;
                let expected = full_records.get(position).ok_or_else(|| {
                    roster_error("MLS installation source outside frozen history")
                })?;
                if arkret_canonical::canonical_json_bytes(record).map_err(roster_error)?
                    != arkret_canonical::canonical_json_bytes(*expected).map_err(roster_error)?
                {
                    return Err(roster_error(
                        "MLS installation source differs from its frozen original",
                    ));
                }
            }
            if page
                .add_signing_keys
                .iter()
                .any(|key| add_keys.get(&key.record_digest).copied() != Some(key))
                || page
                    .recovery_signing_keys
                    .iter()
                    .flatten()
                    .any(|key| recovery_keys.get(&key.record_digest).copied() != Some(key))
            {
                return Err(roster_error(
                    "MLS installation source verification key differs from frozen history",
                ));
            }
        }
        Ok(())
    }
}

/// Resolve a personal group's content basis using the home Station's signed
/// endpoint-bound roster. The controller's private PCR need not be disclosed.
pub fn verified_sidecar_root_context(
    pages: &[MlsSelfRosterAuthorityReadResponseBody],
    request: &arkret_models_kernel::mls_roster_authority::MlsMemberRosterAuthorityReadRequestBody,
    cipher_suite: &str,
    creation: &arkret_wire::Event,
) -> Result<arkret_models_crypto::ContentRootContext, WireError> {
    let verified = verify_mls_member_roster_authority_pages(pages, request)?;
    let manifest = &pages[0].roster.manifest;
    use arkret_event_draft::EventPayloadExt as _;
    let realm = request
        .effective_scope
        .as_realm_scope()
        .ok_or_else(|| roster_error("missing Sidecar Realm"))?;
    let object = creation.as_realm_create()?.object;
    if creation.event_id != realm.event_id()
        || !creation.is_sidecar_genesis()
        || object.governance_station_id != manifest.governance_station_id
        || !request
            .caller_actor_id
            .as_account_id()
            .is_some_and(|a| a.station_id == manifest.governance_station_id)
    {
        return Err(roster_error(
            "Sidecar requires its participant's home Station",
        ));
    }
    let context = arkret_models_crypto::ContentRootContext {
        effective_scope: request.effective_scope.clone(),
        genesis_event_ref: verified.genesis_event_ref,
        group_state_ref: request.target_commit_event_ref.clone(),
        epoch: request.target_epoch,
        cipher_suite: cipher_suite.to_owned(),
        encryption_backup_strategy: object.initial_encryption_backup_strategy,
        backup_strategy_ref: creation.event_id.clone(),
    };
    context.validate()?;
    Ok(context)
}

pub fn verify_mls_self_roster_authority_pages(
    pages: &[MlsSelfRosterAuthorityReadResponseBody],
    request: &MlsRosterAuthorityReadRequestBody,
    governance: &DidCoreId,
    expected_head: &EventId,
) -> Result<(), WireError> {
    verify_mls_self_roster_authority_prefix(pages, request, governance, expected_head, true)
}

/// Verify an ordered prefix of frozen full history before durably storing the
/// next page. A prefix carries no roster-installation authority. A final page
/// must also prove the whole signed manifest's count and ordered digest.
pub fn verify_frozen_member_roster_prefix(
    pages: &[MlsSelfRosterAuthorityReadResponseBody],
    request: &arkret_models_kernel::mls_roster_authority::MlsMemberRosterAuthorityReadRequestBody,
) -> Result<(), WireError> {
    if request.installation_nonce.is_some() || request.full_manifest_digest.is_none() {
        return Err(roster_error(
            "a durable history prefix requires an exact frozen full manifest",
        ));
    }
    let first = pages
        .first()
        .ok_or_else(|| roster_error("self MLS history prefix has no pages"))?;
    let manifest = &first.roster.manifest;
    manifest.validate_for_member_request(request)?;
    let peer = request.with_accepted_genesis(manifest.genesis_event_ref.clone());
    verify_mls_self_roster_authority_prefix(
        pages,
        &peer,
        &manifest.governance_station_id,
        &manifest.authority_head_commit_event_ref,
        false,
    )
}

fn verify_mls_self_roster_authority_prefix(
    pages: &[MlsSelfRosterAuthorityReadResponseBody],
    request: &MlsRosterAuthorityReadRequestBody,
    governance: &DidCoreId,
    expected_head: &EventId,
    complete: bool,
) -> Result<(), WireError> {
    let first = pages
        .first()
        .ok_or_else(|| roster_error("self MLS roster has no pages"))?;
    first.roster.manifest.validate_for_request(request)?;
    first.roster.validate_selection(request)?;
    if first.roster.manifest.governance_station_id != *governance
        || first.roster.manifest.authority_head_commit_event_ref != *expected_head
    {
        return Err(roster_error(
            "self MLS manifest differs from accepted governance/head",
        ));
    }
    for page in pages {
        if arkret_canonical::canonical_json_bytes(page)
            .map_err(roster_error)?
            .len()
            > 2_097_152
        {
            return Err(roster_error(
                "self MLS roster exceeds canonical response budget",
            ));
        }
        verify_self_station_signature(
            governance,
            &page.roster.manifest.signature,
            &page.roster.manifest.signing_bytes()?,
            &page.manifest_signing_key,
        )?;
        if let Some(installation) = &page.roster.installation {
            verify_self_station_signature(
                governance,
                &installation.manifest.signature,
                &installation.manifest.signing_bytes()?,
                &page.manifest_signing_key,
            )?;
        }
        let mut keys = page.add_signing_keys.iter();
        let recovery_count = page
            .roster
            .records
            .iter()
            .filter(|record| matches!(record, MlsRosterRecord::Recovery { .. }))
            .count();
        if (recovery_count == 0 && page.recovery_signing_keys.is_some())
            || (recovery_count > 0
                && page
                    .recovery_signing_keys
                    .as_ref()
                    .is_none_or(|keys| keys.len() != recovery_count))
        {
            return Err(roster_error(
                "self recovery keys have missing or surplus entries",
            ));
        }
        let mut recovery_keys = page.recovery_signing_keys.as_deref().unwrap_or(&[]).iter();
        for record in &page.roster.records {
            if let MlsRosterRecord::Recovery {
                commit_event,
                producer_signer_fact,
                recovery_source,
                ..
            } = record
            {
                let key = recovery_keys
                    .next()
                    .ok_or_else(|| roster_error("self recovery key is missing"))?;
                if arkret_canonical::canonical_sha256(record).map_err(roster_error)?
                    != key.record_digest.as_str()
                    || key.public_key_base64url.as_str()
                        != recovery_source
                            .attestation
                            .replacement
                            .signature_key_base64url
                {
                    return Err(roster_error(
                        "self recovery key binds another original record or replacement",
                    ));
                }
                arkret_identity::account_device_signer_evidence::verify_historical_producer_event_signature(commit_event, producer_signer_fact, arkret_canonical::DigestSuite::Sha256).map_err(roster_error)?;
            }
            if let MlsRosterRecord::Add {
                claim_attestation: attestation,
                ..
            } = record
            {
                let key = keys
                    .next()
                    .ok_or_else(|| roster_error("self MLS Add key is missing"))?;
                if arkret_canonical::canonical_sha256(record).map_err(roster_error)?
                    != key.record_digest.as_str()
                {
                    return Err(roster_error("self MLS Add key binds another record"));
                }
                verify_self_station_signature(
                    &attestation.issuer_station_id,
                    &attestation.signature,
                    &attestation.signing_bytes()?,
                    &key.claim_attestation_signing_key,
                )?;
            }
        }
        if keys.next().is_some() {
            return Err(roster_error("self MLS roster has surplus Add keys"));
        }
        if recovery_keys.next().is_some() {
            return Err(roster_error("self roster has surplus recovery keys"));
        }
    }
    let roster = pages
        .iter()
        .map(|page| page.roster.clone())
        .collect::<Vec<_>>();
    verify_roster_page_set(&roster, complete, |_| Ok(()))
}

/// Exact self-wrapper budget for deterministic governance page partitioning.
/// Public Ed25519 keys all have the same 43-character canonical encoding.
pub fn mls_self_roster_authority_page_encoded_size(
    page: &MlsRosterAuthorityReadResponseBody,
) -> Result<usize, WireError> {
    let key = |signature: &arkret_models_crypto::KeyOperationSignature| -> Result<MlsRosterSigningKey, WireError> {
        Ok(MlsRosterSigningKey {
            verification_method: DidUrl::new(signature.kid.as_str()).map_err(roster_error)?,
            public_key_base64url: arkret_wire::Base64UrlString::new("A".repeat(43)).map_err(roster_error)?,
        })
    };
    let add_signing_keys = page
        .records
        .iter()
        .filter_map(|record| {
            if let MlsRosterRecord::Add {
                claim_attestation: attestation,
                ..
            } = record
            {
                Some((record, attestation))
            } else {
                None
            }
        })
        .map(|(record, attestation)| {
            Ok(MlsRosterAddSigningKeys {
                record_digest: arkret_wire::Hash::new(
                    arkret_canonical::canonical_sha256(record).map_err(roster_error)?,
                )
                .map_err(roster_error)?,
                claim_attestation_signing_key: key(&attestation.signature)?,
            })
        })
        .collect::<Result<Vec<_>, WireError>>()?;
    let recovery_signing_keys = page
        .records
        .iter()
        .filter(|record| matches!(record, MlsRosterRecord::Recovery { .. }))
        .map(|record| {
            Ok(
                arkret_models_kernel::mls_roster_authority::MlsRosterRecoverySigningKey {
                    record_digest: arkret_wire::Hash::new(
                        arkret_canonical::canonical_sha256(record).map_err(roster_error)?,
                    )
                    .map_err(roster_error)?,
                    public_key_base64url: arkret_wire::Base64UrlString::new("A".repeat(43))
                        .map_err(roster_error)?,
                },
            )
        })
        .collect::<Result<Vec<_>, WireError>>()?;
    arkret_canonical::canonical_json_bytes(&MlsSelfRosterAuthorityReadResponseBody {
        roster: page.clone(),
        manifest_signing_key: key(&page.manifest.signature)?,
        add_signing_keys,
        recovery_signing_keys: (!recovery_signing_keys.is_empty()).then_some(recovery_signing_keys),
    })
    .map(|bytes| bytes.len())
    .map_err(roster_error)
}

#[cfg(test)]
mod tests;

mod installation;
pub use installation::{MlsRosterInstallationProjection, replay_mls_roster_installation};
mod historical;
pub use historical::{
    MlsHistoricalContentRosterMaterials, VerifiedMlsHistoricalContentRoster,
    mls_roster_head_material_request, verify_mls_current_roster_bindings,
    verify_mls_self_historical_content_roster,
    verify_mls_self_historical_content_roster_with_verified,
};
pub use roster_bindings::{
    install_verified_member_roster_bindings, install_verified_mls_roster_bindings,
    install_verified_mls_roster_bindings_with_recovery, install_verified_mls_self_roster_bindings,
    install_verified_mls_self_roster_bindings_with_recovery, mls_roster_genesis_material_request,
    mls_roster_recovery_material_request,
};

mod roster_bindings {
    use std::collections::{BTreeMap, BTreeSet};

    use arkret_models_crypto::MlsEndpointIdentity;
    use arkret_models_kernel::mls_group_state_material::{
        MlsGroupStateMaterialResponseBody, MlsMemberGroupStateMaterialReadRequestBody,
    };
    use arkret_wire::EndpointId;

    use super::*;
    use crate::MlsVerifiedLeafBinding;

    pub fn mls_roster_genesis_material_request(
        request: &MlsRosterAuthorityReadRequestBody,
        manifest: &MlsRosterAuthorityManifest,
    ) -> MlsMemberGroupStateMaterialReadRequestBody {
        MlsMemberGroupStateMaterialReadRequestBody {
            effective_scope: request.effective_scope.clone(),
            epoch: Default::default(),
            group_state_event_id: request.genesis_event_ref.clone(),
            caller_actor_id: request.caller_actor_id.clone(),
            target_commit_event_ref: request.target_commit_event_ref.clone(),
            target_epoch: request.target_epoch,
            group_info_ref: manifest.group_info_ref.clone(),
            ratchet_tree_ref: manifest.ratchet_tree_ref.clone(),
            max_response_bytes: None,
        }
    }

    /// Only construct after the complete own-Station roster and exact key
    /// projection have been authenticated. Existing read authorization is unchanged.
    pub fn mls_roster_recovery_material_request(
        record: &MlsRosterRecord,
        request: &MlsRosterAuthorityReadRequestBody,
    ) -> Result<MlsMemberGroupStateMaterialReadRequestBody, WireError> {
        record.validate_shape()?;
        let MlsRosterRecord::Recovery {
            commit_event,
            base_group_info_ref,
            base_ratchet_tree_ref,
            ..
        } = record
        else {
            return Err(roster_error("material request requires a recovery record"));
        };
        let payload: arkret_models_crypto::MlsCommitPayload =
            serde_json::from_value(serde_json::to_value(&commit_event.payload)?)
                .map_err(roster_error)?;
        if request.effective_scope != commit_event.scope_ref
            || request.effective_scope.canonical_mls_group_id()? != payload.mls_group_id()?
            || request.target_epoch < payload.next_epoch()
        {
            return Err(roster_error(
                "recovery material request differs from authenticated roster cut",
            ));
        }
        let result = MlsMemberGroupStateMaterialReadRequestBody {
            effective_scope: request.effective_scope.clone(),
            epoch: payload.base_epoch(),
            group_state_event_id: payload.base_group_state_ref().clone(),
            caller_actor_id: request.caller_actor_id.clone(),
            target_commit_event_ref: request.target_commit_event_ref.clone(),
            target_epoch: request.target_epoch,
            group_info_ref: base_group_info_ref.clone(),
            ratchet_tree_ref: base_ratchet_tree_ref.clone(),
            max_response_bytes: None,
        };
        result.validate()?;
        Ok(result)
    }

    /// Verify a complete signed roster and the exact Genesis public material,
    /// then install an every-and-only binding map for the already verified joined
    /// RFC group. The caller must obtain `request` and `expected_head` from the
    /// accepted target/current cut, not from a Welcome or an untrusted page.
    pub fn install_verified_mls_roster_bindings(
        group: &mut crate::ArkretMlsGroup,
        pages: &[MlsRosterAuthorityReadResponseBody],
        request: &MlsRosterAuthorityReadRequestBody,
        expected_governance: &DidCoreId,
        expected_head: &EventId,
        governance_resolution: &AuthenticatedServiceResolution,
        material: &MlsGroupStateMaterialResponseBody,
    ) -> Result<(), String> {
        install_verified_mls_roster_bindings_with_recovery(
            group,
            pages,
            request,
            expected_governance,
            expected_head,
            governance_resolution,
            material,
            &[],
            &BTreeMap::new(),
        )
    }

    /// Verify each original recovery proof and replay the corresponding
    /// accepted base material before installing the resulting roster.
    #[allow(clippy::too_many_arguments)]
    pub fn install_verified_mls_roster_bindings_with_recovery(
        group: &mut crate::ArkretMlsGroup,
        pages: &[MlsRosterAuthorityReadResponseBody],
        request: &MlsRosterAuthorityReadRequestBody,
        expected_governance: &DidCoreId,
        expected_head: &EventId,
        governance_resolution: &AuthenticatedServiceResolution,
        material: &MlsGroupStateMaterialResponseBody,
        recoveries: &[VerifiedMlsRosterRecoveryRecord],
        recovery_material: &BTreeMap<EventId, MlsGroupStateMaterialResponseBody>,
    ) -> Result<(), String> {
        verify_mls_roster_authority_pages_with_recovery(
            pages,
            request,
            expected_governance,
            expected_head,
            governance_resolution,
            recoveries,
        )
        .map_err(|error| format!("verify signed MLS roster: {error}"))?;
        install_roster_bindings_after_verified_signatures(
            group,
            pages,
            request,
            material,
            recovery_material,
        )
    }

    pub fn install_verified_mls_self_roster_bindings(
        group: &mut crate::ArkretMlsGroup,
        pages: &[MlsSelfRosterAuthorityReadResponseBody],
        request: &arkret_models_kernel::mls_roster_authority::MlsMemberRosterAuthorityReadRequestBody,
        material: &MlsGroupStateMaterialResponseBody,
    ) -> Result<(), String> {
        install_verified_mls_self_roster_bindings_with_recovery(
            group,
            pages,
            request,
            material,
            &BTreeMap::new(),
        )
    }

    pub fn install_verified_mls_self_roster_bindings_with_recovery(
        group: &mut crate::ArkretMlsGroup,
        pages: &[MlsSelfRosterAuthorityReadResponseBody],
        request: &arkret_models_kernel::mls_roster_authority::MlsMemberRosterAuthorityReadRequestBody,
        material: &MlsGroupStateMaterialResponseBody,
        recovery_material: &BTreeMap<EventId, MlsGroupStateMaterialResponseBody>,
    ) -> Result<(), String> {
        let verified = VerifiedMlsMemberRoster::verify(pages, request)
            .map_err(|error| format!("verify own-Station MLS roster: {error}"))?;
        install_verified_member_roster_bindings(group, verified, material, recovery_material)
    }

    /// Complete the tree and recovery-material checks for the already verified
    /// immutable cut, without repeating its manifest and Add signatures.
    pub fn install_verified_member_roster_bindings(
        group: &mut crate::ArkretMlsGroup,
        verified: VerifiedMlsMemberRoster<'_>,
        material: &MlsGroupStateMaterialResponseBody,
        recovery_material: &BTreeMap<EventId, MlsGroupStateMaterialResponseBody>,
    ) -> Result<(), String> {
        let roster = verified
            .pages
            .iter()
            .map(|page| page.roster.clone())
            .collect::<Vec<_>>();
        install_roster_bindings_after_verified_signatures(
            group,
            &roster,
            &verified.peer_request,
            material,
            recovery_material,
        )
    }

    fn install_roster_bindings_after_verified_signatures(
        group: &mut crate::ArkretMlsGroup,
        pages: &[MlsRosterAuthorityReadResponseBody],
        request: &MlsRosterAuthorityReadRequestBody,
        material: &MlsGroupStateMaterialResponseBody,
        recovery_material: &BTreeMap<EventId, MlsGroupStateMaterialResponseBody>,
    ) -> Result<(), String> {
        if group.scope() != &request.effective_scope
            || group.group_id()
                != request
                    .effective_scope
                    .canonical_mls_group_id()
                    .map_err(|error| error.to_string())?
            || group.epoch() != request.target_epoch
        {
            return Err("joined MLS group differs from the accepted roster cut".to_owned());
        }
        let occupied = group
            .occupied_endpoint_leaves()
            .map_err(|error| error.to_string())?;
        let authorities = verified_roster_authorities(
            pages,
            request,
            material,
            recovery_material,
            request.target_epoch,
            &occupied,
        )?;
        let bindings = if let Some(installation) = &pages[0].installation {
            let tree = group.ratchet_tree().map_err(|error| error.to_string())?;
            let bytes =
                arkret_canonical::base64url_decode(&tree).map_err(|error| error.to_string())?;
            if arkret_wire::BlobRef::from_bytes(&bytes)
                != installation.manifest.target_ratchet_tree_ref
            {
                return Err("MLS installation manifest differs from the installed RFC tree".into());
            }
            let sources = pages
                .iter()
                .flat_map(|page| page.installation.iter().flat_map(|view| &view.sources))
                .collect::<Vec<_>>();
            match_installation_leaf_authorities(&sources, &occupied, &authorities)?
        } else {
            match_occupied_leaf_authorities(&occupied, &authorities)?
        };
        group
            .install_verified_leaf_bindings(bindings)
            .map_err(|error| format!("install verified MLS roster bindings: {error}"))
    }

    pub(super) fn verified_roster_authorities(
        pages: &[MlsRosterAuthorityReadResponseBody],
        request: &MlsRosterAuthorityReadRequestBody,
        material: &MlsGroupStateMaterialResponseBody,
        recovery_material: &BTreeMap<EventId, MlsGroupStateMaterialResponseBody>,
        through_epoch: u64,
        occupied: &[crate::MlsPublicEndpointLeaf],
    ) -> Result<Vec<MlsVerifiedLeafBinding>, String> {
        if through_epoch > request.target_epoch {
            return Err("content epoch exceeds the authorized roster target".to_owned());
        }
        let manifest = &pages[0].manifest;
        let material_request = mls_roster_genesis_material_request(request, manifest);
        let bytes = material
            .validate_for_request(&material_request.as_peer_request())
            .map_err(|error| {
                format!("verify MLS Genesis material digest and selectors: {error}")
            })?;
        let genesis_leaves = crate::MlsPublicGroupTracker::from_accepted_external(
            &bytes.group_info_bytes,
            &bytes.ratchet_tree_bytes,
            request
                .effective_scope
                .canonical_mls_group_id()
                .map_err(|error| error.to_string())?
                .as_str(),
            0,
        )
        .and_then(|tree| tree.leaves())
        .map_err(|error| format!("verify RFC Genesis public tree: {error}"))?;
        let records = pages
            .iter()
            .flat_map(|page| page.records.iter())
            .collect::<Vec<_>>();
        let MlsRosterRecord::Genesis {
            committed_at,
            actor_id,
            leaf_signature_key_base64url,
            endpoint,
            authorization_event_ref,
            ..
        } = records[0]
        else {
            return Err("signed MLS roster has no Genesis record".to_owned());
        };
        if genesis_leaves.len() != 1
            || genesis_leaves[0].actor_id != *actor_id
            || genesis_leaves[0].signature_key != *leaf_signature_key_base64url
        {
            return Err("signed MLS Genesis leaf differs from RFC public tree".to_owned());
        }
        let genesis_id = genesis_leaves[0].endpoint_auth_bundle_id.as_ref();
        let mut entries = BTreeMap::new();
        for page in pages {
            let ids = page.records.iter().filter_map(|record| match record {
                MlsRosterRecord::Genesis { .. } => genesis_id,
                MlsRosterRecord::Add {
                    claim_attestation, ..
                } => claim_attestation.endpoint_auth_bundle_id.as_ref(),
                MlsRosterRecord::Recovery {
                    producer_signer_fact,
                    ..
                } => producer_signer_fact.user_bundle_id(),
            });
            arkret_wire::validate_endpoint_auth_dictionary(&page.endpoint_auth_bundles, ids)
                .map_err(|e| e.to_string())?;
            for entry in &page.endpoint_auth_bundles {
                entries.insert(&entry.endpoint_auth_bundle_id, entry);
            }
        }
        let mut authenticated = RosterEndpoints {
            entries,
            ..Default::default()
        };
        authenticated.verify(
            actor_id,
            endpoint,
            leaf_signature_key_base64url,
            genesis_id,
            *committed_at,
            true,
        )?;
        let mut authorities = vec![authority_from_record(
            &request.effective_scope,
            actor_id,
            leaf_signature_key_base64url,
            endpoint,
            authorization_event_ref,
        )?];
        let mut used_material = BTreeSet::new();
        for record in records.into_iter().skip(1) {
            // Authenticate every returned endpoint at admission, including later
            // joins in the signed transcript. Only the content prefix can
            // attribute an occupied leaf or consume recovery material.
            let epoch = match record {
                MlsRosterRecord::Add { epoch, .. } => *epoch,
                MlsRosterRecord::Recovery { commit_event, .. } => {
                    let payload: arkret_models_crypto::MlsCommitPayload = serde_json::from_value(
                        serde_json::to_value(&commit_event.payload)
                            .map_err(|error| error.to_string())?,
                    )
                    .map_err(|error| error.to_string())?;
                    payload.next_epoch()
                }
                MlsRosterRecord::Genesis { .. } => {
                    return Err("signed MLS roster repeats Genesis".to_owned());
                }
            };
            let in_prefix = epoch <= through_epoch;
            if let MlsRosterRecord::Recovery {
                commit_event,
                producer_signer_fact,
                covering_commit,
                recovery_source,
                ..
            } = record
            {
                let replacement = &recovery_source.attestation.replacement;
                let signature_key =
                    arkret_wire::Base64UrlString::new(replacement.signature_key_base64url.clone())
                        .map_err(str::to_owned)?;
                authenticated.verify(
                    &replacement.actor_id,
                    &replacement.endpoint,
                    &signature_key,
                    producer_signer_fact.user_bundle_id(),
                    covering_commit.committed_at,
                    in_prefix,
                )?;
                if !in_prefix {
                    continue;
                }
                let material = recovery_material
                    .get(&commit_event.event_id)
                    .ok_or_else(|| "recovery RFC base material is missing".to_owned())?;
                verify_mls_recovery_roster_path(record, material)
                    .map_err(|error| format!("verify original recovery RFC path: {error}"))?;
                used_material.insert(commit_event.event_id.clone());
                authorities.push(authority_from_record(
                    &request.effective_scope,
                    &replacement.actor_id,
                    &signature_key,
                    &replacement.endpoint,
                    &replacement.authorization_event_ref,
                )?);
                continue;
            }
            let MlsRosterRecord::Add {
                committed_at,
                proposal_wire_base64url,
                claim_attestation: attestation,
                ..
            } = record
            else {
                return Err("signed MLS roster repeats Genesis".to_owned());
            };
            let proposal_bytes =
                arkret_canonical::base64url_decode(proposal_wire_base64url.as_str())
                    .map_err(|error| format!("decode signed MLS Add Proposal: {error}"))?;
            let proposal =
                crate::verify_add_proposal_leaf_at(&proposal_bytes, attestation.claimed_at)
                    .map_err(|error| format!("verify signed MLS Add Proposal: {error}"))?;
            if proposal.endpoint_auth_bundle_id != attestation.endpoint_auth_bundle_id
                || proposal.actor_id != attestation.actor_id
                || proposal.leaf_signature_key != attestation.leaf_signature_key_base64url
            {
                return Err("signed MLS Add differs from its RFC KeyPackage leaf".to_owned());
            }
            authenticated.verify(
                &attestation.actor_id,
                &attestation.endpoint,
                &attestation.leaf_signature_key_base64url,
                attestation.endpoint_auth_bundle_id.as_ref(),
                *committed_at,
                in_prefix,
            )?;
            if !in_prefix {
                continue;
            }
            authorities.push(authority_from_record(
                &request.effective_scope,
                &attestation.actor_id,
                &attestation.leaf_signature_key_base64url,
                &attestation.endpoint,
                &attestation.authorization_event_ref,
            )?);
        }
        if used_material.len() != recovery_material.len() {
            return Err("recovery RFC material contains surplus records".to_owned());
        }
        for leaf in occupied {
            if authenticated
                .leaves
                .get(&(leaf.actor_id.clone(), leaf.signature_key.clone()))
                != Some(&leaf.endpoint_auth_bundle_id)
            {
                return Err("occupied MLS leaf substituted its authorized bundle".into());
            }
        }
        Ok(authorities)
    }

    use arkret_wire::{
        EndpointAuthBundleEntry, EndpointAuthBundleId, EndpointAuthPins, EndpointSubject,
    };
    #[derive(Default)]
    struct RosterEndpoints<'a> {
        entries: BTreeMap<&'a EndpointAuthBundleId, &'a EndpointAuthBundleEntry>,
        histories: BTreeMap<arkret_wire::AccountId, EndpointAuthPins>,
        leaves: BTreeMap<(ActorId, arkret_wire::Base64UrlString), Option<EndpointAuthBundleId>>,
    }
    impl RosterEndpoints<'_> {
        fn verify(
            &mut self,
            actor: &ActorId,
            endpoint: &EndpointId,
            key: &arkret_wire::Base64UrlString,
            id: Option<&EndpointAuthBundleId>,
            at: arkret_canonical::Timestamp,
            in_prefix: bool,
        ) -> Result<(), String> {
            if let Some(account) = actor.as_account_id() {
                let entry = id
                    .and_then(|id| self.entries.get(id))
                    .ok_or("missing MLS endpoint authorization")?;
                let owner = &entry.bundle.account_id;
                let expected = match entry.bundle.capability_certificates.last() {
                    Some(cert) => cert.endpoint_subject.clone(),
                    None => {
                        let anchor = &entry
                            .bundle
                            .generation_entries
                            .last()
                            .ok_or("missing account generation")?
                            .certificate;
                        EndpointSubject::HumanDevice {
                            device_id: anchor.anchor_device_id.clone(),
                            signing_key: anchor.anchor_signing_key.clone(),
                            hpke_key: anchor.anchor_hpke_key.clone(),
                            algorithms: anchor.anchor_algorithms.clone(),
                        }
                    }
                };
                let matched = match (&expected, endpoint) {
                    (
                        EndpointSubject::HumanDevice { device_id, .. },
                        EndpointId::Device { device_id: claimed },
                    ) => owner == account && device_id == claimed,
                    (
                        EndpointSubject::OwnedAgentRuntime {
                            agent_id,
                            verification_method,
                            ..
                        },
                        EndpointId::AgentRuntime {
                            verification_method: claimed,
                        },
                    ) => {
                        agent_id == &account.principal_id
                            && owner.station_id == account.station_id
                            && verification_method == claimed
                    }
                    _ => false,
                };
                if !matched || key != expected.signing_key() {
                    return Err("MLS leaf differs from user authorization".into());
                }
                let pins = self.histories.entry(owner.clone()).or_default();
                let verifier =
                    arkret_identity::WebvhEndpointVerifier::new_historical(entry, owner, at, pins)
                        .map_err(|e| e.to_string())?;
                arkret_signatures::endpoint_auth::verify_endpoint_auth_bundle(
                    entry, owner, &expected, at, &verifier,
                )
                .map_err(|e| e.to_string())?;
                pins.observe_authenticated_history(entry)
                    .map_err(|e| e.to_string())?;
            } else if id.is_some() {
                return Err("Realm endpoint cannot carry a user bundle".into());
            }
            if in_prefix {
                self.leaves
                    .insert((actor.clone(), key.clone()), id.cloned());
            }
            Ok(())
        }
    }

    fn authority_from_record(
        scope: &arkret_wire::ScopeRef,
        actor_id: &ActorId,
        signature_key: &arkret_wire::Base64UrlString,
        endpoint: &EndpointId,
        authorization_event_ref: &EventId,
    ) -> Result<MlsVerifiedLeafBinding, String> {
        let (endpoint, device_authorize_event_id) = match endpoint {
            EndpointId::Device { device_id } => (
                MlsEndpointIdentity::human_device(
                    actor_id.signing_principal_id().unwrap().clone(),
                    device_id.clone(),
                ),
                Some(authorization_event_ref.clone()),
            ),
            EndpointId::AgentRuntime {
                verification_method,
            } => (
                MlsEndpointIdentity::agent_runtime(
                    actor_id.signing_principal_id().unwrap().clone(),
                    verification_method.clone(),
                    authorization_event_ref.clone(),
                )
                .map_err(|error| format!("verify roster Agent endpoint: {error}"))?,
                None,
            ),
        };
        actor_id
            .validate()
            .map_err(|error| format!("verify MLS roster ActorId: {error}"))?;
        match (&endpoint, actor_id) {
            (MlsEndpointIdentity::HumanDevice { .. }, ActorId::Account { .. })
            | (MlsEndpointIdentity::AgentRuntime { .. }, ActorId::Account { .. }) => {}
            (MlsEndpointIdentity::HumanDevice { .. }, ActorId::Realm { realm_actor_id })
                if Some(&realm_actor_id.realm_id) == scope.as_realm_scope() => {}
            _ => return Err("MLS roster endpoint differs from the Actor kind or Realm".to_owned()),
        }
        Ok(MlsVerifiedLeafBinding {
            leaf_index: 0, // Replaced solely by the verified occupied RFC tree.
            actor_id: actor_id.clone(),
            endpoint,
            signature_key: signature_key.clone(),
            device_authorize_event_id,
        })
    }

    /// Dependencies are authenticated as above, but they cannot supply an
    /// active leaf. Use the signed original-record purpose together with the
    /// actual occupied tree, even when an old endpoint reused the same key.
    fn match_installation_leaf_authorities(
        sources: &[&arkret_models_kernel::mls_roster_authority::MlsRosterInstallationSource],
        occupied: &[crate::MlsPublicEndpointLeaf],
        authorities: &[MlsVerifiedLeafBinding],
    ) -> Result<Vec<MlsVerifiedLeafBinding>, String> {
        use arkret_models_kernel::mls_roster_authority::MlsRosterInstallationPurpose;
        if sources.len() != authorities.len() {
            return Err("MLS installation source and verified authority counts differ".into());
        }
        let mut active = BTreeMap::new();
        let mut genesis = None;
        for (source, authority) in sources.iter().zip(authorities) {
            let key = (authority.actor_id.clone(), authority.signature_key.clone());
            match source.purpose {
                MlsRosterInstallationPurpose::Genesis => {
                    if source.record_index != 0 || genesis.replace((key, authority)).is_some() {
                        return Err("MLS installation has an invalid Genesis source".into());
                    }
                }
                MlsRosterInstallationPurpose::ActiveEndpoint => {
                    if active.insert(key, authority).is_some() {
                        return Err("MLS installation repeats an active endpoint source".into());
                    }
                }
                MlsRosterInstallationPurpose::Dependency => {}
            }
        }
        let (genesis_key, genesis_authority) =
            genesis.ok_or_else(|| "MLS installation has no Genesis source".to_owned())?;
        for leaf in occupied {
            let key = (leaf.actor_id.clone(), leaf.signature_key.clone());
            if key == genesis_key && !active.contains_key(&key) {
                active.insert(key, genesis_authority);
            }
        }
        let active = active.into_values().cloned().collect::<Vec<_>>();
        if active.len() != occupied.len() {
            return Err("MLS installation active sources differ from the occupied tree".into());
        }
        match_occupied_leaf_authorities(occupied, &active)
    }

    pub(super) fn match_occupied_leaf_authorities(
        occupied: &[crate::MlsPublicEndpointLeaf],
        authorities: &[MlsVerifiedLeafBinding],
    ) -> Result<Vec<MlsVerifiedLeafBinding>, String> {
        let mut exact = BTreeMap::new();
        // Every record was independently verified in signed Commit order. A
        // Remove+Add may reuse even the same Actor/key/index tuple; its later Add
        // is a new provenance event and supplies the current endpoint authority.
        for authority in authorities {
            let key = (authority.actor_id.clone(), authority.signature_key.clone());
            exact.insert(key, authority);
        }
        let mut bindings = Vec::with_capacity(occupied.len());
        let mut occupied_indices = BTreeSet::new();
        let mut occupied_keys = BTreeSet::new();
        for leaf in occupied {
            let key = (leaf.actor_id.clone(), leaf.signature_key.clone());
            if !occupied_indices.insert(leaf.leaf_index) || !occupied_keys.insert(key.clone()) {
                return Err("RFC MLS tree repeats an occupied leaf or leaf key".to_owned());
            }
            let authority = exact
                .get(&key)
                .ok_or_else(|| "occupied MLS leaf has no signed historical authority".to_owned())?;
            let mut binding = (*authority).clone();
            binding.leaf_index = leaf.leaf_index;
            bindings.push(binding);
        }
        Ok(bindings)
    }

    #[cfg(test)]
    mod roster_binding_tests {
        use super::*;

        #[test]
        fn realm_device_roster_requires_full_identity_and_own_realm() {
            let realm: arkret_wire::RealmId =
                "ak:realm:AUGIFvQctz4TjQTmvvO4Wdy-xdc5XP2ZnJ5Qpbh4s8Ru"
                    .parse()
                    .unwrap();
            let principal: DidCoreId = "ak:did_core:webvh:zRealmBotFixture".parse().unwrap();
            let actor = ActorId::realm(
                arkret_wire::RealmActorId::new(realm.clone(), principal.clone()).unwrap(),
            );
            let device = EndpointId::Device {
                device_id: "ak:device:0196419b-0000-7000-8000-000000000001"
                    .parse()
                    .unwrap(),
            };
            let key = arkret_wire::Base64UrlString::new("AQ".to_owned()).unwrap();
            let event =
                EventId::new("ak:event:ASeIBHNVQyeIcU4aBIt2t2BF_ikuVMH0kNru_HgO_gG1").unwrap();
            let binding = authority_from_record(
                &arkret_wire::ScopeRef::realm(realm.clone()),
                &actor,
                &key,
                &device,
                &event,
            )
            .unwrap();
            assert_eq!(binding.actor_id, actor);
            assert_eq!(binding.device_authorize_event_id, Some(event.clone()));
            let other = "ak:realm:AT2LoQ65P6bU2ZDxq9XbubTSMDrqzlK8EFJNmM_pxt62"
                .parse()
                .unwrap();
            assert!(
                authority_from_record(
                    &arkret_wire::ScopeRef::realm(other),
                    &actor,
                    &key,
                    &device,
                    &event
                )
                .is_err()
            );
            assert!(
                authority_from_record(
                    &arkret_wire::ScopeRef::realm(realm.clone()),
                    &ActorId::service(principal),
                    &key,
                    &device,
                    &event
                )
                .is_err()
            );
            let agent = EndpointId::AgentRuntime {
                verification_method: DidUrl::new("did:web:bot.example#agent").unwrap(),
            };
            assert!(
                authority_from_record(
                    &arkret_wire::ScopeRef::realm(realm),
                    &actor,
                    &key,
                    &agent,
                    &event
                )
                .is_err()
            );
        }

        fn actor() -> ActorId {
            ActorId::account(arkret_wire::AccountId::new(
                DidCoreId::new("ak:did_core:web:alice.example").unwrap(),
                DidCoreId::new("ak:did_core:web:station.example").unwrap(),
            ))
        }

        fn authority(key: &str, device_id: &str) -> MlsVerifiedLeafBinding {
            MlsVerifiedLeafBinding {
                leaf_index: 0,
                actor_id: actor(),
                endpoint: MlsEndpointIdentity::human_device(
                    actor().signing_principal_id().unwrap().clone(),
                    arkret_wire::DeviceId::new(device_id).unwrap(),
                ),
                signature_key: arkret_wire::Base64UrlString::new(key).unwrap(),
                device_authorize_event_id: Some(
                    EventId::new("ak:event:ASeIBHNVQyeIcU4aBIt2t2BF_ikuVMH0kNru_HgO_gG1").unwrap(),
                ),
            }
        }

        fn leaf(index: u32, key: &str) -> crate::MlsPublicEndpointLeaf {
            crate::MlsPublicEndpointLeaf {
                endpoint_auth_bundle_id: None,
                leaf_index: index,
                actor_id: actor(),
                signature_key: arkret_wire::Base64UrlString::new(key).unwrap(),
            }
        }

        #[test]
        fn same_actor_two_keys_take_distinct_rfc_leaf_indices() {
            let device_one = "ak:device:0196419b-0000-7000-8000-000000000001";
            let device_two = "ak:device:0196419b-0000-7000-8000-000000000002";
            let bindings = match_occupied_leaf_authorities(
                &[leaf(4, "AQ"), leaf(1, "Ag")],
                &[authority("Ag", device_two), authority("AQ", device_one)],
            )
            .unwrap();
            assert_eq!(bindings[0].leaf_index, 4);
            assert_eq!(bindings[0].signature_key.as_str(), "AQ");
            assert_eq!(bindings[1].leaf_index, 1);
            assert_eq!(bindings[1].signature_key.as_str(), "Ag");
            assert!(matches!(
                &bindings[1].endpoint,
                MlsEndpointIdentity::HumanDevice { device_id, .. } if device_id.as_str() == device_two
            ));
        }

        #[test]
        fn remove_then_add_can_reuse_index_only_for_the_new_leaf_key() {
            let device_one = "ak:device:0196419b-0000-7000-8000-000000000001";
            let device_two = "ak:device:0196419b-0000-7000-8000-000000000002";
            let bindings = match_occupied_leaf_authorities(
                &[leaf(2, "Ag")],
                &[authority("AQ", device_one), authority("Ag", device_two)],
            )
            .unwrap();
            assert_eq!(bindings.len(), 1);
            assert_eq!(bindings[0].leaf_index, 2);
            assert_eq!(bindings[0].signature_key.as_str(), "Ag");
        }

        #[test]
        fn missing_or_wrong_historical_leaf_authority_fails_closed() {
            assert!(match_occupied_leaf_authorities(&[leaf(4, "AQ")], &[]).is_err());
            assert!(
                match_occupied_leaf_authorities(
                    &[leaf(4, "AQ")],
                    &[authority(
                        "Ag",
                        "ak:device:0196419b-0000-7000-8000-000000000001"
                    )],
                )
                .is_err()
            );
            assert!(
                match_occupied_leaf_authorities(
                    &[leaf(4, "AQ"), leaf(4, "Ag")],
                    &[
                        authority("AQ", "ak:device:0196419b-0000-7000-8000-000000000001"),
                        authority("Ag", "ak:device:0196419b-0000-7000-8000-000000000002")
                    ],
                )
                .is_err()
            );
        }

        #[test]
        fn installation_dependencies_cannot_replace_an_active_source() {
            use arkret_models_kernel::mls_roster_authority::{
                MlsRosterInstallationPurpose as Purpose, MlsRosterInstallationSource as Source,
            };
            let genesis = authority("Ag", "ak:device:0196419b-0000-7000-8000-000000000001");
            let active = authority("AQ", "ak:device:0196419b-0000-7000-8000-000000000002");
            let mut dependency = active.clone();
            dependency.device_authorize_event_id = Some(
                EventId::new("ak:event:ARELvWOpF6BRhrks3DlbQy-9XIE6aAQQumDQp7fA4Ape").unwrap(),
            );
            let genesis_source = Source {
                record_index: 0,
                purpose: Purpose::Genesis,
            };
            let active_source = Source {
                record_index: 1,
                purpose: Purpose::ActiveEndpoint,
            };
            let dependency_source = Source {
                record_index: 2,
                purpose: Purpose::Dependency,
            };
            let occupied = [leaf(2, "AQ")];
            let authorities = [genesis, active.clone(), dependency];
            let selected = match_installation_leaf_authorities(
                &[&genesis_source, &active_source, &dependency_source],
                &occupied,
                &authorities,
            )
            .unwrap();
            assert_eq!(
                selected[0].device_authorize_event_id,
                active.device_authorize_event_id
            );
            assert!(
                match_installation_leaf_authorities(
                    &[&genesis_source, &dependency_source, &dependency_source],
                    &occupied,
                    &authorities,
                )
                .is_err()
            );
        }

        #[test]
        fn identical_leaf_tuple_readd_uses_later_signed_history() {
            let first = authority("AQ", "ak:device:0196419b-0000-7000-8000-000000000001");
            let mut readded = first.clone();
            readded.device_authorize_event_id = Some(
                EventId::new("ak:event:ARELvWOpF6BRhrks3DlbQy-9XIE6aAQQumDQp7fA4Ape").unwrap(),
            );
            let bindings =
                match_occupied_leaf_authorities(&[leaf(2, "AQ")], &[first, readded.clone()])
                    .unwrap();
            assert_eq!(
                bindings[0].device_authorize_event_id,
                readded.device_authorize_event_id
            );
        }

        #[test]
        fn verify_mls_removal_targets_accepts_call_scope_and_rejects_stale_or_unbound() {
            use arkret_models_kernel::mls_roster_authority::{
                MlsRemovalTargetsReadRequestBody, MlsRemovalTargetsReadResponseBody,
            };
            use arkret_wire::{
                AccountId, BlobRef, CallId, DidCoreId, EndpointId, RealmId, ScopeRef,
            };
            let station_id = DidCoreId::new("ak:did_core:web:station.example").unwrap();
            let realm_id =
                RealmId::new("ak:realm:ARELvWOpF6BRhrks3DlbQy-9XIE6aAQQumDQp7fA4Ap0").unwrap();
            let call_id =
                CallId::new("ak:call:ARELvWOpF6BRhrks3DlbQy-9XIE6aAQQumDQp7fA4Ap1").unwrap();
            let scope = ScopeRef::call(ScopeRef::Realm { realm_id }, call_id).unwrap();
            let genesis =
                EventId::new("ak:event:ARELvWOpF6BRhrks3DlbQy-9XIE6aAQQumDQp7fA4Ap2").unwrap();
            let commit_ref =
                EventId::new("ak:event:ARELvWOpF6BRhrks3DlbQy-9XIE6aAQQumDQp7fA4Ap3").unwrap();
            let auth_ref =
                EventId::new("ak:event:ARELvWOpF6BRhrks3DlbQy-9XIE6aAQQumDQp7fA4Ap4").unwrap();
            let caller = ActorId::account(AccountId::new(
                DidCoreId::new("ak:did_core:web:alice.example").unwrap(),
                station_id.clone(),
            ));
            let endpoint = EndpointId::Device {
                device_id: arkret_wire::DeviceId::new(
                    "ak:device:0196419b-0000-7000-8000-000000000001",
                )
                .unwrap(),
            };
            let tree_ref = BlobRef::from_bytes(b"call-winning-tree");
            let request = MlsRemovalTargetsReadRequestBody {
                effective_scope: scope.clone(),
                genesis_event_ref: genesis.clone(),
                current_mls_commit_event_ref: commit_ref.clone(),
                caller_actor_id: caller.clone(),
                endpoint: endpoint.clone(),
                authorization_event_ref: auth_ref.clone(),
                recovery_authorization_event_ref: None,
            };
            let response = MlsRemovalTargetsReadResponseBody {
                effective_scope: scope,
                genesis_event_ref: genesis,
                current_mls_commit_event_ref: commit_ref,
                caller_actor_id: caller,
                endpoint,
                authorization_event_ref: auth_ref,
                recovery_authorization_event_ref: None,
                public_tree_ref: tree_ref.clone(),
                epoch: 3,
                current_key_access_revision: 5,
                covered_key_access_revision: 4,
                removal_leaf_indices: vec![2],
                governance_station_id: station_id.clone(),
                governance_generation: 0,
            };
            let mut obsolete = serde_json::to_value(&response).unwrap();
            for field in ["signature", "issued_at", "expires_at"] {
                obsolete[field] = serde_json::json!("retired");
                assert!(
                    serde_json::from_value::<MlsRemovalTargetsReadResponseBody>(obsolete.clone())
                        .is_err()
                );
                obsolete.as_object_mut().unwrap().remove(field);
            }
            let ctx = MlsRemovalTargetsContext {
                station_id: &station_id,
                governance_generation: 0,
                public_tree_ref: &tree_ref,
                epoch: 3,
                current_key_access_revision: 5,
                covered_key_access_revision: 4,
            };
            verify_mls_removal_targets(&response, &request, &ctx).unwrap();

            let mut stale = ctx;
            stale.epoch = 4;
            assert!(verify_mls_removal_targets(&response, &request, &stale).is_err());

            let mut forged = response;
            forged.authorization_event_ref = forged.genesis_event_ref.clone();
            assert!(
                verify_mls_removal_targets(
                    &forged,
                    &request,
                    &MlsRemovalTargetsContext {
                        station_id: &station_id,
                        governance_generation: 0,
                        public_tree_ref: &tree_ref,
                        epoch: 3,
                        current_key_access_revision: 5,
                        covered_key_access_revision: 4,
                    },
                )
                .is_err()
            );
        }
    }
}
