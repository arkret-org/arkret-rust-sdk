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

mod roster_bindings;

mod projection;
pub use projection::*;
