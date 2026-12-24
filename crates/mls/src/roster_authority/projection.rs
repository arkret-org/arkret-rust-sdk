use super::*;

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
    let index = page.resolution_index()?;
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
            claim_issuer_resolution_digest,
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
                    index[claim_issuer_resolution_digest.as_str()],
                )?,
            });
        }
    }
    if recovery_proofs.next().is_some() {
        return Err(roster_error("surplus native recovery proof"));
    }
    let result = MlsSelfRosterAuthorityReadResponseBody {
        roster: page.self_page(),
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

pub(super) fn verify_self_station_signature(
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
    pub(super) request:
        &'a arkret_models_kernel::mls_roster_authority::MlsMemberRosterAuthorityReadRequestBody,
    pub(super) pages: &'a [MlsSelfRosterAuthorityReadResponseBody],
    pub(super) peer_request: MlsRosterAuthorityReadRequestBody,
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

    /// Verify a Welcome batch using the exact Add projection. A different
    /// issuer, method or claim instant cannot borrow this projected key.
    pub fn verify_claim_outcome(
        &self,
        original: &arkret_wire::KeyPackageClaimAttestation,
        outcome: &arkret_models_crypto::KeyPackagesClaimResponseBody,
    ) -> Result<(), WireError> {
        outcome.validate_shape().map_err(roster_error)?;
        let receipt = &outcome.claim_receipt;
        let key = self
            .pages
            .iter()
            .flat_map(|p| {
                p.roster
                    .records
                    .iter()
                    .filter_map(|r| match r {
                        MlsRosterRecord::Add {
                            claim_attestation, ..
                        } => Some(claim_attestation),
                        _ => None,
                    })
                    .zip(&p.add_signing_keys)
            })
            .find(|(proof, _)| *proof == original)
            .map(|(_, k)| &k.claim_attestation_signing_key)
            .ok_or_else(|| roster_error("missing projected Add signing key"))?;
        if receipt.claimed_at != original.claimed_at
            || receipt.destination_id != original.issuer_station_id
            || !outcome
                .claims
                .iter()
                .any(|r| &r.claim_attestation == original)
        {
            return Err(roster_error("claim batch differs from frozen roster claim"));
        }
        verify_self_station_signature(
            &receipt.destination_id,
            &receipt.signature,
            &arkret_models_crypto::peer_keypackage_claim_receipt_signing_bytes(receipt)?,
            key,
        )?;
        for row in &outcome.claims {
            let proof = &row.claim_attestation;
            if proof.claimed_at != original.claimed_at
                || proof.issuer_station_id != original.issuer_station_id
            {
                return Err(roster_error(
                    "claim batch differs from projected signing cut",
                ));
            }
            verify_self_station_signature(
                &proof.issuer_station_id,
                &proof.signature,
                &proof.signing_bytes()?,
                key,
            )?;
        }
        Ok(())
    }

    pub fn peer_request(&self) -> &MlsRosterAuthorityReadRequestBody {
        &self.peer_request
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
    let roster = pages.iter().map(|page| &page.roster).collect::<Vec<_>>();
    verify_roster_page_set(&roster, |_| Ok(()))
}

/// Exact self-wrapper budget for deterministic governance page partitioning.
/// Public Ed25519 keys all have the same 43-character canonical encoding.
pub fn mls_self_roster_authority_page_encoded_size(
    page: &MlsSelfRosterPage,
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
