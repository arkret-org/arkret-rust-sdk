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
        let bytes = arkret_canonical::base64url_decode(&tree).map_err(|error| error.to_string())?;
        if arkret_wire::BlobRef::from_bytes(&bytes) != installation.manifest.target_ratchet_tree_ref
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
        .map_err(|error| format!("verify MLS Genesis material digest and selectors: {error}"))?;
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
        let proposal_bytes = arkret_canonical::base64url_decode(proposal_wire_base64url.as_str())
            .map_err(|error| format!("decode signed MLS Add Proposal: {error}"))?;
        let proposal = crate::verify_add_proposal_leaf_at(&proposal_bytes, attestation.claimed_at)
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
        let realm: arkret_wire::RealmId = "ak:realm:AUGIFvQctz4TjQTmvvO4Wdy-xdc5XP2ZnJ5Qpbh4s8Ru"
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
        let event = EventId::new("ak:event:ASeIBHNVQyeIcU4aBIt2t2BF_ikuVMH0kNru_HgO_gG1").unwrap();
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
        dependency.device_authorize_event_id =
            Some(EventId::new("ak:event:ARELvWOpF6BRhrks3DlbQy-9XIE6aAQQumDQp7fA4Ape").unwrap());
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
        readded.device_authorize_event_id =
            Some(EventId::new("ak:event:ARELvWOpF6BRhrks3DlbQy-9XIE6aAQQumDQp7fA4Ape").unwrap());
        let bindings =
            match_occupied_leaf_authorities(&[leaf(2, "AQ")], &[first, readded.clone()]).unwrap();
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
        use arkret_wire::{AccountId, BlobRef, CallId, DidCoreId, EndpointId, RealmId, ScopeRef};
        let station_id = DidCoreId::new("ak:did_core:web:station.example").unwrap();
        let realm_id =
            RealmId::new("ak:realm:ARELvWOpF6BRhrks3DlbQy-9XIE6aAQQumDQp7fA4Ap0").unwrap();
        let call_id = CallId::new("ak:call:ARELvWOpF6BRhrks3DlbQy-9XIE6aAQQumDQp7fA4Ap1").unwrap();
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
            device_id: arkret_wire::DeviceId::new("ak:device:0196419b-0000-7000-8000-000000000001")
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
