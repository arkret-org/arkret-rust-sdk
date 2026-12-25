//! Independent RFC ancestry replay shared by native Stations and devices.
use std::collections::{BTreeMap, BTreeSet};

use arkret_event_draft::EventPayloadExt as _;
use arkret_models_kernel::mls_group_state_material::{
    MlsGroupStateMaterialResponseBody, MlsMemberGroupStateMaterialReadRequestBody,
};
use arkret_models_kernel::mls_roster_authority::{
    MlsRosterAuthorityManifest, MlsRosterAuthorityReadRequestBody, MlsRosterRecord,
};
use arkret_wire::{CommittedEventFullView, MlsReplacedLeaf};

use crate::{MlsGovernanceBindingPublicState, MlsPublicGroupTracker, MlsPublicHandshakeTransition};

/// Local audit metadata derived from the complete verified history. These
/// positions have no wire representation and cannot authorize installation.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum ReplayPurpose {
    Genesis,
    ActiveEndpoint,
    Dependency,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ReplaySource {
    pub record_index: u64,
    pub purpose: ReplayPurpose,
}

#[derive(Clone, Debug)]
pub struct MlsRosterInstallationProjection {
    pub governance_generation: u64,
    pub target_ratchet_tree_ref: arkret_wire::BlobRef,
    pub sources: Vec<ReplaySource>,
}

fn unavailable() -> String {
    "MLS installation differs from the independently accepted RFC history".into()
}

fn record_actor(record: &MlsRosterRecord) -> &arkret_wire::ActorId {
    match record {
        MlsRosterRecord::Genesis { actor_id, .. } => actor_id,
        MlsRosterRecord::Add {
            claim_attestation, ..
        } => &claim_attestation.actor_id,
        MlsRosterRecord::Recovery { commit_event, .. } => commit_event.actual_signer(),
    }
}

fn record_leaf_key(record: &MlsRosterRecord) -> &str {
    match record {
        MlsRosterRecord::Genesis {
            leaf_signature_key_base64url,
            ..
        } => leaf_signature_key_base64url.as_str(),
        MlsRosterRecord::Add {
            claim_attestation, ..
        } => claim_attestation.leaf_signature_key_base64url.as_str(),
        MlsRosterRecord::Recovery {
            recovery_source, ..
        } => {
            &recovery_source
                .attestation
                .replacement
                .signature_key_base64url
        }
    }
}

fn record_coordinate(record: &MlsRosterRecord) -> (&arkret_wire::EventId, Option<u64>) {
    match record {
        MlsRosterRecord::Genesis {
            genesis_event_ref, ..
        } => (genesis_event_ref, None),
        MlsRosterRecord::Add {
            commit_event_ref,
            consumed_proposal_ordinal,
            ..
        } => (commit_event_ref, Some(*consumed_proposal_ordinal)),
        MlsRosterRecord::Recovery { commit_event, .. } => (&commit_event.event_id, None),
    }
}

fn record_endpoint(
    record: &MlsRosterRecord,
) -> (
    &arkret_wire::ActorId,
    &arkret_wire::EndpointId,
    &arkret_wire::EventId,
) {
    match record {
        MlsRosterRecord::Genesis {
            actor_id,
            endpoint,
            authorization_event_ref,
            ..
        } => (actor_id, endpoint, authorization_event_ref),
        MlsRosterRecord::Add {
            claim_attestation, ..
        } => (
            &claim_attestation.actor_id,
            &claim_attestation.endpoint,
            &claim_attestation.authorization_event_ref,
        ),
        MlsRosterRecord::Recovery {
            recovery_source, ..
        } => {
            let replacement = &recovery_source.attestation.replacement;
            (
                &replacement.actor_id,
                &replacement.endpoint,
                &replacement.authorization_event_ref,
            )
        }
    }
}

/// Recompute a signed installation's original-record selection. The host
/// authenticates every full-roster record and accepted Commit before calling.
/// Commits are in increasing epoch order. Allocation preimages, when available,
/// must already be checked against the original signed claim and its digest.
/// A missing allocation on a required dependency leaves this view unavailable.
pub fn replay_mls_roster_installation(
    request: &MlsRosterAuthorityReadRequestBody,
    manifest: &MlsRosterAuthorityManifest,
    records: &[&MlsRosterRecord],
    commits: &[CommittedEventFullView],
    genesis_material: &MlsGroupStateMaterialResponseBody,
    target_material: &MlsGroupStateMaterialResponseBody,
    allocations: &BTreeMap<String, Option<MlsReplacedLeaf>>,
) -> Result<Option<MlsRosterInstallationProjection>, String> {
    manifest
        .validate_for_request(request)
        .map_err(|error| format!("{}: manifest: {error}", unavailable()))?;
    if commits.len() as u64 != request.target_epoch
        || records.len() as u64 != manifest.total_record_count
    {
        return Err(unavailable());
    }
    let Some(MlsRosterRecord::Genesis {
        actor_id,
        leaf_signature_key_base64url,
        ..
    }) = records.first()
    else {
        return Err(unavailable());
    };
    let mut by_event = BTreeMap::new();
    let mut prior_allocations = BTreeMap::new();
    let mut unresolved_allocations = BTreeSet::new();
    for (index, record) in records.iter().enumerate().skip(1) {
        let event = match record {
            MlsRosterRecord::Add {
                commit_event_ref,
                claim_attestation,
                ..
            } => {
                if claim_attestation.leaf_allocation_digest.is_some() {
                    match allocations.get(claim_attestation.claim_id.as_str()) {
                        Some(Some(prior)) => {
                            let predecessor = records[..index]
                                .iter()
                                .position(|candidate| {
                                    record_coordinate(candidate)
                                        == (
                                            &prior.commit_event_ref,
                                            prior.consumed_proposal_ordinal,
                                        )
                                })
                                .ok_or_else(unavailable)?;
                            if record_endpoint(records[predecessor]) != record_endpoint(record) {
                                return Err(unavailable());
                            }
                            prior_allocations.insert(index, predecessor);
                        }
                        Some(None) => {}
                        None => {
                            unresolved_allocations.insert(index);
                        }
                    }
                }
                commit_event_ref
            }
            MlsRosterRecord::Recovery { commit_event, .. } => &commit_event.event_id,
            MlsRosterRecord::Genesis { .. } => return Err(unavailable()),
        };
        by_event
            .entry(event.clone())
            .or_insert_with(Vec::new)
            .push((index, *record));
    }
    let genesis_request = super::mls_roster_genesis_material_request(request, manifest);
    let genesis = genesis_material
        .validate_for_request(&genesis_request.as_peer_request())
        .map_err(|error| format!("{}: Genesis material: {error}", unavailable()))?;
    let group_id = request
        .effective_scope
        .canonical_mls_group_id()
        .map_err(|error| format!("{}: MLS group ID: {error}", unavailable()))?;
    let mut tracker = MlsPublicGroupTracker::from_accepted_external(
        &genesis.group_info_bytes,
        &genesis.ratchet_tree_bytes,
        group_id.as_str(),
        0,
    )
    .map_err(|error| format!("{}: Genesis public state: {error}", unavailable()))?;
    let leaves = tracker.leaves().map_err(|_| unavailable())?;
    if leaves.len() != 1
        || leaves[0].actor_id != *actor_id
        || leaves[0].signature_key != *leaf_signature_key_base64url
    {
        return Err(unavailable());
    }
    let mut origins = BTreeMap::from([(leaves[0].leaf_index, 0_usize)]);
    let mut dependencies = BTreeMap::<usize, Vec<usize>>::new();
    let mut last_commit: Option<arkret_wire::StreamCommit> = None;
    let mut last_material = genesis_request;
    for (ordinal, accepted) in commits.iter().enumerate() {
        let epoch = ordinal as u64 + 1;
        accepted.validate_shape().map_err(|_| unavailable())?;
        let payload = accepted.event.as_mls_commit().map_err(|_| unavailable())?;
        if payload.next_epoch() != epoch
            || payload.base_group_state_ref() != &last_material.group_state_event_id
            || accepted.event.scope_ref != request.effective_scope
            || accepted.commit.stream_ref.scope_ref() != request.effective_scope
        {
            return Err(unavailable());
        }
        let event = &accepted.event;
        let commit = &accepted.commit;
        let bytes = arkret_canonical::base64url_decode(payload.commit_base64url())
            .map_err(|_| unavailable())?;
        let additions = by_event.remove(&event.event_id).unwrap_or_default();
        let external = crate::recovery_commit_is_external(&bytes, group_id.as_str(), epoch - 1)
            .map_err(|_| unavailable())?;
        let transition = if external {
            let recovery = payload.recovery_binding().ok_or_else(unavailable)?;
            let binding = payload.governance_binding();
            let current = MlsGovernanceBindingPublicState::new(
                request.effective_scope.clone(),
                binding.base_group_state_ref().cloned(),
                epoch - 1,
                binding.key_access_revision(),
            );
            tracker.process_recovery_external_commit(&bytes, recovery, &current, binding)
        } else {
            tracker.process_public_handshake(&bytes)
        }
        .map_err(|error| {
            format!(
                "{}: RFC transition at epoch {epoch}: {error}",
                unavailable()
            )
        })?;
        let MlsPublicHandshakeTransition::Commit {
            previous_epoch,
            epoch: actual_epoch,
            consumed_proposals,
            removed_leaf_indices,
            referenced_proposal_refs,
            sender_leaf,
            added_leaves,
            ..
        } = transition
        else {
            return Err(unavailable());
        };
        // Recovery External Commit authenticates the new binding in its AAD.
        // RFC 9420 requires its GroupContext extensions to be inherited, so the
        // tracker retains the prior binding until an ordinary Commit updates it.
        if previous_epoch + 1 != epoch
            || actual_epoch != epoch
            || (!external
                && &tracker.governance_binding().map_err(|_| unavailable())?
                    != payload.governance_binding())
            || !referenced_proposal_refs.is_empty()
            || !payload
                .ratchet_tree_ref()
                .matches_bytes(&tracker.ratchet_tree_bytes().map_err(|_| unavailable())?)
        {
            return Err(format!(
                "{}: public transition shape at epoch {epoch}",
                unavailable()
            ));
        }
        if external {
            let [
                (
                    index,
                    MlsRosterRecord::Recovery {
                        commit_event,
                        covering_commit,
                        ..
                    },
                ),
            ] = additions.as_slice()
            else {
                return Err(unavailable());
            };
            let [leaf] = added_leaves.as_slice() else {
                return Err(unavailable());
            };
            let recovery = payload.recovery_binding().ok_or_else(unavailable)?;
            if commit_event != event
                || covering_commit != commit
                || !removed_leaf_indices.is_empty()
                || leaf.actor_id != recovery.replacement.actor_id
                || event.actual_signer() != &recovery.replacement.actor_id
                || leaf.signature_key.as_str() != recovery.replacement.signature_key_base64url
            {
                return Err(unavailable());
            }
            dependencies.insert(*index, origins.values().copied().collect());
            if origins.insert(leaf.leaf_index, *index).is_some() {
                return Err(unavailable());
            }
        } else {
            let sender = sender_leaf.ok_or_else(unavailable)?;
            if &sender.actor_id != event.actual_signer() {
                return Err(unavailable());
            }
            let sender_origin = *origins.get(&sender.leaf_index).ok_or_else(unavailable)?;
            let add_proposals: Vec<_> = consumed_proposals
                .iter()
                .filter(|p| p.proposal_type == 1)
                .collect();
            if add_proposals.len() != additions.len() {
                return Err(unavailable());
            }
            for removed in &removed_leaf_indices {
                origins.remove(removed).ok_or_else(unavailable)?;
            }
            for (index, record) in additions {
                let MlsRosterRecord::Add {
                    consumed_proposal_ordinal,
                    sender_actor_id,
                    proposal_wire_base64url,
                    claim_attestation,
                    committed_at,
                    commit_stream_position,
                    epoch: record_epoch,
                    ..
                } = record
                else {
                    return Err(unavailable());
                };
                let proposal = add_proposals
                    .iter()
                    .find(|p| p.ordinal == *consumed_proposal_ordinal)
                    .ok_or_else(unavailable)?;
                let after = proposal.target_after.as_ref().ok_or_else(unavailable)?;
                if sender.actor_id != *sender_actor_id
                    || proposal.sender_leaf.actor_id != *sender_actor_id
                    || after.actor_id != claim_attestation.actor_id
                    || after.signature_key != claim_attestation.leaf_signature_key_base64url
                    || after.endpoint_bundle_ref != claim_attestation.endpoint_bundle_ref
                    || arkret_canonical::base64url_encode(&proposal.proposal_wire)
                        != proposal_wire_base64url.as_str()
                    || commit.committed_at != *committed_at
                    || commit.stream_position != *commit_stream_position
                    || *record_epoch != epoch
                    || origins.insert(after.leaf_index, index).is_some()
                {
                    return Err(unavailable());
                }
                let mut required = vec![sender_origin];
                if let Some(predecessor) = prior_allocations.get(&index) {
                    if origins.values().any(|origin| origin == predecessor) {
                        return Err(unavailable());
                    }
                    required.push(*predecessor);
                }
                dependencies.insert(index, required);
            }
        }
        let leaves = tracker.leaves().map_err(|_| unavailable())?;
        if leaves.len() != origins.len()
            || leaves.iter().any(|leaf| {
                origins.get(&leaf.leaf_index).is_none_or(|i| {
                    record_actor(records[*i]) != &leaf.actor_id
                        || record_leaf_key(records[*i]) != leaf.signature_key.as_str()
                })
            })
        {
            return Err(unavailable());
        }
        last_commit = Some(commit.clone());
        last_material = MlsMemberGroupStateMaterialReadRequestBody {
            effective_scope: request.effective_scope.clone(),
            epoch,
            group_state_event_id: event.event_id.clone(),
            caller_actor_id: request.caller_actor_id.clone(),
            target_commit_event_ref: request.target_commit_event_ref.clone(),
            target_epoch: request.target_epoch,
            group_info_ref: payload.group_info_ref().clone(),
            ratchet_tree_ref: payload.ratchet_tree_ref().clone(),
            max_response_bytes: None,
        };
    }
    if !by_event.is_empty() || last_material.group_state_event_id != request.target_commit_event_ref
    {
        return Err(unavailable());
    }
    let generation = last_commit
        .as_ref()
        .map_or(0, |commit| commit.governance_generation);
    let material = target_material
        .validate_for_request(&last_material.as_peer_request())
        .map_err(|_| unavailable())?;
    tracker
        .verify_publication(&material.group_info_bytes, &material.ratchet_tree_bytes)
        .map_err(|_| unavailable())?;
    let active: BTreeSet<_> = origins.values().copied().collect();
    let mut needed = BTreeSet::from([0_usize]);
    let mut pending = active.clone();
    while let Some(index) = pending.pop_last() {
        if needed.insert(index) && index != 0 {
            if unresolved_allocations.contains(&index) {
                return Ok(None);
            }
            pending.extend(
                dependencies
                    .get(&index)
                    .ok_or_else(unavailable)?
                    .iter()
                    .copied(),
            );
        }
    }
    let sources = needed
        .into_iter()
        .map(|index| ReplaySource {
            record_index: index as u64,
            purpose: if index == 0 {
                ReplayPurpose::Genesis
            } else if active.contains(&index) {
                ReplayPurpose::ActiveEndpoint
            } else {
                ReplayPurpose::Dependency
            },
        })
        .collect();
    Ok(Some(MlsRosterInstallationProjection {
        governance_generation: generation,
        target_ratchet_tree_ref: last_material.ratchet_tree_ref,
        sources,
    }))
}
