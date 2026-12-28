//! Public historical epoch verification. No member-held private MLS provider
//! is restored, and no current membership or native read authority is minted.

use std::collections::BTreeMap;

use arkret_event_draft::EventContentEnvelopesExt as _;
use arkret_models_crypto::{
    ContentEndpoint, ContentRootContext, EncryptedEnvelope, EventContentMaterial, MlsCommitPayload,
    MlsGovernanceBindingPayload,
};
use arkret_models_kernel::events_payloads::mls::MlsGenesisPayload;
use arkret_models_kernel::mls_group_state_material::{
    MlsGroupStateMaterialResponseBody, MlsMemberGroupStateMaterialReadRequestBody,
};
use arkret_models_kernel::mls_roster_authority::{
    MlsMemberRosterAuthorityReadRequestBody, MlsRosterAuthorityReadRequestBody, MlsRosterRecord,
    MlsSelfRosterAuthorityReadResponseBody,
};
use arkret_wire::{CommittedEventFullView, Event, EventId, EventKind};

use super::roster_bindings::{match_occupied_leaf_authorities, verified_roster_authorities};
use super::{VerifiedMlsMemberRoster, verify_mls_member_roster_authority_pages};
use crate::{MlsPublicGroupTracker, MlsVerifiedLeafBinding};

#[cfg(all(test, feature = "test-utils"))]
mod tests;

/// The host obtains the complete transcript and originals through its live,
/// authenticated own Station. These borrowed inputs are not a wire carrier or
/// portable proof; native authorization remains at that source boundary.
pub struct MlsHistoricalContentRosterMaterials<'a> {
    pub request: &'a MlsMemberRosterAuthorityReadRequestBody,
    pub pages: &'a [MlsSelfRosterAuthorityReadResponseBody],
    /// Optional extra consistency check. Later joiners need not read a
    /// pre-join Genesis Event to consume its manifest-bound public material.
    pub genesis_original: Option<&'a CommittedEventFullView>,
    pub genesis_material: &'a MlsGroupStateMaterialResponseBody,
    /// The old content epoch, independent of the authorized roster target.
    /// Epoch zero uses the signed Genesis refs and needs no full original.
    pub content_original: Option<&'a CommittedEventFullView>,
    pub content_material: &'a MlsGroupStateMaterialResponseBody,
    pub recovery_material: &'a BTreeMap<EventId, MlsGroupStateMaterialResponseBody>,
    pub root_context: &'a ContentRootContext,
}

/// An exact public epoch's verified leaf attribution, separate from active
/// membership and from original Event producer signatures. The latter use
/// their independently resolved native keys, which can differ from leaf keys.
#[derive(Debug)]
pub struct VerifiedMlsHistoricalContentRoster {
    root_context: ContentRootContext,
    bindings: Vec<MlsVerifiedLeafBinding>,
    leaves: Vec<crate::AuthorLeaf>,
}

impl VerifiedMlsHistoricalContentRoster {
    /// Exact public leaves and authorization instances of this authenticated
    /// content epoch. This view grants neither current access nor membership.
    pub fn historical_signer_view(&self) -> Result<crate::AgentMlsSignerView, String> {
        let group_state = crate::AuthorGroupStateView {
            group_id: self
                .root_context
                .effective_scope
                .canonical_mls_group_id()
                .map_err(|e| e.to_string())?,
            epoch: self.root_context.epoch,
            group_state_ref: self.root_context.group_state_ref.to_string(),
            active_leaves: self.leaves.clone(),
        };
        let leaf_authorization_refs = self
            .bindings
            .iter()
            .filter_map(|binding| match &binding.endpoint {
                arkret_models_crypto::MlsEndpointIdentity::AgentRuntime {
                    agent_key_authorize_event_id,
                    ..
                } => Some((binding.leaf_index, agent_key_authorize_event_id.clone())),
                _ => None,
            })
            .collect();
        Ok(crate::AgentMlsSignerView {
            group_state,
            leaf_authorization_refs,
        })
    }

    /// Verify the occupied RFC leaves on both sides of a Human replacement's
    /// External and Remove. The caller binds the three epoch references to the
    /// two accepted Commit originals and verifies the winning root publication.
    pub fn verify_human_recovery_leaves(
        &self,
        joined: &Self,
        cleaned: &Self,
        entry: &arkret_models_crypto::ContentRecoveryInventoryEntry,
        replacement: &ContentEndpoint,
    ) -> Result<(), String> {
        let arkret_wire::EndpointId::Device { device_id } = &replacement.endpoint else {
            return Err("Human recovery requires a replacement Device".into());
        };
        if [
            &self.root_context,
            &joined.root_context,
            &cleaned.root_context,
        ]
        .iter()
        .any(|ctx| {
            ctx.effective_scope != entry.effective_scope
                || ctx.genesis_event_ref != entry.genesis_event_ref
        }) || self.root_context.epoch.checked_add(1) != Some(joined.root_context.epoch)
            || joined.root_context.epoch.checked_add(1) != Some(cleaned.root_context.epoch)
        {
            return Err(
                "recovery rosters differ from the frozen group and consecutive epochs".into(),
            );
        }
        joined.validate_content_endpoint_for_device(
            &replacement.actor_id,
            device_id,
            replacement,
        )?;
        cleaned.validate_content_endpoint_for_device(
            &replacement.actor_id,
            device_id,
            replacement,
        )?;
        if self
            .bindings
            .iter()
            .any(|b| b.signature_key.as_str() == replacement.signature_key_base64url)
            || joined.bindings.len() != self.bindings.len() + 1
            || !self.bindings.iter().all(|b| joined.bindings.contains(b))
        {
            return Err("recovery External changed the original leaves".into());
        }
        let mut retained = joined.bindings.clone();
        retained.retain(|b| {
            b.actor_id != replacement.actor_id
                || b.signature_key.as_str() == replacement.signature_key_base64url
        });
        if retained.len() != cleaned.bindings.len()
            || !retained.iter().all(|b| cleaned.bindings.contains(b))
        {
            return Err("recovery Remove differs from the exact surviving leaves".into());
        }
        Ok(())
    }

    pub fn root_context(&self) -> &ContentRootContext {
        &self.root_context
    }

    /// Public leaf selection only. The caller independently qualifies current
    /// native Device authority and resource readability at the live source.
    pub fn content_endpoint_for_device(
        &self,
        actor: &arkret_wire::ActorId,
        device: &arkret_wire::DeviceId,
    ) -> Result<ContentEndpoint, String> {
        let mut matching = self.bindings.iter().filter(|binding| binding.actor_id == *actor
            && matches!(&binding.endpoint, arkret_models_crypto::MlsEndpointIdentity::HumanDevice { device_id, .. } if device_id == device));
        let binding = matching.next().ok_or("Device has no accepted leaf")?;
        if matching.next().is_some() {
            return Err("Device has ambiguous accepted leaves".into());
        }
        let endpoint = ContentEndpoint {
            actor_id: actor.clone(),
            endpoint: arkret_wire::EndpointId::Device {
                device_id: device.clone(),
            },
            authorization_event_ref: binding
                .device_authorize_event_id
                .clone()
                .ok_or("Device leaf omits native authorization")?,
            signature_key_base64url: binding.signature_key.as_str().to_owned(),
        };
        endpoint.validate().map_err(|error| error.to_string())?;
        Ok(endpoint)
    }

    /// Public leaf selection only. Current native runtime and disclosure
    /// authority must still be qualified independently by the caller.
    pub fn content_endpoint_for_runtime(
        &self,
        actor: &arkret_wire::ActorId,
        method: &arkret_wire::DidUrl,
    ) -> Result<ContentEndpoint, String> {
        let mut matching = self.bindings.iter().filter(|binding| binding.actor_id == *actor
            && matches!(&binding.endpoint, arkret_models_crypto::MlsEndpointIdentity::AgentRuntime { verification_method, .. } if verification_method == method));
        let binding = matching.next().ok_or("runtime has no accepted leaf")?;
        if matching.next().is_some() {
            return Err("runtime has ambiguous accepted leaves".into());
        }
        let arkret_models_crypto::MlsEndpointIdentity::AgentRuntime {
            agent_key_authorize_event_id,
            ..
        } = &binding.endpoint
        else {
            return Err("runtime leaf has another endpoint kind".into());
        };
        let endpoint = ContentEndpoint {
            actor_id: actor.clone(),
            endpoint: arkret_wire::EndpointId::AgentRuntime {
                verification_method: method.clone(),
            },
            authorization_event_ref: agent_key_authorize_event_id.clone(),
            signature_key_base64url: binding.signature_key.as_str().to_owned(),
        };
        endpoint.validate().map_err(|error| error.to_string())?;
        Ok(endpoint)
    }

    pub fn content_endpoint(&self, original: &Event) -> Result<ContentEndpoint, String> {
        crate::content_endpoint_from_verified_roster(
            &self.root_context.effective_scope,
            &self.bindings,
            original,
        )
        .map_err(|error| error.to_string())
    }

    /// The host authenticates the enclosing descriptor's original separately.
    /// This checks only its exact original leaf and authorization provenance.
    pub fn validate_content_endpoint_for_original(
        &self,
        original: &Event,
        endpoint: &ContentEndpoint,
    ) -> Result<(), String> {
        endpoint.validate().map_err(|error| error.to_string())?;
        if self.content_endpoint(original)? != *endpoint {
            return Err("descriptor producer differs from its original signed endpoint".into());
        }
        Ok(())
    }

    /// Authoring hosts independently qualify their actual native Account and
    /// Device before using this public historical leaf lookup. No membership
    /// or native authoring authority is conferred by these selector values.
    pub fn validate_content_endpoint_for_device(
        &self,
        actor: &arkret_wire::ActorId,
        device: &arkret_wire::DeviceId,
        endpoint: &ContentEndpoint,
    ) -> Result<(), String> {
        endpoint.validate().map_err(|error| error.to_string())?;
        if endpoint.actor_id != *actor
            || !matches!(&endpoint.endpoint,
            arkret_wire::EndpointId::Device { device_id } if device_id == device)
        {
            return Err("attachment producer differs from the actual authoring Device".into());
        }
        let mut matching = self.bindings.iter().filter(|binding| binding.actor_id == *actor
            && matches!(&binding.endpoint, arkret_models_crypto::MlsEndpointIdentity::HumanDevice { device_id, .. } if device_id == device));
        let binding = matching
            .next()
            .ok_or("authoring Device has no original accepted leaf")?;
        if matching.next().is_some()
            || binding.device_authorize_event_id.as_ref() != Some(&endpoint.authorization_event_ref)
            || binding.signature_key.as_str() != endpoint.signature_key_base64url
        {
            return Err("attachment producer differs from its original accepted leaf".into());
        }
        Ok(())
    }

    /// The host first consumes this exact original and verifies its native
    /// producer key through the authenticated source. Leaf attribution alone
    /// is not an Event signature verifier or a history-disclosure grant.
    pub fn content_material_for_verified_original(
        &self,
        original: &Event,
        envelope: &EncryptedEnvelope,
    ) -> Result<EventContentMaterial, String> {
        let suite = original.event_id.digest_suite_code().digest_suite();
        original
            .verify_event_id_matches_content_with_digest_suite(suite)
            .map_err(|error| error.to_string())?;
        original
            .verify_producer_proof_self_consistency(suite)
            .map_err(|error| error.to_string())?;
        if !original
            .event_content_envelopes()
            .map_err(|error| error.to_string())?
            .iter()
            .any(|slot| &slot.envelope == envelope)
        {
            return Err("historical original does not contain this content slot".into());
        }
        EventContentMaterial::from_original(
            original,
            envelope,
            self.root_context.clone(),
            self.content_endpoint(original)?,
        )
        .map_err(|error| error.to_string())
    }
}

pub fn verify_mls_self_historical_content_roster(
    input: MlsHistoricalContentRosterMaterials<'_>,
) -> Result<VerifiedMlsHistoricalContentRoster, String> {
    let verified = VerifiedMlsMemberRoster::verify(input.pages, input.request)
        .map_err(|error| error.to_string())?;
    verify_mls_self_historical_content_roster_with_verified(input, verified)
}

/// Verify public material against the exact cut that was checked before IO.
pub fn verify_mls_self_historical_content_roster_with_verified(
    input: MlsHistoricalContentRosterMaterials<'_>,
    verified: VerifiedMlsMemberRoster<'_>,
) -> Result<VerifiedMlsHistoricalContentRoster, String> {
    if !std::ptr::eq(input.pages, verified.pages) || !std::ptr::eq(input.request, verified.request)
    {
        return Err("historical material does not use the verified roster cut".into());
    }
    let peer = verified.peer_request;
    let context = input.root_context;
    context.validate().map_err(|error| error.to_string())?;
    if input.request.cursor.is_some()
        || context.effective_scope != peer.effective_scope
        || context.genesis_event_ref != peer.genesis_event_ref
        || context.epoch > peer.target_epoch
        || (context.epoch == peer.target_epoch
            && context.group_state_ref != peer.target_commit_event_ref)
        || (context.epoch == 0 && context.group_state_ref != peer.genesis_event_ref)
        || context
            .effective_scope
            .canonical_mls_group_id()
            .map_err(|error| error.to_string())?
            != peer
                .effective_scope
                .canonical_mls_group_id()
                .map_err(|error| error.to_string())?
    {
        return Err("historical roster differs from the exact original root context".into());
    }
    let genesis_request =
        super::mls_roster_genesis_material_request(&peer, &input.pages[0].roster.manifest);
    input
        .genesis_material
        .validate_for_request(&genesis_request.as_peer_request())
        .map_err(|error| error.to_string())?;
    if let Some(original) = input.genesis_original {
        verify_genesis_original(
            original,
            &peer,
            context,
            input.pages,
            input.genesis_material,
        )?;
    }
    let (content_request, content_binding) = if context.epoch == 0 {
        if let Some(original) = input.content_original {
            verify_genesis_original(
                original,
                &peer,
                context,
                input.pages,
                input.genesis_material,
            )?;
        }
        (genesis_request, None)
    } else {
        let original = input
            .content_original
            .ok_or("historical nonzero epoch original is missing")?;
        let (request, binding) = material_request_for_original(
            original,
            &peer,
            &context.group_state_ref,
            context.epoch,
        )?;
        (request, Some(binding))
    };
    let (bindings, public) = occupied_epoch_bindings(
        &peer,
        input.pages,
        &context.cipher_suite,
        (&content_request, content_binding.as_ref()),
        input.content_material,
        input.genesis_material,
        input.recovery_material,
    )?;
    Ok(VerifiedMlsHistoricalContentRoster {
        root_context: context.clone(),
        bindings,
        leaves: public.active_author_leaves(),
    })
}

/// Derive content-addressed material selectors from the accepted roster head.
pub fn mls_roster_head_material_request(
    peer: &MlsRosterAuthorityReadRequestBody,
    original: &CommittedEventFullView,
) -> Result<MlsMemberGroupStateMaterialReadRequestBody, String> {
    Ok(material_request_for_original(
        original,
        peer,
        &peer.target_commit_event_ref,
        peer.target_epoch,
    )?
    .0)
}

/// Attribute only occupied leaves at the exact held cut, using the complete
/// authenticated own-Station transcript and the accepted public tree.
pub fn verify_mls_current_roster_bindings(
    selector: &MlsMemberRosterAuthorityReadRequestBody,
    pages: &[MlsSelfRosterAuthorityReadResponseBody],
    cut: &arkret_wire::MlsGroupValue,
    original: &CommittedEventFullView,
    current_material: &MlsGroupStateMaterialResponseBody,
    genesis_material: &MlsGroupStateMaterialResponseBody,
    recovery_material: &BTreeMap<EventId, MlsGroupStateMaterialResponseBody>,
) -> Result<Vec<MlsVerifiedLeafBinding>, String> {
    let peer = verify_mls_member_roster_authority_pages(pages, selector)
        .map_err(|error| error.to_string())?;
    let (request, binding) = material_request_for_original(
        original,
        &peer,
        &peer.target_commit_event_ref,
        peer.target_epoch,
    )?;
    if peer.effective_scope != cut.effective_scope
        || peer.genesis_event_ref != cut.genesis_event_ref
        || peer.target_commit_event_ref != cut.current_mls_commit_event_ref
        || peer.target_epoch != cut.epoch
        || request.ratchet_tree_ref != cut.public_tree_ref
    {
        return Err("roster differs from current MLS cut".into());
    }
    occupied_epoch_bindings(
        &peer,
        pages,
        cut.cipher_suite.as_str(),
        (&request, Some(&binding)),
        current_material,
        genesis_material,
        recovery_material,
    )
    .map(|(bindings, _)| bindings)
}

fn occupied_epoch_bindings(
    peer: &MlsRosterAuthorityReadRequestBody,
    pages: &[MlsSelfRosterAuthorityReadResponseBody],
    cipher_suite: &str,
    (content_request, content_binding): (
        &MlsMemberGroupStateMaterialReadRequestBody,
        Option<&MlsGovernanceBindingPayload>,
    ),
    content_material: &MlsGroupStateMaterialResponseBody,
    genesis_material: &MlsGroupStateMaterialResponseBody,
    recovery_material: &BTreeMap<EventId, MlsGroupStateMaterialResponseBody>,
) -> Result<(Vec<MlsVerifiedLeafBinding>, MlsPublicGroupTracker), String> {
    let bytes = content_material
        .validate_for_request(&content_request.as_peer_request())
        .map_err(|error| error.to_string())?;
    let public = MlsPublicGroupTracker::from_accepted_external(
        &bytes.group_info_bytes,
        &bytes.ratchet_tree_bytes,
        peer.effective_scope
            .canonical_mls_group_id()
            .map_err(|error| error.to_string())?
            .as_str(),
        content_request.epoch,
    )
    .map_err(|error| error.to_string())?;
    let binding = public
        .governance_binding()
        .map_err(|error| error.to_string())?;
    if public
        .ciphersuite_canonical_id()
        .map_err(|error| error.to_string())?
        != cipher_suite
        || binding.effective_scope() != &peer.effective_scope
        || binding.mls_group_id().map_err(|error| error.to_string())?
            != peer
                .effective_scope
                .canonical_mls_group_id()
                .map_err(|error| error.to_string())?
        || binding.next_epoch() != content_request.epoch
        || content_binding.is_some_and(|expected| &binding != expected)
    {
        return Err("historical public GroupContext differs from its accepted binding".into());
    }
    let pages = pages
        .iter()
        .map(|page| page.roster.clone())
        .collect::<Vec<_>>();
    let occupied = public.leaves().map_err(|error| error.to_string())?;
    let authorities = verified_roster_authorities(
        &pages,
        peer,
        genesis_material,
        recovery_material,
        content_request.epoch,
        &occupied,
    )?;
    Ok((
        match_occupied_leaf_authorities(&occupied, &authorities)?,
        public,
    ))
}

fn verify_genesis_original(
    original: &CommittedEventFullView,
    peer: &MlsRosterAuthorityReadRequestBody,
    context: &ContentRootContext,
    pages: &[MlsSelfRosterAuthorityReadResponseBody],
    material: &MlsGroupStateMaterialResponseBody,
) -> Result<(), String> {
    let (request, _) = material_request_for_original(original, peer, &peer.genesis_event_ref, 0)?;
    material
        .validate_for_request(&request.as_peer_request())
        .map_err(|error| error.to_string())?;
    let genesis: MlsGenesisPayload = serde_json::from_value(
        serde_json::to_value(&original.event.payload).map_err(|error| error.to_string())?,
    )
    .map_err(|error| error.to_string())?;
    let first = pages[0].roster.records.first();
    let Some(MlsRosterRecord::Genesis {
        committed_at,
        actor_id,
        leaf_signature_key_base64url,
        endpoint,
        authorization_event_ref,
        ..
    }) = first
    else {
        return Err("historical roster omits its original Genesis authority".into());
    };
    if *committed_at != original.commit.committed_at
        || original.event.actual_signer() != actor_id
        || genesis.cipher_suite.as_str() != context.cipher_suite
        || genesis.creator_leaf_authority.leaf_signature_key_base64url
            != *leaf_signature_key_base64url
        || genesis.creator_leaf_authority.endpoint != *endpoint
        || genesis.creator_leaf_authority.authorization_event_ref != *authorization_event_ref
    {
        return Err("historical Genesis record differs from its accepted original".into());
    }
    Ok(())
}

fn material_request_for_original(
    original: &CommittedEventFullView,
    roster: &MlsRosterAuthorityReadRequestBody,
    expected_event: &EventId,
    expected_epoch: u64,
) -> Result<
    (
        MlsMemberGroupStateMaterialReadRequestBody,
        MlsGovernanceBindingPayload,
    ),
    String,
> {
    original
        .validate_shape()
        .map_err(|error| error.to_string())?;
    original
        .commit
        .validate_content_address()
        .map_err(|error| error.to_string())?;
    original
        .event
        .verify_event_id_matches_content_with_digest_suite(
            original.event.event_id.digest_suite_code().digest_suite(),
        )
        .map_err(|error| error.to_string())?;
    if original.event.event_id != *expected_event
        || original.event.scope_ref != roster.effective_scope
    {
        return Err("historical group original differs from the exact accepted cut".into());
    }
    let payload =
        serde_json::to_value(&original.event.payload).map_err(|error| error.to_string())?;
    let (binding, info, tree) = match original.event.kind {
        EventKind::MlsGenesis if expected_epoch == 0 => {
            let payload: MlsGenesisPayload =
                serde_json::from_value(payload).map_err(|error| error.to_string())?;
            payload.validate().map_err(|error| error.to_string())?;
            (
                payload.governance_binding,
                payload.group_info_ref,
                payload.ratchet_tree_ref,
            )
        }
        EventKind::MlsCommit if expected_epoch > 0 => {
            let payload: MlsCommitPayload =
                serde_json::from_value(payload).map_err(|error| error.to_string())?;
            payload.validate().map_err(|error| error.to_string())?;
            (
                payload.governance_binding().clone(),
                payload.group_info_ref().clone(),
                payload.ratchet_tree_ref().clone(),
            )
        }
        _ => return Err("historical material original is not its accepted MLS epoch".into()),
    };
    if binding.effective_scope() != &roster.effective_scope
        || binding.mls_group_id().map_err(|error| error.to_string())?
            != roster
                .effective_scope
                .canonical_mls_group_id()
                .map_err(|error| error.to_string())?
        || binding.next_epoch() != expected_epoch
    {
        return Err("historical group payload differs from the original epoch selectors".into());
    }
    Ok((
        MlsMemberGroupStateMaterialReadRequestBody {
            effective_scope: roster.effective_scope.clone(),
            epoch: expected_epoch,
            group_state_event_id: expected_event.clone(),
            caller_actor_id: roster.caller_actor_id.clone(),
            target_commit_event_ref: roster.target_commit_event_ref.clone(),
            target_epoch: roster.target_epoch,
            group_info_ref: info,
            ratchet_tree_ref: tree,
            max_response_bytes: None,
        },
        binding,
    ))
}
