//! RFC 9420 validation for externally supplied public epoch state.
use std::collections::{BTreeMap, BTreeSet};

use arkret_canonical::base64url_encode;
use arkret_models_kernel::events_payloads::mls_proposal_admission::MlsProposalSenderClass;
use arkret_wire::{ActorId, Base64UrlString};
use openmls::prelude::{
    GroupId, LeafNodeIndex, MlsMessageBodyIn, MlsMessageIn, OpenMlsProvider,
    ProcessedMessageContent, ProposalIn, ProposalStore, ProtocolMessage, PublicGroup,
    RatchetTreeIn, Sender,
};
use openmls_rust_crypto::OpenMlsRustCrypto;
use openmls_traits::crypto::OpenMlsCrypto as _;
use serde::{Deserialize, Serialize};
use tls_codec::{Deserialize as TlsDeserializeTrait, Serialize as TlsSerializeTrait};

use crate::identity::{decode_leaf_credential, verified_key_package_actor_and_signature_key};
use crate::{MlsError as Error, Result};

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct MlsPublicEndpointLeaf {
    pub endpoint_auth_bundle_id: Option<arkret_wire::EndpointAuthBundleId>,
    pub leaf_index: u32,
    pub actor_id: ActorId,
    pub signature_key: Base64UrlString,
}

/// One Proposal actually consumed by a verified signed Commit. The ordinal
/// counts every RFC 9420 Proposal kind in the Commit's original wire order.
/// These fields are Station-private transition facts, not a roster wire DTO.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct MlsVerifiedConsumedProposal {
    pub ordinal: u64,
    pub proposal_ref: Vec<u8>,
    pub proposal_type: u16,
    pub proposal_wire: Vec<u8>,
    pub sender_leaf: MlsPublicEndpointLeaf,
    pub target_before: Option<MlsPublicEndpointLeaf>,
    pub target_after: Option<MlsPublicEndpointLeaf>,
}

/// Facts authenticated by the KeyPackage embedded in one exact RFC 9420 Add
/// Proposal body. A Proposal has no tree position or accepted Commit context;
/// callers must separately verify the signed Commit and its resulting public
/// tree before assigning a leaf index or installing an authority binding.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct MlsVerifiedAddProposalLeaf {
    pub endpoint_auth_bundle_id: Option<arkret_wire::EndpointAuthBundleId>,
    pub actor_id: ActorId,
    pub leaf_signature_key: Base64UrlString,
    pub key_package_bytes: Vec<u8>,
}

/// Decode the complete TLS Proposal with OpenMLS, reject every non-Add kind,
/// and validate the embedded KeyPackage signature, suite, and Arkret Actor
/// credential. The returned KeyPackage bytes are the exact Add body bytes.
pub fn verify_add_proposal_leaf(proposal_wire: &[u8]) -> Result<MlsVerifiedAddProposalLeaf> {
    verify_add_leaf(proposal_wire, None)
}

/// Verify an original Add at the timestamp established by the authenticated record.
pub fn verify_add_proposal_leaf_at(
    proposal_wire: &[u8],
    at: arkret_canonical::Timestamp,
) -> Result<MlsVerifiedAddProposalLeaf> {
    verify_add_leaf(proposal_wire, Some(at))
}

fn verify_add_leaf(
    proposal_wire: &[u8],
    at: Option<arkret_canonical::Timestamp>,
) -> Result<MlsVerifiedAddProposalLeaf> {
    let proposal = ProposalIn::tls_deserialize_exact(proposal_wire).map_err(mls_error)?;
    if proposal.tls_serialize_detached().map_err(mls_error)? != proposal_wire {
        return Err(Error::Protocol(
            "MLS Add Proposal TLS bytes are not canonical".to_owned(),
        ));
    }
    let ProposalIn::Add(add) = proposal else {
        return Err(Error::Protocol(
            "MLS Proposal is not an RFC 9420 Add".to_owned(),
        ));
    };
    let key_package_bytes = add.tls_serialize_detached().map_err(mls_error)?;
    let (actor_id, signature_key, endpoint_auth_bundle_id) =
        verified_key_package_actor_and_signature_key(&key_package_bytes, at)?;
    if signature_key.len() != 32 {
        return Err(Error::Protocol(
            "MLS Add KeyPackage leaf signature key is not Ed25519".to_owned(),
        ));
    }
    let leaf_signature_key = Base64UrlString::new(base64url_encode(signature_key))
        .map_err(|error| Error::Protocol(error.to_owned()))?;
    Ok(MlsVerifiedAddProposalLeaf {
        endpoint_auth_bundle_id,
        actor_id,
        leaf_signature_key,
        key_package_bytes,
    })
}

/// Extract exact inline Add bodies from an authority-accepted public Commit.
/// This authenticates the embedded KeyPackages, not the enclosing Commit;
/// the caller must first verify its original governance receipt and binding.
/// A member Station can use this without acquiring pre-join private state.
pub fn verify_adds_from_accepted_public_commit(
    bytes: &[u8],
    expected_group_id: &str,
    expected_previous_epoch: u64,
    accepted_at: arkret_canonical::Timestamp,
) -> Result<Vec<MlsVerifiedAddProposalLeaf>> {
    public_commit_framing(
        bytes,
        expected_group_id,
        expected_previous_epoch,
        Some(accepted_at),
    )
    .map(|(added, _)| added)
}

/// Check immutable Commit framing and its actual UpdatePath. This performs no
/// signature or current-state authorization; ordinary MLS admission still must
/// authenticate the exact Commit against its accepted public group state.
pub fn require_public_commit_update_path(
    bytes: &[u8],
    expected_group_id: &str,
    expected_previous_epoch: u64,
) -> Result<()> {
    if !public_commit_framing(bytes, expected_group_id, expected_previous_epoch, None)?.1 {
        return Err(Error::Protocol(
            "scope rotation requires an RFC 9420 UpdatePath".into(),
        ));
    }
    Ok(())
}

/// Distinguish the external join from its member cleanup by the exact RFC
/// sender. Framing alone never authorizes the Commit or verifies its signature.
pub fn recovery_commit_is_external(
    bytes: &[u8],
    expected_group_id: &str,
    expected_previous_epoch: u64,
) -> Result<bool> {
    let message = MlsMessageIn::tls_deserialize_exact(bytes).map_err(mls_error)?;
    if message.tls_serialize_detached().map_err(mls_error)? != bytes {
        return Err(Error::Protocol("MLS Commit wire is not canonical".into()));
    }
    let MlsMessageBodyIn::PublicMessage(message) = message.extract() else {
        return Err(Error::Protocol("accepted Commit is not public".into()));
    };
    if message.content_type() != openmls::prelude::ContentType::Commit
        || base64url_encode(message.group_id().as_slice()) != expected_group_id
        || message.epoch().as_u64() != expected_previous_epoch
    {
        return Err(Error::Protocol(
            "accepted Commit framing differs from its binding".into(),
        ));
    }
    match message.sender() {
        Sender::Member(_) => Ok(false),
        Sender::NewMemberCommit => Ok(true),
        _ => Err(Error::Protocol("invalid recovery Commit sender".into())),
    }
}

fn public_commit_framing(
    bytes: &[u8],
    expected_group_id: &str,
    expected_previous_epoch: u64,
    accepted_at: Option<arkret_canonical::Timestamp>,
) -> Result<(Vec<MlsVerifiedAddProposalLeaf>, bool)> {
    if recovery_commit_is_external(bytes, expected_group_id, expected_previous_epoch)? {
        return Err(Error::Protocol(
            "ordinary Commit requires a member sender".into(),
        ));
    }
    // OpenMLS validates and round-trips the whole message above. Its inbound
    // Commit body has no public accessor, so walk only the RFC 9420 framing
    // prefix and deserialize each exact Proposal with OpenMLS itself.
    let mut input = bytes;
    u16::tls_deserialize(&mut input).map_err(mls_error)?;
    u16::tls_deserialize(&mut input).map_err(mls_error)?;
    tls_codec::VLBytes::tls_deserialize(&mut input).map_err(mls_error)?;
    u64::tls_deserialize(&mut input).map_err(mls_error)?;
    Sender::tls_deserialize(&mut input).map_err(mls_error)?;
    tls_codec::VLBytes::tls_deserialize(&mut input).map_err(mls_error)?;
    u8::tls_deserialize(&mut input).map_err(mls_error)?;
    let proposals = tls_codec::VLBytes::tls_deserialize(&mut input).map_err(mls_error)?;
    let has_update_path = match u8::tls_deserialize(&mut input).map_err(mls_error)? {
        0 => false,
        1 => true,
        _ => {
            return Err(Error::Protocol(
                "invalid RFC 9420 optional UpdatePath tag".into(),
            ));
        }
    };
    let mut input = proposals.as_slice();
    let mut added = Vec::new();
    while !input.is_empty() {
        if u8::tls_deserialize(&mut input).map_err(mls_error)? != 1 {
            return Err(Error::UnsupportedFeature(
                "v1 Commit requires inline Proposals".into(),
            ));
        }
        let before = input;
        let proposal = ProposalIn::tls_deserialize(&mut input).map_err(mls_error)?;
        let wire = &before[..before.len() - input.len()];
        if proposal.tls_serialize_detached().map_err(mls_error)? != wire {
            return Err(Error::Protocol(
                "accepted Proposal wire is not canonical".into(),
            ));
        }
        if matches!(proposal, ProposalIn::Add(_)) {
            added.push(verify_add_leaf(wire, accepted_at)?);
        }
    }
    Ok((added, has_update_path))
}

/// Validate an MLSMessage carrying GroupInfo together with the exact external
/// ratchet tree, then return occupied leaves with their real tree indices.
///
/// `PublicGroup::from_external` verifies the GroupInfo signature, ratchet-tree
/// node semantics, tree hash, MLS version, leaf-node validity, and uniqueness
/// constraints. No leaves or tree bytes are accepted from a service assertion;
/// callers obtain these two byte strings only from the typed standard
/// group-state-material operation after its content-address checks pass.
pub fn validate_public_group_state(
    group_info_bytes: &[u8],
    ratchet_tree_bytes: &[u8],
    expected_mls_group_id: &str,
    expected_epoch: u64,
) -> Result<Vec<MlsPublicEndpointLeaf>> {
    validate_public_group_state_inner(
        group_info_bytes,
        ratchet_tree_bytes,
        expected_mls_group_id,
        expected_epoch,
    )
}

fn validate_public_group_state_inner(
    group_info_bytes: &[u8],
    ratchet_tree_bytes: &[u8],
    expected_mls_group_id: &str,
    expected_epoch: u64,
) -> Result<Vec<MlsPublicEndpointLeaf>> {
    MlsPublicGroupTracker::from_external(
        group_info_bytes,
        ratchet_tree_bytes,
        expected_mls_group_id,
        expected_epoch,
    )?
    .leaves()
}

fn build_public_tracker(
    group_info_bytes: &[u8],
    ratchet_tree_bytes: &[u8],
    expected_mls_group_id: &str,
    expected_epoch: u64,
    accepted_snapshot: bool,
) -> Result<MlsPublicGroupTracker> {
    let message = MlsMessageIn::tls_deserialize_exact(group_info_bytes).map_err(mls_error)?;
    let MlsMessageBodyIn::GroupInfo(group_info) = message.extract() else {
        return Err(Error::Protocol(
            "MLS group_info bytes do not contain an RFC 9420 GroupInfo message".to_owned(),
        ));
    };
    if base64url_encode(group_info.group_id().as_slice()) != expected_mls_group_id {
        return Err(Error::Protocol(
            "MLS GroupInfo group_id does not match accepted genesis".to_owned(),
        ));
    }
    if group_info.epoch().as_u64() != expected_epoch {
        return Err(Error::Protocol(
            "MLS GroupInfo epoch does not match accepted genesis".to_owned(),
        ));
    }

    let ratchet_tree =
        RatchetTreeIn::tls_deserialize_exact(ratchet_tree_bytes).map_err(mls_error)?;
    let provider = OpenMlsRustCrypto::default();
    let lifetime_policy = if accepted_snapshot {
        openmls::group::LeafNodeLifetimePolicy::Skip
    } else {
        openmls::group::LeafNodeLifetimePolicy::Verify
    };
    let (public_group, _) = PublicGroup::from_external_with_lifetime_policy(
        provider.crypto(),
        provider.storage(),
        ratchet_tree,
        group_info,
        ProposalStore::new(),
        lifetime_policy,
    )
    .map_err(mls_error)?;
    Ok(MlsPublicGroupTracker {
        provider,
        public_group,
    })
}

pub(crate) fn public_leaves(public_group: &PublicGroup) -> Result<Vec<MlsPublicEndpointLeaf>> {
    let mut leaves = public_group
        .members()
        .map(|member| {
            let actor_id = decode_leaf_credential(member.credential.serialized_content())?;
            let node = public_group
                .leaf(member.index)
                .ok_or_else(|| Error::Protocol("missing occupied MLS leaf".into()))?;
            Ok(MlsPublicEndpointLeaf {
                endpoint_auth_bundle_id: crate::identity::endpoint_bundle_id(node)?,
                leaf_index: member.index.u32(),
                actor_id,
                signature_key: Base64UrlString::new(base64url_encode(
                    member.signature_key.as_slice(),
                ))
                .map_err(|error| Error::Protocol(error.to_owned()))?,
            })
        })
        .collect::<Result<Vec<_>>>()?;
    leaves.sort_by_key(|leaf| leaf.leaf_index);
    if leaves.is_empty() {
        return Err(Error::Protocol(
            "MLS public group state contains no occupied leaves".to_owned(),
        ));
    }
    Ok(leaves)
}

fn mls_error(error: impl std::fmt::Debug) -> Error {
    Error::Protocol(format!(
        "MLS public group-state validation failed: {error:?}"
    ))
}

/// Public-only RFC 9420 observer. It holds no membership, epoch or path secrets.
/// It checks public signatures/structure/tree/transcripts; secret-dependent
/// membership and confirmation MAC verification remains a member obligation.
/// This type is not an alternate Arkret wire carrier.
pub struct MlsPublicGroupTracker {
    provider: OpenMlsRustCrypto,
    public_group: PublicGroup,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub enum MlsPublicHandshakeTransition {
    Proposal {
        proposal_ref: Vec<u8>,
        /// RFC 9420 ProposalType code, obtained from the signed message.
        proposal_type: u16,
        /// RFC 9420 sender class of the signed message.
        ///
        /// A `None` `sender_leaf` says only that there is no member leaf; it is
        /// neither an authorization nor a refusal. This field is the one that
        /// carries the admission decision, through
        /// [`arkret_models_kernel::events_payloads::mls_proposal_admission::admit_inline_mls_proposal`].
        sender_class: MlsProposalSenderClass,
        /// Member signer at the exact base. None denotes a non-member sender;
        /// applications must authorize that separate class explicitly.
        sender_leaf: Option<MlsPublicEndpointLeaf>,
        add_key_package_bytes: Option<Vec<u8>>,
        remove_leaf_index: Option<u32>,
    },
    Commit {
        /// RFC 9420 sender class of the signed Commit. A `new_member_commit`
        /// sender is admitted only by the explicit recovery transition gate.
        sender_class: MlsProposalSenderClass,
        sender_leaf: Option<MlsPublicEndpointLeaf>,
        previous_epoch: u64,
        epoch: u64,
        /// Includes every inline Proposal actually consumed by the Commit.
        consumed_proposal_refs: Vec<Vec<u8>>,
        /// Exact verified inline Proposal bodies, wire ordinals, senders and
        /// pre/post leaf targets. A referenced Proposal is rejected in v1.
        consumed_proposals: Vec<MlsVerifiedConsumedProposal>,
        referenced_proposal_refs: Vec<Vec<u8>>,
        removed_leaf_indices: Vec<u32>,
        /// Exact sorted targets when the member Commit carries only distinct
        /// Removes, its required UpdatePath and the required governance binding
        /// refresh. Authority must still check the binding and recompute all
        /// targets and sender eligibility at its own locked cut.
        pure_removals: Option<Vec<u32>>,
        /// A remove followed by an add at the same index occurs in both lists.
        added_leaves: Vec<MlsPublicEndpointLeaf>,
        /// Staged Add identity for each installed leaf. External commits have
        /// no Add proposal; inline Add refs are not in referenced_proposal_refs.
        added_leaf_proposal_refs: Vec<(u32, Vec<u8>)>,
        updated_leaf_indices: Vec<u32>,
    },
}

#[derive(Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
struct PublicTrackerSnapshot {
    group_id: String,
    epoch: u64,
    storage_entries: BTreeMap<String, String>,
}

impl MlsPublicGroupTracker {
    pub fn from_external(
        group_info: &[u8],
        tree: &[u8],
        group_id: &str,
        epoch: u64,
    ) -> Result<Self> {
        let tracker = build_public_tracker(group_info, tree, group_id, epoch, false)?;
        tracker.validate_public_state()?;
        Ok(tracker)
    }

    /// Reopen content-addressed tree bytes bound to an already accepted group cut.
    pub fn from_accepted_external(
        group_info: &[u8],
        tree: &[u8],
        group_id: &str,
        epoch: u64,
    ) -> Result<Self> {
        let tracker = build_public_tracker(group_info, tree, group_id, epoch, true)?;
        tracker.validate_public_state()?;
        Ok(tracker)
    }
    pub fn group_id(&self) -> String {
        base64url_encode(self.public_group.group_id().as_slice())
    }
    /// Registry canonical name of the public GroupContext cipher suite.
    pub fn ciphersuite_name(&self) -> String {
        format!("{:?}", self.public_group.ciphersuite())
    }

    pub fn epoch(&self) -> u64 {
        self.public_group.group_context().epoch().as_u64()
    }
    /// Registered canonical id of the public GroupContext cipher suite
    /// (`mls-ciphersuite-registry.json`); a suite without a registered row
    /// fails closed.
    pub fn ciphersuite_canonical_id(&self) -> Result<&'static str> {
        if self.public_group.ciphersuite() == crate::ARKRET_MLS_CIPHERSUITE {
            Ok(crate::ARKRET_MLS_CIPHERSUITE_CANONICAL_ID)
        } else {
            Err(Error::Protocol(
                "MLS public group uses a ciphersuite with no registered canonical_id".to_owned(),
            ))
        }
    }
    pub fn leaves(&self) -> Result<Vec<MlsPublicEndpointLeaf>> {
        public_leaves(&self.public_group)
    }
    pub fn ratchet_tree_bytes(&self) -> Result<Vec<u8>> {
        self.public_group
            .export_ratchet_tree()
            .tls_serialize_detached()
            .map_err(mls_error)
    }
    /// Exact authenticated public context, including transcript and tree hashes.
    pub fn group_context_bytes(&self) -> Result<Vec<u8>> {
        self.public_group
            .group_context()
            .tls_serialize_detached()
            .map_err(mls_error)
    }

    /// Validate producer-published public material against this exact RFC
    /// post-transition state. Epoch, binding or leaf-set equality alone does
    /// not authenticate the full transcript and ratchet tree.
    pub fn verify_publication(&self, group_info: &[u8], tree: &[u8]) -> Result<()> {
        let published =
            Self::from_accepted_external(group_info, tree, &self.group_id(), self.epoch())?;
        if self.group_context_bytes()? != published.group_context_bytes()?
            || self.ratchet_tree_bytes()? != published.ratchet_tree_bytes()?
        {
            return Err(Error::Protocol(
                "published MLS material differs from exact post-state".into(),
            ));
        }
        let message = MlsMessageIn::tls_deserialize_exact(group_info).map_err(mls_error)?;
        if message.tls_serialize_detached().map_err(mls_error)? != group_info {
            return Err(Error::Protocol(
                "published GroupInfo wire is not canonical".into(),
            ));
        }
        let MlsMessageBodyIn::GroupInfo(info) = message.extract() else {
            return Err(Error::Protocol(
                "published material is not GroupInfo".into(),
            ));
        };
        let external = info
            .extensions()
            .external_pub()
            .ok_or_else(|| Error::Protocol("published GroupInfo omits external_pub".into()))?;
        self.ciphersuite_canonical_id()?;
        // Ask the negotiated RFC HPKE implementation to reject malformed or
        // low-order KEM keys. This empty local probe is discarded, never sent
        // or retained as an application ciphertext or authorization effect.
        self.provider
            .crypto()
            .hpke_seal(
                self.public_group.ciphersuite().hpke_config(),
                external.external_pub().as_slice(),
                b"",
                b"",
                b"",
            )
            .map_err(mls_error)?;
        Ok(())
    }
    /// The fixed `0xF1C0` governance binding of the current public
    /// GroupContext (encryption-and-audit.md §2.5.1). Genesis carries the
    /// `0 -> 0` binding; Member Commits replace it. An approved recovery
    /// External Commit inherits it and authenticates its new binding in AAD.
    pub fn governance_binding(&self) -> Result<arkret_models_crypto::MlsGovernanceBindingPayload> {
        crate::group::decode_group_context_governance_binding(self.public_group.group_context())
    }
    /// Local persistence only. The caller binds this to its accepted base and
    /// commits snapshot + provenance atomically; this is not network evidence.
    pub fn export_state(&self) -> Result<Vec<u8>> {
        Ok(serde_json::to_vec(&PublicTrackerSnapshot {
            group_id: self.group_id(),
            epoch: self.epoch(),
            storage_entries: crate::group::snapshot_provider_storage(&self.provider)?,
        })?)
    }
    /// Restore only snapshots previously emitted by this public-only tracker.
    /// Do not accept arbitrary remote OpenMLS storage as an authenticated base.
    pub fn restore(bytes: &[u8], expected_group_id: &str, expected_epoch: u64) -> Result<Self> {
        let snapshot: PublicTrackerSnapshot = serde_json::from_slice(bytes)?;
        if snapshot.group_id != expected_group_id || snapshot.epoch != expected_epoch {
            return Err(Error::Protocol(
                "public tracker snapshot base mismatch".into(),
            ));
        }
        let provider = OpenMlsRustCrypto::default();
        crate::group::restore_provider_storage(&provider, &snapshot.storage_entries)?;
        let group_id = GroupId::from_slice(&arkret_canonical::base64url_decode(expected_group_id)?);
        let public_group = PublicGroup::load(provider.storage(), &group_id)
            .map_err(mls_error)?
            .ok_or_else(|| Error::Protocol("public tracker snapshot is incomplete".into()))?;
        if public_group.group_id() != &group_id
            || public_group.group_context().epoch().as_u64() != expected_epoch
        {
            return Err(Error::Protocol(
                "public tracker stored epoch mismatch".into(),
            ));
        }
        let tracker = Self {
            provider,
            public_group,
        };
        tracker.validate_public_state()?;
        Ok(tracker)
    }
    /// Verify and install one public Proposal/Commit. Failure leaves the
    /// original state and queued proposals untouched.
    pub fn process_public_handshake(
        &mut self,
        bytes: &[u8],
    ) -> Result<MlsPublicHandshakeTransition> {
        let mut candidate = Self::restore(&self.export_state()?, &self.group_id(), self.epoch())?;
        let transition = candidate.process_inner(bytes, None)?;
        candidate.validate_public_state()?;
        *self = candidate;
        Ok(transition)
    }

    /// The caller verifies current native replacement authority, the original
    /// origin proof, frozen inventory and accepted-base CAS before this gate.
    /// Failure never changes the original tracker or its proposal store.
    pub fn process_recovery_external_commit(
        &mut self,
        bytes: &[u8],
        recovery: &arkret_models_crypto::ContentRecoveryBinding,
        current: &crate::MlsGovernanceBindingPublicState,
        binding: &arkret_models_crypto::MlsGovernanceBindingPayload,
    ) -> Result<MlsPublicHandshakeTransition> {
        recovery.validate()?;
        crate::verify_governance_binding_against_public_state_and_payload(
            binding, current, binding,
        )
        .map_err(|error| Error::Protocol(error.code().into()))?;
        if binding.mls_group_id()?.as_str() != self.group_id()
            || binding.previous_epoch() != self.epoch()
            || recovery.expected_epoch != self.epoch()
            || binding.base_group_state_ref() != Some(&recovery.base_group_state_ref)
        {
            return Err(Error::Protocol(
                "recovery Commit differs from exact current group base".into(),
            ));
        }
        let before = self.leaves()?;
        if !before
            .iter()
            .any(|leaf| leaf.actor_id == recovery.replacement.actor_id)
            || before.iter().any(|leaf| {
                leaf.signature_key.as_str() == recovery.replacement.signature_key_base64url
            })
        {
            return Err(Error::Protocol(
                "recovery requires a joined Actor and a fresh replacement key".into(),
            ));
        }
        let inherited = self
            .public_group
            .group_context()
            .extensions()
            .tls_serialize_detached()
            .map_err(mls_error)?;
        let mut candidate = Self::restore(&self.export_state()?, &self.group_id(), self.epoch())?;
        let transition = candidate.process_inner(bytes, Some(binding))?;
        let MlsPublicHandshakeTransition::Commit {
            sender_class,
            added_leaves,
            removed_leaf_indices,
            consumed_proposals,
            referenced_proposal_refs,
            ..
        } = &transition
        else {
            return Err(Error::Protocol(
                "recovery must contain one External Commit".into(),
            ));
        };
        if *sender_class != MlsProposalSenderClass::NewMemberCommit
            || added_leaves.len() != 1
            || added_leaves[0].actor_id != recovery.replacement.actor_id
            || added_leaves[0].signature_key.as_str()
                != recovery.replacement.signature_key_base64url
            || !removed_leaf_indices.is_empty()
            || !consumed_proposals.is_empty()
            || !referenced_proposal_refs.is_empty()
            || candidate
                .public_group
                .group_context()
                .extensions()
                .tls_serialize_detached()
                .map_err(mls_error)?
                != inherited
        {
            return Err(Error::Protocol(
                "recovery path or inherited GroupContext differs from approved replacement".into(),
            ));
        }
        candidate.validate_public_state()?;
        *self = candidate;
        Ok(transition)
    }

    fn validate_public_state(&self) -> Result<()> {
        self.ciphersuite_canonical_id()?;
        let binding = self.governance_binding()?;
        // A recovery External Commit inherits the prior context verbatim.
        // Its new epoch coordinates are checked separately in authenticated_data.
        if binding.effective_scope().canonical_mls_group_id()?.as_str() != self.group_id()
            || binding.next_epoch() > self.epoch()
        {
            return Err(Error::Protocol(
                "MLS governance binding differs from public group".into(),
            ));
        }
        let required = crate::group::group_required_capabilities(
            self.public_group.group_context().extensions(),
        )?;
        for member in self.public_group.members() {
            let leaf = self
                .public_group
                .leaf(member.index)
                .ok_or_else(|| Error::Protocol("missing occupied MLS leaf".into()))?;
            crate::group::validate_leaf_capability_floor(leaf, &required)?;
        }
        if self
            .public_group
            .group_context()
            .extensions()
            .external_senders()
            .is_some()
        {
            return Err(Error::UnsupportedFeature(
                "v1 forbids the external_senders GroupContext extension".to_owned(),
            ));
        }
        Ok(())
    }
    fn process_inner(
        &mut self,
        bytes: &[u8],
        recovery_binding: Option<&arkret_models_crypto::MlsGovernanceBindingPayload>,
    ) -> Result<MlsPublicHandshakeTransition> {
        let message = MlsMessageIn::tls_deserialize_exact(bytes).map_err(mls_error)?;
        if message.tls_serialize_detached().map_err(mls_error)? != bytes {
            return Err(Error::Protocol(
                "public MLSMessage does not round-trip to its exact signed wire".into(),
            ));
        }
        let MlsMessageBodyIn::PublicMessage(message) = message.extract() else {
            return Err(Error::Protocol(
                "public MLS tracker requires PublicMessage Proposal/Commit".into(),
            ));
        };
        if recovery_binding.is_some()
            && (!matches!(message.sender(), Sender::NewMemberCommit)
                || message.content_type() != openmls::prelude::ContentType::Commit)
        {
            return Err(Error::Protocol(
                "recovery gate rejects ordinary or non-Commit senders".into(),
            ));
        }
        let previous_epoch = self.epoch();
        let previous_leaves = self
            .leaves()?
            .into_iter()
            .map(|leaf| (leaf.leaf_index, leaf))
            .collect::<BTreeMap<_, _>>();
        let processed = self
            .public_group
            .process_message(
                self.provider.crypto(),
                ProtocolMessage::PublicMessage(Box::new(message)),
            )
            .map_err(mls_error)?;
        let sender = processed.sender().clone();
        if let Some(binding) = recovery_binding
            && processed.aad() != binding.to_deterministic_cbor()?
        {
            return Err(Error::Protocol(
                "External Commit authenticated_data differs from governance binding".into(),
            ));
        }
        let sender_class = match &sender {
            Sender::Member(_) => MlsProposalSenderClass::Member,
            Sender::External(_) => MlsProposalSenderClass::External,
            Sender::NewMemberProposal => MlsProposalSenderClass::NewMemberProposal,
            Sender::NewMemberCommit => MlsProposalSenderClass::NewMemberCommit,
        };
        let sender_leaf = match &sender {
            Sender::Member(index) => Some(
                previous_leaves
                    .get(&index.u32())
                    .ok_or_else(|| {
                        Error::Protocol("public handshake sender leaf is absent".into())
                    })?
                    .clone(),
            ),
            _ => None,
        };
        match processed.into_content() {
            ProcessedMessageContent::ProposalMessage(proposal)
            | ProcessedMessageContent::ExternalJoinProposalMessage(proposal) => {
                let proposed_leaf = match proposal.proposal() {
                    openmls::prelude::Proposal::Add(add) => Some(add.key_package().leaf_node()),
                    openmls::prelude::Proposal::Update(update) => Some(update.leaf_node()),
                    _ => None,
                };
                if let Some(leaf) = proposed_leaf {
                    let required = crate::group::group_required_capabilities(
                        self.public_group.group_context().extensions(),
                    )?;
                    crate::group::validate_leaf_capability_floor(leaf, &required)?;
                }
                let proposal_ref = proposal
                    .proposal_reference_ref()
                    .tls_serialize_detached()
                    .map_err(mls_error)?;
                let proposal_type = u16::from(proposal.proposal().proposal_type());
                let add_key_package_bytes = match proposal.proposal() {
                    openmls::prelude::Proposal::Add(add) => Some(
                        add.key_package()
                            .tls_serialize_detached()
                            .map_err(mls_error)?,
                    ),
                    _ => None,
                };
                let remove_leaf_index = match proposal.proposal() {
                    openmls::prelude::Proposal::Remove(remove) => Some(remove.removed().u32()),
                    _ => None,
                };
                self.public_group
                    .add_proposal(self.provider.storage(), *proposal)
                    .map_err(mls_error)?;
                Ok(MlsPublicHandshakeTransition::Proposal {
                    proposal_ref,
                    proposal_type,
                    sender_class,
                    sender_leaf,
                    add_key_package_bytes,
                    remove_leaf_index,
                })
            }
            ProcessedMessageContent::StagedCommitMessage(staged) => {
                if matches!(sender, Sender::Member(_)) {
                    let binding = crate::group::decode_group_context_governance_binding(
                        staged.group_context(),
                    )?;
                    if binding.previous_epoch() != self.epoch()
                        || binding.next_epoch() != staged.group_context().epoch().as_u64()
                    {
                        return Err(Error::Protocol(
                            "MLS member Commit failed to refresh governance binding".into(),
                        ));
                    }
                }
                if recovery_binding.is_some()
                    && (staged.queued_proposals().count() != 1
                        || !staged.queued_proposals().all(|proposal| {
                            matches!(
                                proposal.proposal(),
                                openmls::prelude::Proposal::ExternalInit(_)
                            ) && proposal.proposal_or_ref_type()
                                == openmls::prelude::ProposalOrRefType::Proposal
                        }))
                {
                    return Err(Error::Protocol(
                        "recovery External Commit requires exactly one inline ExternalInit".into(),
                    ));
                }
                // OpenMLS StagedCommit::queued_proposals preserves the original
                // Commit.proposals[] order. The parsed MLSMessage above must
                // round-trip to the exact signed input before we use that
                // verified queue as the historical ordinal/body source.
                let mut consumed_proposals = Vec::new();
                for (ordinal, proposal) in staged.queued_proposals().enumerate() {
                    if recovery_binding.is_some()
                        && matches!(
                            proposal.proposal(),
                            openmls::prelude::Proposal::ExternalInit(_)
                        )
                    {
                        continue;
                    }
                    if proposal.proposal_or_ref_type()
                        == openmls::prelude::ProposalOrRefType::Reference
                    {
                        return Err(Error::UnsupportedFeature(
                            "v1 Commit cannot consume a referenced Proposal".to_owned(),
                        ));
                    }
                    let Sender::Member(sender_index) = proposal.sender() else {
                        return Err(Error::UnsupportedFeature(
                            "v1 Commit Proposal sender must be a member".to_owned(),
                        ));
                    };
                    let sender_leaf = previous_leaves
                        .get(&sender_index.u32())
                        .ok_or_else(|| {
                            Error::Protocol("consumed Proposal sender leaf is absent".into())
                        })?
                        .clone();
                    let target_before = match proposal.proposal() {
                        openmls::prelude::Proposal::Add(_)
                        | openmls::prelude::Proposal::PreSharedKey(_)
                        | openmls::prelude::Proposal::GroupContextExtensions(_) => None,
                        openmls::prelude::Proposal::Remove(remove) => Some(
                            previous_leaves
                                .get(&remove.removed().u32())
                                .ok_or_else(|| {
                                    Error::Protocol("removed Proposal target leaf is absent".into())
                                })?
                                .clone(),
                        ),
                        openmls::prelude::Proposal::Update(_) => Some(sender_leaf.clone()),
                        _ => {
                            return Err(Error::UnsupportedFeature(
                                "v1 Commit contains an unsupported Proposal kind".to_owned(),
                            ));
                        }
                    };
                    consumed_proposals.push(MlsVerifiedConsumedProposal {
                        ordinal: u64::try_from(ordinal).map_err(mls_error)?,
                        proposal_ref: proposal
                            .proposal_reference_ref()
                            .tls_serialize_detached()
                            .map_err(mls_error)?,
                        proposal_type: u16::from(proposal.proposal().proposal_type()),
                        proposal_wire: proposal
                            .proposal()
                            .tls_serialize_detached()
                            .map_err(mls_error)?,
                        sender_leaf,
                        target_before,
                        target_after: None,
                    });
                }
                let mut removed = staged
                    .remove_proposals()
                    .map(|p| p.remove_proposal().removed().u32())
                    .collect::<Vec<_>>();
                removed.sort();
                removed.dedup();
                // An Arkret member Commit must refresh 0xF1C0 via one RFC
                // GroupContextExtensions proposal. All other extensions must
                // survive unchanged. Compare the actual proposal queue before
                // merging, not just the leaves that happened to disappear.
                let removal_base = (matches!(sender, Sender::Member(_))
                    && staged.update_path_leaf_node().is_some()
                    && !removed.is_empty()
                    && removed.len() == staged.remove_proposals().count()
                    && staged.queued_proposals().count() == removed.len() + 1
                    && staged.queued_proposals().any(|proposal| {
                        matches!(
                            proposal.proposal(),
                            openmls::prelude::Proposal::GroupContextExtensions(_)
                        )
                    }))
                .then(|| self.public_group.group_context().extensions().clone());
                let mut updated = staged
                    .update_proposals()
                    .filter_map(|p| {
                        if let Sender::Member(index) = p.sender() {
                            Some(index.u32())
                        } else {
                            None
                        }
                    })
                    .collect::<BTreeSet<_>>();
                if staged.update_path_leaf_node().is_some()
                    && let Sender::Member(index) = sender
                {
                    updated.insert(index.u32());
                }
                let mut additions = staged
                    .queued_proposals()
                    .filter_map(|proposal| match proposal.proposal() {
                        openmls::prelude::Proposal::Add(add) => Some((add, proposal)),
                        _ => None,
                    })
                    .map(|(add, proposal)| {
                        Ok((
                            add.key_package()
                                .leaf_node()
                                .tls_serialize_detached()
                                .map_err(mls_error)?,
                            Some(
                                proposal
                                    .proposal_reference_ref()
                                    .tls_serialize_detached()
                                    .map_err(mls_error)?,
                            ),
                        ))
                    })
                    .collect::<Result<Vec<_>>>()?;
                if matches!(sender, Sender::NewMemberCommit) {
                    let path = staged.update_path_leaf_node().ok_or_else(|| {
                        Error::Protocol("external commit omitted its public leaf".into())
                    })?;
                    additions.push((path.tls_serialize_detached().map_err(mls_error)?, None));
                }
                let referenced_proposal_refs = staged
                    .queued_proposals()
                    .filter(|p| {
                        p.proposal_or_ref_type() == openmls::prelude::ProposalOrRefType::Reference
                    })
                    .map(|p| {
                        p.proposal_reference_ref()
                            .tls_serialize_detached()
                            .map_err(mls_error)
                    })
                    .collect::<Result<Vec<_>>>()?;
                let consumed_proposal_refs = staged
                    .queued_proposals()
                    .map(|p| {
                        p.proposal_reference_ref()
                            .tls_serialize_detached()
                            .map_err(mls_error)
                    })
                    .collect::<Result<Vec<_>>>()?;
                self.public_group
                    .merge_commit(self.provider.storage(), *staged)
                    .map_err(mls_error)?;
                if self.epoch()
                    != previous_epoch
                        .checked_add(1)
                        .ok_or_else(|| Error::Protocol("MLS epoch overflow".into()))?
                {
                    return Err(Error::Protocol(
                        "public commit did not advance one epoch".into(),
                    ));
                }
                let mut added_leaves = Vec::new();
                let mut added_leaf_proposal_refs = Vec::new();
                for leaf in self.leaves()? {
                    if !removed.contains(&leaf.leaf_index)
                        && previous_leaves
                            .get(&leaf.leaf_index)
                            .is_some_and(|previous| {
                                previous.actor_id != leaf.actor_id
                                    || previous.signature_key != leaf.signature_key
                            })
                    {
                        return Err(Error::Protocol(
                            "MLS credential or signature-key replacement requires Remove+Add"
                                .into(),
                        ));
                    }
                    let node = self
                        .public_group
                        .leaf(LeafNodeIndex::new(leaf.leaf_index))
                        .ok_or_else(|| Error::Protocol("public leaf disappeared".into()))?;
                    let node_bytes = node.tls_serialize_detached().map_err(mls_error)?;
                    let matches = additions
                        .iter()
                        .filter(|(bytes, _)| bytes == &node_bytes)
                        .collect::<Vec<_>>();
                    if matches.len() > 1 {
                        return Err(Error::Protocol(
                            "multiple staged Adds match one public leaf".into(),
                        ));
                    }
                    if let Some((_, proposal_ref)) = matches.first() {
                        if let Some(proposal_ref) = proposal_ref {
                            added_leaf_proposal_refs.push((leaf.leaf_index, proposal_ref.clone()));
                        }
                        updated.remove(&leaf.leaf_index);
                        added_leaves.push(leaf);
                    }
                }
                if added_leaves.len() != additions.len() {
                    return Err(Error::Protocol(
                        "staged Add proposals do not match installed public leaves".into(),
                    ));
                }
                for proposal in &mut consumed_proposals {
                    match proposal.proposal_type {
                        1 => {
                            let matches = added_leaf_proposal_refs
                                .iter()
                                .filter(|(_, reference)| reference == &proposal.proposal_ref)
                                .collect::<Vec<_>>();
                            if matches.len() != 1 {
                                return Err(Error::Protocol(
                                    "consumed Add has no unique installed leaf".into(),
                                ));
                            }
                            proposal.target_after = Some(
                                added_leaves
                                    .iter()
                                    .find(|leaf| leaf.leaf_index == matches[0].0)
                                    .ok_or_else(|| {
                                        Error::Protocol("installed Add leaf disappeared".into())
                                    })?
                                    .clone(),
                            );
                        }
                        2 => {
                            let before = proposal.target_before.as_ref().ok_or_else(|| {
                                Error::Protocol("Update has no prior target leaf".into())
                            })?;
                            proposal.target_after = Some(
                                self.leaves()?
                                    .into_iter()
                                    .find(|leaf| leaf.leaf_index == before.leaf_index)
                                    .ok_or_else(|| {
                                        Error::Protocol("updated target leaf disappeared".into())
                                    })?,
                            );
                        }
                        _ => {}
                    }
                }
                for index in &removed {
                    updated.remove(index);
                }
                let pure_removals = removal_base.and_then(|mut before| {
                    let governance = openmls::prelude::ExtensionType::Unknown(
                        arkret_models_crypto::MLS_GOVERNANCE_BINDING_EXTENSION_TYPE,
                    );
                    let mut after = self.public_group.group_context().extensions().clone();
                    before.remove(governance)?;
                    after.remove(governance)?;
                    let binding = self.governance_binding().ok()?;
                    (before == after
                        && binding.previous_epoch() == previous_epoch
                        && binding.next_epoch() == self.epoch())
                    .then(|| removed.clone())
                });
                Ok(MlsPublicHandshakeTransition::Commit {
                    pure_removals,
                    sender_class,
                    sender_leaf,
                    previous_epoch,
                    epoch: self.epoch(),
                    consumed_proposal_refs,
                    consumed_proposals,
                    referenced_proposal_refs,
                    removed_leaf_indices: removed,
                    added_leaves,
                    added_leaf_proposal_refs,
                    updated_leaf_indices: updated.into_iter().collect(),
                })
            }
            _ => Err(Error::Protocol(
                "public MLS tracker rejects non-handshake content".into(),
            )),
        }
    }
}
