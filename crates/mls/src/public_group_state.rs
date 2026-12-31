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
use openmls_traits::crypto::OpenMlsCrypto as _;
use serde::{Deserialize, Serialize};
use tls_codec::{Deserialize as TlsDeserializeTrait, Serialize as TlsSerializeTrait};

use crate::identity::{decode_leaf_credential, verified_key_package_actor_and_signature_key};
use crate::provider::PrivateProvider;
use crate::{MlsError as Error, Result};

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct MlsPublicEndpointLeaf {
    pub endpoint_bundle_ref: Option<arkret_wire::EndpointBundleRef>,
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
    pub endpoint_bundle_ref: Option<arkret_wire::EndpointBundleRef>,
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
    let (actor_id, signature_key, endpoint_bundle_ref) =
        verified_key_package_actor_and_signature_key(&key_package_bytes, at)?;
    if signature_key.len() != 32 {
        return Err(Error::Protocol(
            "MLS Add KeyPackage leaf signature key is not Ed25519".to_owned(),
        ));
    }
    let leaf_signature_key = Base64UrlString::new(base64url_encode(signature_key))
        .map_err(|error| Error::Protocol(error.to_owned()))?;
    Ok(MlsVerifiedAddProposalLeaf {
        endpoint_bundle_ref,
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
    let provider = PrivateProvider::default();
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

pub(crate) fn author_leaves(group: &PublicGroup) -> Vec<crate::AuthorLeaf> {
    group
        .members()
        .map(|member| {
            let leaf_node_canonical_bytes = group
                .leaf(member.index)
                .expect("member iterator only yields occupied LeafNodes")
                .tls_serialize_detached()
                .expect("verified RFC 9420 LeafNode serializes canonically");
            let credential =
                if member.credential.credential_type() == openmls::prelude::CredentialType::Basic {
                    crate::AuthorLeafCredential::Basic {
                        // Author verification is byte-exact. Principal
                        // ownership comes from the verified group-local leaf
                        // binding, not from reinterpretation of these bytes.
                        identity: member.credential.serialized_content().to_vec(),
                    }
                } else {
                    crate::AuthorLeafCredential::Other {
                        credential_type: format!("{:?}", member.credential.credential_type()),
                    }
                };
            crate::AuthorLeaf {
                leaf_index: member.index.u32(),
                credential,
                signature_key: member.signature_key,
                leaf_node_canonical_bytes,
            }
        })
        .collect()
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
                endpoint_bundle_ref: crate::identity::endpoint_bundle_ref(node)?,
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
    provider: PrivateProvider,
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
    #[cfg(feature = "roster-authority")]
    pub(crate) fn active_author_leaves(&self) -> Vec<crate::AuthorLeaf> {
        author_leaves(&self.public_group)
    }
    pub fn leaves(&self) -> Result<Vec<MlsPublicEndpointLeaf>> {
        public_leaves(&self.public_group)
    }
    /// Longest occupied RFC 9420 LeafNode, including its credential, capabilities,
    /// extensions and signature. Callers reserve additional space for the commit
    /// source parent hash and vector prefix growth separately.
    pub fn largest_occupied_leaf_bytes(&self) -> Result<u64> {
        let mut largest = 0;
        for member in self.public_group.members() {
            let node = self
                .public_group
                .leaf(member.index)
                .ok_or_else(|| Error::Protocol("missing occupied MLS leaf".into()))?;
            let bytes = node.tls_serialize_detached().map_err(mls_error)?;
            largest = largest.max(bytes.len() as u64);
        }
        if largest == 0 {
            return Err(Error::Protocol("empty MLS cleanup cut".into()));
        }
        Ok(largest)
    }

    /// Derive the tree dimensions from this verified transition. The RFC
    /// tree encoding trims trailing blank nodes. Preserve sparse leaf indices.
    pub fn cleanup_cut(
        &self,
        all_submitters: crate::MlsRemovalSkeleton,
    ) -> Result<crate::MlsCleanupCut> {
        let mut occupied = 0u64;
        let mut width = 0u64;
        for member in self.public_group.members() {
            occupied += 1;
            width = width.max(u64::from(member.index.u32()) + 1);
        }
        if occupied == 0 {
            return Err(Error::Protocol("empty MLS cleanup cut".into()));
        }
        Ok(crate::MlsCleanupCut {
            slots: width.next_power_of_two(),
            occupied,
            tree_bytes: self.ratchet_tree_bytes()?.len() as u64,
            all_submitters,
        })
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
        let provider = PrivateProvider::default();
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
}

mod handshake;
