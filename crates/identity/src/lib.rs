//! Arkret v1 DID identity behavior layer.
//!
//! DID resolution (`did:key` / `did:web` / `did:webvh`, composite + caching),
//! handle-claim challenges, DID key-log records with controller proofs, and the
//! DID-resolver-driven detached-JWS verify pipeline. Depends only on the wire /
//! model / signature data crates and the outbound egress classifier; the
//! umbrella `arkret` crate re-exports this surface under `arkret::identity::*`.

pub mod account_device_signer_evidence;
#[cfg(feature = "extension-realm-actor")]
pub mod realm_actor_control;
#[cfg(feature = "extension-realm-actor")]
pub mod realm_actor_material;
#[cfg(feature = "extension-realm-actor")]
pub use realm_actor_control::*;
#[cfg(feature = "extension-realm-actor")]
pub use realm_actor_material::*;
#[cfg(feature = "extension-agent")]
pub mod agent_authority_evidence;
#[cfg(feature = "extension-contact")]
pub mod contact_authorization;
#[cfg(feature = "extension-contact")]
pub mod contact_producer_identity;
pub mod content_backup_source;
pub mod content_scope_cleanup;
mod error;
pub mod keypackage_claim_receipt;
#[cfg(feature = "extension-realm-actor")]
pub mod managed_actor_authoring;
pub mod mls_join_delegation;
pub mod station_signature;
// DID-P0-B01/B02/B03: verified DID binding value object, its store contract and
// the resolver-free / authority verifier split (`did-usage-and-verification.md`
// §4–§6).
pub mod authority_history;
pub use authority_history::{
    AsyncAuthorityDidHistoryResolver, AuthorityDidHistoryResolver, AuthorityHistoryUnavailable,
};
pub mod binding;
// The canonical §5 binding contracts (evidence receipt, resolver policy
// snapshot, evidence dependencies), so six services stop each inventing their
// own digest inputs.
pub mod binding_digest;
pub mod binding_store;
pub(crate) mod helpers;
pub mod jws;
// Cryptographic genesis-to-current Realm authority-chain verification. It
// lives here, not in a downstream service, because a rule re-implemented per
// repository drifts away from the verifier it is supposed to mirror.
mod endpoint_auth;
pub mod organization_pcr_genesis;
pub mod principal_control;
pub mod realm_authority_chain;
mod records;
pub mod registration_anchor;
mod resolvers;
pub mod service_identity;
pub mod service_resolution_evidence;
pub use endpoint_auth::WebvhEndpointVerifier;
pub mod submission;
pub mod test_material;
#[cfg(test)]
mod tests;
pub mod verifier;
#[cfg(test)]
mod webvh_coverage;

// Data types the identity behavior operates on, re-exported so the umbrella
// `arkret` crate can surface `arkret::identity::*`. Internal shared names the
// modules reach through `use super::*` / `use crate::*`.
pub(crate) use std::collections::BTreeMap;

pub(crate) use arkret_canonical::Timestamp;
pub use arkret_models_identity::primary_handle::{
    DidDocumentSnapshotResolver, HandleIssuerAuthorityClass, HandleIssuerPolicyEntry,
    MentionRender, NoHolderPreferenceResolver, PrimaryHandleSelectInput, SubjectRender,
    claim_digest, render_mention, render_subject, select_primary_handle,
    select_primary_handle_string,
};
pub use arkret_models_identity::{
    DID_WEB_MAX_DOCUMENT_BYTES, HandleAttestation, NormalizedDidDocument, W3cDidDocument,
};
pub(crate) use arkret_wire::{DidUrl, Event, Hash, ProducerEventProof};
// DID-P0-B: flat re-exports of the verified-binding surface, so downstream
// repos consume one shared model (`arkret_identity::VerifiedDidBinding`, or
// `arkret::identity::*` through the umbrella) instead of inventing parallel
// per-service types.
pub use binding::{
    BindingError, DidBindingPurpose, DidBindingStatus, DidFreshnessRiskTier, FreshnessProfile,
    FreshnessRequirement, LimitedTrust, PinState, StaleBehavior, VerifiedDidBinding,
    VerifiedDidBindingDocumentInput, VerifiedDidBindingInput, VerifiedDidBindingKey,
    document_canonical_digest,
};
pub use binding_digest::{
    BASE_RESOLVER_POLICY_PROFILE, DidBindingEvidenceReceipt, DidBindingEvidenceReceiptExt,
    DidBindingMethodProof, DidBindingMethodProofKind, DidBindingWitness, DigestError,
    EVIDENCE_RECEIPT_KIND, EvidenceDependencies, MethodEvidence, RESOLVER_POLICY_SNAPSHOT_KIND,
    ResolverPolicyProfile, ResolverPolicySnapshot, normalize_did_method_prefix, policy_digest,
};
pub use binding_store::{
    AcceptedDidBinding, BindingFreshness, BindingInvalidation, BindingStoreError,
    InMemoryVerifiedDidBindingStore, VerifiedDidBindingStore, binding_freshness_at,
};
pub use error::{IdentityError, Result};
/// Public re-export of the `did:webvh` splitter + outbound SSRF egress guard so
/// downstream crates (e.g. starid) reuse the low-level classifier instead of
/// re-implementing address tables (STA-05-001).
pub use helpers::{DidWebvhUrlError, did_webvh_parts, host_is_safe_for_outbound, ip_is_public};
pub use realm_authority_chain::{
    RealmAuthorityChainError, RealmAuthorityConvergenceError, RealmAuthorityFreshness,
    RealmAuthorityKeyDirectory, RealmAuthorityKeyLookup, RealmAuthorityKeyMap,
    VerifiedHistoricalStreamCommit, VerifiedRealmAuthority, converge_verified_realm_authorities,
    verify_realm_authority_bundle,
};
pub use records::*;
pub use registration_anchor::{
    recover_principal_registration_anchor, validate_principal_registration_anchor,
};
pub use resolvers::*;
pub(crate) use serde::{Deserialize, Serialize};
pub(crate) use serde_json::Value;
pub use service_resolution_evidence::*;
pub use submission::{
    ProducerVerificationContext, PublicationRequest, VerifiedProducerEvent, VerifiedStreamCommit,
    VerifiedSubmission, verify_pcr_genesis_events,
};
pub use verifier::{
    AsyncBindingError, BindingResolveError, BindingResolveRequest, BindingVerifyError,
    DidVerificationRelationship, public_key_material_from_binding,
    public_key_material_from_document, resolve_and_verify_binding,
    resolve_and_verify_binding_async, validate_verification_method_relationship,
    verify_event_proof_with_binding, verify_jws_with_binding, verify_jws_with_document,
    verify_jws_with_document_relationship, verify_native_with_document_relationship,
};

#[cfg(feature = "extension-realm-actor")]
pub mod realm_actor_recovery;
#[cfg(feature = "extension-realm-actor")]
pub use realm_actor_recovery::*;
#[cfg(feature = "extension-realm-actor")]
pub mod realm_actor_content_backup;
#[cfg(feature = "extension-realm-actor")]
pub use realm_actor_content_backup::*;
#[cfg(feature = "native-backup")]
pub mod realm_actor_backup_handover;
#[cfg(feature = "native-backup")]
pub use realm_actor_backup_handover::*;
