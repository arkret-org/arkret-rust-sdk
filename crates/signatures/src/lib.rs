//! Canonical signatures, proof binding and HTTP message signature helpers.

// The single `eddsa-jcs-2022` Data Integrity cryptosuite. Unconditional: the
// did:webvh builders, the resolver, starid and the joint conformance harness
// all sign or verify with it, and only some of them enable `webvh`.
pub mod eddsa_jcs_2022;
pub mod http_signature;
pub mod internal_introspection;
pub mod generated {
    pub mod http_signature_contract;
}
#[cfg(feature = "collaboration")]
pub mod media;
#[cfg(feature = "push-receipt")]
pub mod push_registration_receipt;
#[cfg(feature = "service-identity")]
pub mod service_resolution;

// Detached approval signatures use the same unconditional wire/verifier base.
pub mod approval_signature;
// Detached authority/delivery object signatures. Unconditional: the model is
// `arkret_wire::DetachedObjectSignature` and the authority-commit, snapshot and
// MLS Welcome seams all need it without any model feature.
pub mod detached_object;
pub mod endpoint_auth;
pub use endpoint_auth::reconfirmation;
#[cfg(feature = "content-backup")]
pub mod realm_actor_content_backup;
#[cfg(feature = "content-backup")]
pub mod recovery;
pub mod recovery_policy_approval;

pub use eddsa_jcs_2022::{
    DATA_INTEGRITY_PROOF_TYPE, DataIntegrityProofPurpose, EDDSA_JCS_2022_CRYPTOSUITE,
    EddsaJcs2022Error, build_eddsa_jcs_2022_proof, eddsa_jcs_2022_proof_config,
    eddsa_jcs_2022_signing_input, verify_eddsa_jcs_2022_proof,
};

// Agent key-pairing canonical binding digests. Gated by `collaboration` because
// they validate against the `PublicKey` wire model owned by
// arkret-models-collaboration.
#[cfg(feature = "collaboration")]
pub mod account_status;
#[cfg(feature = "collaboration")]
pub mod agent;
// The gate model depends only on identity data, including offline verifiers.
#[cfg(any(
    feature = "collaboration",
    feature = "service-identity",
    feature = "webvh"
))]
pub mod agent_evidence;
#[cfg(feature = "collaboration")]
pub mod call_invitation;
#[cfg(feature = "collaboration")]
pub mod consent_proxy;
#[cfg(feature = "collaboration")]
pub mod contact_receipt;
#[cfg(feature = "collaboration")]
pub mod contact_trust;
#[cfg(feature = "collaboration")]
mod device_authorization;
#[cfg(feature = "collaboration")]
pub mod device_pairing;
#[cfg(feature = "keypackages")]
pub mod device_projection;
#[cfg(feature = "keypackages")]
pub mod keypackages;

mod native;
pub use native::*;
mod protocol_api;
pub use protocol_api::*;
mod transcript;
pub use transcript::{SignatureFuture, TranscriptSigner, sign_checked, sign_payload_with_provider};

#[cfg(feature = "signer")]
mod signer;
#[cfg(feature = "signer")]
pub use signer::{Ed25519PayloadSigner, verify_ed25519_payload_signature};
#[cfg(feature = "collaboration")]
pub mod realm_invite_link;
