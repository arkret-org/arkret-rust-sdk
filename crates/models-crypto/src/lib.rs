//! Arkret v1 crypto domain wire models.
//!
//! Owner of the crypto-domain wire shapes: secret-storage backup envelopes,
//! key claim and distribution DTOs, encrypted event envelopes, and
//! encrypted blob attachment descriptors. Behavior that needs key
//! derivation, signature verification, schema validation, or state
//! reduction lives in the behavior crates; this crate holds data shapes and
//! type-local invariants only.

pub mod account_data;
pub mod artifacts_keys;
mod claim_attestation;
pub use claim_attestation::validate_record as validate_claim_attestation_record;
mod post_join_claim;
pub use arkret_wire::{
    KeyPackageClaimAttestation, MlsJoinAdmissionReceipt, MlsJoinCommitment, MlsJoinReservation,
    MlsJoinSigner,
};
pub mod authority_set_policy;
pub mod content_history;
pub mod current_key_derivations;
pub mod encrypted_attachment;
pub mod encrypted_envelope;
pub mod high_risk_authority_proof;
mod generated {
    pub mod high_risk_authority_proof;
}
pub mod http_bodies;
pub mod key_backup;
pub mod key_backup_operations;
pub mod key_transparency;
pub mod keypackage_capabilities;
pub mod keys;
pub mod mls_envelopes;
pub mod mls_payloads;
pub mod mls_records;
pub mod mls_store_ports;
pub mod protected_payload;
pub mod realm_actor_content_backup;
pub mod realm_owner_transfer;
pub mod recovery_policy;
pub mod recovery_session;
pub mod security_transaction;

pub use account_data::*;
pub use artifacts_keys::*;
pub use authority_set_policy::*;
pub use content_history::*;
pub use current_key_derivations::*;
pub use encrypted_attachment::*;
pub use encrypted_envelope::*;
pub use high_risk_authority_proof::*;
pub use http_bodies::*;
pub use key_backup::*;
pub use key_backup_operations::*;
pub use key_transparency::*;
pub use keypackage_capabilities::*;
pub use keys::*;
pub use mls_envelopes::*;
pub use mls_payloads::*;
pub use mls_records::*;
pub use mls_store_ports::*;
pub use protected_payload::*;
pub use realm_actor_content_backup::*;
pub use realm_owner_transfer::*;
pub use recovery_policy::*;
pub use recovery_session::*;
pub use security_transaction::*;
