//! Protocol crypto machine contracts.
//!
//! ## Feature flags
//!
//! * `backup` — pulls in the [`backup`] module: the client-side Argon2id KDF, XChaCha20-Poly1305
//!   AEAD, recovery-key codec, **and** the `ak.schema.key_backup.v1` envelope assembly, its sole
//!   AAD construction and its producer signature. The envelope belongs here rather than with each
//!   calling protocol layer because `key-management.md` §7.2 fixes one AAD construction and one
//!   signing transcript that sealer and opener MUST both run byte-for-byte; a host that assembled
//!   its own envelope would re-derive those byte rules and drift at the first optional member.
//!   Authorization — who may seal or open — does remain with the caller.

#[cfg(feature = "account-data")]
pub mod account_data_crypto;
#[cfg(feature = "aead")]
pub mod aead_nonce;
#[cfg(feature = "backup")]
pub mod backup;
#[cfg(feature = "blob-aead")]
pub mod blob_aead;
#[cfg(feature = "call-recording")]
pub mod call_recording;
#[cfg(feature = "content-history")]
pub mod content_history;
#[cfg(feature = "file-transfer")]
pub mod file_transfer_aead;
#[cfg(feature = "hpke")]
pub mod hpke;
#[cfg(feature = "identity-root")]
pub mod identity_root;
pub mod key_commitment;
#[cfg(feature = "aead")]
pub mod mls_exporter;
#[cfg(feature = "account-data")]
pub mod search_shard;
#[cfg(feature = "secret-share")]
pub mod secret_share;
#[cfg(feature = "sframe")]
pub mod sframe;

mod errors;

// Crate-root re-export preserved from the original module layout.
#[cfg(feature = "aead")]
pub use aead_nonce::*;
pub use errors::*;
#[cfg(feature = "aead")]
pub use mls_exporter::*;

#[cfg(feature = "test-support")]
pub mod test_support;
