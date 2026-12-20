//! Embedded `did:webvh` inception builder, shared by clients and servers.
//!
//! Coland accepts WebVH inception as a protocol DID operation at
//! `/_arkret/root/identity/submit-did-operation`. Coland's embedded WebVH
//! profile requires the client to:
//!
//! 1. derive the cold root keypair and its next-generation pre-rotation commitment,
//! 2. construct the inception webvh log entry with `{SCID}` placeholders (`versionId` is the bare
//!    `{SCID}` placeholder, per DIF did:webvh v1.0),
//! 3. derive the SCID (base58btc sha256-multihash â€” no multibase prefix â€” of the canonical-JCS
//!    skeleton),
//! 4. substitute the SCID and compute `versionId = 1-<entryHash>`, where the entryHash preimage
//!    carries `versionId = <SCID>` (the predecessor anchor) and no `proof`,
//! 5. sign the entry (sans `proof`) under `cryptosuite: eddsa-jcs-2022` with the update key.
//!
//! Principal builders borrow cold root material and never return it. Service
//! builders retain their separate assertion/update key result because a
//! service owns and durably operates both keys.
//!
//! Authoritative history verification is owned by `arkret-identity`; this
//! module still self-validates every proof it constructs and every proof
//! accepted by its public inception validator.
//!
//! HTTP transport (POSTing the prepared operation to coland) deliberately lives
//! outside this crate: this module is pure build + cryptography so clients
//! (codmin / inkson) and servers (coland / coauth) can all share one
//! implementation with no drift.

use std::collections::BTreeSet;

use arkret_canonical::Timestamp;
use arkret_canonical::base64url::base64url_encode;
use arkret_canonical::multibase::decode_ed25519_multibase;
use arkret_models_identity::identity::DidOperationSubmitRequestBody;
use arkret_models_identity::service_identity::{
    CanonicalServiceUrl, ServiceDidEndpoint, ServiceRegistrationKey,
    ServiceWebvhInceptionOperation, service_registration_local_id,
};
use arkret_models_identity::{
    IdentityCreationControlProof, UnsignedIdentityCreationControlProof,
    ValidatedRegistrationAnchor, W3cDidDocument, normalized_did_document_digest,
};
use arkret_wire::{
    Base64UrlString, Did, DidBindingEvidenceKind, DidBindingEvidenceReceipt, DidBindingMethodProof,
    DidBindingMethodProofKind, DidCoreId, DidUrl, Hash, ProtocolSignature,
    RegistrationDidEvidenceDraft, ServiceKind,
};
use ed25519_dalek::{SECRET_KEY_LENGTH, Signer, SigningKey};
use rand_core::Rng;
use serde_json::{Value, json};
use thiserror::Error;
use url::Url;

use super::skeleton::{
    WEBVH_METHOD_VERSION, WebvhInceptionSkeletonInput, build_webvh_inception_skeleton,
    finalize_webvh_scid_substitution, format_webvh_did,
    webvh_entry_hash_preimage as strip_for_hash, webvh_next_key_hash_value, webvh_placeholder_did,
    webvh_scid_preimage,
};
use crate::eddsa_jcs_2022::{
    DataIntegrityProofPurpose, build_eddsa_jcs_2022_proof, verify_eddsa_jcs_2022_proof,
};

/// Errors produced while preparing a `did:webvh` inception entry.
///
/// Only build / cryptography failures live here; transport (HTTP submit) and
/// storage errors stay in the caller (e.g. coauth's `ColandWebvhError`).
#[derive(Debug, Error)]
pub enum WebvhInceptionError {
    #[error("station endpoint is not a valid URL: {0}")]
    InvalidEndpoint(#[from] url::ParseError),
    #[error("station endpoint must include a host with a dot for did:webvh")]
    EndpointHostInvalid,
    #[error("local_id failed normalisation (must be 1-64 ascii [a-z0-9._-])")]
    InvalidLocalId,
    #[error("webvh key fragment failed normalisation")]
    InvalidKeyFragment,
    #[error("computed DID failed SDK validation: {0}")]
    InvalidDid(String),
    #[error("canonical JSON encoding failed: {0}")]
    Canonical(String),
    #[error("webvh proof rejected: {0}")]
    InvalidProof(String),
    #[error("webvh history contains a fork or non-contiguous chain: {0}")]
    HistoryFork(String),
    #[error("webvh DID was deactivated at the requested time")]
    HistoryDeactivated,
    #[error("webvh history has no entry effective at the requested time")]
    HistoryNoVersionAtTime,
    #[error("service registration input is invalid: {0}")]
    InvalidRegistration(String),
}

/// Prepared service inception. Principal inception uses
/// [`PreparedPrincipalInception`] and never exposes a DID-document assertion
/// key or returns cold root material.
///
/// The two `*_seed` fields are DID root key material: `Debug` renders them
/// redacted (mirroring `arkret_crypto::VaultKek`) and both are zeroized on
/// drop so they never leak into logs, backtraces or freed memory.
#[derive(Clone, zeroize::ZeroizeOnDrop)]
pub struct PreparedInception {
    /// The minted DID, e.g.
    /// `did:webvh:Qm...:local.host%3A8080:webvh:01krmccd...`.
    #[zeroize(skip)]
    pub did: String,
    /// The DID-method authority (host or `host%3Aport`). Stored so callers
    /// can sanity-check or reconstruct URLs without re-parsing.
    #[zeroize(skip)]
    pub method_authority: String,
    /// The matching HTTPS authority (`host` or `host:port`).
    #[zeroize(skip)]
    pub https_authority: String,
    /// Normalised webvh `local_id` â€” the URL path segment under
    /// `/webvh/<local_id>/did.json`.
    #[zeroize(skip)]
    pub local_id: String,
    /// `versionTime` recorded on the inception entry (RFC3339).
    #[zeroize(skip)]
    pub version_created_at: String,
    /// `versionId` of the inception entry (`1-<entryHash>`).
    #[zeroize(skip)]
    pub version_id: String,
    /// Final inception webvh log entry, with SCID substituted and proof
    /// attached.
    #[zeroize(skip)]
    pub log_entry: Value,
    /// Typed request body for `ak.root.identity.did_operation.command.submit.v1`.
    #[zeroize(skip)]
    pub submit_body: DidOperationSubmitRequestBody,
    /// Multibase ed25519 **public** key for the DID's verification method.
    #[zeroize(skip)]
    pub did_public_key_multibase: String,
    /// Multibase ed25519 **public** key for `updateKeys[0]`.
    #[zeroize(skip)]
    pub update_public_key_multibase: String,
    /// Multibase ed25519 public key committed by `nextKeyHashes[0]`.
    #[zeroize(skip)]
    pub next_update_public_key_multibase: String,
    /// Bare multihash commitment to `next_update_public_key_multibase`.
    #[zeroize(skip)]
    pub next_update_key_hash: String,
    /// DID + key fragment, e.g. `did:webvh:...#did-key-1`.
    #[zeroize(skip)]
    pub did_key_id: String,
    /// DID + update-key fragment, e.g. `did:webvh:...#update-key-1`.
    #[zeroize(skip)]
    pub update_key_id: String,
    /// Protocol document read URL.
    #[zeroize(skip)]
    pub document_url: String,
    /// Protocol log read URL.
    #[zeroize(skip)]
    pub log_url: String,
    /// 32-byte ed25519 secret seed for the DID key.
    pub did_key_seed: [u8; 32],
    /// 32-byte ed25519 secret seed for the update key â€” caller must persist
    /// this (encrypted) to sign future rotations.
    pub update_key_seed: [u8; 32],
    /// 32-byte ed25519 secret seed for the precommitted next update key.
    pub next_update_key_seed: [u8; 32],
}

#[derive(Clone, Debug, serde::Serialize, serde::Deserialize)]
#[serde(deny_unknown_fields)]
pub struct PreparedPrincipalInception {
    pub did: String,
    pub method_authority: String,
    pub https_authority: String,
    pub local_id: String,
    pub version_created_at: String,
    pub version_id: String,
    pub log_entry: Value,
    pub submit_body: DidOperationSubmitRequestBody,
    pub root_public_key_multibase: String,
    pub root_verification_method: String,
    pub next_root_public_key_multibase: String,
    pub next_root_key_hash: String,
    pub document_url: String,
    pub log_url: String,
}

/// Public facts extracted from a fully validated principal inception.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ValidatedPrincipalInception {
    /// Principal DID declared by the operation wrapper and DID document.
    pub principal_id: DidCoreId,
    /// Canonical digest of the complete typed submit request.
    pub operation_digest: Hash,
    /// Method-native inception versionId.
    pub did_version_id: String,
    /// Canonical method-native inception versionTime.
    pub did_version_time: Timestamp,
    /// Canonical digest of the exact method-native inception log entry.
    pub log_head_digest: Hash,
    /// Digest of the active inception update key bytes.
    pub control_key_digest: Hash,
    /// The method-native identity root selected from `parameters.updateKeys[0]`.
    pub root_public_key_multibase: String,
    /// Exact, validated DID URL verification method that signed entry 0.
    pub root_verification_method: DidUrl,
    /// The single method-native pre-rotation commitment in entry 0.
    pub next_root_key_hash: String,
}

/// One cryptographically verified method-native history state selected at an
/// exact wall-clock instant. The returned document and update key come from the
/// same validated entry; callers must not combine either with current resolve
/// output.
#[derive(Clone, Debug, PartialEq)]
pub struct ValidatedWebvhHistoryPoint {
    pub did: Did,
    pub version_id: String,
    pub version_created_at: Timestamp,
    pub document: Value,
    pub active_update_key_multibase: String,
}

/// Validate a complete `did:webvh` history and select the entry effective at
/// `at`. Hash-chain, pre-rotation commitment and every Data Integrity proof are
/// checked before a point is returned.
pub fn validate_webvh_history_at(
    did: &Did,
    entries: &[Value],
    at: Timestamp,
) -> Result<ValidatedWebvhHistoryPoint, WebvhInceptionError> {
    if did.method() != "webvh" {
        return Err(WebvhInceptionError::InvalidDid(
            "historical verification requires did:webvh".to_owned(),
        ));
    }
    validate_principal_rotation_history(did.as_str(), entries)?;

    let mut previous_time = None;
    let mut selected = None;
    for entry in entries {
        let version_created_at = entry
            .get("versionTime")
            .and_then(Value::as_str)
            .ok_or_else(|| {
                WebvhInceptionError::InvalidProof(
                    "webvh history entry is missing versionTime".to_owned(),
                )
            })?
            .parse::<Timestamp>()
            .map_err(|_| {
                WebvhInceptionError::InvalidProof(
                    "webvh history entry has a non-canonical versionTime".to_owned(),
                )
            })?;
        if previous_time.is_some_and(|previous| version_created_at <= previous) {
            return Err(WebvhInceptionError::HistoryFork(
                "webvh history versionTime is not strictly increasing (fork or reorder)".to_owned(),
            ));
        }
        previous_time = Some(version_created_at);
        if version_created_at <= at {
            selected = Some((entry, version_created_at));
        }
    }

    let (entry, version_created_at) =
        selected.ok_or(WebvhInceptionError::HistoryNoVersionAtTime)?;
    if entry
        .pointer("/parameters/deactivated")
        .and_then(Value::as_bool)
        == Some(true)
    {
        return Err(WebvhInceptionError::HistoryDeactivated);
    }
    let version_id = entry
        .get("versionId")
        .and_then(Value::as_str)
        .expect("validated history entry has versionId")
        .to_owned();
    let active_update_key_multibase = entry
        .pointer("/parameters/updateKeys/0")
        .and_then(Value::as_str)
        .expect("validated history entry has one update key")
        .to_owned();
    let document = entry.get("state").cloned().ok_or_else(|| {
        WebvhInceptionError::InvalidProof(
            "webvh history entry is missing its DID document state".to_owned(),
        )
    })?;
    Ok(ValidatedWebvhHistoryPoint {
        did: did.clone(),
        version_id,
        version_created_at,
        document,
        active_update_key_multibase,
    })
}

/// Validate a complete, signed `did:webvh` entry-0 operation before it is
/// reserved by an Account Authority.
///
/// This validates the wrapper, entry sequence, SCID and entry hash, the
/// method-native `eddsa-jcs-2022` controller proof, the principal document
/// profile, and root-key separation. It never resolves an already-published
/// DID and never selects authority from a DID Document verification method.
pub fn validate_principal_inception_operation(
    request: &DidOperationSubmitRequestBody,
) -> Result<ValidatedPrincipalInception, WebvhInceptionError> {
    request
        .validate()
        .map_err(|error| WebvhInceptionError::InvalidProof(error.to_string()))?;
    if request.did_method != arkret_models_identity::DidMethodName::Webvh
        || request.sequence != Some(1)
        || request.previous_event_digest.is_some()
    {
        return Err(WebvhInceptionError::InvalidProof(
            "identity creation requires a did:webvh entry-0 operation with sequence=1 and no predecessor"
                .to_owned(),
        ));
    }

    let entry = Value::Object(request.operation.clone().into_iter().collect());
    if entry.pointer("/parameters/method").and_then(Value::as_str) != Some(WEBVH_METHOD_VERSION) {
        return Err(WebvhInceptionError::InvalidProof(
            "identity creation requires did:webvh:1.0 parameters".to_owned(),
        ));
    }
    let update_keys = entry
        .pointer("/parameters/updateKeys")
        .and_then(Value::as_array)
        .filter(|keys| keys.len() == 1)
        .ok_or_else(|| {
            WebvhInceptionError::InvalidProof(
                "principal inception must declare exactly one updateKeys root".to_owned(),
            )
        })?;
    let root_public_key_multibase = update_keys[0].as_str().ok_or_else(|| {
        WebvhInceptionError::InvalidProof(
            "principal inception updateKeys[0] must be a string".to_owned(),
        )
    })?;
    if !valid_multibase_key(root_public_key_multibase) {
        return Err(WebvhInceptionError::InvalidProof(
            "principal inception updateKeys[0] must be an Ed25519 multikey".to_owned(),
        ));
    }

    let claimed_scid = entry
        .pointer("/parameters/scid")
        .and_then(Value::as_str)
        .ok_or_else(|| {
            WebvhInceptionError::InvalidProof(
                "principal inception must declare parameters.scid".to_owned(),
            )
        })?;
    let did_scid = request.did.as_str().split(':').nth(2).unwrap_or_default();
    if claimed_scid != did_scid {
        return Err(WebvhInceptionError::InvalidProof(
            "principal inception SCID does not match the wrapper DID".to_owned(),
        ));
    }
    // identity-did.md Â§3.4.4: a published entry MUST NOT retain a literal
    // `{SCID}`. Rejecting it here also keeps the reverse substitution below
    // unambiguous.
    if super::skeleton::webvh_scid_placeholder_present(&entry) {
        return Err(WebvhInceptionError::InvalidProof(
            "principal inception still contains a literal {SCID} placeholder".to_owned(),
        ));
    }
    let skeleton = webvh_scid_preimage(&entry, claimed_scid);
    let derived_scid = sha256_multihash_base58btc(&canonical_bytes(&skeleton)?);
    if derived_scid != claimed_scid {
        return Err(WebvhInceptionError::InvalidProof(
            "principal inception SCID does not match its canonical skeleton".to_owned(),
        ));
    }
    let expected_version_id = format!(
        "1-{}",
        sha256_multihash_base58btc(&canonical_bytes(&strip_for_hash(&entry, claimed_scid))?)
    );
    if entry.get("versionId").and_then(Value::as_str) != Some(expected_version_id.as_str()) {
        return Err(WebvhInceptionError::InvalidProof(
            "principal inception versionId does not match its canonical entry hash".to_owned(),
        ));
    }
    verify_constructed_webvh_proof(&entry).map_err(WebvhInceptionError::InvalidProof)?;
    let did_version_time = entry
        .get("versionTime")
        .and_then(Value::as_str)
        .ok_or_else(|| {
            WebvhInceptionError::InvalidProof(
                "principal inception must declare versionTime".to_owned(),
            )
        })?
        .parse::<Timestamp>()
        .map_err(|_| {
            WebvhInceptionError::InvalidProof(
                "principal inception versionTime must be canonical RFC3339".to_owned(),
            )
        })?;
    let root_verification_method_value = entry
        .pointer("/proof/0/verificationMethod")
        .and_then(Value::as_str)
        .ok_or_else(|| {
            WebvhInceptionError::InvalidProof(
                "principal inception proof must declare verificationMethod".to_owned(),
            )
        })?;
    let root_verification_method = DidUrl::new(root_verification_method_value.to_owned())
        .map_err(|error| WebvhInceptionError::InvalidProof(error.to_owned()))?;
    let next_root_key_hash = entry
        .pointer("/parameters/nextKeyHashes")
        .and_then(Value::as_array)
        .filter(|hashes| hashes.len() == 1)
        .and_then(|hashes| hashes[0].as_str())
        .ok_or_else(|| {
            WebvhInceptionError::InvalidProof(
                "principal inception must declare exactly one next root commitment".to_owned(),
            )
        })?
        .to_owned();
    let state = entry.get("state").ok_or_else(|| {
        WebvhInceptionError::InvalidProof(
            "principal inception must contain a DID document state".to_owned(),
        )
    })?;
    validate_principal_did_document_profile(
        request.did.as_str(),
        state,
        &[root_public_key_multibase],
    )?;
    let operation_digest = Hash::new(
        arkret_canonical::canonical::canonical_sha256(request)
            .map_err(|error| WebvhInceptionError::Canonical(error.to_string()))?,
    )
    .map_err(|error| WebvhInceptionError::Canonical(error.to_string()))?;
    let log_head_digest = Hash::new(
        arkret_canonical::canonical::canonical_sha256(&entry)
            .map_err(|error| WebvhInceptionError::Canonical(error.to_string()))?,
    )
    .map_err(|error| WebvhInceptionError::Canonical(error.to_string()))?;
    let root_key_bytes = decode_ed25519_multibase(root_public_key_multibase)
        .map_err(|error| WebvhInceptionError::InvalidProof(error.to_string()))?;
    let control_key_digest = Hash::new(format!(
        "sha256:{}",
        arkret_canonical::sha256_hex(root_key_bytes)
    ))
    .map_err(|error| WebvhInceptionError::Canonical(error.to_string()))?;

    let principal_id = arkret_wire::project_did_to_core_id(&request.did)
        .map_err(|error| WebvhInceptionError::InvalidDid(error.to_string()))?;
    Ok(ValidatedPrincipalInception {
        principal_id,
        operation_digest,
        did_version_id: expected_version_id,
        did_version_time,
        log_head_digest,
        control_key_digest,
        root_public_key_multibase: root_public_key_multibase.to_owned(),
        root_verification_method,
        next_root_key_hash,
    })
}

#[cfg(test)]
mod historical_verification_tests;

mod registration;
pub use registration::*;
mod organization;
pub use organization::*;
mod principal;
pub use principal::*;
mod rotation;
pub use rotation::*;
mod service;
pub use service::*;
mod validation;
pub use validation::*;
