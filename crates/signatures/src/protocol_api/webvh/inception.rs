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

/// Verify the account-binding control proof against an already authenticated
/// registration anchor.
///
/// The caller derives the anchor once through the single adapter dispatch and
/// passes the result here, so this verifier never re-parses method-native
/// material and never selects a root key of its own. `proof_kind` must name the
/// derivation the anchor's branch actually used.
pub fn verify_identity_creation_control_proof(
    anchor: &ValidatedRegistrationAnchor,
    proof: &IdentityCreationControlProof,
) -> Result<(), WebvhInceptionError> {
    if proof.proof_kind.registration_anchor_kind() != anchor.anchor_kind
        || proof.principal_id != anchor.principal_id
        || proof.did != anchor.did
        || proof.registration_anchor_digest != anchor.registration_anchor_digest
        || proof.did_version_id != anchor.did_version_id
        || proof.control_key_digest != anchor.control_key_digest
        || proof.verification_key_multibase != anchor.root_public_key_multibase
    {
        return Err(WebvhInceptionError::InvalidProof(
            "identity-creation proof does not match the reserved registration anchor".to_owned(),
        ));
    }
    let signing_bytes = proof
        .canonical_signing_bytes()
        .map_err(|error| WebvhInceptionError::Canonical(error.to_string()))?;
    let public_key = crate::proof::PublicKeyMaterial::Ed25519Multibase {
        value: anchor.root_public_key_multibase.clone(),
    };
    if !crate::proof::verify_detached_ed25519_signature(
        &public_key,
        &signing_bytes,
        &proof.signature,
    ) {
        return Err(WebvhInceptionError::InvalidProof(
            "identity-creation control signature is invalid".to_owned(),
        ));
    }
    Ok(())
}

pub fn verify_account_registration_control_proof(
    anchor: &ValidatedRegistrationAnchor,
    proof: &arkret_models_identity::AccountRegistrationControlProof,
) -> Result<(), WebvhInceptionError> {
    if proof.verification_method != anchor.root_verification_method
        || proof.principal_id != anchor.principal_id
        || proof.did != anchor.did
        || proof.registration_anchor_digest != anchor.registration_anchor_digest
        || proof.did_version_id != anchor.did_version_id
        || proof.control_key_digest != anchor.control_key_digest
    {
        return Err(WebvhInceptionError::InvalidProof(
            "account-registration proof does not match the reserved registration anchor".to_owned(),
        ));
    }
    let signing_bytes = proof
        .canonical_signing_bytes()
        .map_err(|error| WebvhInceptionError::Canonical(error.to_string()))?;
    let public_key = crate::proof::PublicKeyMaterial::Ed25519Multibase {
        value: anchor.root_public_key_multibase.clone(),
    };
    if !crate::proof::verify_detached_ed25519_signature(
        &public_key,
        &signing_bytes,
        &proof.signature,
    ) {
        return Err(WebvhInceptionError::InvalidProof(
            "account-registration control signature is invalid".to_owned(),
        ));
    }
    Ok(())
}

/// Verify the independent evidence signature against the validated terminal key.
pub fn verify_registration_did_evidence_draft(
    validated: &ValidatedRegistrationAnchor,
    draft: &RegistrationDidEvidenceDraft,
) -> Result<(), WebvhInceptionError> {
    draft
        .validate_shape()
        .map_err(|e| WebvhInceptionError::InvalidProof(e.to_string()))?;
    if draft.principal_id != validated.principal_id
        || draft.did != validated.did
        || draft.adapter_version != WEBVH_METHOD_VERSION
        || draft.version_id != validated.did_version_id
        || draft.method_history_head != validated.method_history_head.as_str()
        || draft.control_key_digest != validated.control_key_digest
        || draft.method_evidence != validated.method_evidence
    {
        return Err(WebvhInceptionError::InvalidProof(
            "registration evidence differs from the verified terminal anchor".into(),
        ));
    }
    let key = crate::proof::PublicKeyMaterial::Ed25519Multibase {
        value: validated.root_public_key_multibase.clone(),
    };
    let signing_bytes = draft
        .canonical_control_proof_signing_bytes()
        .map_err(|error| WebvhInceptionError::Canonical(error.to_string()))?;
    crate::proof::verify_detached_jws_over(&draft.control_proof.jws, &signing_bytes, &key)
        .map_err(|error| {
            WebvhInceptionError::InvalidProof(format!(
                "registration DID evidence control JWS is invalid: {error}"
            ))
        })?;
    Ok(())
}

/// Verify the dedicated frozen registration-evidence proof against the exact
/// method-native inception operation. This never performs current resolution.
fn verify_inception_evidence_draft(
    request: &DidOperationSubmitRequestBody,
    draft: &RegistrationDidEvidenceDraft,
) -> Result<ValidatedPrincipalInception, WebvhInceptionError> {
    draft
        .validate_shape()
        .map_err(|error| WebvhInceptionError::InvalidProof(error.to_string()))?;
    let validated = validate_principal_inception_operation(request)?;
    let entry = Value::Object(request.operation.clone().into_iter().collect());
    let document = entry.get("state").ok_or_else(|| {
        WebvhInceptionError::InvalidProof(
            "registration evidence operation has no DID document state".to_owned(),
        )
    })?;
    let document: W3cDidDocument = serde_json::from_value(document.clone())
        .map_err(|error| WebvhInceptionError::Canonical(error.to_string()))?;
    let document_digest = normalized_did_document_digest(&document)
        .map_err(|error| WebvhInceptionError::Canonical(error.to_string()))?;
    let empty_witness_proofs_digest = Hash::new(
        arkret_canonical::canonical::canonical_sha256(&Vec::<Value>::new())
            .map_err(|error| WebvhInceptionError::Canonical(error.to_string()))?,
    )
    .map_err(|error| WebvhInceptionError::Canonical(error.to_string()))?;
    let method_proof = draft.method_evidence.method_proofs.first();
    if draft.principal_id != validated.principal_id
        || draft.did != request.did
        || draft.adapter_version != WEBVH_METHOD_VERSION
        || draft.version_id != validated.did_version_id
        || draft.method_history_head != validated.log_head_digest.as_str()
        || draft.control_key_digest != validated.control_key_digest
        || draft.method_evidence.method != "webvh"
        || draft.method_evidence.document_digest != document_digest
        || draft.method_evidence.method_proofs.len() != 1
        || method_proof.is_none_or(|proof| {
            proof.history_head != validated.log_head_digest.as_str()
                || !proof.witnesses.is_empty()
                || proof.witness_proofs_digest != empty_witness_proofs_digest
        })
    {
        return Err(WebvhInceptionError::InvalidProof(
            "registration DID evidence does not match the accepted inception operation".to_owned(),
        ));
    }
    let key = crate::proof::PublicKeyMaterial::Ed25519Multibase {
        value: validated.root_public_key_multibase.clone(),
    };
    let signing_bytes = draft
        .canonical_control_proof_signing_bytes()
        .map_err(|error| WebvhInceptionError::Canonical(error.to_string()))?;
    crate::proof::verify_detached_jws_over(&draft.control_proof.jws, &signing_bytes, &key)
        .map_err(|error| {
            WebvhInceptionError::InvalidProof(format!(
                "registration DID evidence control JWS is invalid: {error}"
            ))
        })?;
    Ok(validated)
}

/// Sign the terminal evidence of an independently verified registration anchor.
/// The active method key and all witness records are pinned by the anchor.
pub fn sign_verified_registration_did_evidence_draft(
    anchor: &ValidatedRegistrationAnchor,
    created_at: Timestamp,
    root_seed: &[u8; SECRET_KEY_LENGTH],
) -> Result<RegistrationDidEvidenceDraft, WebvhInceptionError> {
    let mut draft = RegistrationDidEvidenceDraft {
        principal_id: anchor.principal_id.clone(),
        did: anchor.did.clone(),
        adapter_version: WEBVH_METHOD_VERSION.to_owned(),
        version_id: anchor.did_version_id.clone(),
        method_history_head: anchor.method_history_head.to_string(),
        control_key_digest: anchor.control_key_digest.clone(),
        method_evidence: anchor.method_evidence.clone(),
        control_proof: ProtocolSignature {
            verification_method: DidUrl::new(format!("{}#registration-root", anchor.did))
                .map_err(|error| WebvhInceptionError::InvalidDid(error.to_owned()))?,
            created_at,
            jws: "AA..AA".to_owned(),
        },
    };
    let signing_bytes = draft
        .canonical_control_proof_signing_bytes()
        .map_err(|error| WebvhInceptionError::Canonical(error.to_string()))?;
    draft.control_proof.jws =
        crate::jws::sign_jws_ed25519(&signing_bytes, &SigningKey::from_bytes(root_seed))
            .map_err(WebvhInceptionError::InvalidProof)?;
    verify_registration_did_evidence_draft(anchor, &draft)?;
    Ok(draft)
}

/// Build and sign the dedicated historical registration-evidence draft from
/// the exact inception operation. The returned object deliberately has no
/// `accepted_at`; the Account Authority assigns that after registry acceptance.
pub fn sign_registration_did_evidence_draft(
    request: &DidOperationSubmitRequestBody,
    created_at: Timestamp,
    root_seed: &[u8; SECRET_KEY_LENGTH],
) -> Result<RegistrationDidEvidenceDraft, WebvhInceptionError> {
    let validated = validate_principal_inception_operation(request)?;
    let entry = Value::Object(request.operation.clone().into_iter().collect());
    if entry
        .pointer("/parameters/witness")
        .is_some_and(|value| !value.as_object().is_some_and(serde_json::Map::is_empty))
    {
        return Err(WebvhInceptionError::InvalidProof(
            "witnessed inception requires a verified registration anchor".into(),
        ));
    }
    let document = entry.get("state").ok_or_else(|| {
        WebvhInceptionError::InvalidProof(
            "registration evidence operation has no DID document state".to_owned(),
        )
    })?;
    let document: W3cDidDocument = serde_json::from_value(document.clone())
        .map_err(|error| WebvhInceptionError::Canonical(error.to_string()))?;
    let document_digest = normalized_did_document_digest(&document)
        .map_err(|error| WebvhInceptionError::Canonical(error.to_string()))?;
    let witness_proofs_digest = Hash::new(
        arkret_canonical::canonical::canonical_sha256(&Vec::<Value>::new())
            .map_err(|error| WebvhInceptionError::Canonical(error.to_string()))?,
    )
    .map_err(|error| WebvhInceptionError::Canonical(error.to_string()))?;
    let verification_method = DidUrl::new(format!("{}#registration-root", request.did))
        .map_err(|error| WebvhInceptionError::InvalidDid(error.to_owned()))?;
    let mut draft = RegistrationDidEvidenceDraft {
        principal_id: validated.principal_id,
        did: request.did.clone(),
        adapter_version: WEBVH_METHOD_VERSION.to_owned(),
        method_history_head: validated.log_head_digest.to_string(),
        version_id: validated.did_version_id,
        control_key_digest: validated.control_key_digest,
        method_evidence: DidBindingEvidenceReceipt {
            kind: DidBindingEvidenceKind::AkDidBindingEvidenceV1,
            method: "webvh".to_owned(),
            document_digest,
            method_proofs: vec![DidBindingMethodProof {
                kind: DidBindingMethodProofKind::WebvhLog,
                history_head: validated.log_head_digest.to_string(),
                witnesses: Vec::new(),
                witness_proofs_digest,
            }],
        },
        control_proof: ProtocolSignature {
            verification_method,
            created_at,
            jws: "AA..AA".to_owned(),
        },
    };
    let signing_bytes = draft
        .canonical_control_proof_signing_bytes()
        .map_err(|error| WebvhInceptionError::Canonical(error.to_string()))?;
    let signing_key = SigningKey::from_bytes(root_seed);
    draft.control_proof.jws = crate::jws::sign_jws_ed25519(&signing_bytes, &signing_key)
        .map_err(WebvhInceptionError::InvalidProof)?;
    verify_inception_evidence_draft(request, &draft)?;
    Ok(draft)
}

/// Sign an identity-creation control transcript with a borrowed cold root.
/// The caller remains responsible for zeroizing and never persisting the seed.
pub fn sign_identity_creation_control_proof(
    proof: UnsignedIdentityCreationControlProof,
    root_seed: &[u8; SECRET_KEY_LENGTH],
) -> Result<IdentityCreationControlProof, WebvhInceptionError> {
    let signing_bytes = proof
        .canonical_signing_bytes()
        .map_err(|error| WebvhInceptionError::Canonical(error.to_string()))?;
    let signature = SigningKey::from_bytes(root_seed).sign(&signing_bytes);
    let signature = Base64UrlString::new(base64url_encode(signature.to_bytes()))
        .map_err(|error| WebvhInceptionError::Canonical(error.to_owned()))?;
    proof
        .attach_signature(signature)
        .map_err(|error| WebvhInceptionError::Canonical(error.to_string()))
}

/// Inputs for one canonical principal root rotation. `previous_entries` must
/// be the complete, ordered log through the current head so the builder can
/// enforce the permanent no-reuse rule across every activated root.
pub struct PrincipalRotationInput<'a> {
    pub did: &'a str,
    pub local_id: &'a str,
    pub previous_entries: &'a [Value],
    pub version_created_at: Timestamp,
    pub current_root_seed: &'a [u8; SECRET_KEY_LENGTH],
    pub next_root_public_key_multibase: &'a str,
    pub state: &'a Value,
}

/// Canonical principal WebVH rotation operation ready for protocol submit.
/// No root secret is returned or retained.
#[derive(Clone, Debug)]
pub struct PreparedPrincipalRotation {
    pub did: String,
    pub local_id: String,
    pub version_created_at: String,
    pub previous_version_id: String,
    pub version_id: String,
    pub log_entry: Value,
    pub submit_body: DidOperationSubmitRequestBody,
    pub current_root_public_key_multibase: String,
    pub current_root_verification_method: String,
    pub next_root_public_key_multibase: String,
    pub next_root_key_hash: String,
}

/// Inputs for one method-native same-SCID WebVH relocation successor. The
/// preceding log must be complete through `current_did`, and its terminal
/// predecessor effective state must have `portable=true`.
pub struct WebvhRelocationInput<'a> {
    pub current_did: &'a str,
    pub target_did: &'a str,
    pub previous_entries: &'a [Value],
    pub version_created_at: Timestamp,
    pub current_update_seed: &'a [u8; SECRET_KEY_LENGTH],
    pub next_update_public_key_multibase: &'a str,
    /// Complete successor DID Document. Its `id` must equal `target_did` and
    /// `alsoKnownAs` must contain `current_did`.
    pub state: &'a Value,
}

/// Canonical n+1 rename entry ready for submission to the current owner.
#[derive(Clone, Debug)]
pub struct PreparedWebvhRelocation {
    pub predecessor_did: String,
    pub did: String,
    pub version_created_at: String,
    pub previous_version_id: String,
    pub version_id: String,
    pub log_entry: Value,
    pub submit_body: DidOperationSubmitRequestBody,
    pub current_update_public_key_multibase: String,
    pub current_update_verification_method: String,
    pub next_update_public_key_multibase: String,
    pub next_update_key_hash: String,
}

impl std::fmt::Debug for PreparedInception {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("PreparedInception")
            .field("did", &self.did)
            .field("method_authority", &self.method_authority)
            .field("https_authority", &self.https_authority)
            .field("local_id", &self.local_id)
            .field("version_created_at", &self.version_created_at)
            .field("version_id", &self.version_id)
            .field("log_entry", &self.log_entry)
            .field("submit_body", &self.submit_body)
            .field("did_public_key_multibase", &self.did_public_key_multibase)
            .field(
                "update_public_key_multibase",
                &self.update_public_key_multibase,
            )
            .field(
                "next_update_public_key_multibase",
                &self.next_update_public_key_multibase,
            )
            .field("next_update_key_hash", &self.next_update_key_hash)
            .field("did_key_id", &self.did_key_id)
            .field("update_key_id", &self.update_key_id)
            .field("document_url", &self.document_url)
            .field("log_url", &self.log_url)
            .field("did_key_seed", &"<redacted>")
            .field("update_key_seed", &"<redacted>")
            .field("next_update_key_seed", &"<redacted>")
            .finish()
    }
}

impl PreparedInception {
    /// Convert the prepared log entry into the closed service-registration
    /// wire type. This is the only supported bridge from the WebVH builder's
    /// internal JSON construction to the Provider contract.
    pub fn service_registration_operation(
        &self,
    ) -> Result<ServiceWebvhInceptionOperation, WebvhInceptionError> {
        serde_json::from_value(self.log_entry.clone()).map_err(|error| {
            WebvhInceptionError::InvalidRegistration(format!(
                "prepared WebVH entry does not match the service-registration schema: {error}"
            ))
        })
    }
}

/// Inputs to a client-authored principal inception. The caller must derive
/// `root_seed` and `next_root_public_key_multibase` from the same confirmed
/// recovery secret before publishing the result.
pub struct PrincipalInceptionInput<'a> {
    /// WebVH Provider base endpoint. Drives the DID method authority and may
    /// differ from the Station published in the DID document.
    pub provider_endpoint: &'a Url,
    /// Coland's public base endpoint. Drives the in-document
    /// `serviceEndpoint` and the `also_known_as` reverse-link surface.
    pub principal_endpoint: &'a Url,
    /// Stable per-user identifier â€” typically the user's ULID lower-cased.
    /// Validated against the canonical embedded-provider local-id profile.
    pub local_id: &'a str,
    /// Optional `alsoKnownAs` entries (e.g. the user's `@handle@host`).
    pub also_known_as: &'a [String],
    /// `versionTime` for the inception entry. Coland requires RFC3339.
    pub version_created_at: Timestamp,
    pub root_seed: &'a [u8; SECRET_KEY_LENGTH],
    pub next_root_public_key_multibase: &'a str,
    /// Optional method-native did:webvh v1.0 witness policy.
    pub witness_policy: Option<&'a arkret_models_identity::DidWebvhWitnessPolicy>,
}

/// Separate publication ceremony for an externally controlled organization.
/// This prepares method history only; it grants no local registration or Realm authority.
pub struct OrganizationInceptionInput<'a> {
    pub provider_endpoint: &'a Url,
    pub local_id: &'a str,
    pub version_created_at: Timestamp,
    pub root_seed: &'a [u8; SECRET_KEY_LENGTH],
    pub next_root_public_key_multibase: &'a str,
    pub control_public_key: &'a [u8; 32],
}

/// Inputs for the controller-authored, PCR-independent inception of a managed
/// Agent DID. The inception commits only the controller delegation; the PCR
/// binding is added by a later, precommitted WebVH update.
pub struct AgentInceptionInput<'a> {
    pub principal_endpoint: &'a Url,
    pub local_id: &'a str,
    pub controller_principal_id: &'a DidCoreId,
    pub version_created_at: Timestamp,
    pub root_seed: &'a [u8; SECRET_KEY_LENGTH],
    pub next_root_public_key_multibase: &'a str,
}

/// Independent Applet-managed Principal history and operational controller key.
pub struct RealmActorInceptionInput<'a> {
    pub principal_endpoint: &'a Url,
    pub local_id: &'a str,
    pub version_created_at: Timestamp,
    pub root_seed: &'a [u8; SECRET_KEY_LENGTH],
    pub next_root_public_key_multibase: &'a str,
    pub controller_public_key: &'a [u8; 32],
    /// Independently generated archive X25519 public key. Its private half is
    /// retained by the manager archive vault, never the daily controller.
    pub content_backup_public_key: &'a [u8; 32],
}

/// Inputs for the first Agent DID update, published only after the
/// controller-authored PCR create has been accepted and its Realm id exists.
pub struct AgentBindingUpdateInput<'a> {
    pub did: &'a str,
    pub local_id: &'a str,
    pub previous_entries: &'a [Value],
    pub version_created_at: Timestamp,
    pub current_root_seed: &'a [u8; SECRET_KEY_LENGTH],
    pub next_root_public_key_multibase: &'a str,
    pub controller_principal_id: &'a DidCoreId,
    pub principal_control_realm_id: &'a arkret_wire::RealmId,
    pub requested_scope_digest: &'a Hash,
}

/// Inputs for a client-authored WebVH inception. The client supplies the DID
/// and update public keys plus the signed log proof; the server reconstructs
/// the exact inception entry, verifies the proof locally, and submits the typed
/// DID operation to coland.
pub struct SuppliedPrincipalInceptionInput<'a> {
    pub principal_endpoint: &'a Url,
    pub local_id: &'a str,
    pub also_known_as: &'a [String],
    pub version_created_at: &'a str,
    pub root_public_key_multibase: &'a str,
    pub next_root_public_key_multibase: &'a str,
    pub proof: Value,
}

#[derive(Debug, Clone)]
pub struct SubmittedInception {
    pub did: String,
    pub local_id: String,
    pub version_id: String,
    pub submit_body: DidOperationSubmitRequestBody,
    pub root_verification_method: String,
    pub root_public_key_multibase: String,
    pub next_root_public_key_multibase: String,
    pub next_root_key_hash: String,
    pub key_log_head: String,
    pub document_url: String,
    pub log_url: String,
    pub provider_id: String,
    pub did_document: Value,
    pub did_log: Vec<Value>,
}

/// Prepare a principal `did:webvh` inception entry using a borrowed cold root
/// seed and a caller-supplied next-generation public commitment.
pub fn prepare_principal_inception(
    input: &PrincipalInceptionInput<'_>,
) -> Result<PreparedPrincipalInception, WebvhInceptionError> {
    prepare_principal_inception_with_portability(input, false)
}

/// Publish an organization with an operational control key independent of its
/// native update keys. Registration is a separate challenge-bound ceremony.
pub fn prepare_organization_inception(
    input: &OrganizationInceptionInput<'_>,
) -> Result<PreparedPrincipalInception, WebvhInceptionError> {
    let control_key = encode_ed25519_pubkey_multibase(input.control_public_key);
    prepare_identity_inception(
        input.provider_endpoint,
        input.provider_endpoint,
        input.local_id,
        &[],
        input.version_created_at,
        input.root_seed,
        input.next_root_public_key_multibase,
        None,
        false,
        |did, _endpoint| {
            let method = format!("{did}#organization-control");
            Ok(json!({
                "@context": ["https://www.w3.org/ns/did/v1"], "id": did,
                "verificationMethod": [{"id": method, "type": "Multikey",
                    "controller": did, "publicKeyMultibase": control_key}],
                "authentication": [method], "capabilityInvocation": [method],
            }))
        },
        |did, document, roots| {
            let encoded = serde_json::to_string(document)
                .map_err(|error| WebvhInceptionError::Canonical(error.to_string()))?;
            if roots.iter().any(|root| encoded.contains(*root))
                || document.get("id").and_then(Value::as_str) != Some(did)
            {
                return Err(WebvhInceptionError::InvalidProof(
                    "organization control must be independent from history update keys".into(),
                ));
            }
            Ok(())
        },
    )
}

/// Prepare the PCR-independent Agent DID inception. The returned
/// operation is signed by controller-owned key material and contains no PCR
/// Realm id, so its accepted history head can safely be committed by create.
pub fn prepare_agent_inception(
    input: &AgentInceptionInput<'_>,
) -> Result<PreparedPrincipalInception, WebvhInceptionError> {
    prepare_identity_inception(
        input.principal_endpoint,
        input.principal_endpoint,
        input.local_id,
        &[],
        input.version_created_at,
        input.root_seed,
        input.next_root_public_key_multibase,
        None,
        false,
        |did, service_endpoint| {
            agent_document_value(did, service_endpoint, input.controller_principal_id, None)
        },
        validate_agent_did_document_profile,
    )
}

/// Prepare an Applet-managed Principal with its own operational controller
/// method. The method key is separate from both native history update keys;
/// neither an Agent delegation nor a Device is created by this inception.
pub fn prepare_realm_actor_inception(
    input: &RealmActorInceptionInput<'_>,
) -> Result<PreparedPrincipalInception, WebvhInceptionError> {
    let controller_key = encode_ed25519_pubkey_multibase(input.controller_public_key);
    arkret_models_crypto::validate_native_archive_recipient_public_key(&base64url_encode(
        input.content_backup_public_key,
    ))
    .map_err(|error| WebvhInceptionError::InvalidProof(error.to_string()))?;
    let mut archive_multikey = vec![0xec, 0x01];
    archive_multikey.extend_from_slice(input.content_backup_public_key);
    let archive_multikey = arkret_canonical::encode_multibase_base58btc(archive_multikey);
    prepare_identity_inception(
        input.principal_endpoint,
        input.principal_endpoint,
        input.local_id,
        &[],
        input.version_created_at,
        input.root_seed,
        input.next_root_public_key_multibase,
        None,
        true,
        |did, _endpoint| {
            let method = format!("{did}#managed-controller");
            let archive_method = format!("{did}#content-backup");
            Ok(json!({
                "@context": ["https://www.w3.org/ns/did/v1"],
                "id": did,
                "verificationMethod": [{"id": method, "type": "Multikey", "controller": did,
                    "publicKeyMultibase": controller_key},
                    {"id":archive_method,"type":"Multikey","controller":did,"publicKeyMultibase":archive_multikey}],
                "keyAgreement": [archive_method],
                "authentication": [method],
                "assertionMethod": [method],
                "alsoKnownAs": [],
            }))
        },
        |did, document, roots| {
            let encoded = serde_json::to_string(document)
                .map_err(|error| WebvhInceptionError::Canonical(error.to_string()))?;
            if roots.iter().any(|root| encoded.contains(*root))
                || document.get("id").and_then(Value::as_str) != Some(did)
            {
                return Err(WebvhInceptionError::InvalidProof(
                    "managed Principal controller must be independent from history update keys"
                        .into(),
                ));
            }
            Ok(())
        },
    )
}

/// Prepare a principal inception whose initial effective state permits a later
/// method-native same-SCID relocation.
pub fn prepare_portable_principal_inception(
    input: &PrincipalInceptionInput<'_>,
) -> Result<PreparedPrincipalInception, WebvhInceptionError> {
    prepare_principal_inception_with_portability(input, true)
}

fn prepare_principal_inception_with_portability(
    input: &PrincipalInceptionInput<'_>,
    portable: bool,
) -> Result<PreparedPrincipalInception, WebvhInceptionError> {
    prepare_identity_inception(
        input.provider_endpoint,
        input.principal_endpoint,
        input.local_id,
        input.also_known_as,
        input.version_created_at,
        input.root_seed,
        input.next_root_public_key_multibase,
        input.witness_policy,
        portable,
        |did, service_endpoint| {
            principal_document_value(did, input.also_known_as, service_endpoint)
        },
        validate_principal_did_document_profile,
    )
}

#[allow(clippy::too_many_arguments)]
fn prepare_identity_inception<F, V>(
    provider_endpoint: &Url,
    principal_endpoint: &Url,
    local_id: &str,
    _also_known_as: &[String],
    version_time_value: Timestamp,
    root_seed: &[u8; SECRET_KEY_LENGTH],
    next_root_public_key_multibase: &str,
    witness_policy: Option<&arkret_models_identity::DidWebvhWitnessPolicy>,
    portable: bool,
    document_builder: F,
    document_validator: V,
) -> Result<PreparedPrincipalInception, WebvhInceptionError>
where
    F: FnOnce(&str, &str) -> Result<Value, WebvhInceptionError>,
    V: Fn(&str, &Value, &[&str]) -> Result<(), WebvhInceptionError>,
{
    let (method_authority, https_authority) = authority_pair(provider_endpoint)?;
    let local_id = normalize_local_id(local_id).ok_or(WebvhInceptionError::InvalidLocalId)?;
    let root_signing = SigningKey::from_bytes(root_seed);
    let root_public_key_multibase =
        encode_ed25519_pubkey_multibase(&root_signing.verifying_key().to_bytes());
    validate_principal_key_separation(&root_public_key_multibase, next_root_public_key_multibase)?;
    let next_root_key_hash = webvh_next_key_hash(next_root_public_key_multibase)?;
    let placeholder_did = webvh_placeholder_did(&method_authority, &local_id);
    let service_endpoint = CanonicalServiceUrl::canonicalize(principal_endpoint.as_str())
        .map_err(|error| WebvhInceptionError::InvalidProof(error.to_string()))?;
    let version_created_at = version_time_value
        .utc_datetime()
        .strftime("%Y-%m-%dT%H:%M:%SZ")
        .to_string();
    let document_skeleton = document_builder(&placeholder_did, service_endpoint.as_str())?;
    document_validator(
        &placeholder_did,
        &document_skeleton,
        &[
            root_public_key_multibase.as_str(),
            next_root_public_key_multibase,
        ],
    )?;
    let witness = witness_policy
        .map(|policy| {
            policy
                .parameter_value()
                .map_err(|error| WebvhInceptionError::InvalidProof(error.to_string()))
        })
        .transpose()?;
    let entry_skeleton = build_webvh_inception_skeleton(&WebvhInceptionSkeletonInput {
        version_created_at: &version_created_at,
        update_keys: std::slice::from_ref(&root_public_key_multibase),
        next_key_hashes: std::slice::from_ref(&next_root_key_hash),
        portable: portable.then_some(true),
        witness: witness.as_ref(),
        state: &document_skeleton,
    });

    let scid = sha256_multihash_base58btc(&canonical_bytes(&entry_skeleton)?);
    let mut log_entry = finalize_webvh_scid_substitution(&entry_skeleton, &scid)
        .map_err(|error| WebvhInceptionError::InvalidProof(error.to_string()))?;
    let version_hash =
        sha256_multihash_base58btc(&canonical_bytes(&strip_for_hash(&log_entry, &scid))?);
    let version_id = format!("1-{version_hash}");
    if let Value::Object(map) = &mut log_entry {
        map.insert("versionId".to_owned(), Value::String(version_id.clone()));
    }

    let did = format_webvh_did(&method_authority, &scid, &local_id);
    let root_verification_method = did_key_verification_method(&root_public_key_multibase);
    let proof = build_proof(&log_entry, &root_signing, &root_public_key_multibase)?;
    if let Value::Object(map) = &mut log_entry {
        map.insert("proof".to_owned(), Value::Array(vec![proof]));
    }
    verify_constructed_webvh_proof(&log_entry).map_err(WebvhInceptionError::InvalidProof)?;
    let submit_body = did_submit_body(&did, 1, None, log_entry.clone())?;
    let document_url = identity_document_url(provider_endpoint, &did)?;
    let log_url = identity_log_url(provider_endpoint, &did)?;

    Ok(PreparedPrincipalInception {
        did,
        method_authority,
        https_authority,
        local_id,
        version_created_at,
        version_id,
        log_entry,
        submit_body,
        root_public_key_multibase,
        root_verification_method,
        next_root_public_key_multibase: next_root_public_key_multibase.to_owned(),
        next_root_key_hash,
        document_url,
        log_url,
    })
}

fn validate_principal_rotation_history<'a>(
    did: &str,
    entries: &'a [Value],
) -> Result<(&'a Value, BTreeSet<String>, bool), WebvhInceptionError> {
    if entries.is_empty() {
        return Err(WebvhInceptionError::InvalidProof(
            "principal rotation requires the complete non-empty preceding log".to_owned(),
        ));
    }
    let scid = did.split(':').nth(2).ok_or_else(|| {
        WebvhInceptionError::InvalidDid("did:webvh is missing its SCID".to_owned())
    })?;
    let mut activated_roots = BTreeSet::new();
    let mut previous_version_id: Option<&str> = None;
    let mut previous_next_hash: Option<String> = None;
    let mut previous_version_time: Option<Timestamp> = None;
    let mut effective_portable = false;
    let mut previous_state_id: Option<&str> = None;

    for (index, entry) in entries.iter().enumerate() {
        let sequence = index + 1;
        let version_id = entry
            .get("versionId")
            .and_then(Value::as_str)
            .ok_or_else(|| {
                WebvhInceptionError::InvalidProof(format!(
                    "principal history entry {sequence} is missing versionId"
                ))
            })?;
        if !version_id.starts_with(&format!("{sequence}-")) {
            return Err(WebvhInceptionError::HistoryFork(format!(
                "principal history entry {sequence} has a non-contiguous versionId"
            )));
        }
        let parameters = entry
            .get("parameters")
            .and_then(Value::as_object)
            .ok_or_else(|| {
                WebvhInceptionError::InvalidProof(format!(
                    "principal history entry {sequence} is missing parameters"
                ))
            })?;
        let version_created_at = entry
            .get("versionTime")
            .and_then(Value::as_str)
            .ok_or_else(|| {
                WebvhInceptionError::InvalidProof(format!(
                    "principal history entry {sequence} is missing versionTime"
                ))
            })?
            .parse::<Timestamp>()
            .map_err(|_| {
                WebvhInceptionError::InvalidProof(format!(
                    "principal history entry {sequence} has an invalid versionTime"
                ))
            })?;
        if previous_version_time.is_some_and(|previous| version_created_at <= previous) {
            return Err(WebvhInceptionError::HistoryFork(format!(
                "principal history entry {sequence} versionTime is not strictly increasing"
            )));
        }
        arkret_wire::validate_did_webvh_v1_parameter_names(parameters.keys().map(String::as_str))
            .map_err(|error| WebvhInceptionError::InvalidProof(error.to_string()))?;
        if parameters.get("method").and_then(Value::as_str) != Some(WEBVH_METHOD_VERSION)
            || parameters.get("scid").and_then(Value::as_str) != Some(scid)
        {
            return Err(WebvhInceptionError::InvalidProof(format!(
                "principal history entry {sequence} method or SCID does not match DID"
            )));
        }
        let successor_effective_portable =
            arkret_wire::did_webvh_v1_effective_portable(effective_portable, parameters)
                .map_err(|error| WebvhInceptionError::InvalidProof(error.to_string()))?;
        let state_id = entry
            .pointer("/state/id")
            .and_then(Value::as_str)
            .ok_or_else(|| {
                WebvhInceptionError::InvalidProof(format!(
                    "principal history entry {sequence} is missing its state id"
                ))
            })?;
        let state_did = Did::new(state_id.to_owned())
            .map_err(|error| WebvhInceptionError::InvalidDid(error.to_string()))?;
        if state_did.method() != "webvh" || state_id.split(':').nth(2) != Some(scid) {
            return Err(WebvhInceptionError::InvalidProof(format!(
                "principal history entry {sequence} state id changes method or SCID"
            )));
        }
        if let Some(previous_state_id) = previous_state_id
            && state_id != previous_state_id
        {
            let links_predecessor = entry
                .pointer("/state/alsoKnownAs")
                .and_then(Value::as_array)
                .is_some_and(|aliases| {
                    aliases
                        .iter()
                        .any(|alias| alias.as_str() == Some(previous_state_id))
                });
            if !effective_portable || !links_predecessor {
                return Err(WebvhInceptionError::InvalidProof(format!(
                    "principal history entry {sequence} has an unauthorized portable rename"
                )));
            }
        }
        let update_keys = parameters
            .get("updateKeys")
            .and_then(Value::as_array)
            .ok_or_else(|| {
                WebvhInceptionError::InvalidProof(format!(
                    "principal history entry {sequence} is missing updateKeys"
                ))
            })?;
        if update_keys.len() != 1 {
            return Err(WebvhInceptionError::InvalidProof(format!(
                "principal history entry {sequence} must contain exactly one update key"
            )));
        }
        let update_key = update_keys[0].as_str().ok_or_else(|| {
            WebvhInceptionError::InvalidProof(format!(
                "principal history entry {sequence} update key is not a string"
            ))
        })?;
        decode_ed25519_multibase(update_key).map_err(|error| {
            WebvhInceptionError::InvalidProof(format!(
                "principal history entry {sequence} update key is invalid: {error}"
            ))
        })?;
        if !activated_roots.insert(update_key.to_owned()) {
            return Err(WebvhInceptionError::HistoryFork(
                "principal history reuses an activated root".to_owned(),
            ));
        }
        if let Some(expected_commitment) = previous_next_hash.as_deref() {
            let actual_commitment = webvh_next_key_hash(update_key)?;
            if expected_commitment != actual_commitment {
                return Err(WebvhInceptionError::HistoryFork(format!(
                    "principal history entry {sequence} root was not precommitted by its predecessor"
                )));
            }
        }

        let next_hashes = parameters
            .get("nextKeyHashes")
            .and_then(Value::as_array)
            .ok_or_else(|| {
                WebvhInceptionError::InvalidProof(format!(
                    "principal history entry {sequence} is missing nextKeyHashes"
                ))
            })?;
        if next_hashes.len() != 1 {
            return Err(WebvhInceptionError::InvalidProof(format!(
                "principal history entry {sequence} must contain exactly one next root commitment"
            )));
        }
        previous_next_hash = Some(
            next_hashes[0]
                .as_str()
                .ok_or_else(|| {
                    WebvhInceptionError::InvalidProof(format!(
                        "principal history entry {sequence} next root commitment is not a string"
                    ))
                })?
                .to_owned(),
        );

        let hash_anchor = previous_version_id.unwrap_or(scid);
        let expected_hash =
            sha256_multihash_base58btc(&canonical_bytes(&strip_for_hash(entry, hash_anchor))?);
        if version_id != format!("{sequence}-{expected_hash}") {
            return Err(WebvhInceptionError::HistoryFork(format!(
                "principal history entry {sequence} versionId hash is invalid"
            )));
        }
        verify_constructed_webvh_proof(entry).map_err(WebvhInceptionError::InvalidProof)?;
        previous_version_id = Some(version_id);
        previous_version_time = Some(version_created_at);
        previous_state_id = Some(state_id);
        effective_portable = successor_effective_portable;
    }

    if previous_state_id != Some(did) {
        return Err(WebvhInceptionError::InvalidProof(
            "principal history head id does not match current DID".to_owned(),
        ));
    }

    Ok((
        entries.last().expect("history is non-empty"),
        activated_roots,
        effective_portable,
    ))
}

/// Build one principal rotation after validating the complete preceding log.
/// The builder refuses both an uncommitted current root and any next root that
/// appeared in an earlier `updateKeys` generation.
pub fn prepare_principal_rotation(
    input: &PrincipalRotationInput<'_>,
) -> Result<PreparedPrincipalRotation, WebvhInceptionError> {
    let current_root_public_key_multibase = encode_ed25519_pubkey_multibase(
        &SigningKey::from_bytes(input.current_root_seed)
            .verifying_key()
            .to_bytes(),
    );
    validate_principal_did_document_profile(
        input.did,
        input.state,
        &[
            current_root_public_key_multibase.as_str(),
            input.next_root_public_key_multibase,
        ],
    )?;
    prepare_principal_rotation_inner(input, None)
}

/// Rotate the native update key of an organization without creating any
/// Principal service bindings or changing its local registration generation.
pub fn prepare_organization_rotation(
    input: &PrincipalRotationInput<'_>,
) -> Result<PreparedPrincipalRotation, WebvhInceptionError> {
    let document: W3cDidDocument = serde_json::from_value(input.state.clone())
        .map_err(|error| WebvhInceptionError::InvalidProof(error.to_string()))?;
    document
        .validate()
        .map_err(|error| WebvhInceptionError::InvalidProof(error.to_string()))?;
    let current_root = encode_ed25519_pubkey_multibase(
        &SigningKey::from_bytes(input.current_root_seed)
            .verifying_key()
            .to_bytes(),
    );
    let encoded = serde_json::to_string(input.state)
        .map_err(|error| WebvhInceptionError::Canonical(error.to_string()))?;
    if document.id.as_str() != input.did
        || [current_root.as_str(), input.next_root_public_key_multibase]
            .iter()
            .any(|root| encoded.contains(*root))
    {
        return Err(WebvhInceptionError::InvalidProof(
            "organization document must retain independent operational control".into(),
        ));
    }
    prepare_principal_rotation_inner(input, None)
}

/// Build a same-DID principal transition that explicitly replaces the
/// effective WebVH `portable` value. Enabling portability authorizes only a
/// later successor; it never authorizes a relocation in this transition.
pub fn prepare_principal_portability_update(
    input: &PrincipalRotationInput<'_>,
    portable: bool,
) -> Result<PreparedPrincipalRotation, WebvhInceptionError> {
    let current_root_public_key_multibase = encode_ed25519_pubkey_multibase(
        &SigningKey::from_bytes(input.current_root_seed)
            .verifying_key()
            .to_bytes(),
    );
    validate_principal_did_document_profile(
        input.did,
        input.state,
        &[
            current_root_public_key_multibase.as_str(),
            input.next_root_public_key_multibase,
        ],
    )?;
    prepare_principal_rotation_inner(input, Some(portable))
}

/// Build the first post-create Agent DID update. The complete
/// accepted inception is verified, its controller delegation is retained,
/// and exactly one PCR service binding is added from the create-locked tuple.
pub fn prepare_agent_binding_update(
    input: &AgentBindingUpdateInput<'_>,
) -> Result<PreparedPrincipalRotation, WebvhInceptionError> {
    if input.previous_entries.len() != 1 {
        return Err(WebvhInceptionError::InvalidProof(
            "Agent PCR binding must be the first update after inception".to_owned(),
        ));
    }
    let inception = &input.previous_entries[0];
    let inception_state = inception.get("state").ok_or_else(|| {
        WebvhInceptionError::InvalidProof("Agent inception is missing its DID document".to_owned())
    })?;
    let inception_root = inception
        .pointer("/parameters/updateKeys/0")
        .and_then(Value::as_str)
        .ok_or_else(|| {
            WebvhInceptionError::InvalidProof(
                "Agent inception is missing its active root".to_owned(),
            )
        })?;
    validate_agent_did_document_profile(input.did, inception_state, &[inception_root])?;
    if inception_state
        .get("service")
        .and_then(Value::as_array)
        .is_none_or(|services| services.len() != 2)
        || inception_state
            .pointer("/service/1/serviceEndpoint/controller_did")
            .and_then(Value::as_str)
            != Some(input.controller_principal_id.as_str())
    {
        return Err(WebvhInceptionError::InvalidProof(
            "Agent inception does not contain the expected controller-only delegation".to_owned(),
        ));
    }
    let service_endpoint = inception_state
        .pointer("/service/0/serviceEndpoint")
        .and_then(Value::as_str)
        .ok_or_else(|| {
            WebvhInceptionError::InvalidProof("Agent inception has no Station endpoint".to_owned())
        })?;
    let state = agent_document_value(
        input.did,
        service_endpoint,
        input.controller_principal_id,
        Some(AgentPcrBinding {
            realm_id: input.principal_control_realm_id,
            controller_principal_id: input.controller_principal_id,
            requested_scope_digest: input.requested_scope_digest,
        }),
    )?;
    let current_root_public_key_multibase = encode_ed25519_pubkey_multibase(
        &SigningKey::from_bytes(input.current_root_seed)
            .verifying_key()
            .to_bytes(),
    );
    validate_agent_did_document_profile(
        input.did,
        &state,
        &[
            current_root_public_key_multibase.as_str(),
            input.next_root_public_key_multibase,
        ],
    )?;
    prepare_principal_rotation_inner(
        &PrincipalRotationInput {
            did: input.did,
            local_id: input.local_id,
            previous_entries: input.previous_entries,
            version_created_at: input.version_created_at,
            current_root_seed: input.current_root_seed,
            next_root_public_key_multibase: input.next_root_public_key_multibase,
            state: &state,
        },
        None,
    )
}

fn prepare_principal_rotation_inner(
    input: &PrincipalRotationInput<'_>,
    portable: Option<bool>,
) -> Result<PreparedPrincipalRotation, WebvhInceptionError> {
    let did = Did::new(input.did.to_owned())
        .map_err(|error| WebvhInceptionError::InvalidDid(error.to_string()))?;
    if did.method() != "webvh" {
        return Err(WebvhInceptionError::InvalidDid(
            "principal rotation requires did:webvh".to_owned(),
        ));
    }
    let local_id = normalize_local_id(input.local_id).ok_or(WebvhInceptionError::InvalidLocalId)?;
    if !input.did.ends_with(&format!(":{local_id}")) {
        return Err(WebvhInceptionError::InvalidDid(
            "local_id does not match the principal DID".to_owned(),
        ));
    }
    let (previous_entry, activated_roots, _) =
        validate_principal_rotation_history(input.did, input.previous_entries)?;
    let previous_version_id = previous_entry
        .get("versionId")
        .and_then(Value::as_str)
        .ok_or_else(|| {
            WebvhInceptionError::InvalidProof(
                "previous principal entry is missing versionId".to_owned(),
            )
        })?;
    let (previous_sequence, _) = previous_version_id.split_once('-').ok_or_else(|| {
        WebvhInceptionError::InvalidProof(
            "previous principal entry has malformed versionId".to_owned(),
        )
    })?;
    let sequence = previous_sequence
        .parse::<u64>()
        .ok()
        .filter(|value| {
            *value > 0 && !(previous_sequence.len() > 1 && previous_sequence.starts_with('0'))
        })
        .and_then(|value| value.checked_add(1))
        .ok_or_else(|| {
            WebvhInceptionError::InvalidProof(
                "previous principal entry sequence cannot advance".to_owned(),
            )
        })?;
    let parameters = previous_entry
        .get("parameters")
        .and_then(Value::as_object)
        .ok_or_else(|| {
            WebvhInceptionError::InvalidProof(
                "previous principal entry is missing parameters".to_owned(),
            )
        })?;
    if parameters.get("method").and_then(Value::as_str) != Some(WEBVH_METHOD_VERSION) {
        return Err(WebvhInceptionError::InvalidProof(
            "previous principal entry has unsupported method".to_owned(),
        ));
    }
    let scid = parameters
        .get("scid")
        .and_then(Value::as_str)
        .filter(|value| input.did.split(':').nth(2) == Some(*value))
        .ok_or_else(|| {
            WebvhInceptionError::InvalidProof(
                "previous principal entry SCID does not match DID".to_owned(),
            )
        })?;
    let current_signing = SigningKey::from_bytes(input.current_root_seed);
    let current_root_public_key_multibase =
        encode_ed25519_pubkey_multibase(&current_signing.verifying_key().to_bytes());
    if current_root_public_key_multibase == input.next_root_public_key_multibase {
        return Err(WebvhInceptionError::InvalidProof(
            "current and next root keys must be distinct".to_owned(),
        ));
    }
    if activated_roots.contains(input.next_root_public_key_multibase) {
        return Err(WebvhInceptionError::InvalidProof(
            "next principal root was already activated and cannot be reused".to_owned(),
        ));
    }
    let current_commitment = webvh_next_key_hash(&current_root_public_key_multibase)?;
    let previous_next_hashes = parameters
        .get("nextKeyHashes")
        .and_then(Value::as_array)
        .ok_or_else(|| {
            WebvhInceptionError::InvalidProof(
                "previous principal entry is missing nextKeyHashes".to_owned(),
            )
        })?;
    if previous_next_hashes.len() != 1
        || previous_next_hashes[0].as_str() != Some(current_commitment.as_str())
    {
        return Err(WebvhInceptionError::InvalidProof(
            "current root was not uniquely precommitted by the previous entry".to_owned(),
        ));
    }
    let next_root_key_hash = webvh_next_key_hash(input.next_root_public_key_multibase)?;
    // Preserve the protocol's millisecond cut: truncating an Agent binding
    // to seconds can put it before the already accepted PCR genesis.
    let version_created_at = input
        .version_created_at
        .utc_datetime()
        .strftime("%Y-%m-%dT%H:%M:%S%.3fZ")
        .to_string();
    let previous_version_time = previous_entry
        .get("versionTime")
        .and_then(Value::as_str)
        .and_then(|value| value.parse::<Timestamp>().ok())
        .expect("validated history head has a versionTime");
    let canonical_version_time = version_created_at
        .parse::<Timestamp>()
        .expect("canonical RFC3339 timestamp parses");
    if canonical_version_time <= previous_version_time {
        return Err(WebvhInceptionError::InvalidProof(
            "principal rotation versionTime must be later than the previous entry".to_owned(),
        ));
    }
    let mut log_entry = json!({
        "versionId": previous_version_id,
        "versionTime": version_created_at,
        "parameters": {
            "scid": scid,
            "method": WEBVH_METHOD_VERSION,
            "updateKeys": [current_root_public_key_multibase],
            "nextKeyHashes": [next_root_key_hash],
        },
        "state": input.state,
    });
    if let Some(portable) = portable {
        log_entry["parameters"]["portable"] = Value::Bool(portable);
    }
    let version_hash = sha256_multihash_base58btc(&canonical_bytes(&strip_for_hash(
        &log_entry,
        previous_version_id,
    ))?);
    let version_id = format!("{sequence}-{version_hash}");
    if let Value::Object(properties) = &mut log_entry {
        properties.insert("versionId".to_owned(), Value::String(version_id.clone()));
    }
    let current_root_verification_method =
        did_key_verification_method(&current_root_public_key_multibase);
    let proof = build_proof(
        &log_entry,
        &current_signing,
        &current_root_public_key_multibase,
    )?;
    if let Value::Object(properties) = &mut log_entry {
        properties.insert("proof".to_owned(), Value::Array(vec![proof]));
    }
    verify_constructed_webvh_proof(&log_entry).map_err(WebvhInceptionError::InvalidProof)?;
    let previous_event_digest = Hash::new(
        arkret_canonical::canonical::canonical_sha256(previous_entry)
            .map_err(|error| WebvhInceptionError::Canonical(error.to_string()))?,
    )
    .map_err(|error| WebvhInceptionError::Canonical(error.to_string()))?;
    let submit_body = did_submit_body(
        input.did,
        sequence,
        Some(previous_event_digest),
        log_entry.clone(),
    )?;

    Ok(PreparedPrincipalRotation {
        did: did.to_string(),
        local_id,
        version_created_at,
        previous_version_id: previous_version_id.to_owned(),
        version_id,
        log_entry,
        submit_body,
        current_root_public_key_multibase,
        current_root_verification_method,
        next_root_public_key_multibase: input.next_root_public_key_multibase.to_owned(),
        next_root_key_hash,
    })
}

/// Inputs for one service-DID successor entry.
///
/// A service publishes its own `did:webvh` log, so every document change after
/// inception - authorizing a deployment assertion key, retiring one, moving an
/// endpoint - is a successor entry signed by the update key the previous entry
/// pre-committed to.
pub struct ServiceRotationInput<'a> {
    /// The service DID being advanced. Its SCID is fixed by the log.
    pub did: &'a str,
    /// The complete preceding log, oldest entry first. The whole chain is
    /// re-validated, so a caller cannot advance a log it has only partly seen.
    pub previous_entries: &'a [Value],
    /// The DID document this successor publishes. Callers derive it from the
    /// current document; nothing here invents document content.
    pub state: &'a Value,
    /// Seed of the update key this entry is signed with. `identity-did.md`
    /// Â§3.7 I-4 requires it to be the key the previous entry pre-committed.
    pub current_update_seed: &'a [u8; SECRET_KEY_LENGTH],
    /// Public half of the update key the *next* successor must present. The
    /// service generates it before this entry is published and must persist it:
    /// losing it forecloses every later change to this DID.
    pub next_update_public_key_multibase: &'a str,
    pub version_created_at: Timestamp,
}

/// One prepared service successor entry, ready to publish.
pub struct PreparedServiceRotation {
    pub did: String,
    pub version_created_at: String,
    pub previous_version_id: String,
    pub version_id: String,
    pub log_entry: Value,
    pub submit_body: DidOperationSubmitRequestBody,
    pub current_update_public_key_multibase: String,
    pub current_update_verification_method: String,
    pub next_update_public_key_multibase: String,
    pub next_update_key_hash: String,
}

/// Build one service-DID successor after validating the complete preceding log.
///
/// The service, not its Provider, controls its own DID: `identity-did.md` Â§3.7
/// makes inception, rotation, endpoint update and registration-key migration
/// all signed by update keys the service holds, and a Provider that hosts the
/// log must never possess them. This builder is the rotation half of that rule;
/// `prepare_service_registration_inception*` is the inception half.
///
/// Two invariants come straight from Â§3.7 I-4 and are enforced here rather than
/// deferred to the Provider: the entry is signed by exactly the key the previous
/// entry pre-committed, and the key it pre-commits for its own successor has
/// never been an active update key in this log. A Provider re-checks the first
/// on receipt, but a builder able to emit an entry that fails either would be
/// producing material that only fails after publication.
pub fn prepare_service_rotation(
    input: &ServiceRotationInput<'_>,
) -> Result<PreparedServiceRotation, WebvhInceptionError> {
    let did = Did::new(input.did.to_owned())
        .map_err(|error| WebvhInceptionError::InvalidDid(error.to_string()))?;
    if did.method() != "webvh" {
        return Err(WebvhInceptionError::InvalidDid(
            "service rotation requires did:webvh".to_owned(),
        ));
    }
    let (previous_entry, activated_update_keys, _) =
        validate_principal_rotation_history(input.did, input.previous_entries)?;
    let previous_version_id = previous_entry
        .get("versionId")
        .and_then(Value::as_str)
        .ok_or_else(|| {
            WebvhInceptionError::InvalidProof(
                "previous service entry is missing versionId".to_owned(),
            )
        })?;
    let (previous_sequence, _) = previous_version_id.split_once('-').ok_or_else(|| {
        WebvhInceptionError::InvalidProof(
            "previous service entry has malformed versionId".to_owned(),
        )
    })?;
    let sequence = previous_sequence
        .parse::<u64>()
        .ok()
        .filter(|value| {
            *value > 0 && !(previous_sequence.len() > 1 && previous_sequence.starts_with('0'))
        })
        .and_then(|value| value.checked_add(1))
        .ok_or_else(|| {
            WebvhInceptionError::InvalidProof(
                "previous service entry sequence cannot advance".to_owned(),
            )
        })?;
    let parameters = previous_entry
        .get("parameters")
        .and_then(Value::as_object)
        .ok_or_else(|| {
            WebvhInceptionError::InvalidProof(
                "previous service entry is missing parameters".to_owned(),
            )
        })?;
    let scid = parameters
        .get("scid")
        .and_then(Value::as_str)
        .filter(|value| input.did.split(':').nth(2) == Some(*value))
        .ok_or_else(|| {
            WebvhInceptionError::InvalidProof(
                "previous service entry SCID does not match DID".to_owned(),
            )
        })?;
    let current_signing = SigningKey::from_bytes(input.current_update_seed);
    let current_update_public_key_multibase =
        encode_ed25519_pubkey_multibase(&current_signing.verifying_key().to_bytes());
    if current_update_public_key_multibase == input.next_update_public_key_multibase {
        return Err(WebvhInceptionError::InvalidProof(
            "current and next service update keys must be distinct".to_owned(),
        ));
    }
    if activated_update_keys.contains(input.next_update_public_key_multibase) {
        return Err(WebvhInceptionError::InvalidProof(
            "next service update key was already activated and cannot be reused".to_owned(),
        ));
    }
    let current_commitment = webvh_next_key_hash(&current_update_public_key_multibase)?;
    let previous_next_hashes = parameters
        .get("nextKeyHashes")
        .and_then(Value::as_array)
        .ok_or_else(|| {
            WebvhInceptionError::InvalidProof(
                "previous service entry is missing nextKeyHashes".to_owned(),
            )
        })?;
    if previous_next_hashes.len() != 1
        || previous_next_hashes[0].as_str() != Some(current_commitment.as_str())
    {
        return Err(WebvhInceptionError::InvalidProof(
            "current service update key was not uniquely precommitted by the previous entry"
                .to_owned(),
        ));
    }
    let next_update_key_hash = webvh_next_key_hash(input.next_update_public_key_multibase)?;
    let version_created_at = input
        .version_created_at
        .utc_datetime()
        .strftime("%Y-%m-%dT%H:%M:%SZ")
        .to_string();
    let previous_version_time = previous_entry
        .get("versionTime")
        .and_then(Value::as_str)
        .and_then(|value| value.parse::<Timestamp>().ok())
        .expect("validated history head has a versionTime");
    let canonical_version_time = version_created_at
        .parse::<Timestamp>()
        .expect("canonical RFC3339 timestamp parses");
    if canonical_version_time <= previous_version_time {
        return Err(WebvhInceptionError::InvalidProof(
            "service rotation versionTime must be later than the previous entry".to_owned(),
        ));
    }
    let mut log_entry = json!({
        "versionId": previous_version_id,
        "versionTime": version_created_at,
        "parameters": {
            "scid": scid,
            "method": WEBVH_METHOD_VERSION,
            "updateKeys": [current_update_public_key_multibase],
            "nextKeyHashes": [next_update_key_hash],
        },
        "state": input.state,
    });
    let version_hash = sha256_multihash_base58btc(&canonical_bytes(&strip_for_hash(
        &log_entry,
        previous_version_id,
    ))?);
    let version_id = format!("{sequence}-{version_hash}");
    if let Value::Object(properties) = &mut log_entry {
        properties.insert("versionId".to_owned(), Value::String(version_id.clone()));
    }
    let current_update_verification_method =
        did_key_verification_method(&current_update_public_key_multibase);
    let proof = build_proof(
        &log_entry,
        &current_signing,
        &current_update_public_key_multibase,
    )?;
    if let Value::Object(properties) = &mut log_entry {
        properties.insert("proof".to_owned(), Value::Array(vec![proof]));
    }
    verify_constructed_webvh_proof(&log_entry).map_err(WebvhInceptionError::InvalidProof)?;
    let previous_event_digest = Hash::new(
        arkret_canonical::canonical::canonical_sha256(previous_entry)
            .map_err(|error| WebvhInceptionError::Canonical(error.to_string()))?,
    )
    .map_err(|error| WebvhInceptionError::Canonical(error.to_string()))?;
    let submit_body = did_submit_body(
        input.did,
        sequence,
        Some(previous_event_digest),
        log_entry.clone(),
    )?;

    Ok(PreparedServiceRotation {
        did: input.did.to_owned(),
        version_created_at,
        previous_version_id: previous_version_id.to_owned(),
        version_id,
        log_entry,
        submit_body,
        current_update_public_key_multibase,
        current_update_verification_method,
        next_update_public_key_multibase: input.next_update_public_key_multibase.to_owned(),
        next_update_key_hash,
    })
}

/// Build a controller-signed n+1 successor that moves a portable WebVH DID to
/// a new host/path without changing its SCID (and therefore without changing
/// its Arkret core id).
pub fn prepare_webvh_relocation(
    input: &WebvhRelocationInput<'_>,
) -> Result<PreparedWebvhRelocation, WebvhInceptionError> {
    let current_did = Did::new(input.current_did.to_owned())
        .map_err(|error| WebvhInceptionError::InvalidDid(error.to_string()))?;
    let target_did = Did::new(input.target_did.to_owned())
        .map_err(|error| WebvhInceptionError::InvalidDid(error.to_string()))?;
    if current_did.method() != "webvh" || target_did.method() != "webvh" {
        return Err(WebvhInceptionError::InvalidDid(
            "portable relocation requires did:webvh predecessor and successor".to_owned(),
        ));
    }
    let current_scid = input.current_did.split(':').nth(2).unwrap_or_default();
    let target_scid = input.target_did.split(':').nth(2).unwrap_or_default();
    if current_scid.is_empty() || current_scid != target_scid {
        return Err(WebvhInceptionError::InvalidDid(
            "portable relocation must preserve the exact WebVH SCID".to_owned(),
        ));
    }
    if input.current_did == input.target_did {
        return Err(WebvhInceptionError::InvalidDid(
            "portable relocation must change the WebVH host or path".to_owned(),
        ));
    }
    if input.state.get("id").and_then(Value::as_str) != Some(input.target_did) {
        return Err(WebvhInceptionError::InvalidDid(
            "relocation successor state id must equal target_did".to_owned(),
        ));
    }
    let links_predecessor = input
        .state
        .get("alsoKnownAs")
        .and_then(Value::as_array)
        .is_some_and(|aliases| {
            aliases
                .iter()
                .any(|alias| alias.as_str() == Some(input.current_did))
        });
    if !links_predecessor {
        return Err(WebvhInceptionError::InvalidDid(
            "relocation successor alsoKnownAs must contain the direct predecessor DID".to_owned(),
        ));
    }

    let (previous_entry, activated_roots, predecessor_effective_portable) =
        validate_principal_rotation_history(input.current_did, input.previous_entries)?;
    if !predecessor_effective_portable {
        return Err(WebvhInceptionError::InvalidProof(
            "portable relocation requires portable=true in the predecessor effective state"
                .to_owned(),
        ));
    }
    let previous_version_id = previous_entry
        .get("versionId")
        .and_then(Value::as_str)
        .ok_or_else(|| {
            WebvhInceptionError::InvalidProof(
                "previous WebVH entry is missing versionId".to_owned(),
            )
        })?;
    let previous_sequence = previous_version_id
        .split_once('-')
        .and_then(|(sequence, _)| sequence.parse::<u64>().ok())
        .filter(|sequence| *sequence > 0)
        .ok_or_else(|| {
            WebvhInceptionError::InvalidProof(
                "previous WebVH entry has malformed versionId".to_owned(),
            )
        })?;
    let sequence = previous_sequence.checked_add(1).ok_or_else(|| {
        WebvhInceptionError::InvalidProof("WebVH sequence cannot advance".to_owned())
    })?;
    let previous_parameters = previous_entry
        .get("parameters")
        .and_then(Value::as_object)
        .ok_or_else(|| {
            WebvhInceptionError::InvalidProof(
                "previous WebVH entry is missing parameters".to_owned(),
            )
        })?;
    let current_signing = SigningKey::from_bytes(input.current_update_seed);
    let current_update_public_key_multibase =
        encode_ed25519_pubkey_multibase(&current_signing.verifying_key().to_bytes());
    let current_commitment = webvh_next_key_hash(&current_update_public_key_multibase)?;
    let previous_next_hashes = previous_parameters
        .get("nextKeyHashes")
        .and_then(Value::as_array)
        .ok_or_else(|| {
            WebvhInceptionError::InvalidProof(
                "previous WebVH entry is missing nextKeyHashes".to_owned(),
            )
        })?;
    if !previous_next_hashes
        .iter()
        .any(|hash| hash.as_str() == Some(current_commitment.as_str()))
    {
        return Err(WebvhInceptionError::InvalidProof(
            "relocation update key was not precommitted by the previous entry".to_owned(),
        ));
    }
    if activated_roots.contains(&current_update_public_key_multibase)
        || activated_roots.contains(input.next_update_public_key_multibase)
        || current_update_public_key_multibase == input.next_update_public_key_multibase
    {
        return Err(WebvhInceptionError::InvalidProof(
            "relocation attempts to reuse an activated WebVH update key".to_owned(),
        ));
    }
    let next_update_key_hash = webvh_next_key_hash(input.next_update_public_key_multibase)?;
    let version_created_at = input
        .version_created_at
        .utc_datetime()
        .strftime("%Y-%m-%dT%H:%M:%SZ")
        .to_string();
    let mut log_entry = json!({
        "versionId": previous_version_id,
        "versionTime": version_created_at,
        "parameters": {
            "scid": current_scid,
            "method": WEBVH_METHOD_VERSION,
            "updateKeys": [current_update_public_key_multibase],
            "nextKeyHashes": [next_update_key_hash],
        },
        "state": input.state,
    });
    let version_hash = sha256_multihash_base58btc(&canonical_bytes(&strip_for_hash(
        &log_entry,
        previous_version_id,
    ))?);
    let version_id = format!("{sequence}-{version_hash}");
    if let Value::Object(properties) = &mut log_entry {
        properties.insert("versionId".to_owned(), Value::String(version_id.clone()));
    }
    let proof = build_proof(
        &log_entry,
        &current_signing,
        &current_update_public_key_multibase,
    )?;
    if let Value::Object(properties) = &mut log_entry {
        properties.insert("proof".to_owned(), Value::Array(vec![proof]));
    }
    verify_constructed_webvh_proof(&log_entry).map_err(WebvhInceptionError::InvalidProof)?;
    let previous_event_digest = Hash::new(
        arkret_canonical::canonical::canonical_sha256(previous_entry)
            .map_err(|error| WebvhInceptionError::Canonical(error.to_string()))?,
    )
    .map_err(|error| WebvhInceptionError::Canonical(error.to_string()))?;
    let submit_body = did_submit_body(
        input.target_did,
        sequence,
        Some(previous_event_digest),
        log_entry.clone(),
    )?;
    let current_update_verification_method =
        did_key_verification_method(&current_update_public_key_multibase);
    Ok(PreparedWebvhRelocation {
        predecessor_did: input.current_did.to_owned(),
        did: input.target_did.to_owned(),
        version_created_at,
        previous_version_id: previous_version_id.to_owned(),
        version_id,
        log_entry,
        submit_body,
        current_update_public_key_multibase,
        current_update_verification_method,
        next_update_public_key_multibase: input.next_update_public_key_multibase.to_owned(),
        next_update_key_hash,
    })
}

/// Inputs for a service's own `did:webvh` self-mint.
///
/// A service DID is the identity of the service itself and carries no
/// device authorization authority. The resulting DID document therefore omits the
/// enrollment-authority service entry.
pub struct ServiceInceptionInput<'a> {
    /// The service's own public base endpoint, e.g. `https://auth.example.com/`.
    /// Drives the DID method authority and the in-document `serviceEndpoint`.
    pub principal_endpoint: &'a Url,
    /// Normalised path segment under `/webvh/<local_id>/did.json`. Service DIDs
    /// conventionally use `"service"`, yielding
    /// `did:webvh:<scid>:<authority>:webvh:service`.
    pub local_id: &'a str,
    /// Optional `alsoKnownAs` entries. Usually empty for a service DID.
    pub also_known_as: &'a [String],
    /// `versionTime` for the inception entry (RFC3339-serialised internally).
    pub version_created_at: Timestamp,
    /// Optional verification-method fragment; defaults to `did-key-1`.
    pub did_key_fragment: Option<&'a str>,
}

/// Inputs for a service DID hosted by a Service Identity Provider.
///
/// `provider_endpoint` determines the did:webvh method authority and read
/// URLs. The signed DID document endpoint and role come exclusively from
/// `registration_key`, so a Provider cannot rewrite them.
pub struct ServiceRegistrationInceptionInput<'a> {
    pub provider_endpoint: &'a Url,
    pub registration_key: &'a ServiceRegistrationKey,
    pub also_known_as: &'a [String],
    pub version_created_at: Timestamp,
    pub did_key_fragment: Option<&'a str>,
}

/// Prepare a `did:webvh` inception entry for a service's own service DID.
///
/// The service-identity counterpart to [`prepare_principal_inception`]: it self-generates
/// the DID + update keypairs and constructs a byte-identical inception via the
/// same SCID / version-hash / `eddsa-jcs-2022` proof machinery, but produces a
/// service-shaped DID document with no device-authorization-authority service
/// entry. Used by a service (e.g. a Station hosting its own webvh log,
/// or an auth server minting against such a host) to bootstrap its own stable
/// service identity without an external minting round-trip.
pub fn prepare_service_inception<R: Rng + ?Sized>(
    rng: &mut R,
    input: &ServiceInceptionInput<'_>,
) -> Result<PreparedInception, WebvhInceptionError> {
    prepare_service_inception_internal(rng, input, ServiceKind::Station, None)
}

/// Prepare a service WebVH inception whose DID assertion key is supplied by
/// the service's durable signing-key custody layer.
///
/// This is the correct primitive when the same service identity signs Arkret
/// credentials or other durable attestations: the resulting DID document publishes the
/// public half of `did_key_seed`, while the WebVH update key remains freshly
/// generated from `rng`. The secret seed is copied into the returned
/// [`PreparedInception`] so its existing zeroization guarantees still apply.
pub fn prepare_service_inception_with_did_key_seed<R: Rng + ?Sized>(
    rng: &mut R,
    input: &ServiceInceptionInput<'_>,
    did_key_seed: &[u8; SECRET_KEY_LENGTH],
) -> Result<PreparedInception, WebvhInceptionError> {
    prepare_service_inception_internal(rng, input, ServiceKind::Station, Some(did_key_seed))
}

/// Prepare an AppletService WebVH inception with a supplied durable assertion key.
///
/// The AppletService role enters the original DID document before SCID derivation,
/// version hashing and the update-key proof. This self-mint does not create a
/// ServiceRegistrationKey or expand the registration operation's allowed roles.
pub fn prepare_applet_service_inception_with_did_key_seed<R: Rng + ?Sized>(
    rng: &mut R,
    input: &ServiceInceptionInput<'_>,
    did_key_seed: &[u8; SECRET_KEY_LENGTH],
) -> Result<PreparedInception, WebvhInceptionError> {
    prepare_service_inception_internal(rng, input, ServiceKind::AppletService, Some(did_key_seed))
}

/// Prepare a PushGateway WebVH inception with a supplied durable assertion key.
///
/// The gateway role is committed before SCID derivation, entry hashing and
/// the update-key proof. This self-mint does not create a ServiceRegistrationKey.
pub fn prepare_push_gateway_inception_with_did_key_seed<R: Rng + ?Sized>(
    rng: &mut R,
    input: &ServiceInceptionInput<'_>,
    did_key_seed: &[u8; SECRET_KEY_LENGTH],
) -> Result<PreparedInception, WebvhInceptionError> {
    prepare_service_inception_internal(rng, input, ServiceKind::PushGateway, Some(did_key_seed))
}

pub fn prepare_service_registration_inception<R: Rng + ?Sized>(
    rng: &mut R,
    input: &ServiceRegistrationInceptionInput<'_>,
) -> Result<PreparedInception, WebvhInceptionError> {
    prepare_service_registration_inception_internal(rng, input, None, &[])
}

pub fn prepare_service_registration_inception_with_did_key_seed<R: Rng + ?Sized>(
    rng: &mut R,
    input: &ServiceRegistrationInceptionInput<'_>,
    did_key_seed: &[u8; SECRET_KEY_LENGTH],
) -> Result<PreparedInception, WebvhInceptionError> {
    prepare_service_registration_inception_internal(rng, input, Some(did_key_seed), &[])
}

/// Include deployment-authorized public assertion keys in the signed inception.
/// These methods share the service controller and do not create another role.
pub fn prepare_service_registration_inception_with_assertion_keys<R: Rng + ?Sized>(
    rng: &mut R,
    input: &ServiceRegistrationInceptionInput<'_>,
    did_key_seed: &[u8; SECRET_KEY_LENGTH],
    assertion_keys: &[(&str, &str)],
) -> Result<PreparedInception, WebvhInceptionError> {
    prepare_service_registration_inception_internal(rng, input, Some(did_key_seed), assertion_keys)
}

fn prepare_service_registration_inception_internal<R: Rng + ?Sized>(
    rng: &mut R,
    input: &ServiceRegistrationInceptionInput<'_>,
    supplied_did_key_seed: Option<&[u8; SECRET_KEY_LENGTH]>,
    assertion_keys: &[(&str, &str)],
) -> Result<PreparedInception, WebvhInceptionError> {
    let local_id = service_registration_local_id(input.registration_key)
        .map_err(|error| WebvhInceptionError::InvalidRegistration(error.to_string()))?;
    prepare_service_inception_parts(
        rng,
        input.provider_endpoint,
        input.registration_key.public_base_url(),
        *input.registration_key.service_kind(),
        &local_id,
        input.also_known_as,
        input.version_created_at,
        input.did_key_fragment,
        supplied_did_key_seed,
        assertion_keys,
    )
}

fn prepare_service_inception_internal<R: Rng + ?Sized>(
    rng: &mut R,
    input: &ServiceInceptionInput<'_>,
    service_kind: ServiceKind,
    supplied_did_key_seed: Option<&[u8; SECRET_KEY_LENGTH]>,
) -> Result<PreparedInception, WebvhInceptionError> {
    let public_base_url = CanonicalServiceUrl::canonicalize(input.principal_endpoint.as_str())
        .map_err(|error| WebvhInceptionError::InvalidRegistration(error.to_string()))?;
    prepare_service_inception_parts(
        rng,
        input.principal_endpoint,
        &public_base_url,
        service_kind,
        input.local_id,
        input.also_known_as,
        input.version_created_at,
        input.did_key_fragment,
        supplied_did_key_seed,
        &[],
    )
}

#[allow(clippy::too_many_arguments)]
fn prepare_service_inception_parts<R: Rng + ?Sized>(
    rng: &mut R,
    provider_endpoint: &Url,
    public_base_url: &CanonicalServiceUrl,
    service_kind: ServiceKind,
    local_id: &str,
    also_known_as: &[String],
    version_created_at: Timestamp,
    did_key_fragment: Option<&str>,
    supplied_did_key_seed: Option<&[u8; SECRET_KEY_LENGTH]>,
    assertion_keys: &[(&str, &str)],
) -> Result<PreparedInception, WebvhInceptionError> {
    let (method_authority, https_authority) = authority_pair(provider_endpoint)?;
    let local_id = normalize_local_id(local_id).ok_or(WebvhInceptionError::InvalidLocalId)?;
    let did_key_seed = supplied_did_key_seed
        .copied()
        .unwrap_or_else(|| random_seed(rng));
    let update_key_seed = random_seed(rng);
    let next_update_key_seed = random_seed(rng);
    let did_signing = SigningKey::from_bytes(&did_key_seed);
    let update_signing = SigningKey::from_bytes(&update_key_seed);
    let next_update_signing = SigningKey::from_bytes(&next_update_key_seed);
    let did_public_key_multibase =
        encode_ed25519_pubkey_multibase(&did_signing.verifying_key().to_bytes());
    let update_public_key_multibase =
        encode_ed25519_pubkey_multibase(&update_signing.verifying_key().to_bytes());
    let next_update_public_key_multibase =
        encode_ed25519_pubkey_multibase(&next_update_signing.verifying_key().to_bytes());
    let next_update_key_hash = webvh_next_key_hash(&next_update_public_key_multibase)?;
    let did_key_fragment = normalize_key_fragment(did_key_fragment.unwrap_or("did-key-1"))
        .ok_or(WebvhInceptionError::InvalidKeyFragment)?;
    let update_key_fragment =
        normalize_key_fragment("update-key-1").ok_or(WebvhInceptionError::InvalidKeyFragment)?;
    let placeholder_did = webvh_placeholder_did(&method_authority, &local_id);
    let placeholder_key_id = format!("{placeholder_did}#{did_key_fragment}");
    let service_endpoint = public_base_url.as_str();
    let version_created_at = version_created_at
        .utc_datetime()
        .strftime("%Y-%m-%dT%H:%M:%SZ")
        .to_string();
    let mut document_skeleton = embedded_webvh_document_value_without_enrollment(
        &placeholder_did,
        &placeholder_key_id,
        &did_public_key_multibase,
        also_known_as,
        service_endpoint,
        service_kind,
    );
    for (fragment, public_key) in assertion_keys {
        let fragment = normalize_key_fragment(fragment)
            .filter(|normalized| normalized == fragment)
            .ok_or(WebvhInceptionError::InvalidKeyFragment)?;
        decode_ed25519_multibase(public_key)
            .map_err(|error| WebvhInceptionError::InvalidRegistration(error.to_string()))?;
        let method_id = format!("{placeholder_did}#{fragment}");
        let methods = document_skeleton["verificationMethod"]
            .as_array_mut()
            .unwrap();
        if methods.iter().any(|method| method["id"] == method_id) {
            return Err(WebvhInceptionError::InvalidRegistration(
                "duplicate service assertion verification method".to_owned(),
            ));
        }
        methods.push(json!({
            "id": method_id,
            "type": "Multikey",
            "controller": placeholder_did,
            "publicKeyMultibase": public_key,
        }));
        document_skeleton["assertionMethod"]
            .as_array_mut()
            .unwrap()
            .push(json!(method_id));
    }
    let entry_skeleton = build_webvh_inception_skeleton(&WebvhInceptionSkeletonInput {
        version_created_at: &version_created_at,
        update_keys: std::slice::from_ref(&update_public_key_multibase),
        next_key_hashes: std::slice::from_ref(&next_update_key_hash),
        portable: Some(true),
        witness: None,
        state: &document_skeleton,
    });
    let scid = sha256_multihash_base58btc(&canonical_bytes(&entry_skeleton)?);
    let mut log_entry = finalize_webvh_scid_substitution(&entry_skeleton, &scid)
        .map_err(|error| WebvhInceptionError::InvalidProof(error.to_string()))?;
    let version_hash =
        sha256_multihash_base58btc(&canonical_bytes(&strip_for_hash(&log_entry, &scid))?);
    let version_id = format!("1-{version_hash}");
    if let Value::Object(map) = &mut log_entry {
        map.insert("versionId".to_owned(), Value::String(version_id.clone()));
    }
    let did = format_webvh_did(&method_authority, &scid, &local_id);
    let did_key_id = format!("{did}#{did_key_fragment}");
    let update_key_id = format!("{did}#{update_key_fragment}");
    let proof = build_proof(&log_entry, &update_signing, &update_public_key_multibase)?;
    if let Value::Object(map) = &mut log_entry {
        map.insert("proof".to_owned(), Value::Array(vec![proof]));
    }
    verify_constructed_webvh_proof(&log_entry).map_err(WebvhInceptionError::InvalidProof)?;
    let submit_body = did_submit_body(&did, 1, None, log_entry.clone())?;
    let document_url = identity_document_url(provider_endpoint, &did)?;
    let log_url = identity_log_url(provider_endpoint, &did)?;
    Ok(PreparedInception {
        did,
        method_authority,
        https_authority,
        local_id,
        version_created_at,
        version_id,
        log_entry,
        submit_body,
        did_public_key_multibase,
        update_public_key_multibase,
        next_update_public_key_multibase,
        next_update_key_hash,
        did_key_id,
        update_key_id,
        document_url,
        log_url,
        did_key_seed,
        update_key_seed,
        next_update_key_seed,
    })
}

/// Reconstruct a client-authored principal inception entry, verify its cold
/// root proof, and produce the typed DID operation without receiving secret
/// material.
pub fn prepare_supplied_principal_inception(
    input: &SuppliedPrincipalInceptionInput<'_>,
) -> Result<SubmittedInception, WebvhInceptionError> {
    validate_principal_key_separation(
        input.root_public_key_multibase,
        input.next_root_public_key_multibase,
    )?;
    input.version_created_at.parse::<Timestamp>().map_err(|_| {
        WebvhInceptionError::InvalidProof("version_created_at must be RFC3339".to_owned())
    })?;

    let (method_authority, _https_authority) = authority_pair(input.principal_endpoint)?;
    let local_id = normalize_local_id(input.local_id).ok_or(WebvhInceptionError::InvalidLocalId)?;
    let placeholder_did = webvh_placeholder_did(&method_authority, &local_id);
    let service_endpoint = CanonicalServiceUrl::canonicalize(input.principal_endpoint.as_str())
        .map_err(|error| WebvhInceptionError::InvalidProof(error.to_string()))?;
    let document_skeleton = principal_document_value(
        &placeholder_did,
        input.also_known_as,
        service_endpoint.as_str(),
    )?;
    validate_principal_did_document_profile(
        &placeholder_did,
        &document_skeleton,
        &[
            input.root_public_key_multibase,
            input.next_root_public_key_multibase,
        ],
    )?;
    let next_root_key_hash = webvh_next_key_hash(input.next_root_public_key_multibase)?;
    let root_public_key_multibase = input.root_public_key_multibase.to_owned();
    let entry_skeleton = build_webvh_inception_skeleton(&WebvhInceptionSkeletonInput {
        version_created_at: input.version_created_at,
        update_keys: std::slice::from_ref(&root_public_key_multibase),
        next_key_hashes: std::slice::from_ref(&next_root_key_hash),
        portable: None,
        witness: None,
        state: &document_skeleton,
    });
    let scid = sha256_multihash_base58btc(&canonical_bytes(&entry_skeleton)?);
    let mut log_entry = finalize_webvh_scid_substitution(&entry_skeleton, &scid)
        .map_err(|error| WebvhInceptionError::InvalidProof(error.to_string()))?;
    let version_hash =
        sha256_multihash_base58btc(&canonical_bytes(&strip_for_hash(&log_entry, &scid))?);
    let version_id = format!("1-{version_hash}");
    if let Value::Object(map) = &mut log_entry {
        map.insert("versionId".to_owned(), Value::String(version_id.clone()));
        map.insert("proof".to_owned(), Value::Array(vec![input.proof.clone()]));
    }
    verify_constructed_webvh_proof(&log_entry).map_err(WebvhInceptionError::InvalidProof)?;
    let did = format_webvh_did(&method_authority, &scid, &local_id);
    let root_verification_method = did_key_verification_method(input.root_public_key_multibase);
    let submit_body = did_submit_body(&did, 1, None, log_entry.clone())?;
    let document_url = identity_document_url(input.principal_endpoint, &did)?;
    let log_url = identity_log_url(input.principal_endpoint, &did)?;
    let did_document = log_entry
        .get("state")
        .cloned()
        .unwrap_or_else(|| json!({"id": did.clone()}));

    Ok(SubmittedInception {
        did,
        local_id,
        version_id: version_id.clone(),
        submit_body,
        root_verification_method,
        root_public_key_multibase: input.root_public_key_multibase.to_owned(),
        next_root_public_key_multibase: input.next_root_public_key_multibase.to_owned(),
        next_root_key_hash,
        key_log_head: version_id,
        document_url,
        log_url,
        provider_id: "coland.protocol".to_owned(),
        did_document,
        did_log: vec![log_entry],
    })
}

fn random_seed<R: Rng + ?Sized>(rng: &mut R) -> [u8; SECRET_KEY_LENGTH] {
    let mut seed = [0u8; SECRET_KEY_LENGTH];
    rng.fill_bytes(&mut seed);
    seed
}

fn canonical_bytes(value: &Value) -> Result<Vec<u8>, WebvhInceptionError> {
    arkret_canonical::canonical::canonical_json_bytes(value)
        .map_err(|err| WebvhInceptionError::Canonical(err.to_string()))
}

fn embedded_webvh_document_value_without_enrollment(
    did: &str,
    did_key_id: &str,
    did_public_key_multibase: &str,
    also_known_as: &[String],
    service_endpoint: &str,
    service_kind: ServiceKind,
) -> Value {
    let mut verification_methods = vec![json!({
        "id": did_key_id,
        "type": "Multikey",
        "controller": did,
        "publicKeyMultibase": did_public_key_multibase,
    })];
    let authentication = vec![did_key_id.to_owned()];
    let mut assertion_methods = vec![did_key_id.to_owned()];
    if service_kind == ServiceKind::Station {
        let federation_key_id = format!("{did}#federation-fanout-key");
        if federation_key_id != did_key_id {
            verification_methods.push(json!({
                "id": federation_key_id,
                "type": "Multikey",
                "controller": did,
                "publicKeyMultibase": did_public_key_multibase,
            }));
            assertion_methods.push(federation_key_id);
        }
    }
    json!({
        "@context": ["https://www.w3.org/ns/did/v1"],
        "id": did,
        "verificationMethod": verification_methods,
        "authentication": authentication,
        "assertionMethod": assertion_methods,
        "alsoKnownAs": also_known_as,
        "service": [
            {
                "id": format!("{did}#service"),
                "type": "ArkretService",
                "service_kind": service_kind,
                "serviceEndpoint": service_endpoint,
            }
        ],
    })
}

fn station_document_service(
    did: &str,
    service_endpoint: &str,
) -> Result<Value, WebvhInceptionError> {
    let service = ServiceDidEndpoint {
        id: format!("{did}#coland"),
        endpoint_type: "ArkretService".to_owned(),
        service_kind: ServiceKind::Station,
        service_endpoint: CanonicalServiceUrl::new(service_endpoint)
            .map_err(|error| WebvhInceptionError::InvalidProof(error.to_string()))?,
    };
    serde_json::to_value(service).map_err(|error| WebvhInceptionError::Canonical(error.to_string()))
}

fn validate_station_document_service(did: &str, value: &Value) -> Result<(), WebvhInceptionError> {
    let service: ServiceDidEndpoint = serde_json::from_value(value.clone())
        .map_err(|error| WebvhInceptionError::InvalidProof(error.to_string()))?;
    if service.id != format!("{did}#coland")
        || service.endpoint_type != "ArkretService"
        || service.service_kind != ServiceKind::Station
    {
        return Err(WebvhInceptionError::InvalidProof(
            "principal Station service must use the registered ArkretService station profile"
                .to_owned(),
        ));
    }
    Ok(())
}

fn principal_document_value(
    did: &str,
    also_known_as: &[String],
    service_endpoint: &str,
) -> Result<Value, WebvhInceptionError> {
    Ok(json!({
        "@context": ["https://www.w3.org/ns/did/v1"],
        "id": did,
        "alsoKnownAs": also_known_as,
        "service": [station_document_service(did, service_endpoint)?],
    }))
}

struct AgentPcrBinding<'a> {
    realm_id: &'a arkret_wire::RealmId,
    controller_principal_id: &'a DidCoreId,
    requested_scope_digest: &'a Hash,
}

fn agent_document_value(
    did: &str,
    service_endpoint: &str,
    controller_principal_id: &DidCoreId,
    pcr_binding: Option<AgentPcrBinding<'_>>,
) -> Result<Value, WebvhInceptionError> {
    let authorization_ref = format!("{did}#managed-controller");
    let mut services = vec![
        station_document_service(did, service_endpoint)?,
        json!({
            "id": authorization_ref,
            "type": "ArkretManagedPrincipalController",
            "serviceEndpoint": {
                "controller_did": controller_principal_id,
                "purposes": [
                    "agent_control_authoring",
                    "principal_control_realm_bootstrap",
                    "principal_control_realm_recovery"
                ],
            },
        }),
    ];
    if let Some(binding) = pcr_binding {
        if binding.controller_principal_id != controller_principal_id {
            return Err(WebvhInceptionError::InvalidProof(
                "Agent PCR binding controller does not match inception delegation".to_owned(),
            ));
        }
        services.push(json!({
            "id": format!("{did}#arkret-principal-control-realm"),
            "type": "ArkretPrincipalControlRealm",
            "serviceEndpoint": {
                "realm_id": binding.realm_id,
                "controller_did": controller_principal_id,
                "authorization_ref": format!("{did}#managed-controller"),
                "requested_scope_digest": binding.requested_scope_digest,
            },
        }));
    }
    Ok(json!({
        "@context": ["https://www.w3.org/ns/did/v1"],
        "id": did,
        "alsoKnownAs": [],
        "service": services,
    }))
}

/// Validate the closed Agent DID document profile. Both the
/// PCR-independent inception (two services) and its first binding successor
/// (three services) are accepted; callers that require one phase must also
/// check the service count and the expected controller/PCR tuple.
pub fn validate_agent_did_document_profile(
    did: &str,
    state: &Value,
    forbidden_root_keys: &[&str],
) -> Result<(), WebvhInceptionError> {
    let object = state.as_object().ok_or_else(|| {
        WebvhInceptionError::InvalidProof("Agent DID document must be an object".to_owned())
    })?;
    let allowed_fields = ["@context", "id", "alsoKnownAs", "service"];
    if object.len() != allowed_fields.len()
        || object
            .keys()
            .any(|field| !allowed_fields.contains(&field.as_str()))
        || object.get("id").and_then(Value::as_str) != Some(did)
        || object.get("@context") != Some(&json!(["https://www.w3.org/ns/did/v1"]))
        || object.get("alsoKnownAs") != Some(&json!([]))
    {
        return Err(WebvhInceptionError::InvalidProof(
            "Agent DID document has fields outside the closed identity profile".to_owned(),
        ));
    }
    let encoded = serde_json::to_string(state)
        .map_err(|error| WebvhInceptionError::Canonical(error.to_string()))?;
    if forbidden_root_keys.iter().any(|key| encoded.contains(*key)) {
        return Err(WebvhInceptionError::InvalidProof(
            "identity root keys must not appear in the Agent DID document".to_owned(),
        ));
    }
    let services = object
        .get("service")
        .and_then(Value::as_array)
        .filter(|services| matches!(services.len(), 2 | 3))
        .ok_or_else(|| {
            WebvhInceptionError::InvalidProof(
                "Agent DID document must contain its two inception services and at most one PCR binding"
                    .to_owned(),
            )
        })?;
    validate_station_document_service(did, &services[0])?;
    let authorization_ref = format!("{did}#managed-controller");
    let controller = services[1].as_object().ok_or_else(|| {
        WebvhInceptionError::InvalidProof(
            "Agent controller delegation must be an object".to_owned(),
        )
    })?;
    let controller_endpoint = controller
        .get("serviceEndpoint")
        .and_then(Value::as_object)
        .ok_or_else(|| {
            WebvhInceptionError::InvalidProof(
                "Agent controller delegation endpoint is invalid".to_owned(),
            )
        })?;
    let expected_purposes = json!([
        "agent_control_authoring",
        "principal_control_realm_bootstrap",
        "principal_control_realm_recovery"
    ]);
    if controller.len() != 3
        || controller.get("id").and_then(Value::as_str) != Some(authorization_ref.as_str())
        || controller.get("type").and_then(Value::as_str)
            != Some("ArkretManagedPrincipalController")
        || controller_endpoint.len() != 2
        || controller_endpoint
            .get("controller_did")
            .and_then(Value::as_str)
            .and_then(|value| DidCoreId::new(value.to_owned()).ok())
            .is_none()
        || controller_endpoint.get("purposes") != Some(&expected_purposes)
    {
        return Err(WebvhInceptionError::InvalidProof(
            "Agent controller delegation is outside the closed profile".to_owned(),
        ));
    }
    if let Some(binding) = services.get(2) {
        let expected_binding_id = format!("{did}#arkret-principal-control-realm");
        let endpoint = binding
            .get("serviceEndpoint")
            .and_then(Value::as_object)
            .ok_or_else(|| {
                WebvhInceptionError::InvalidProof(
                    "Agent PCR binding endpoint is invalid".to_owned(),
                )
            })?;
        if binding.as_object().is_none_or(|value| value.len() != 3)
            || binding.get("id").and_then(Value::as_str) != Some(expected_binding_id.as_str())
            || binding.get("type").and_then(Value::as_str) != Some("ArkretPrincipalControlRealm")
            || endpoint.len() != 4
            || endpoint
                .get("realm_id")
                .and_then(Value::as_str)
                .and_then(|value| arkret_wire::RealmId::new(value.to_owned()).ok())
                .is_none()
            || endpoint.get("controller_did") != controller_endpoint.get("controller_did")
            || endpoint.get("authorization_ref").and_then(Value::as_str)
                != Some(authorization_ref.as_str())
            || endpoint
                .get("requested_scope_digest")
                .and_then(Value::as_str)
                .and_then(|value| Hash::new(value.to_owned()).ok())
                .is_none()
        {
            return Err(WebvhInceptionError::InvalidProof(
                "Agent PCR binding is outside the closed profile".to_owned(),
            ));
        }
    }
    Ok(())
}

/// Validate the two mutually exclusive principal DID-document profiles and
/// ensure no current or caller-known future root key is exposed as a DID Core
/// verification method.
pub fn validate_principal_did_document_profile(
    did: &str,
    state: &Value,
    forbidden_root_keys: &[&str],
) -> Result<(), WebvhInceptionError> {
    let object = state.as_object().ok_or_else(|| {
        WebvhInceptionError::InvalidProof("principal DID document must be an object".to_owned())
    })?;
    if object.get("id").and_then(Value::as_str) != Some(did) {
        return Err(WebvhInceptionError::InvalidProof(
            "principal DID document id mismatch".to_owned(),
        ));
    }
    if [
        "verificationMethod",
        "authentication",
        "assertionMethod",
        "capabilityDelegation",
    ]
    .iter()
    .any(|field| object.contains_key(*field))
    {
        return Err(WebvhInceptionError::InvalidProof(
            "principal DID document is an identity anchor and must not carry device or business authority keys"
                .to_owned(),
        ));
    }
    if forbidden_root_keys
        .iter()
        .any(|key| serde_json::to_string(state).is_ok_and(|document| document.contains(*key)))
    {
        return Err(WebvhInceptionError::InvalidProof(
            "identity root keys must not appear in the principal DID document".to_owned(),
        ));
    }
    let services = object
        .get("service")
        .and_then(Value::as_array)
        .filter(|services| services.len() == 1)
        .ok_or_else(|| {
            WebvhInceptionError::InvalidProof(
                "principal DID document must declare exactly one Station service".to_owned(),
            )
        })?;
    validate_station_document_service(did, &services[0])?;
    Ok(())
}

fn validate_principal_key_separation(
    root_public_key_multibase: &str,
    next_root_public_key_multibase: &str,
) -> Result<(), WebvhInceptionError> {
    let named_keys = [
        ("root", root_public_key_multibase),
        ("next root", next_root_public_key_multibase),
    ];
    for (name, key) in &named_keys {
        if !valid_multibase_key(key) {
            return Err(WebvhInceptionError::InvalidProof(format!(
                "{name} key must be an Ed25519 public multikey"
            )));
        }
    }
    if root_public_key_multibase == next_root_public_key_multibase {
        return Err(WebvhInceptionError::InvalidProof(
            "root and next root keys must be distinct".to_owned(),
        ));
    }
    Ok(())
}

fn did_key_verification_method(public_key_multibase: &str) -> String {
    format!("did:key:{public_key_multibase}#{public_key_multibase}")
}

/// Compute a did:webvh v1.0 pre-rotation commitment for an Ed25519 public
/// multikey: `base58btc(multihash(sha2-256, UTF8(multikey)))`.
pub fn webvh_next_key_hash(public_key_multibase: &str) -> Result<String, WebvhInceptionError> {
    if !valid_multibase_key(public_key_multibase) {
        return Err(WebvhInceptionError::InvalidProof(
            "next root key must be an Ed25519 public multikey".to_owned(),
        ));
    }
    Ok(webvh_next_key_hash_value(public_key_multibase))
}

fn did_submit_body(
    did: &str,
    sequence: u64,
    previous_event_digest: Option<Hash>,
    operation: Value,
) -> Result<DidOperationSubmitRequestBody, WebvhInceptionError> {
    let typed_did = Did::new(did.to_owned())
        .map_err(|error| WebvhInceptionError::InvalidDid(error.to_string()))?;
    let Value::Object(operation) = operation else {
        return Err(WebvhInceptionError::Canonical(
            "did:webvh operation must be a JSON object".to_owned(),
        ));
    };
    Ok(DidOperationSubmitRequestBody {
        did: typed_did,
        did_method: arkret_models_identity::DidMethodName::Webvh,
        sequence: Some(sequence),
        previous_event_digest,
        operation: operation.into_iter().collect(),
    })
}

fn identity_document_url(endpoint: &Url, did: &str) -> Result<String, WebvhInceptionError> {
    let mut url = endpoint
        .join("/_arkret/root/identity/document")
        .map_err(WebvhInceptionError::InvalidEndpoint)?;
    url.query_pairs_mut().append_pair("did", did);
    Ok(url.to_string())
}

fn identity_log_url(endpoint: &Url, did: &str) -> Result<String, WebvhInceptionError> {
    let mut url = endpoint
        .join("/_arkret/root/identity/log")
        .map_err(WebvhInceptionError::InvalidEndpoint)?;
    url.query_pairs_mut().append_pair("did", did);
    Ok(url.to_string())
}

fn build_proof(
    log_entry: &Value,
    update_signing: &SigningKey,
    update_public_key_multibase: &str,
) -> Result<Value, WebvhInceptionError> {
    build_eddsa_jcs_2022_proof(
        log_entry,
        update_signing,
        &did_key_verification_method(update_public_key_multibase),
        DataIntegrityProofPurpose::AssertionMethod,
    )
    .map_err(|error| WebvhInceptionError::InvalidProof(error.to_string()))
}

/// Sign one closed did:webvh v1.0 `did-witness.json` record proof.
///
/// The returned proof binds the exact `versionId` through the same
/// `eddsa-jcs-2022` construction used for controller history entries.
pub fn sign_did_webvh_witness_proof(version_id: &str, witness_seed: &[u8; 32]) -> Value {
    let signing = SigningKey::from_bytes(witness_seed);
    let public_key_multibase = encode_ed25519_pubkey_multibase(&signing.verifying_key().to_bytes());
    let record = json!({
        "versionId": version_id,
        "proof": [],
    });
    build_proof(&record, &signing, &public_key_multibase)
        .expect("fixed witness record and Ed25519 key always produce a proof")
}

/// Self-check one constructed or caller-supplied method-native proof.
///
/// Complete history and witness verification remains centralized in
/// `arkret-identity`; this narrow check prevents a public builder or inception
/// validator from returning an object whose own controller signature is
/// invalid.
fn verify_constructed_webvh_proof(entry: &Value) -> Result<(), String> {
    let proof = entry
        .get("proof")
        .and_then(Value::as_array)
        .and_then(|items| items.first())
        .and_then(Value::as_object)
        .ok_or_else(|| "entry must include proof[0]".to_owned())?;
    if proof.get("type").and_then(Value::as_str) != Some("DataIntegrityProof") {
        return Err("proof type must be DataIntegrityProof".to_owned());
    }
    if proof.get("cryptosuite").and_then(Value::as_str) != Some("eddsa-jcs-2022") {
        return Err("proof cryptosuite must be eddsa-jcs-2022".to_owned());
    }
    let verification_method = proof
        .get("verificationMethod")
        .and_then(Value::as_str)
        .unwrap_or_default();
    let public_key_multibase = verification_method
        .rsplit_once('#')
        .map_or(verification_method, |(_, fragment)| fragment);
    let update_keys = entry
        .pointer("/parameters/updateKeys")
        .and_then(Value::as_array)
        .map(|items| items.iter().filter_map(Value::as_str).collect::<Vec<_>>())
        .unwrap_or_default();
    if update_keys.first().copied() != Some(public_key_multibase) {
        return Err("proof verificationMethod must reference updateKeys[0]".to_owned());
    }
    verify_eddsa_jcs_2022_proof(entry, &Value::Object(proof.clone()), public_key_multibase)
        .map_err(|error| error.to_string())
}

/// `base58btc(0x12 0x20 || sha256(bytes))` â€” the sha2-256 multihash, base58btc
/// encoded WITHOUT a multibase prefix, per DIF did:webvh v1.0 (SCIDs and entry
/// hashes are 46-char `Qmâ€¦` strings; multibase `z` applies to keys/signatures
/// only).
fn sha256_multihash_base58btc(bytes: &[u8]) -> String {
    arkret_canonical::sha256_multihash_base58btc(bytes)
}

fn encode_ed25519_pubkey_multibase(public_key: &[u8; 32]) -> String {
    arkret_canonical::ed25519_pubkey_to_did_key_multibase(public_key)
}

/// Derive the embedded provider authority. Returns (method_authority,
/// https_authority) â€” the first uses `%3A` for ports (DID-syntax safe), the
/// second uses a literal colon (URL-syntax safe).
fn authority_pair(endpoint: &Url) -> Result<(String, String), WebvhInceptionError> {
    let host = endpoint
        .host_str()
        .ok_or(WebvhInceptionError::EndpointHostInvalid)?;
    if !host.contains('.') {
        return Err(WebvhInceptionError::EndpointHostInvalid);
    }
    Ok(super::skeleton::webvh_authority_pair(host, endpoint.port()))
}

/// Apply the embedded-provider local-id profile so the local_id we send is
/// guaranteed accepted on the wire.
fn normalize_local_id(value: &str) -> Option<String> {
    let normalized = value.trim().trim_start_matches('@').to_ascii_lowercase();
    let valid = !normalized.is_empty()
        && normalized.len() <= 64
        && !normalized.contains("..")
        && normalized
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'-' | b'_' | b'.'));
    valid.then_some(normalized)
}

fn normalize_key_fragment(value: &str) -> Option<String> {
    let normalized = value.trim().trim_start_matches('#').to_owned();
    let valid = !normalized.is_empty()
        && normalized.len() <= 64
        && normalized
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'-' | b'_' | b'.'));
    valid.then_some(normalized)
}

fn valid_multibase_key(value: &str) -> bool {
    decode_ed25519_multibase(value).is_ok()
}

#[cfg(test)]
mod historical_verification_tests {
    use jiff::SignedDuration;
    use rand_chacha::ChaChaRng;
    use rand_core::SeedableRng as _;

    use super::*;

    #[test]
    fn organization_publication_keeps_control_and_registration_separate() {
        let endpoint = Url::parse("https://organization-provider.example/").unwrap();
        let root = [0x61; 32];
        let next = [0x62; 32];
        let control = [0x63; 32];
        let future = [0x64; 32];
        let public = |seed: &[u8; 32]| SigningKey::from_bytes(seed).verifying_key().to_bytes();
        let next_key = encode_ed25519_pubkey_multibase(&public(&next));
        let control_key = public(&control);
        let input = OrganizationInceptionInput {
            provider_endpoint: &endpoint,
            local_id: "organization",
            version_created_at: Timestamp::now() - SignedDuration::from_secs(2),
            root_seed: &root,
            next_root_public_key_multibase: &next_key,
            control_public_key: &control_key,
        };
        let prepared = prepare_organization_inception(&input).unwrap();
        let did = Did::new(&prepared.did).unwrap();
        let point = validate_webvh_history_at(
            &did,
            std::slice::from_ref(&prepared.log_entry),
            Timestamp::now(),
        )
        .unwrap();
        assert!(point.document.get("service").is_none());
        assert!(point.document.get("registration_receipt").is_none());
        let future_key = encode_ed25519_pubkey_multibase(&public(&future));
        let rotated = prepare_organization_rotation(&PrincipalRotationInput {
            did: &prepared.did,
            local_id: "organization",
            previous_entries: std::slice::from_ref(&prepared.log_entry),
            version_created_at: Timestamp::now(),
            current_root_seed: &next,
            next_root_public_key_multibase: &future_key,
            state: &point.document,
        })
        .unwrap();
        validate_webvh_history_at(
            &did,
            &[prepared.log_entry, rotated.log_entry],
            Timestamp::now(),
        )
        .unwrap();
        assert!(
            prepare_organization_inception(&OrganizationInceptionInput {
                control_public_key: &public(&root),
                ..input
            })
            .is_err()
        );
        assert!(
            prepare_organization_inception(&OrganizationInceptionInput {
                control_public_key: &public(&next),
                ..input
            })
            .is_err()
        );
    }

    struct HistoryFixture {
        did: Did,
        first_time: Timestamp,
        second_time: Timestamp,
        first_key: String,
        second_key: String,
        first_assertion_key: String,
        second_assertion_key: String,
        entries: Vec<Value>,
        second_seed: [u8; SECRET_KEY_LENGTH],
    }

    fn history_fixture() -> HistoryFixture {
        let endpoint = Url::parse("https://history.example/").unwrap();
        let first_time = Timestamp::from_utc_calendar(2026, 8, 9, 10, 0, 0).unwrap();
        let second_time = first_time + SignedDuration::from_hours(1);
        let mut rng = ChaChaRng::seed_from_u64(0x4849_5354);
        let third_seed = [0x33; SECRET_KEY_LENGTH];
        let third_key = encode_ed25519_pubkey_multibase(
            &SigningKey::from_bytes(&third_seed)
                .verifying_key()
                .to_bytes(),
        );
        let inception = prepare_service_inception(
            &mut rng,
            &ServiceInceptionInput {
                principal_endpoint: &endpoint,
                local_id: "service",
                also_known_as: &[],
                version_created_at: first_time,
                did_key_fragment: Some("assertion-1"),
            },
        )
        .unwrap();
        let did = inception.did.clone();
        let first_key = inception.update_public_key_multibase.clone();
        let second_key = inception.next_update_public_key_multibase.clone();
        let second_seed = inception.next_update_key_seed;
        let first_assertion_key = inception.did_public_key_multibase.clone();
        let second_assertion_seed = [0x44; SECRET_KEY_LENGTH];
        let second_assertion_key = encode_ed25519_pubkey_multibase(
            &SigningKey::from_bytes(&second_assertion_seed)
                .verifying_key()
                .to_bytes(),
        );
        let mut second_state = inception.log_entry["state"].clone();
        second_state["verificationMethod"][0]["publicKeyMultibase"] =
            Value::String(second_assertion_key.clone());
        let previous_version_id = inception.version_id.clone();
        let scid = inception.log_entry["parameters"]["scid"]
            .as_str()
            .unwrap()
            .to_owned();
        let mut rotation = json!({
            "versionId": previous_version_id,
            "versionTime": second_time.utc_datetime().strftime("%Y-%m-%dT%H:%M:%SZ").to_string(),
            "parameters": {
                "scid": scid,
                "method": WEBVH_METHOD_VERSION,
                "updateKeys": [second_key],
                "nextKeyHashes": [webvh_next_key_hash(&third_key).unwrap()],
            },
            "state": second_state,
        });
        let version_hash = sha256_multihash_base58btc(
            &canonical_bytes(&strip_for_hash(&rotation, &previous_version_id)).unwrap(),
        );
        rotation["versionId"] = Value::String(format!("2-{version_hash}"));
        let signing = SigningKey::from_bytes(&second_seed);
        rotation["proof"] =
            Value::Array(vec![build_proof(&rotation, &signing, &second_key).unwrap()]);
        HistoryFixture {
            did: Did::new(did).unwrap(),
            first_time,
            second_time,
            first_key,
            second_key,
            first_assertion_key,
            second_assertion_key,
            entries: vec![inception.log_entry.clone(), rotation],
            second_seed,
        }
    }

    fn registration_fixture() -> (
        PreparedPrincipalInception,
        [u8; SECRET_KEY_LENGTH],
        Timestamp,
    ) {
        let root_seed = [0x51; SECRET_KEY_LENGTH];
        let next_seed = [0x52; SECRET_KEY_LENGTH];
        let next_root_public_key_multibase = encode_ed25519_pubkey_multibase(
            &SigningKey::from_bytes(&next_seed)
                .verifying_key()
                .to_bytes(),
        );
        let created_at = Timestamp::from_utc_calendar(2026, 8, 11, 2, 0, 0).unwrap();
        let prepared = prepare_principal_inception(&PrincipalInceptionInput {
            provider_endpoint: &Url::parse("https://registration.example/").unwrap(),
            principal_endpoint: &Url::parse("https://registration.example/").unwrap(),
            local_id: "alice",
            also_known_as: &[],
            version_created_at: created_at,
            root_seed: &root_seed,
            next_root_public_key_multibase: &next_root_public_key_multibase,
            witness_policy: None,
        })
        .unwrap();
        (prepared, root_seed, created_at)
    }

    fn station_schema_accepts(value: &Value) -> bool {
        let artifacts = arkret_schema_conformance::default_spec_artifacts_dir().unwrap();
        let mut registry =
            arkret_schema_conformance::schema_registry_from_spec_artifacts(&artifacts).unwrap();
        let schema: Value = serde_json::from_slice(
            &std::fs::read(artifacts.join("schemas/service-operation-dtos.schema.json")).unwrap(),
        )
        .unwrap();
        registry
            .register_reference_document(schema.clone())
            .unwrap();
        registry
            .register_fragment(
                "test:principal-station-service",
                schema,
                "#/$defs/ServiceDidEndpoint",
            )
            .unwrap();
        registry
            .validate_value("test:principal-station-service", value)
            .is_ok()
    }

    #[test]
    fn principal_and_agent_station_services_match_the_normative_contract() {
        let did = "did:webvh:profiletest:principal.example:agent";
        let controller: DidCoreId = "ak:did_core:web:controller.example".parse().unwrap();
        let principal = principal_document_value(did, &[], "https://station.example/").unwrap();
        let agent =
            agent_document_value(did, "https://station.example/", &controller, None).unwrap();
        let artifacts = arkret_schema_conformance::default_spec_artifacts_dir().unwrap();
        let contract: Value = serde_json::from_slice(
            &std::fs::read(artifacts.join("registry/contract-registry.json")).unwrap(),
        )
        .unwrap();
        let contract = &contract["did_document_contract_registry"];
        let service_types: Vec<&str> = contract["arkret_service_types"]
            .as_array()
            .unwrap()
            .iter()
            .map(|entry| entry["type"].as_str().unwrap())
            .collect();
        assert_eq!(
            service_types,
            vec!["ArkretService", "ArkretGovernanceService"]
        );
        let entry = contract["arkret_service_types"]
            .as_array()
            .unwrap()
            .iter()
            .find(|entry| entry["type"] == "ArkretService")
            .unwrap();
        assert!(
            !entry["subjects"]
                .as_array()
                .unwrap()
                .contains(&json!("agent"))
        );
        assert!(
            entry["required_extension_members"]
                .as_array()
                .unwrap()
                .contains(&json!("service_kind"))
        );
        for document in [&principal, &agent] {
            let service = &document["service"][0];
            assert_eq!(service["type"], entry["type"]);
            assert_eq!(service["service_kind"], "station");
            assert!(station_schema_accepts(service));
            validate_station_document_service(did, service).unwrap();
        }
        validate_principal_did_document_profile(did, &principal, &[]).unwrap();
        validate_agent_did_document_profile(did, &agent, &[]).unwrap();
    }

    #[test]
    fn retired_station_alias_and_missing_or_foreign_kind_are_refused() {
        let did = "did:webvh:profiletest:principal.example:agent";
        let controller: DidCoreId = "ak:did_core:web:controller.example".parse().unwrap();
        let document =
            agent_document_value(did, "https://station.example/", &controller, None).unwrap();
        for service in [
            json!({"id":format!("{did}#coland"),"type":"ArkretStation", "serviceEndpoint":"https://station.example/"}),
            json!({"id":format!("{did}#coland"),"type":"ArkretService", "serviceEndpoint":"https://station.example/"}),
            json!({"id":format!("{did}#coland"),"type":"ArkretService", "serviceKind":"station", "serviceEndpoint":"https://station.example/"}),
            json!({"id":format!("{did}#coland"),"type":"ArkretService", "service_kind":"identity_registry", "serviceEndpoint":"https://station.example/"}),
            json!({"id":format!("{did}#coland"),"type":"ArkretService", "service_kind":"station", "serviceEndpoint":"https://station.example/?query=1"}),
        ] {
            let mut invalid = document.clone();
            invalid["service"][0] = service;
            assert!(validate_agent_did_document_profile(did, &invalid, &[]).is_err());
        }
    }

    #[test]
    fn validated_principal_inception_exposes_typed_resume_metadata() {
        let (prepared, _, created_at) = registration_fixture();
        let validated = validate_principal_inception_operation(&prepared.submit_body).unwrap();

        assert_eq!(validated.did_version_id, prepared.version_id);
        assert_eq!(validated.did_version_time, created_at);
        assert_eq!(
            validated.root_verification_method.as_str(),
            prepared.root_verification_method
        );
        assert_eq!(validated.next_root_key_hash, prepared.next_root_key_hash);
    }

    #[test]
    fn witnessed_principal_uses_provider_authority_and_principal_service_endpoint() {
        let provider = Url::parse("https://identity.example/").unwrap();
        let principal = Url::parse("https://principal.example/").unwrap();
        let witness_seed = [91u8; 32];
        let witness_key = encode_ed25519_pubkey_multibase(
            &SigningKey::from_bytes(&witness_seed)
                .verifying_key()
                .to_bytes(),
        );
        let policy = arkret_models_identity::DidWebvhWitnessPolicy {
            threshold: 1,
            witnesses: vec![format!("did:key:{witness_key}")],
        };
        let next = encode_ed25519_pubkey_multibase(
            &SigningKey::from_bytes(&[92u8; 32])
                .verifying_key()
                .to_bytes(),
        );
        let prepared = prepare_principal_inception(&PrincipalInceptionInput {
            provider_endpoint: &provider,
            principal_endpoint: &principal,
            local_id: "witnessed",
            also_known_as: &[],
            version_created_at: Timestamp::now(),
            root_seed: &[93u8; 32],
            next_root_public_key_multibase: &next,
            witness_policy: Some(&policy),
        })
        .unwrap();
        assert!(prepared.did.contains(":identity.example:"));
        assert_eq!(
            prepared.log_entry["state"]["service"][0]["serviceEndpoint"],
            "https://principal.example/"
        );
        assert_eq!(prepared.log_entry["parameters"]["witness"]["threshold"], 1);

        assert!(
            sign_registration_did_evidence_draft(
                &prepared.submit_body,
                Timestamp::now(),
                &[93u8; 32]
            )
            .is_err()
        );
        let proof = sign_did_webvh_witness_proof(&prepared.version_id, &witness_seed);
        assert_eq!(proof["type"], "DataIntegrityProof");
        assert_eq!(proof["cryptosuite"], "eddsa-jcs-2022");
        assert_eq!(
            proof["verificationMethod"],
            format!("did:key:{witness_key}#{witness_key}")
        );
    }

    #[test]
    fn registration_evidence_jws_matches_schema_and_rejects_raw_or_prefixed_signatures() {
        let (prepared, root_seed, created_at) = registration_fixture();
        let draft =
            sign_registration_did_evidence_draft(&prepared.submit_body, created_at, &root_seed)
                .unwrap();
        let registry = arkret_schema_conformance::schema_registry_from_default_spec_artifacts()
            .unwrap()
            .unwrap();
        let schema =
            "ak.schema.registration_did_evidence.v1#/$defs/registration_did_evidence_draft";
        registry
            .validate_value(schema, &serde_json::to_value(&draft).unwrap())
            .unwrap();
        let binding = draft.canonical_control_proof_signing_bytes().unwrap();
        let object: Value = serde_json::from_slice(&binding).unwrap();
        assert_eq!(
            object["context"],
            "ak.registration_did_evidence_control_proof.v1"
        );
        let mut legacy = draft;
        legacy.control_proof.jws =
            base64url_encode(SigningKey::from_bytes(&root_seed).sign(&binding).to_bytes());
        assert!(
            registry
                .validate_value(schema, &serde_json::to_value(&legacy).unwrap())
                .is_err()
        );
        assert!(
            serde_json::from_value::<RegistrationDidEvidenceDraft>(
                serde_json::to_value(&legacy).unwrap()
            )
            .is_err()
        );
        assert!(verify_inception_evidence_draft(&prepared.submit_body, &legacy).is_err());
        let prefixed = [
            b"ak.registration_did_evidence_control_proof.v1\n".as_slice(),
            &binding,
        ]
        .concat();
        legacy.control_proof.jws =
            crate::jws::sign_jws_ed25519(&prefixed, &SigningKey::from_bytes(&root_seed)).unwrap();
        assert!(verify_inception_evidence_draft(&prepared.submit_body, &legacy).is_err());
    }

    #[test]
    fn registration_control_jws_verifies_the_independent_spec_known_answer() {
        let artifacts = arkret_schema_conformance::default_spec_artifacts_dir().unwrap();
        let fixture: Value = serde_json::from_slice(
            &std::fs::read(artifacts.join("fixtures/published-did-registration-fixture.json"))
                .unwrap(),
        )
        .unwrap();
        // This is only a cryptographic KAT, never native authority coverage.
        let evidence = &fixture["request"]["published_identity"]["registration_did_evidence_draft"];
        let mut binding = serde_json::Map::new();
        for field in [
            "principal_id",
            "did",
            "adapter_version",
            "method_history_head",
            "version_id",
            "control_key_digest",
        ] {
            binding.insert(field.into(), evidence[field].clone());
        }
        binding.insert(
            "context".into(),
            json!("ak.registration_did_evidence_control_proof.v1"),
        );
        binding.insert(
            "method_evidence_digest".into(),
            json!(
                arkret_canonical::canonical::canonical_sha256(&evidence["method_evidence"])
                    .unwrap()
            ),
        );
        for field in ["verification_method", "created_at"] {
            binding.insert(field.into(), evidence["control_proof"][field].clone());
        }
        let bytes = arkret_canonical::canonical::canonical_json_bytes(&binding).unwrap();
        let key_bytes: [u8; 32] =
            arkret_canonical::base64url_decode(fixture["control_public_key"].as_str().unwrap())
                .unwrap()
                .try_into()
                .unwrap();
        let key = crate::proof::PublicKeyMaterial::Ed25519Multibase {
            value: arkret_canonical::ed25519_pubkey_to_did_key_multibase(&key_bytes),
        };
        crate::proof::verify_detached_jws_over(
            evidence["control_proof"]["jws"].as_str().unwrap(),
            &bytes,
            &key,
        )
        .unwrap();
    }

    #[test]
    fn frozen_registration_evidence_rejects_mutation_and_omission() {
        let (prepared, root_seed, created_at) = registration_fixture();
        let draft =
            sign_registration_did_evidence_draft(&prepared.submit_body, created_at, &root_seed)
                .unwrap();
        verify_inception_evidence_draft(&prepared.submit_body, &draft).unwrap();

        let mut mutated = draft.clone();
        mutated.method_evidence.document_digest =
            Hash::new(format!("sha256:{}", "0".repeat(64))).unwrap();
        assert!(verify_inception_evidence_draft(&prepared.submit_body, &mutated).is_err());

        let mut signature_invalid = draft.clone();
        signature_invalid.control_proof.jws = "AA".to_owned();
        assert!(
            verify_inception_evidence_draft(&prepared.submit_body, &signature_invalid).is_err()
        );

        let mut wrong_head_pin = draft.clone();
        wrong_head_pin.method_history_head = format!("sha256:{}", "1".repeat(64));
        assert!(verify_inception_evidence_draft(&prepared.submit_body, &wrong_head_pin).is_err());

        let mut wrong_key_pin = draft.clone();
        wrong_key_pin.control_key_digest = Hash::new(format!("sha256:{}", "2".repeat(64))).unwrap();
        assert!(verify_inception_evidence_draft(&prepared.submit_body, &wrong_key_pin).is_err());

        let mut omitted = serde_json::to_value(&draft).unwrap();
        omitted.as_object_mut().unwrap().remove("method_evidence");
        assert!(serde_json::from_value::<RegistrationDidEvidenceDraft>(omitted).is_err());
    }

    #[test]
    fn completed_evidence_has_exactly_one_branch_clock() {
        let (prepared, seed, at) = registration_fixture();
        let draft = sign_registration_did_evidence_draft(&prepared.submit_body, at, &seed).unwrap();
        let accepted = draft.clone().accept(at).unwrap();
        let validated = draft.finalize_published(at).unwrap();
        for evidence in [accepted, validated] {
            let mut value = serde_json::to_value(&evidence).unwrap();
            let decode = |v| serde_json::from_value::<arkret_wire::RegistrationDidEvidence>(v);
            assert_eq!(decode(value.clone()).unwrap(), evidence);
            let (present, absent) = if evidence.accepted_at().is_some() {
                ("accepted_at", "validated_at")
            } else {
                ("validated_at", "accepted_at")
            };
            assert!(value.get(absent).is_none());
            value[absent] = value[present].clone();
            assert!(decode(value.clone()).is_err());
            value[absent] = serde_json::Value::Null;
            assert!(decode(value.clone()).is_err());
            value.as_object_mut().unwrap().remove(absent);
            value.as_object_mut().unwrap().remove(present);
            assert!(decode(value).is_err());
        }
    }

    #[test]
    fn registration_evidence_accepts_every_registry_acceptance_instant() {
        let (prepared, root_seed, created_at) = registration_fixture();
        let draft =
            sign_registration_did_evidence_draft(&prepared.submit_body, created_at, &root_seed)
                .unwrap();
        // `accepted_at` is the registry's own clock and `control_proof.created_at`
        // is the signer's; the pair carries no causal order, so every delta below
        // -- including the smallest representable millisecond step and a large
        // skew in either direction -- MUST survive this comparison alone.
        for delta in [
            SignedDuration::ZERO,
            SignedDuration::from_millis(-1),
            SignedDuration::from_millis(1),
            SignedDuration::from_secs(-3),
            SignedDuration::from_secs(3),
            SignedDuration::from_hours(-30),
            SignedDuration::from_hours(30),
        ] {
            let evidence = draft
                .clone()
                .accept(created_at + delta)
                .expect("cross-Authority acceptance time must never be range-checked");
            assert_eq!(evidence.accepted_at(), Some(created_at + delta));
            assert_eq!(evidence.control_proof.created_at, created_at);
            evidence.validate_shape().unwrap();
            evidence.canonical_digest().unwrap();
            verify_inception_evidence_draft(&prepared.submit_body, &evidence.draft())
                .expect("frozen evidence must still verify against the exact operation");
        }
    }

    #[test]
    fn registration_evidence_rejects_a_control_proof_time_changed_after_signing() {
        let (prepared, root_seed, created_at) = registration_fixture();
        let evidence =
            sign_registration_did_evidence_draft(&prepared.submit_body, created_at, &root_seed)
                .unwrap()
                .accept(created_at - SignedDuration::from_secs(2))
                .unwrap();

        let mut tampered = evidence.draft();
        tampered.control_proof.created_at = created_at - SignedDuration::from_secs(4);
        assert!(verify_inception_evidence_draft(&prepared.submit_body, &tampered).is_err());
    }

    #[test]
    fn selects_the_key_effective_at_the_exact_issued_at_boundary() {
        let fixture = history_fixture();
        let before_rotation = validate_webvh_history_at(
            &fixture.did,
            &fixture.entries,
            fixture.second_time - SignedDuration::from_millis(1),
        )
        .unwrap();
        assert_eq!(
            before_rotation.active_update_key_multibase,
            fixture.first_key
        );
        assert_eq!(
            before_rotation
                .document
                .pointer("/verificationMethod/0/publicKeyMultibase")
                .and_then(Value::as_str),
            Some(fixture.first_assertion_key.as_str())
        );

        let at_rotation =
            validate_webvh_history_at(&fixture.did, &fixture.entries, fixture.second_time).unwrap();
        assert_eq!(at_rotation.active_update_key_multibase, fixture.second_key);
        assert_eq!(
            at_rotation
                .document
                .pointer("/verificationMethod/0/publicKeyMultibase")
                .and_then(Value::as_str),
            Some(fixture.second_assertion_key.as_str())
        );
        assert_eq!(at_rotation.version_created_at, fixture.second_time);
    }

    #[test]
    fn rejects_a_forked_or_reordered_history() {
        let mut fixture = history_fixture();
        fixture.entries[1]["versionId"] = Value::String("2-zfork".to_owned());
        let error = validate_webvh_history_at(&fixture.did, &fixture.entries, fixture.second_time)
            .unwrap_err();
        assert!(error.to_string().contains("versionId hash is invalid"));

        let mut fixture = history_fixture();
        fixture.entries[1]["versionTime"] = Value::String(
            fixture
                .first_time
                .utc_datetime()
                .strftime("%Y-%m-%dT%H:%M:%SZ")
                .to_string(),
        );
        let error = validate_webvh_history_at(&fixture.did, &fixture.entries, fixture.second_time)
            .unwrap_err();
        assert!(
            error.to_string().contains("versionId hash is invalid")
                || error.to_string().contains("fork or reorder")
                || error
                    .to_string()
                    .contains("versionTime is not strictly increasing")
        );
    }

    #[test]
    fn rejects_a_cryptographically_valid_deactivated_history_point() {
        let mut fixture = history_fixture();
        let previous_version_id = fixture.entries[0]["versionId"].as_str().unwrap().to_owned();
        let entry = &mut fixture.entries[1];
        entry["parameters"]["deactivated"] = Value::Bool(true);
        entry.as_object_mut().unwrap().remove("proof");
        let version_hash = sha256_multihash_base58btc(
            &canonical_bytes(&strip_for_hash(entry, &previous_version_id)).unwrap(),
        );
        entry["versionId"] = Value::String(format!("2-{version_hash}"));
        let signing = SigningKey::from_bytes(&fixture.second_seed);
        let proof = build_proof(entry, &signing, &fixture.second_key).unwrap();
        entry["proof"] = Value::Array(vec![proof]);

        let error = validate_webvh_history_at(&fixture.did, &fixture.entries, fixture.second_time)
            .unwrap_err();
        assert!(error.to_string().contains("deactivated"));
    }

    #[test]
    fn agent_inception_precedes_and_does_not_depend_on_pcr_binding() {
        let endpoint = Url::parse("https://agents.example/").unwrap();
        let controller_principal_id = DidCoreId::new("ak:did_core:web:controller.example").unwrap();
        let root_seed = [0x61; SECRET_KEY_LENGTH];
        let next_seed = [0x62; SECRET_KEY_LENGTH];
        let future_seed = [0x63; SECRET_KEY_LENGTH];
        let next_public = encode_ed25519_pubkey_multibase(
            &SigningKey::from_bytes(&next_seed)
                .verifying_key()
                .to_bytes(),
        );
        let future_public = encode_ed25519_pubkey_multibase(
            &SigningKey::from_bytes(&future_seed)
                .verifying_key()
                .to_bytes(),
        );
        let inception_time = Timestamp::from_utc_calendar(2026, 8, 11, 6, 0, 0).unwrap();
        let inception = prepare_agent_inception(&AgentInceptionInput {
            principal_endpoint: &endpoint,
            local_id: "agent-01",
            controller_principal_id: &controller_principal_id,
            version_created_at: inception_time,
            root_seed: &root_seed,
            next_root_public_key_multibase: &next_public,
        })
        .unwrap();
        let inception_services = inception.log_entry["state"]["service"].as_array().unwrap();
        assert_eq!(inception_services.len(), 2);
        assert!(
            serde_json::to_string(&inception.log_entry)
                .unwrap()
                .find("ArkretPrincipalControlRealm")
                .is_none()
        );

        let realm_id =
            arkret_wire::RealmId::new("ak:realm:AZbOMvW-csKhom4LhjgFr2cuYB-cQ9oR21-cRX94cL9M")
                .unwrap();
        let scope_digest = Hash::new(format!("sha256:{}", "7".repeat(64))).unwrap();
        let genesis_accepted_at = inception_time + SignedDuration::from_millis(1422);
        let binding_time = inception_time + SignedDuration::from_millis(1935);
        let binding = prepare_agent_binding_update(&AgentBindingUpdateInput {
            did: &inception.did,
            local_id: &inception.local_id,
            previous_entries: std::slice::from_ref(&inception.log_entry),
            version_created_at: binding_time,
            current_root_seed: &next_seed,
            next_root_public_key_multibase: &future_public,
            controller_principal_id: &controller_principal_id,
            principal_control_realm_id: &realm_id,
            requested_scope_digest: &scope_digest,
        })
        .unwrap();
        let entries = vec![inception.log_entry.clone(), binding.log_entry.clone()];
        let did = Did::new(inception.did.clone()).unwrap();
        let before_binding =
            validate_webvh_history_at(&did, &entries, genesis_accepted_at).unwrap();
        assert_eq!(before_binding.version_id, inception.version_id);
        let at_binding = validate_webvh_history_at(&did, &entries, binding_time).unwrap();
        assert_eq!(at_binding.version_id, binding.version_id);
        assert_eq!(at_binding.version_created_at, binding_time);
        assert!(at_binding.version_created_at > genesis_accepted_at);
        assert!(binding.version_id.starts_with("2-"));
        let services = binding.log_entry["state"]["service"].as_array().unwrap();
        assert_eq!(services.len(), 3);
        assert_eq!(
            services[2].pointer("/serviceEndpoint/realm_id"),
            Some(&Value::String(realm_id.to_string()))
        );
        assert_eq!(
            services[2].pointer("/serviceEndpoint/authorization_ref"),
            Some(&Value::String(format!(
                "{}#managed-controller",
                inception.did
            )))
        );
    }
}
