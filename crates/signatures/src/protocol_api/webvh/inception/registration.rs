use super::*;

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
    let effective_jws = draft
        .control_proof
        .effective_detached_jws()
        .map_err(|error| WebvhInceptionError::InvalidProof(error.to_string()))?;
    crate::proof::verify_detached_jws_over(&effective_jws, &signing_bytes, &key).map_err(
        |error| {
            WebvhInceptionError::InvalidProof(format!(
                "registration DID evidence control JWS is invalid: {error}"
            ))
        },
    )?;
    Ok(())
}

/// Verify the dedicated frozen registration-evidence proof against the exact
/// method-native inception operation. This never performs current resolution.
pub(super) fn verify_inception_evidence_draft(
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
    let effective_jws = draft
        .control_proof
        .effective_detached_jws()
        .map_err(|error| WebvhInceptionError::InvalidProof(error.to_string()))?;
    crate::proof::verify_detached_jws_over(&effective_jws, &signing_bytes, &key).map_err(
        |error| {
            WebvhInceptionError::InvalidProof(format!(
                "registration DID evidence control JWS is invalid: {error}"
            ))
        },
    )?;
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
            signature: "A".repeat(86),
        },
    };
    let signing_bytes = draft
        .canonical_control_proof_signing_bytes()
        .map_err(|error| WebvhInceptionError::Canonical(error.to_string()))?;
    let jws = crate::jws::sign_jws_ed25519(&signing_bytes, &SigningKey::from_bytes(root_seed))
        .map_err(WebvhInceptionError::InvalidProof)?;
    draft.control_proof.signature = jws
        .split_once("..")
        .map(|(_, sig)| sig.to_owned())
        .ok_or_else(|| WebvhInceptionError::InvalidProof("expected detached JWS".into()))?;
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
            signature: "A".repeat(86),
        },
    };
    let signing_bytes = draft
        .canonical_control_proof_signing_bytes()
        .map_err(|error| WebvhInceptionError::Canonical(error.to_string()))?;
    let signing_key = SigningKey::from_bytes(root_seed);
    let jws = crate::jws::sign_jws_ed25519(&signing_bytes, &signing_key)
        .map_err(WebvhInceptionError::InvalidProof)?;
    draft.control_proof.signature = jws
        .split_once("..")
        .map(|(_, sig)| sig.to_owned())
        .ok_or_else(|| WebvhInceptionError::InvalidProof("expected detached JWS".into()))?;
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
