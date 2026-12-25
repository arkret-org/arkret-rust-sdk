use std::collections::BTreeSet;

use arkret_canonical::Timestamp;
use arkret_wire::{
    Did, DidCoreId, Hash, PayloadProof, ProofContextId, Result, TrustDomainId, WebOrigin,
    WireError, project_did_to_core_id,
};
use serde::{Deserialize, Serialize};

#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Serialize, Deserialize)]
#[cfg_attr(feature = "openapi", derive(salvo_oapi::ToSchema))]
#[serde(rename_all = "snake_case")]
pub enum OrganizationRegistrationScope {
    OrganizationProfileManage,
    OrganizationRealmEndorse,
    OrganizationServiceDelegate,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[cfg_attr(feature = "openapi", derive(salvo_oapi::ToSchema))]
#[serde(rename_all = "snake_case")]
pub enum OrganizationControlProofKind {
    ResolvedVerificationMethod,
    GovernanceQuorum,
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[cfg_attr(feature = "openapi", derive(salvo_oapi::ToSchema))]
#[serde(deny_unknown_fields)]
pub struct OrganizationControlProof {
    pub proof_kind: OrganizationControlProofKind,
    #[serde(
        default,
        skip_serializing_if = "Option::is_none",
        deserialize_with = "deserialize_control_min_signature_count",
        serialize_with = "serialize_control_min_signature_count"
    )]
    pub min_signature_count: Option<u64>,
    pub proofs: Vec<PayloadProof>,
}

fn deserialize_control_min_signature_count<'de, D: serde::Deserializer<'de>>(
    deserializer: D,
) -> std::result::Result<Option<u64>, D::Error> {
    let value: Option<u64> =
        arkret_canonical::serde_helpers::deserialize_non_null_optional(deserializer)?;
    if value.is_some_and(|count| count < 2) {
        return Err(serde::de::Error::custom(
            "min_signature_count must be at least two",
        ));
    }
    Ok(value)
}

fn serialize_control_min_signature_count<S: serde::Serializer>(
    value: &Option<u64>,
    serializer: S,
) -> std::result::Result<S::Ok, S::Error> {
    if value.is_some_and(|count| count < 2) {
        return Err(serde::ser::Error::custom(
            "min_signature_count must be at least two",
        ));
    }
    value.serialize(serializer)
}

impl OrganizationControlProof {
    pub fn validate(&self) -> Result<()> {
        if self.proofs.is_empty() {
            return Err(WireError::Protocol(
                "organization control proof requires at least one proof".to_owned(),
            ));
        }
        for proof in &self.proofs {
            proof.validate_production()?;
        }
        let unique_methods = self
            .proofs
            .iter()
            .map(|proof| proof.verification_method.as_str())
            .collect::<BTreeSet<_>>();
        if unique_methods.len() != self.proofs.len() {
            return Err(WireError::Protocol(
                "organization control proofs must use distinct verification methods".to_owned(),
            ));
        }
        match (self.proof_kind, self.min_signature_count) {
            (OrganizationControlProofKind::ResolvedVerificationMethod, None)
                if self.proofs.len() == 1 =>
            {
                Ok(())
            }
            (OrganizationControlProofKind::ResolvedVerificationMethod, None) => {
                Err(WireError::Protocol(
                    "resolved control proof must contain exactly one proof".to_owned(),
                ))
            }
            (OrganizationControlProofKind::GovernanceQuorum, Some(threshold))
                if threshold >= 2 && unique_methods.len() >= threshold as usize =>
            {
                Ok(())
            }
            (OrganizationControlProofKind::GovernanceQuorum, Some(_)) => Err(WireError::Protocol(
                "governance control proof does not meet min_signature_count".to_owned(),
            )),
            (OrganizationControlProofKind::GovernanceQuorum, None) => Err(WireError::Protocol(
                "governance control proof requires min_signature_count".to_owned(),
            )),
            (OrganizationControlProofKind::ResolvedVerificationMethod, Some(_)) => {
                Err(WireError::Protocol(
                    "resolved control proof forbids min_signature_count".to_owned(),
                ))
            }
        }
    }

    /// Validate the digest carried by every detached proof against the exact
    /// beneficiary-bound control transcript required by identity-did §8.4.
    ///
    /// Signature verification remains the resolver's responsibility because
    /// it requires the DID document pinned by `version_id` and
    /// `log_head_digest`.
    pub fn validate_transcript_bindings(
        &self,
        challenge_id: &str,
        organization_id: &DidCoreId,
        organization_did: &Did,
        local_admin_subject_id: &DidCoreId,
        version_id: &str,
        log_head_digest: &Hash,
    ) -> Result<()> {
        self.validate()?;
        for proof in &self.proofs {
            let transcript = serde_json::json!({
                "context": ProofContextId::ORGANIZATION_REGISTRATION_CONTROL_PROOF_V1,
                "challenge_id": challenge_id,
                "organization_id": organization_id,
                "organization_did": organization_did,
                "local_admin_subject_id": local_admin_subject_id,
                "version_id": version_id,
                "log_head_digest": log_head_digest,
                "verification_method": proof.verification_method,
                "created_at": proof.created_at,
            });
            let expected = Hash::new(arkret_canonical::canonical::canonical_sha256(&transcript)?)?;
            if proof
                .payload_digest
                .as_ref()
                .is_some_and(|digest| digest != &expected)
            {
                return Err(WireError::Protocol(
                    "organization control proof payload_digest does not match its bound transcript"
                        .to_owned(),
                ));
            }
        }
        Ok(())
    }

    fn validate_challenge_bindings(
        &self,
        challenge: &OrganizationRegistrationChallenge,
        now: Timestamp,
        version_id: &str,
        log_head_digest: &Hash,
    ) -> std::result::Result<(), OrganizationRegistrationValidationError> {
        self.validate_transcript_bindings(
            &challenge.challenge_id,
            &challenge.organization_id,
            &challenge.organization_did,
            &challenge.local_admin_subject_id,
            version_id,
            log_head_digest,
        )
        .map_err(|error| {
            OrganizationRegistrationValidationError::ControlProof(self.proof_kind, error)
        })?;
        if self.proofs.iter().any(|proof| {
            !arkret_wire::ProtocolTimeToleranceScenario::ChallengeProof
                .accepts_at(proof.created_at, now)
        }) {
            return Err(OrganizationRegistrationValidationError::Challenge(
                WireError::Protocol(
                    "organization control proof exceeds its clock tolerance".to_owned(),
                ),
            ));
        }
        Ok(())
    }
}

fn validate_scopes(scopes: &[OrganizationRegistrationScope]) -> Result<()> {
    if scopes.is_empty() || scopes.iter().collect::<BTreeSet<_>>().len() != scopes.len() {
        return Err(WireError::Protocol(
            "organization registration scopes must be non-empty and unique".to_owned(),
        ));
    }
    Ok(())
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[cfg_attr(feature = "openapi", derive(salvo_oapi::ToSchema))]
#[serde(deny_unknown_fields)]
pub struct OrganizationRegistrationChallengeRequestBody {
    pub organization_id: DidCoreId,
    pub organization_did: Did,
    pub local_admin_subject_id: DidCoreId,
    pub requested_scopes: Vec<OrganizationRegistrationScope>,
}

impl OrganizationRegistrationChallengeRequestBody {
    pub fn validate(&self) -> Result<()> {
        validate_scopes(&self.requested_scopes)?;
        if project_did_to_core_id(&self.organization_did)?.as_str() != self.organization_id.as_str()
        {
            return Err(WireError::Protocol(
                "organization registration did does not project to organization_id".to_owned(),
            ));
        }
        Ok(())
    }
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[cfg_attr(feature = "openapi", derive(salvo_oapi::ToSchema))]
#[serde(deny_unknown_fields)]
pub struct OrganizationRegistrationChallenge {
    pub challenge_id: String,
    pub organization_id: DidCoreId,
    pub organization_did: Did,
    pub purpose: String,
    pub nonce: String,
    pub audience_id: DidCoreId,
    pub origin: WebOrigin,
    pub trust_domain: TrustDomainId,
    pub local_admin_subject_id: DidCoreId,
    pub requested_scopes: Vec<OrganizationRegistrationScope>,
    #[serde(with = "arkret_canonical::serde_helpers::canonical_timestamp")]
    pub expires_at: Timestamp,
    #[serde(with = "arkret_canonical::serde_helpers::canonical_timestamp")]
    pub created_at: Timestamp,
}

impl OrganizationRegistrationChallenge {
    pub fn validate_for(
        &self,
        request: &OrganizationRegistrationChallengeRequestBody,
    ) -> Result<()> {
        self.validate_for_at(request, Timestamp::now())
    }

    /// Validate the challenge and its request bindings at a caller-supplied
    /// instant. This deterministic form is useful for replay-resistant
    /// consumers and tests.
    pub fn validate_for_at(
        &self,
        request: &OrganizationRegistrationChallengeRequestBody,
        now: Timestamp,
    ) -> Result<()> {
        request.validate()?;
        if self.organization_id != request.organization_id
            || self.organization_did != request.organization_did
            || self.local_admin_subject_id != request.local_admin_subject_id
            || self.requested_scopes != request.requested_scopes
            || self.purpose != ProofContextId::ORGANIZATION_REGISTRATION_CONTROL_PROOF_V1
        {
            return Err(WireError::Protocol(
                "organization registration challenge binding mismatch".to_owned(),
            ));
        }
        if arkret_wire::OrganizationRegistrationChallengeId::new(&self.challenge_id).is_err()
            || self.nonce.len() < 22
            || self.nonce.len() > 128
            || !self
                .nonce
                .bytes()
                .all(|byte| byte.is_ascii_alphanumeric() || matches!(byte, b'_' | b'-'))
            || project_did_to_core_id(&self.organization_did)?.as_str()
                != self.organization_id.as_str()
        {
            return Err(WireError::Protocol(
                "organization registration challenge contains an invalid id or binding".to_owned(),
            ));
        }
        if !arkret_wire::ProtocolTimeToleranceScenario::ServerChallenge
            .accepts_at(self.created_at, now)
            || self.expires_at <= self.created_at
            || self.expires_at <= now
            || self.expires_at - self.created_at > jiff::SignedDuration::from_secs(300)
        {
            return Err(WireError::Protocol(
                "organization registration challenge has invalid origin or lifetime".to_owned(),
            ));
        }
        validate_scopes(&self.requested_scopes)
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[cfg_attr(feature = "openapi", derive(salvo_oapi::ToSchema))]
#[serde(rename_all = "snake_case")]
pub enum OrganizationHandleAttestationStatus {
    Active,
    Revoked,
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[cfg_attr(feature = "openapi", derive(salvo_oapi::ToSchema))]
#[serde(deny_unknown_fields)]
pub struct OrganizationHandleAttestation {
    pub subject_id: DidCoreId,
    pub handle: String,
    pub issuer_id: DidCoreId,
    pub audience: String,
    pub status: OrganizationHandleAttestationStatus,
    #[serde(with = "arkret_canonical::serde_helpers::canonical_timestamp")]
    pub expires_at: Timestamp,
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[cfg_attr(feature = "openapi", derive(salvo_oapi::ToSchema))]
#[serde(deny_unknown_fields)]
pub struct OrganizationRegistrationEnsureRequestBody {
    pub organization_id: DidCoreId,
    pub organization_did: Did,
    pub challenge_id: String,
    pub version_id: String,
    pub log_head_digest: Hash,
    pub control_proof: OrganizationControlProof,
    pub local_admin_subject_id: DidCoreId,
    pub requested_scopes: Vec<OrganizationRegistrationScope>,
    #[serde(skip_serializing_if = "Option::is_none")]
    #[serde(
        default,
        deserialize_with = "arkret_canonical::serde_helpers::deserialize_non_null_optional"
    )]
    pub handle_attestation: Option<OrganizationHandleAttestation>,
}

/// Pure request/challenge validation failures, before authority lookup or signature verification.
#[derive(Debug)]
pub enum OrganizationRegistrationValidationError {
    Request(WireError),
    Challenge(WireError),
    ControlProof(OrganizationControlProofKind, WireError),
}

impl OrganizationRegistrationValidationError {
    fn cause(&self) -> &WireError {
        match self {
            Self::Request(error) | Self::Challenge(error) | Self::ControlProof(_, error) => error,
        }
    }
}

impl std::fmt::Display for OrganizationRegistrationValidationError {
    fn fmt(&self, formatter: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        std::fmt::Display::fmt(self.cause(), formatter)
    }
}

impl std::error::Error for OrganizationRegistrationValidationError {
    fn source(&self) -> Option<&(dyn std::error::Error + 'static)> {
        Some(self.cause())
    }
}

impl OrganizationRegistrationEnsureRequestBody {
    pub fn validate(&self) -> Result<()> {
        self.control_proof.validate()?;
        validate_scopes(&self.requested_scopes)?;
        if self.version_id.is_empty()
            || project_did_to_core_id(&self.organization_did)?.as_str()
                != self.organization_id.as_str()
            || arkret_wire::OrganizationRegistrationChallengeId::new(&self.challenge_id).is_err()
        {
            return Err(WireError::Protocol(
                "organization registration ensure has an invalid challenge or version".to_owned(),
            ));
        }
        if let Some(attestation) = &self.handle_attestation
            && (attestation.subject_id != self.organization_id
                || attestation.handle.is_empty()
                || attestation.audience.is_empty())
        {
            return Err(WireError::Protocol(
                "organization handle attestation binding is invalid".to_owned(),
            ));
        }
        Ok(())
    }

    pub fn validate_for_challenge_at(
        &self,
        challenge: &OrganizationRegistrationChallenge,
        now: Timestamp,
    ) -> std::result::Result<(), OrganizationRegistrationValidationError> {
        self.validate()
            .map_err(OrganizationRegistrationValidationError::Request)?;
        let challenge_request = OrganizationRegistrationChallengeRequestBody {
            organization_id: self.organization_id.clone(),
            organization_did: self.organization_did.clone(),
            local_admin_subject_id: self.local_admin_subject_id.clone(),
            requested_scopes: self.requested_scopes.clone(),
        };
        challenge
            .validate_for_at(&challenge_request, now)
            .map_err(OrganizationRegistrationValidationError::Challenge)?;
        if self.challenge_id != challenge.challenge_id {
            return Err(OrganizationRegistrationValidationError::Challenge(
                WireError::Protocol(
                    "organization registration ensure challenge_id mismatch".to_owned(),
                ),
            ));
        }
        self.control_proof.validate_challenge_bindings(
            challenge,
            now,
            &self.version_id,
            &self.log_head_digest,
        )
    }

    pub fn canonical_request_digest(&self) -> Result<Hash> {
        self.validate()?;
        Ok(Hash::new(arkret_canonical::canonical::canonical_sha256(
            self,
        )?)?)
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[cfg_attr(feature = "openapi", derive(salvo_oapi::ToSchema))]
#[serde(rename_all = "snake_case")]
pub enum OrganizationRegistrationRevokeReason {
    OrganizationRegistrationSuperseded,
    OrganizationRegistrationWithdrawn,
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[cfg_attr(feature = "openapi", derive(salvo_oapi::ToSchema))]
#[serde(deny_unknown_fields)]
pub struct OrganizationRegistrationRevokeRequestBody {
    pub organization_id: DidCoreId,
    #[serde(skip_serializing_if = "Option::is_none")]
    #[serde(
        default,
        deserialize_with = "arkret_canonical::serde_helpers::deserialize_non_null_optional"
    )]
    pub reason_code: Option<OrganizationRegistrationRevokeReason>,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[cfg_attr(feature = "openapi", derive(salvo_oapi::ToSchema))]
#[serde(rename_all = "snake_case")]
pub enum OrganizationRegistrationStatus {
    Active,
    Stale,
    Revoked,
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[cfg_attr(feature = "openapi", derive(salvo_oapi::ToSchema))]
#[serde(deny_unknown_fields)]
pub struct OrganizationRegistrationReceipt {
    pub registration_receipt_id: String,
    pub organization_id: DidCoreId,
    pub organization_did: Did,
    pub registration_generation: u64,
    pub version_id: String,
    pub log_head_digest: Hash,
    pub control_proof_kind: OrganizationControlProofKind,
    pub control_key_digest: Hash,
    pub local_admin_subject_id: DidCoreId,
    pub delegated_scopes: Vec<OrganizationRegistrationScope>,
    pub status: OrganizationRegistrationStatus,
    #[serde(with = "arkret_canonical::serde_helpers::canonical_timestamp")]
    pub issued_at: Timestamp,
    #[serde(with = "arkret_canonical::serde_helpers::canonical_timestamp")]
    pub expires_at: Timestamp,
    pub issuer_id: DidCoreId,
    pub proof: PayloadProof,
}

impl OrganizationRegistrationReceipt {
    pub fn expected_receipt_id(&self) -> Result<String> {
        let mut claims = serde_json::to_value(self)?;
        let object = claims.as_object_mut().ok_or_else(|| {
            WireError::Protocol("organization registration receipt must be an object".to_owned())
        })?;
        object.remove("registration_receipt_id");
        object.remove("proof");
        let bytes = arkret_canonical::canonical::canonical_json_bytes(&claims)?;
        let digest = arkret_canonical::sha256_bytes(&bytes);
        Ok(arkret_wire::OrganizationRegistrationReceiptId::from_digest(digest).into_string())
    }

    pub fn expected_payload_digest(&self) -> Result<Hash> {
        let mut document = serde_json::to_value(self)?;
        let object = document.as_object_mut().ok_or_else(|| {
            WireError::Protocol("organization registration receipt must be an object".to_owned())
        })?;
        object.remove("proof");
        Ok(Hash::new(arkret_canonical::canonical::canonical_sha256(
            &document,
        )?)?)
    }

    /// Return the exact detached-JWS payload for the receipt proof. Consumers
    /// still need signing-time DID resolution to verify the signature.
    pub fn proof_signing_bytes(&self) -> Result<Vec<u8>> {
        let binding = serde_json::json!({
            "context": ProofContextId::ORGANIZATION_REGISTRATION_RECEIPT_PROOF_V1,
            "payload_digest": self.proof.payload_digest,
            "issuer_id": self.issuer_id,
            "registration_receipt_id": self.registration_receipt_id,
            "organization_id": self.organization_id,
            "organization_did": self.organization_did,
            "verification_method": self.proof.verification_method,
            "created_at": self.proof.created_at,
            "domain": self.proof.domain,
            "audience": self.proof.audience,
        });
        let object = binding.as_object().expect("JSON object");
        let mut compact = object.clone();
        if self.proof.domain.is_none() {
            compact.remove("domain");
        }
        if self.proof.audience.is_none() {
            compact.remove("audience");
        }
        arkret_wire::native_signing_bytes(
            ProofContextId::ORGANIZATION_REGISTRATION_RECEIPT_PROOF_V1,
            &compact,
        )
    }

    pub fn validate(&self) -> Result<()> {
        validate_scopes(&self.delegated_scopes)?;
        self.proof.validate_production()?;
        if self.registration_generation == 0
            || self.version_id.is_empty()
            || project_did_to_core_id(&self.organization_did)?.as_str()
                != self.organization_id.as_str()
            || self.expires_at <= self.issued_at
            || arkret_wire::OrganizationRegistrationReceiptId::new(&self.registration_receipt_id)
                .is_err()
            || self.registration_receipt_id != self.expected_receipt_id()?
            || self.proof.payload_digest.as_ref().is_some_and(|digest| {
                digest
                    != &self
                        .expected_payload_digest()
                        .unwrap_or_else(|_| digest.clone())
            })
            || self.proof.created_at != self.issued_at
            || project_verification_method_to_core(&self.proof.verification_method)?
                != self.issuer_id
        {
            return Err(WireError::Protocol(
                "organization registration receipt binding is invalid".to_owned(),
            ));
        }
        Ok(())
    }
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[cfg_attr(feature = "openapi", derive(salvo_oapi::ToSchema))]
#[serde(deny_unknown_fields)]
pub struct OrganizationRegistrationResponseBody {
    pub registration_receipt: OrganizationRegistrationReceipt,
    pub created: bool,
}

impl OrganizationRegistrationResponseBody {
    pub fn validate(&self) -> Result<()> {
        self.registration_receipt.validate()
    }

    #[must_use]
    pub fn organization_id(&self) -> &DidCoreId {
        &self.registration_receipt.organization_id
    }

    #[must_use]
    pub fn organization_did(&self) -> &Did {
        &self.registration_receipt.organization_did
    }

    #[must_use]
    pub fn registration_generation(&self) -> u64 {
        self.registration_receipt.registration_generation
    }

    #[must_use]
    pub fn version_id(&self) -> &str {
        &self.registration_receipt.version_id
    }
}

/// Return the stored outcome only for the one replay shape permitted by the
/// single-use challenge contract: the submitted canonical request digest is
/// byte-identical to the digest committed with the successful outcome.
pub fn organization_registration_replay_outcome(
    successful_request_digest: &Hash,
    submitted_request_digest: &Hash,
    successful_outcome: &OrganizationRegistrationResponseBody,
) -> Result<OrganizationRegistrationResponseBody> {
    if successful_request_digest != submitted_request_digest {
        return Err(WireError::Protocol(
            "organization registration challenge was consumed by a different request".to_owned(),
        ));
    }
    let mut replay = successful_outcome.clone();
    replay.created = false;
    replay.validate()?;
    Ok(replay)
}

/// Enforce the current-generation pointer and lifecycle state before a receipt
/// is used for a high-risk authorization decision.
pub fn validate_organization_registration_authorization_at(
    receipt: &OrganizationRegistrationReceipt,
    current_generation: u64,
    current_status: OrganizationRegistrationStatus,
    now: Timestamp,
) -> Result<()> {
    receipt.validate()?;
    if receipt.registration_generation != current_generation
        || current_status == OrganizationRegistrationStatus::Revoked
    {
        return Err(WireError::Protocol(
            "organization registration receipt is revoked or superseded".to_owned(),
        ));
    }
    if current_status == OrganizationRegistrationStatus::Stale
        || receipt.status != OrganizationRegistrationStatus::Active
        || receipt.expires_at <= now
    {
        return Err(WireError::Protocol(
            "organization registration receipt is stale".to_owned(),
        ));
    }
    Ok(())
}

/// Compute the generation for a non-replay ensure transition. Generation zero
/// is never emitted; a revoked or superseded generation remains immutable.
pub fn next_organization_registration_generation(current_generation: Option<u64>) -> Result<u64> {
    match current_generation {
        None => Ok(1),
        Some(0) => Err(WireError::Protocol(
            "organization registration generation must start at one".to_owned(),
        )),
        Some(generation) => generation.checked_add(1).ok_or_else(|| {
            WireError::Protocol("organization registration generation overflow".to_owned())
        }),
    }
}

fn project_verification_method_to_core(
    verification_method: &arkret_wire::DidUrl,
) -> Result<DidCoreId> {
    let controller = verification_method
        .as_str()
        .split_once('#')
        .map(|(controller, _)| controller)
        .ok_or_else(|| {
            WireError::Protocol(
                "organization receipt verification_method requires a fragment".to_owned(),
            )
        })?;
    project_did_to_core_id(&Did::new(controller.to_owned())?).map_err(Into::into)
}

#[cfg(test)]
mod tests;
