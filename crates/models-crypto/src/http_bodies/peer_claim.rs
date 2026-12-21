use super::*;

#[cfg_attr(feature = "openapi", derive(salvo_oapi::ToSchema))]
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum KeyPackageClaimTerminalState {
    NeverClaimed,
    Expired,
    Revoked,
    UnacceptedExpired,
    ClosedConsumed,
    ClosedInvalidated,
    ClosedMixed,
}

#[cfg_attr(feature = "openapi", derive(salvo_oapi::ToSchema))]
#[derive(Clone, Debug, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct KeyPackageClaimTerminalReceipt {
    pub domain: NonEmptyString,
    #[serde(with = "arkret_wire::claim_request_token")]
    pub claim_request_token: Base64UrlString,
    pub request_digest: Hash,
    pub terminal_state: KeyPackageClaimTerminalState,
    #[serde(
        default,
        skip_serializing_if = "Option::is_none",
        deserialize_with = "deserialize_keypackage_optional_string_list"
    )]
    pub keypackage_refs: Option<Vec<String>>,
    pub source_id: DidCoreId,
    pub destination_id: DidCoreId,
    #[serde(with = "arkret_canonical::serde_helpers::canonical_timestamp")]
    pub terminal_at: Timestamp,
    pub signature: KeyOperationSignature,
}

impl PeerKeyPackagesClaimQueryState {
    pub fn terminal_state(self) -> Option<KeyPackageClaimTerminalState> {
        use KeyPackageClaimTerminalState as Terminal;
        match self {
            Self::ClaimFailed => Some(Terminal::NeverClaimed),
            Self::UnacceptedExpired => Some(Terminal::UnacceptedExpired),
            Self::Expired => Some(Terminal::Expired),
            Self::Revoked => Some(Terminal::Revoked),
            Self::ClosedConsumed => Some(Terminal::ClosedConsumed),
            Self::ClosedInvalidated => Some(Terminal::ClosedInvalidated),
            Self::ClosedMixed => Some(Terminal::ClosedMixed),
            _ => None,
        }
    }
}

impl KeyPackageClaimTerminalReceipt {
    pub fn validate_shape(&self) -> Result<(), PeerKeyPackageClaimShapeError> {
        if self.domain.as_str() != DomainSeparationId::KEYPACKAGE_CLAIM_TERMINAL_RECEIPT_V1
            || !(22..=128).contains(&self.claim_request_token.as_str().len())
            || self
                .signature
                .signature_algorithm
                .as_ref()
                .is_some_and(|algorithm| algorithm.as_str() != "Ed25519")
            || !matches!(arkret_canonical::base64url_decode(self.signature.signature.as_str()),
                Ok(raw) if raw.len() == 64 && arkret_canonical::base64url_encode(&raw)==self.signature.signature.as_str())
        {
            return Err(PeerKeyPackageClaimShapeError::InvalidQueryOutcome);
        }
        match (self.terminal_state, self.keypackage_refs.as_ref()) {
            (
                KeyPackageClaimTerminalState::NeverClaimed
                | KeyPackageClaimTerminalState::UnacceptedExpired
                | KeyPackageClaimTerminalState::ClosedConsumed
                | KeyPackageClaimTerminalState::ClosedInvalidated
                | KeyPackageClaimTerminalState::ClosedMixed,
                None,
            ) => Ok(()),
            (
                KeyPackageClaimTerminalState::Expired | KeyPackageClaimTerminalState::Revoked,
                Some(references),
            ) if !references.is_empty()
                && references.iter().all(|reference| !reference.is_empty())
                && references.iter().collect::<BTreeSet<_>>().len() == references.len() =>
            {
                Ok(())
            }
            _ => Err(PeerKeyPackageClaimShapeError::InvalidQueryOutcome),
        }
    }

    pub fn canonical_signing_bytes(&self) -> arkret_canonical::Result<Vec<u8>> {
        signed_receipt_canonical_signing_bytes(self, self.domain.as_str())
    }
}

#[cfg_attr(feature = "openapi", derive(salvo_oapi::ToSchema))]
#[derive(Clone, Debug, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct PeerKeyPackagesClaimQueryResponseBody {
    #[serde(with = "arkret_wire::claim_request_token")]
    pub claim_request_token: Base64UrlString,
    pub state: PeerKeyPackagesClaimQueryState,
    #[serde(
        default,
        skip_serializing_if = "Option::is_none",
        deserialize_with = "arkret_canonical::serde_helpers::deserialize_non_null_optional"
    )]
    pub claim_outcome: Option<KeyPackagesClaimResponseBody>,
    #[serde(
        default,
        skip_serializing_if = "Option::is_none",
        deserialize_with = "arkret_canonical::serde_helpers::deserialize_non_null_optional"
    )]
    pub consume_receipt: Option<KeyPackageConsumeReceipt>,
    #[serde(
        default,
        skip_serializing_if = "Option::is_none",
        deserialize_with = "arkret_canonical::serde_helpers::deserialize_non_null_optional"
    )]
    pub terminal_receipt: Option<KeyPackageClaimTerminalReceipt>,
    #[serde(
        default,
        skip_serializing_if = "Option::is_none",
        deserialize_with = "deserialize_keypackage_positive_millis"
    )]
    pub retry_after_ms: Option<u64>,
    #[serde(
        default,
        skip_serializing_if = "Option::is_none",
        deserialize_with = "arkret_canonical::serde_helpers::deserialize_non_null_optional"
    )]
    pub error_code: Option<PeerKeyPackageClaimErrorCode>,
}

impl PeerKeyPackagesClaimQueryResponseBody {
    /// Peer command uses the same closed durable view, except that it cannot
    /// return unknown after admitting a command identity.
    pub fn validate_command_shape(&self) -> Result<(), PeerKeyPackageClaimShapeError> {
        self.validate_shape()?;
        if self.state == PeerKeyPackagesClaimQueryState::Unknown {
            return Err(PeerKeyPackageClaimShapeError::InvalidQueryOutcome);
        }
        Ok(())
    }
    pub fn validate_shape(&self) -> Result<(), PeerKeyPackageClaimShapeError> {
        if let Some(outcome) = &self.claim_outcome
            && (outcome.claim_request_token != self.claim_request_token
                || outcome.validate_shape().is_err())
        {
            return Err(PeerKeyPackageClaimShapeError::InvalidQueryOutcome);
        }
        if let Some(receipt) = &self.consume_receipt
            && (receipt.recipient_durable_receipt.claim_request_token != self.claim_request_token
                || receipt.validate_shape().is_err())
        {
            return Err(PeerKeyPackageClaimShapeError::InvalidQueryOutcome);
        }
        if let Some(receipt) = &self.terminal_receipt {
            let expected = self.state.terminal_state();
            if receipt.validate_shape().is_err()
                || receipt.claim_request_token != self.claim_request_token
                || expected != Some(receipt.terminal_state)
            {
                return Err(PeerKeyPackageClaimShapeError::InvalidQueryOutcome);
            }
        }
        match self.state {
            PeerKeyPackagesClaimQueryState::Pending
                if self.claim_outcome.is_none()
                    && self.consume_receipt.is_none()
                    && self.terminal_receipt.is_none()
                    && self.retry_after_ms.is_some_and(|value| value > 0)
                    && self.error_code.is_none() =>
            {
                Ok(())
            }
            PeerKeyPackagesClaimQueryState::Claimed
                if self.claim_outcome.is_some()
                    && self.consume_receipt.is_none()
                    && self.terminal_receipt.is_none()
                    && self.retry_after_ms.is_none()
                    && self.error_code.is_none() =>
            {
                Ok(())
            }
            PeerKeyPackagesClaimQueryState::Consumed
                if self.claim_outcome.is_some()
                    && self.consume_receipt.is_some()
                    && self.terminal_receipt.is_none()
                    && self.retry_after_ms.is_none()
                    && self.error_code.is_none() =>
            {
                Ok(())
            }
            PeerKeyPackagesClaimQueryState::Expired | PeerKeyPackagesClaimQueryState::Revoked
                if self.claim_outcome.is_some()
                    && self.consume_receipt.is_none()
                    && self.terminal_receipt.is_some()
                    && self.retry_after_ms.is_none()
                    && self.error_code.is_none() =>
            {
                Ok(())
            }
            PeerKeyPackagesClaimQueryState::ClaimFailed
                if self.claim_outcome.is_none()
                    && self.consume_receipt.is_none()
                    && self.terminal_receipt.is_some()
                    && self.retry_after_ms.is_none()
                    && self.error_code == Some(PeerKeyPackageClaimErrorCode::ClaimFailed) =>
            {
                Ok(())
            }
            PeerKeyPackagesClaimQueryState::UnacceptedExpired
            | PeerKeyPackagesClaimQueryState::ClosedConsumed
            | PeerKeyPackagesClaimQueryState::ClosedInvalidated
            | PeerKeyPackagesClaimQueryState::ClosedMixed
                if self.claim_outcome.is_none()
                    && self.consume_receipt.is_none()
                    && self.terminal_receipt.is_some()
                    && self.retry_after_ms.is_none()
                    && self.error_code.is_none() =>
            {
                Ok(())
            }
            PeerKeyPackagesClaimQueryState::Unknown
                if self.claim_outcome.is_none()
                    && self.consume_receipt.is_none()
                    && self.terminal_receipt.is_none()
                    && self.retry_after_ms.is_none()
                    && self.error_code.is_none() =>
            {
                Ok(())
            }
            _ => Err(PeerKeyPackageClaimShapeError::InvalidQueryOutcome),
        }
    }
}

#[cfg_attr(feature = "openapi", derive(salvo_oapi::ToSchema))]
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub enum PeerKeyPackageClaimErrorCode {
    #[serde(rename = "claim_failed")]
    ClaimFailed,
}

#[derive(Clone, Debug, PartialEq, Eq, thiserror::Error)]
pub enum PeerKeyPackageClaimShapeError {
    #[error("claim_request_token must encode at least 128 bits and be at most 128 characters")]
    InvalidClaimRequestId,
    #[error("intended_scope must match the canonical MLS group ID")]
    InvalidEffectiveScope,
    #[error("required_capabilities must be non-empty and unique")]
    InvalidRequiredCapabilities,
    #[error("target_device_ids must be unique")]
    DuplicateTargetDevice,
    #[error("millisecond value must be positive when present")]
    InvalidTimeout,
    #[error("direct conversation claims require strand_id and pair_key and forbid last resort")]
    InvalidDirectConversationFields,
    #[error("requester authorization must select exactly one supported authority model")]
    InvalidAuthorizationModel,
    #[error("requester authorization signature kid must equal verification_method")]
    VerificationMethodMismatch,
    #[error("peer claim query outcome fields do not match its state")]
    InvalidQueryOutcome,
    #[error("peer claim outcome fields or receipt bindings are inconsistent")]
    InvalidClaimOutcome,
    #[error("requester signing key evidence does not match requester authorization")]
    SignerEvidenceMismatch,
    #[error("target signing key evidence does not match its claim record")]
    TargetSignerEvidenceMismatch,
}

/// Validate one returned claim against every target selector carried by the
/// independently retained request whose digest is signed by the destination.
pub fn validate_target_claim_evidence(
    claim: &KeyPackageClaimRecord,
    receipt: &PeerKeyPackageClaimReceipt,
    request: &PeerKeyPackagesClaimFields,
) -> Result<(), PeerKeyPackageClaimShapeError> {
    claim
        .validate_shape()
        .map_err(|_| PeerKeyPackageClaimShapeError::TargetSignerEvidenceMismatch)?;
    crate::claim_attestation::validate_record_for_request(&claim.claim_attestation, request)
        .map_err(|_| PeerKeyPackageClaimShapeError::TargetSignerEvidenceMismatch)?;
    if request
        .target_actor_id
        .as_ref()
        .is_some_and(|actor| actor != &claim.actor_id)
        || request
            .target_account_id
            .as_ref()
            .is_some_and(|account| claim.actor_id.as_account_id() != Some(account))
        || request.target_actor_id.is_some() != receipt.claim_authority_ref.is_some()
    {
        return Err(PeerKeyPackageClaimShapeError::TargetSignerEvidenceMismatch);
    }
    let required_capabilities = request
        .required_capabilities
        .iter()
        .map(NonEmptyString::as_str)
        .collect::<Vec<_>>();
    let advertised_capabilities = claim
        .capabilities
        .iter()
        .map(String::as_str)
        .collect::<Vec<_>>();
    validate_required_keypackage_capabilities(&required_capabilities, &advertised_capabilities)
        .map_err(|_| PeerKeyPackageClaimShapeError::TargetSignerEvidenceMismatch)?;
    if request.target_principal_id().as_ref() != Some(&claim.principal_id)
        || request
            .target_keypackage_ref
            .as_ref()
            .is_some_and(|expected| expected.as_str() != claim.keypackage_ref)
        || request.required_capabilities.iter().any(|required| {
            !claim
                .capabilities
                .iter()
                .any(|actual| actual == required.as_str())
        })
        || request.last_resort_allowed != Some(true) && claim.last_resort == Some(true)
    {
        return Err(PeerKeyPackageClaimShapeError::TargetSignerEvidenceMismatch);
    }
    match (
        &claim.device_authorize_event_id,
        &claim.agent_key_authorize_event_id,
    ) {
        (Some(_), None) => {
            if claim.device_id.is_none()
                || claim
                    .device_id
                    .as_ref()
                    .is_some_and(|device| !request.target_device_ids.contains(device))
                || request.target_device_ids.is_empty()
                || request.target_agent_id.is_some()
                || request.target_agent_verification_method.is_some()
                || request.target_agent_key_authorize_event_id.is_some()
                || claim.agent_id.is_some()
                || claim.agent_verification_method.is_some()
            {
                return Err(PeerKeyPackageClaimShapeError::TargetSignerEvidenceMismatch);
            }
        }
        (None, Some(_)) => {
            if claim.agent_id.as_ref().map(DidCoreId::as_core_id)
                != Some(claim.principal_id.as_core_id())
                || claim.agent_id.as_ref() != request.target_agent_id.as_ref()
                || claim.agent_verification_method.as_ref()
                    != request.target_agent_verification_method.as_ref()
                || claim.agent_key_authorize_event_id.as_ref()
                    != request.target_agent_key_authorize_event_id.as_ref()
                || !request.target_device_ids.is_empty()
                || claim.device_id.is_some()
                || claim.agent_verification_method.as_ref().is_none()
            {
                return Err(PeerKeyPackageClaimShapeError::TargetSignerEvidenceMismatch);
            }
        }
        _ => return Err(PeerKeyPackageClaimShapeError::TargetSignerEvidenceMismatch),
    }
    Ok(())
}

pub(super) fn validate_peer_claim_fields(
    request: &PeerKeyPackagesClaimFields,
) -> Result<(), PeerKeyPackageClaimShapeError> {
    let call = matches!(&request.intended_scope, ScopeRef::Call { .. });
    if call != (request.claim_purpose == PeerKeyPackageClaimPurpose::CallParticipation)
        || call
            && (request.target_membership_commit_id.is_none()
                || request.target_device_ids.len() > 1
                || request.strand_id.is_some()
                || request.pair_key.is_some()
                || request.last_resort_allowed == Some(true)
                || request.mls_join_admission_receipt.is_some()
                || request.leaf_allocation.is_some())
    {
        return Err(PeerKeyPackageClaimShapeError::InvalidAuthorizationModel);
    }
    if request.leaf_allocation.is_some()
        && (request.mls_join_admission_receipt.is_some()
            || request.claim_purpose != PeerKeyPackageClaimPurpose::RealmMembership
            || !matches!(request.intended_scope, ScopeRef::Realm { .. })
            || request.target_account_id.is_none()
            || request.target_device_ids.len() != 1
            || request.target_membership_commit_id.is_none()
            || request.last_resort_allowed == Some(true))
    {
        return Err(PeerKeyPackageClaimShapeError::InvalidAuthorizationModel);
    }
    if request.mls_join_admission_receipt.is_some()
        && (request.claim_purpose != PeerKeyPackageClaimPurpose::RealmMembership
            || !matches!(request.intended_scope, ScopeRef::Realm { .. })
            || request.target_account_id.is_none()
            || request.requester_account_id.is_none()
            || request.target_device_ids.len() != 1
            || request.target_membership_commit_id.is_none()
            || request.last_resort_allowed == Some(true))
    {
        return Err(PeerKeyPackageClaimShapeError::InvalidAuthorizationModel);
    }
    if request
        .intended_scope
        .canonical_mls_group_id()
        .ok()
        .as_ref()
        != Some(&request.mls_group_id)
    {
        return Err(PeerKeyPackageClaimShapeError::InvalidEffectiveScope);
    }
    if request.claim_purpose == PeerKeyPackageClaimPurpose::DirectConversation
        && !matches!(request.intended_scope, ScopeRef::Realm { .. })
    {
        return Err(PeerKeyPackageClaimShapeError::InvalidDirectConversationFields);
    }
    if !(22..=128).contains(&request.claim_request_token.as_str().len()) {
        return Err(PeerKeyPackageClaimShapeError::InvalidClaimRequestId);
    }
    if request.timeout_ms == Some(0) {
        return Err(PeerKeyPackageClaimShapeError::InvalidTimeout);
    }
    let capabilities = request
        .required_capabilities
        .iter()
        .map(NonEmptyString::as_str)
        .collect::<BTreeSet<_>>();
    let canonical_capabilities = request
        .required_capabilities
        .iter()
        .map(NonEmptyString::as_str)
        .collect::<Vec<_>>();
    if capabilities.is_empty()
        || capabilities.len() != request.required_capabilities.len()
        || validate_advertised_keypackage_capabilities(&canonical_capabilities).is_err()
        || canonical_capabilities
            .iter()
            .any(|capability| !crate::is_active_keypackage_capability(capability))
    {
        return Err(PeerKeyPackageClaimShapeError::InvalidRequiredCapabilities);
    }
    let target_devices = request
        .target_device_ids
        .iter()
        .map(DeviceId::as_str)
        .collect::<BTreeSet<_>>();
    if target_devices.len() != request.target_device_ids.len() {
        return Err(PeerKeyPackageClaimShapeError::DuplicateTargetDevice);
    }
    if request.claim_purpose == PeerKeyPackageClaimPurpose::DirectConversation
        && (request.strand_id.is_none()
            || request.pair_key.is_none()
            || request.last_resort_allowed == Some(true))
    {
        return Err(PeerKeyPackageClaimShapeError::InvalidDirectConversationFields);
    }
    let human_target = request.target_actor_id.is_none()
        && request.target_account_id.is_some()
        && !request.target_device_ids.is_empty()
        && request.target_agent_id.is_none()
        && request.target_agent_verification_method.is_none()
        && request.target_agent_key_authorize_event_id.is_none();
    let agent_target = request.target_actor_id.is_none()
        && request.target_account_id.is_none()
        && request.target_device_ids.is_empty()
        && request.target_agent_id.is_some()
        && request.target_agent_verification_method.is_some()
        && request.target_agent_key_authorize_event_id.is_some();
    let realm_target = request.target_account_id.is_none()
        && request.target_actor_id.as_ref().is_some_and(|actor| {
            actor.validate().is_ok()
                && actor
                    .as_realm_actor_id()
                    .is_some_and(|id| Some(&id.realm_id) == request.intended_scope.as_realm_scope())
        })
        && !request.target_device_ids.is_empty()
        && request.target_agent_id.is_none()
        && request.target_agent_verification_method.is_none()
        && request.target_agent_key_authorize_event_id.is_none();
    if request.requester_actor_id.as_ref().is_some_and(|actor| {
        actor.validate().is_err()
            || actor
                .as_realm_actor_id()
                .is_none_or(|id| Some(&id.realm_id) != request.intended_scope.as_realm_scope())
    }) || request.requester_actor_id.is_some() && request.requester_account_id.is_some()
        || (request.target_actor_id.is_some() || request.requester_actor_id.is_some())
            && (request.claim_purpose != PeerKeyPackageClaimPurpose::RealmMembership
                || !matches!(request.intended_scope, ScopeRef::Realm { .. }))
    {
        return Err(PeerKeyPackageClaimShapeError::InvalidAuthorizationModel);
    }
    if [human_target, agent_target, realm_target]
        .into_iter()
        .filter(|selected| *selected)
        .count()
        != 1
        || request.target_keypackage_ref.is_some()
            && (request.last_resort_allowed == Some(true)
                || (human_target || realm_target) && request.target_device_ids.len() != 1)
    {
        return Err(PeerKeyPackageClaimShapeError::InvalidDirectConversationFields);
    }
    Ok(())
}

pub(super) fn validate_keypackage_account_actor(actor_id: &ActorId) -> Result<(), &'static str> {
    actor_id
        .validate()
        .map_err(|_| "KeyPackage actor_id is invalid")?;
    if actor_id.as_account_id().is_none() && actor_id.as_realm_actor_id().is_none() {
        return Err("Device KeyPackage requires an Account or Realm actor");
    }
    Ok(())
}

impl PeerKeyPackagesClaimFields {
    /// Validate the unsigned selectors before authoring or consuming a claim.
    pub fn validate_shape(&self) -> Result<(), PeerKeyPackageClaimShapeError> {
        validate_peer_claim_fields(self)
    }

    pub fn target_principal_id(&self) -> Option<DidCoreId> {
        self.target_account_id
            .as_ref()
            .map(|account| account.principal_id.clone())
            .or_else(|| {
                self.target_actor_id
                    .as_ref()
                    .and_then(|actor| actor.signing_principal_id().cloned())
            })
            .or_else(|| self.target_agent_id.clone())
    }

    pub fn requester_principal_id(
        &self,
        authorization: &PeerKeyPackageRequesterAuthorization,
    ) -> Option<DidCoreId> {
        match authorization {
            PeerKeyPackageRequesterAuthorization::Device { .. } => self
                .requester_account_id
                .as_ref()
                .map(|account| account.principal_id.clone()),
            PeerKeyPackageRequesterAuthorization::RealmDevice { .. } => self
                .requester_actor_id
                .as_ref()
                .and_then(|actor| actor.signing_principal_id().cloned()),
            PeerKeyPackageRequesterAuthorization::Agent {
                requester_agent_id, ..
            } => Some(requester_agent_id.clone()),
        }
    }
}

#[derive(Serialize)]
pub(super) struct PeerKeyPackageAuthorizationTranscript<'a> {
    pub(super) request: &'a PeerKeyPackagesClaimFields,
    pub(super) authorization: PeerKeyPackageAuthorizationMetadata<'a>,
    pub(super) service_binding: &'a KeyPackagesClaimServiceBinding,
}

#[derive(Serialize)]
pub(super) struct PeerKeyPackageAuthorizationMetadata<'a> {
    pub(super) verification_method: &'a DidUrl,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub(super) requester_device_id: Option<&'a DeviceId>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub(super) device_authorize_event_id: Option<&'a EventId>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub(super) requester_agent_id: Option<&'a DidCoreId>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub(super) agent_key_authorize_event_id: Option<&'a EventId>,
    #[serde(serialize_with = "arkret_canonical::serde_helpers::serialize_canonical_timestamp")]
    pub(super) signed_at: Timestamp,
}

pub fn keypackage_claim_authorization_signing_bytes(
    request: &PeerKeyPackagesClaimFields,
    service_binding: &KeyPackagesClaimServiceBinding,
    authorization: &PeerKeyPackageRequesterAuthorization,
) -> arkret_canonical::Result<Vec<u8>> {
    request
        .validate_shape()
        .map_err(|error| arkret_canonical::CanonicalError::Protocol(error.to_string()))?;
    let metadata = match authorization {
        PeerKeyPackageRequesterAuthorization::Device {
            verification_method,
            requester_device_id,
            device_authorize_event_id,
            signed_at,
            ..
        } => PeerKeyPackageAuthorizationMetadata {
            verification_method,
            requester_device_id: Some(requester_device_id),
            device_authorize_event_id: Some(device_authorize_event_id),
            requester_agent_id: None,
            agent_key_authorize_event_id: None,
            signed_at: *signed_at,
        },
        PeerKeyPackageRequesterAuthorization::RealmDevice {
            verification_method,
            requester_device_id,
            device_authorize_event_id,
            signed_at,
            ..
        } => PeerKeyPackageAuthorizationMetadata {
            verification_method,
            requester_device_id: Some(requester_device_id),
            device_authorize_event_id: Some(device_authorize_event_id),
            requester_agent_id: None,
            agent_key_authorize_event_id: None,
            signed_at: *signed_at,
        },
        PeerKeyPackageRequesterAuthorization::Agent {
            verification_method,
            requester_agent_id,
            agent_key_authorize_event_id,
            signed_at,
            ..
        } => PeerKeyPackageAuthorizationMetadata {
            verification_method,
            requester_device_id: None,
            device_authorize_event_id: None,
            requester_agent_id: Some(requester_agent_id),
            agent_key_authorize_event_id: Some(agent_key_authorize_event_id),
            signed_at: *signed_at,
        },
    };
    let transcript = PeerKeyPackageAuthorizationTranscript {
        authorization: metadata,
        request,
        service_binding,
    };
    let canonical = arkret_canonical::canonical_json_bytes(&transcript)?;
    let mut bytes = b"ak.keypackage.peer_claim_authorization.v1\n".to_vec();
    bytes.extend(canonical);
    Ok(bytes)
}

#[derive(Serialize)]
pub(super) struct PeerKeyPackageClaimReceiptUnsigned<'a> {
    pub(super) claim_request_token: &'a Base64UrlString,
    pub(super) request_digest: &'a Hash,
    pub(super) claims_digest: &'a Hash,
    pub(super) source_id: &'a DidCoreId,
    pub(super) destination_id: &'a DidCoreId,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub(super) claim_authority_ref: &'a Option<arkret_wire::StreamCommitAuthorityRef>,
    #[serde(serialize_with = "arkret_canonical::serde_helpers::serialize_canonical_timestamp")]
    pub(super) claimed_at: Timestamp,
    #[serde(serialize_with = "arkret_canonical::serde_helpers::serialize_canonical_timestamp")]
    pub(super) expires_at: Timestamp,
}

pub fn peer_keypackage_claim_receipt_signing_bytes(
    receipt: &PeerKeyPackageClaimReceipt,
) -> arkret_canonical::Result<Vec<u8>> {
    let unsigned = PeerKeyPackageClaimReceiptUnsigned {
        claim_request_token: &receipt.claim_request_token,
        request_digest: &receipt.request_digest,
        claims_digest: &receipt.claims_digest,
        source_id: &receipt.source_id,
        destination_id: &receipt.destination_id,
        claim_authority_ref: &receipt.claim_authority_ref,
        claimed_at: receipt.claimed_at,
        expires_at: receipt.expires_at,
    };
    let canonical = arkret_canonical::canonical_json_bytes(&unsigned)?;
    let mut bytes = b"ak.keypackage.peer_claim_receipt.v1\n".to_vec();
    bytes.extend(canonical);
    Ok(bytes)
}

#[cfg_attr(feature = "openapi", derive(salvo_oapi::ToSchema))]
#[derive(Clone, Debug)]
pub struct RecipientMlsDurableReceipt {
    pub claim_id: KeypackageClaimId,
    pub domain: NonEmptyString,
    pub claim_request_token: Base64UrlString,
    pub keypackage_ref: NonEmptyString,
    pub recipient: RecipientMlsDurableSigner,
    pub recipient_id: DidCoreId,
    pub effective_scope: ScopeRef,
    #[cfg_attr(feature = "openapi", salvo(schema(value_type = String)))]
    pub mls_epoch: u64,
    /// The delivery is not an Event and has no independent StreamCommit
    /// (`keypackage-operations.schema.json#/$defs/recipient_mls_durable_receipt`).
    pub welcome_ref: MlsWelcomeDeliveryId,
    pub welcome_digest: Hash,
    pub durable_at: Timestamp,
    pub signature: KeyOperationSignature,
}

#[cfg_attr(feature = "openapi", derive(salvo_oapi::ToSchema))]
#[derive(Clone, Debug)]
#[allow(clippy::large_enum_variant)]
pub enum RecipientMlsDurableSigner {
    RealmDevice {
        recipient_actor_id: ActorId,
        recipient_device_id: DeviceId,
        device_verification_method: DidUrl,
    },
    Device {
        recipient_account_id: AccountId,
        recipient_device_id: DeviceId,
        device_verification_method: DidUrl,
    },
    Agent {
        recipient_agent_id: DidCoreId,
        recipient_agent_verification_method: DidUrl,
        agent_key_authorize_event_id: EventId,
    },
}
