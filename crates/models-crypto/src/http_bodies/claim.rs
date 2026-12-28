use super::*;

/// The exact owner device, group state and permission cut covered by a
/// Personal Sidecar claim. The home Station verifies each against live state.
#[cfg_attr(feature = "openapi", derive(salvo_oapi::ToSchema))]
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct SidecarDeviceAllocation {
    #[serde(with = "device_generation")]
    pub device_generation: u64,
    pub device_authorize_event_id: EventId,
    pub genesis_event_id: EventId,
    pub base_group_state_event_id: EventId,
    #[serde(with = "arkret_canonical::serde_helpers::uint64_decimal")]
    pub epoch: u64,
    #[serde(
        default,
        skip_serializing_if = "Option::is_none",
        deserialize_with = "arkret_canonical::serde_helpers::deserialize_non_null_optional"
    )]
    pub permission_commit_id: Option<arkret_wire::StreamCommitId>,
}

mod device_generation {
    use arkret_canonical::serde_helpers::json_safe_u64;

    pub(super) fn deserialize<'de, D: serde::Deserializer<'de>>(d: D) -> Result<u64, D::Error> {
        let value = json_safe_u64::deserialize(d)?;
        if value == 0 {
            return Err(serde::de::Error::custom(
                "device generation must be positive",
            ));
        }
        Ok(value)
    }

    pub(super) fn serialize<S: serde::Serializer>(value: &u64, s: S) -> Result<S::Ok, S::Error> {
        if *value == 0 {
            return Err(serde::ser::Error::custom(
                "device generation must be positive",
            ));
        }
        json_safe_u64::serialize(value, s)
    }
}

#[cfg_attr(feature = "openapi", derive(salvo_oapi::ToSchema))]
#[derive(Clone, Debug, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct KeyPackagesClaimRequestBody {
    #[serde(with = "arkret_wire::claim_request_token")]
    pub claim_request_token: Base64UrlString,
    #[serde(
        default,
        skip_serializing_if = "Option::is_none",
        deserialize_with = "arkret_canonical::serde_helpers::deserialize_non_null_optional"
    )]
    pub target_account_id: Option<AccountId>,
    #[serde(
        default,
        skip_serializing_if = "Option::is_none",
        deserialize_with = "arkret_canonical::serde_helpers::deserialize_non_null_optional"
    )]
    pub target_actor_id: Option<ActorId>,
    #[serde(
        default,
        skip_serializing_if = "Option::is_none",
        deserialize_with = "arkret_canonical::serde_helpers::deserialize_non_null_optional"
    )]
    pub requester_account_id: Option<AccountId>,
    #[serde(
        default,
        skip_serializing_if = "Option::is_none",
        deserialize_with = "arkret_canonical::serde_helpers::deserialize_non_null_optional"
    )]
    pub requester_actor_id: Option<ActorId>,
    pub intended_scope: ScopeRef,
    pub mls_group_id: MlsGroupId,
    #[serde(
        default,
        skip_serializing_if = "Option::is_none",
        deserialize_with = "arkret_canonical::serde_helpers::deserialize_non_null_optional"
    )]
    pub target_membership_commit_id: Option<arkret_wire::StreamCommitId>,
    #[serde(rename = "claim_kind")]
    pub claim_purpose: PeerKeyPackageClaimPurpose,
    #[serde(deserialize_with = "deserialize_keypackage_unique_nonempty")]
    pub required_capabilities: Vec<NonEmptyString>,
    #[serde(with = "arkret_canonical::serde_helpers::canonical_timestamp")]
    pub expires_at: Timestamp,
    #[serde(
        default,
        skip_serializing_if = "Vec::is_empty",
        deserialize_with = "deserialize_keypackage_unique_nonempty"
    )]
    pub target_device_ids: Vec<DeviceId>,
    #[serde(
        default,
        skip_serializing_if = "Option::is_none",
        deserialize_with = "arkret_canonical::serde_helpers::deserialize_non_null_optional"
    )]
    pub target_keypackage_ref: Option<KeyPackageRef>,
    #[serde(
        default,
        skip_serializing_if = "Option::is_none",
        deserialize_with = "arkret_canonical::serde_helpers::deserialize_non_null_optional"
    )]
    pub target_agent_account_id: Option<arkret_wire::AccountId>,
    #[serde(
        default,
        skip_serializing_if = "Option::is_none",
        deserialize_with = "arkret_canonical::serde_helpers::deserialize_non_null_optional"
    )]
    pub target_agent_verification_method: Option<DidUrl>,
    #[serde(
        default,
        skip_serializing_if = "Option::is_none",
        deserialize_with = "arkret_canonical::serde_helpers::deserialize_non_null_optional"
    )]
    pub target_agent_key_authorize_event_id: Option<EventId>,
    #[serde(
        default,
        skip_serializing_if = "Option::is_none",
        deserialize_with = "deserialize_keypackage_positive_millis"
    )]
    pub timeout_ms: Option<u64>,
    #[serde(
        default,
        skip_serializing_if = "Option::is_none",
        deserialize_with = "arkret_canonical::serde_helpers::deserialize_non_null_optional"
    )]
    pub strand_id: Option<StrandId>,
    #[serde(
        default,
        skip_serializing_if = "Option::is_none",
        deserialize_with = "arkret_canonical::serde_helpers::deserialize_non_null_optional"
    )]
    pub pair_key: Option<Hash>,
    #[serde(
        default,
        skip_serializing_if = "Option::is_none",
        deserialize_with = "arkret_canonical::serde_helpers::deserialize_non_null_optional"
    )]
    pub last_resort_allowed: Option<bool>,
    pub service_binding: KeyPackagesClaimServiceBinding,
    pub requester_authorization: PeerKeyPackageRequesterAuthorization,
    #[serde(
        default,
        skip_serializing_if = "Option::is_none",
        deserialize_with = "arkret_canonical::serde_helpers::deserialize_non_null_optional"
    )]
    pub leaf_allocation: Option<Box<arkret_wire::MlsLeafAllocation>>,
    #[serde(
        default,
        skip_serializing_if = "Option::is_none",
        deserialize_with = "arkret_canonical::serde_helpers::deserialize_non_null_optional"
    )]
    pub sidecar_device_allocation: Option<Box<SidecarDeviceAllocation>>,
}

impl KeyPackagesClaimRequestBody {
    pub fn unsigned_request(&self) -> PeerKeyPackagesClaimFields {
        PeerKeyPackagesClaimFields {
            claim_request_token: self.claim_request_token.clone(),
            target_account_id: self.target_account_id.clone(),
            target_actor_id: self.target_actor_id.clone(),
            requester_account_id: self.requester_account_id.clone(),
            requester_actor_id: self.requester_actor_id.clone(),
            intended_scope: self.intended_scope.clone(),
            mls_group_id: self.mls_group_id.clone(),
            leaf_allocation: self.leaf_allocation.clone(),
            sidecar_device_allocation: self.sidecar_device_allocation.clone(),
            target_membership_commit_id: self.target_membership_commit_id.clone(),
            claim_purpose: self.claim_purpose,
            required_capabilities: self.required_capabilities.clone(),
            expires_at: self.expires_at,
            target_device_ids: self.target_device_ids.clone(),
            target_keypackage_ref: self.target_keypackage_ref.clone(),
            target_agent_account_id: self.target_agent_account_id.clone(),
            target_agent_verification_method: self.target_agent_verification_method.clone(),
            target_agent_key_authorize_event_id: self.target_agent_key_authorize_event_id.clone(),
            timeout_ms: self.timeout_ms,
            strand_id: self.strand_id.clone(),
            pair_key: self.pair_key.clone(),
            last_resort_allowed: self.last_resort_allowed,
        }
    }

    pub fn validate_shape(&self) -> Result<(), PeerKeyPackageClaimShapeError> {
        if self
            .leaf_allocation
            .as_ref()
            .is_some_and(|a| !self.matches_leaf_allocation(a))
        {
            return Err(PeerKeyPackageClaimShapeError::InvalidAuthorizationModel);
        }
        validate_key_packages_claim_request_shape(
            &self.unsigned_request(),
            &self.requester_authorization,
            &self.service_binding,
        )
    }
}

pub(super) fn validate_key_packages_claim_request_shape(
    unsigned_request: &PeerKeyPackagesClaimFields,
    requester_authorization: &PeerKeyPackageRequesterAuthorization,
    binding: &KeyPackagesClaimServiceBinding,
) -> Result<(), PeerKeyPackageClaimShapeError> {
    validate_peer_claim_fields(unsigned_request)?;
    if unsigned_request.sidecar_device_allocation.is_some()
        && !matches!(requester_authorization,
            PeerKeyPackageRequesterAuthorization::Device { requester_device_id, .. }
                if !unsigned_request.target_device_ids.contains(requester_device_id))
    {
        return Err(PeerKeyPackageClaimShapeError::InvalidAuthorizationModel);
    }
    if unsigned_request
        .requester_account_id
        .as_ref()
        .is_some_and(|a| a.station_id != binding.source_id)
        || unsigned_request
            .target_agent_account_id
            .as_ref()
            .is_some_and(|a| a.station_id != binding.destination_id)
        || unsigned_request
            .target_account_id
            .as_ref()
            .is_some_and(|a| a.station_id != binding.destination_id)
    {
        return Err(PeerKeyPackageClaimShapeError::InvalidAuthorizationModel);
    }

    match requester_authorization {
        PeerKeyPackageRequesterAuthorization::Device {
            verification_method,
            requester_device_id,
            device_authorize_event_id,
            signature,
            ..
        } => {
            if unsigned_request.requester_account_id.is_none()
                || unsigned_request.requester_actor_id.is_some()
                || signature.kid.as_str() != verification_method.as_str()
            {
                return Err(PeerKeyPackageClaimShapeError::VerificationMethodMismatch);
            }
            let _ = (requester_device_id, device_authorize_event_id);
        }
        PeerKeyPackageRequesterAuthorization::RealmDevice {
            verification_method,
            signature,
            ..
        } => {
            if unsigned_request.requester_account_id.is_some()
                || !unsigned_request
                    .requester_actor_id
                    .as_ref()
                    .is_some_and(|actor| {
                        actor.as_realm_actor_id().is_some_and(|id| {
                            Some(&id.realm_id) == unsigned_request.intended_scope.as_realm_scope()
                        })
                    })
                || signature.kid.as_str() != verification_method.as_str()
            {
                return Err(PeerKeyPackageClaimShapeError::InvalidAuthorizationModel);
            }
        }
        PeerKeyPackageRequesterAuthorization::Agent {
            verification_method,
            agent_key_authorize_event_id,
            signature,
            ..
        } => {
            if unsigned_request.requester_account_id.is_none()
                || unsigned_request.requester_actor_id.is_some()
                || signature.kid.as_str() != verification_method.as_str()
            {
                return Err(PeerKeyPackageClaimShapeError::VerificationMethodMismatch);
            }
            let _ = agent_key_authorize_event_id;
        }
    }
    Ok(())
}

#[cfg_attr(feature = "openapi", derive(salvo_oapi::ToSchema))]
#[derive(Clone, Debug, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct PeerKeyPackageClaimReceipt {
    #[serde(with = "arkret_wire::claim_request_token")]
    pub claim_request_token: Base64UrlString,
    pub request_digest: Hash,
    pub claims_digest: Hash,
    pub source_id: DidCoreId,
    pub destination_id: DidCoreId,
    #[serde(
        default,
        skip_serializing_if = "Option::is_none",
        deserialize_with = "arkret_canonical::serde_helpers::deserialize_non_null_optional"
    )]
    pub claim_authority_ref: Option<arkret_wire::StreamCommitAuthorityRef>,
    #[serde(with = "arkret_canonical::serde_helpers::canonical_timestamp")]
    pub claimed_at: Timestamp,
    #[serde(with = "arkret_canonical::serde_helpers::canonical_timestamp")]
    pub expires_at: Timestamp,
    pub signature: KeyOperationSignature,
}

impl PeerKeyPackageClaimReceipt {
    pub fn is_live_at(&self, now: Timestamp) -> bool {
        arkret_wire::ProtocolTimeToleranceScenario::PeerClaim.accepts_window(
            self.claimed_at,
            self.expires_at,
            now,
        )
    }
}

#[cfg_attr(feature = "openapi", derive(salvo_oapi::ToSchema))]
#[derive(Clone, Debug, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct KeyPackagesClaimResponseBody {
    #[serde(deserialize_with = "deserialize_keypackage_nonempty")]
    pub claims: Vec<KeyPackageClaimRecord>,
    pub claim_receipt: PeerKeyPackageClaimReceipt,
    #[serde(
        default,
        skip_serializing_if = "Vec::is_empty",
        deserialize_with = "arkret_wire::deserialize_endpoint_auth_bundles"
    )]
    pub endpoint_auth_bundles: Vec<arkret_wire::EndpointAuthBundleEntry>,
}

impl KeyPackagesClaimResponseBody {
    /// Compare with the exact original command from the requester's private
    /// journal. A standalone receipt cannot establish the target selectors.
    pub fn validate_for_request(
        &self,
        original: &KeyPackagesClaimRequestBody,
    ) -> Result<(), PeerKeyPackageClaimShapeError> {
        original.validate_shape()?;
        self.validate_shape()?;
        let receipt = &self.claim_receipt;
        let digest = arkret_canonical::canonical_sha256(original)
            .map_err(|_| PeerKeyPackageClaimShapeError::InvalidClaimOutcome)?;
        if receipt.request_digest.as_str() != digest
            || receipt.claim_request_token != original.claim_request_token
            || receipt.source_id != original.service_binding.source_id
            || receipt.destination_id != original.service_binding.destination_id
            || receipt.expires_at > original.expires_at
            || (original.leaf_allocation.is_none()
                && !(original.claim_purpose == PeerKeyPackageClaimPurpose::RealmMembership
                    && original.target_membership_commit_id.is_some()
                    && original.target_account_id.is_some()
                    && original.target_device_ids.len() == 1)
                && receipt.expires_at != original.expires_at)
            || ((original.target_keypackage_ref.is_some()
                || original.sidecar_device_allocation.is_some())
                && self.claims.len() != 1)
        {
            return Err(PeerKeyPackageClaimShapeError::InvalidClaimOutcome);
        }
        let request = original.unsigned_request();
        for claim in &self.claims {
            validate_target_claim_evidence(claim, receipt, &request)?;
        }
        Ok(())
    }

    /// Enforce the cross-field receipt/outcome bindings that JSON Schema
    /// cannot express by itself.
    pub fn validate_shape(&self) -> Result<(), PeerKeyPackageClaimShapeError> {
        validate_key_packages_claim_outcome_shape(&self.claims, &self.claim_receipt)
    }
}

pub(super) fn validate_key_packages_claim_outcome_shape(
    claims: &[KeyPackageClaimRecord],
    receipt: &PeerKeyPackageClaimReceipt,
) -> Result<(), PeerKeyPackageClaimShapeError> {
    if claims.is_empty()
        || !arkret_wire::ProtocolTimeToleranceScenario::PeerClaim
            .accepts_lifetime(receipt.claimed_at, receipt.expires_at)
        || claims
            .iter()
            .any(|claim| claim.expires_at < receipt.expires_at)
    {
        return Err(PeerKeyPackageClaimShapeError::InvalidClaimOutcome);
    }
    let mut seen = std::collections::HashSet::with_capacity(claims.len());
    for claim in claims {
        if !seen.insert(&claim.claim_id) {
            return Err(PeerKeyPackageClaimShapeError::InvalidClaimOutcome);
        }
        crate::claim_attestation::validate_record(&claim.claim_attestation, claim, receipt)
            .map_err(|_| PeerKeyPackageClaimShapeError::InvalidClaimOutcome)?;
        claim
            .validate_shape()
            .map_err(|_| PeerKeyPackageClaimShapeError::TargetSignerEvidenceMismatch)?;
    }
    let claims_digest = arkret_canonical::canonical_sha256(&claims)
        .map_err(|_| PeerKeyPackageClaimShapeError::InvalidClaimOutcome)?;
    if receipt.claims_digest.as_str() != claims_digest {
        return Err(PeerKeyPackageClaimShapeError::InvalidClaimOutcome);
    }
    Ok(())
}

/// Owner read of one claim of the caller's own KeyPackage
/// (`ak.self.keys.keypackage_claim.read.resolve.v1`). The response is the
/// byte-identical original [`KeyPackagesClaimResponseBody`].
#[cfg_attr(feature = "openapi", derive(salvo_oapi::ToSchema))]
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct KeyPackagesClaimQueryRequestBody {
    pub claim_id: KeypackageClaimId,
}

#[cfg_attr(feature = "openapi", derive(salvo_oapi::ToSchema))]
#[derive(Clone, Debug, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct PeerKeyPackagesClaimQueryRequestBody {
    #[serde(with = "arkret_wire::claim_request_token")]
    pub claim_request_token: Base64UrlString,
    pub request_digest: Hash,
}

impl PeerKeyPackagesClaimQueryRequestBody {
    pub fn validate_shape(&self) -> Result<(), PeerKeyPackageClaimShapeError> {
        if !(22..=128).contains(&self.claim_request_token.as_str().len()) {
            return Err(PeerKeyPackageClaimShapeError::InvalidClaimRequestId);
        }
        Ok(())
    }
}

#[cfg_attr(feature = "openapi", derive(salvo_oapi::ToSchema))]
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum PeerKeyPackagesClaimQueryState {
    Unknown,
    Pending,
    Claimed,
    Consumed,
    ClaimFailed,
    Expired,
    Revoked,
    UnacceptedExpired,
    ClosedConsumed,
    ClosedInvalidated,
    ClosedMixed,
}
