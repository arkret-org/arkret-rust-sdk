//! Admission contracts within the authority commit wire domain.

use super::*;

#[derive(Clone, Debug, PartialEq, Eq, PartialOrd, Ord, Serialize, Deserialize)]
#[cfg_attr(feature = "openapi", derive(salvo_oapi::ToSchema))]
#[serde(tag = "kind", rename_all = "snake_case", deny_unknown_fields)]
#[cfg_attr(
    feature = "openapi",
    salvo(schema(name = "arkret_wire.authority_commit.EndpointId"))
)]
pub enum EndpointId {
    Device { device_id: DeviceId },
    AgentRuntime { verification_method: DidUrl },
}

impl EndpointId {
    pub fn device_id(&self) -> Option<&DeviceId> {
        match self {
            Self::Device { device_id } => Some(device_id),
            Self::AgentRuntime { .. } => None,
        }
    }
    pub fn agent_verification_method(&self) -> Option<&DidUrl> {
        match self {
            Self::AgentRuntime {
                verification_method,
            } => Some(verification_method),
            Self::Device { .. } => None,
        }
    }
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct MlsWelcomeDelivery {
    pub welcome_id: MlsWelcomeDeliveryId,
    pub effective_scope: ScopeRef,
    #[serde(rename = "commit_event_id")]
    pub commit_event_ref: EventId,
    pub recipient_actor_id: ActorId,
    pub recipient_endpoint: EndpointId,
    #[serde(rename = "keypackage_claim_id")]
    pub keypackage_claim_ref: KeypackageClaimId,
    pub ciphertext_base64url: Base64UrlString,
    pub producer_proof: DetachedObjectSignature,
}

impl MlsWelcomeDelivery {
    /// `recipient_mls_durable_receipt.welcome_digest`: SHA-256 over the JCS
    /// bytes of the complete delivery, `producer_proof` included. The claim
    /// destination records the same value on the claim ledger when it
    /// enqueues the delivery (device-lifecycle §9, §9.2.3).
    pub fn durable_receipt_digest(&self) -> Result<Hash> {
        Ok(Hash::new(crate::canonical::canonical_sha256(self)?)?)
    }

    pub fn validate_shape(&self) -> Result<()> {
        // One MiB of ciphertext per recipient, measured before base64url encoding.
        const MAX_CIPHERTEXT_BYTES: usize = 1024 * 1024;
        if self.ciphertext_base64url.as_str().len() > (MAX_CIPHERTEXT_BYTES * 4).div_ceil(3) {
            return Err(WireError::ProtocolCode {
                code: crate::ErrorCode::PayloadTooLarge,
                message: "MLS Welcome ciphertext exceeds the per-recipient limit".into(),
            });
        }
        let ciphertext = crate::base64url::base64url_decode(self.ciphertext_base64url.as_str())
            .map_err(|_| {
                WireError::Protocol("MLS Welcome ciphertext is not base64url".to_owned())
            })?;
        if ciphertext.is_empty()
            || crate::base64url::base64url_encode(&ciphertext) != self.ciphertext_base64url.as_str()
        {
            return Err(WireError::Protocol(
                "MLS Welcome ciphertext must be canonical unpadded base64url".to_owned(),
            ));
        }
        self.effective_scope.canonical_effective_scope_key_bytes()?;
        Ok(())
    }
}

/// Largest decoded size of one Genesis Blob: the bytes whose unpadded
/// base64url fills `MLS_GROUP_STATE_MATERIAL_MAX_ENCODED_CHARS`. The complete
/// encoded publication request independently retains its 8 MiB canonical
/// operation-body bound; two maximum-sized Blobs cannot fit that request.
pub const MLS_GROUP_STATE_MATERIAL_MAX_BLOB_BYTES: usize = 4_194_304;
const MLS_GROUP_STATE_MATERIAL_MAX_ENCODED_CHARS: usize = 5_592_406;

impl MlsGroupStateMaterial {
    #[must_use]
    pub fn from_bytes(group_info: &[u8], ratchet_tree: &[u8]) -> Self {
        Self {
            group_info_base64url: crate::base64url::base64url_encode(group_info),
            ratchet_tree_base64url: crate::base64url::base64url_encode(ratchet_tree),
        }
    }

    /// Decoded GroupInfo and ratchet_tree bytes after the shape checks; every
    /// failure is `schema_violation`.
    pub fn decode(&self) -> Result<(Vec<u8>, Vec<u8>)> {
        Ok((
            decode_public_group_blob("group_info_base64url", &self.group_info_base64url)?,
            decode_public_group_blob("ratchet_tree_base64url", &self.ratchet_tree_base64url)?,
        ))
    }

    pub fn validate(&self) -> Result<()> {
        self.decode().map(drop)
    }

    /// Decode exact publication bytes and authenticate their original signed
    /// content addresses before the MLS implementation verifies RFC state.
    pub fn decode_for_event(&self, event: &Event) -> Result<(Vec<u8>, Vec<u8>)> {
        if !matches!(
            event.kind,
            crate::EventKind::MlsGenesis | crate::EventKind::MlsCommit
        ) {
            return Err(WireError::ProtocolCode {
                code: crate::ErrorCode::SchemaViolation,
                message: "MLS publication requires Genesis or Commit".into(),
            });
        }
        let (info, tree) = self.decode()?;
        for (field, bytes) in [("group_info_ref", &info), ("ratchet_tree_ref", &tree)] {
            let reference = event
                .payload
                .get(field)
                .and_then(Value::as_str)
                .and_then(|value| crate::BlobRef::new(value).ok())
                .ok_or_else(|| WireError::ProtocolCode {
                    code: crate::ErrorCode::SchemaViolation,
                    message: format!("invalid MLS publication {field}"),
                })?;
            if !reference.matches_bytes(bytes) {
                return Err(WireError::ProtocolCode {
                    code: crate::ErrorCode::SchemaViolation,
                    message: "MLS publication differs from original signed Blob ref".into(),
                });
            }
        }
        Ok((info, tree))
    }
}

fn decode_public_group_blob(field: &str, encoded: &str) -> Result<Vec<u8>> {
    let schema_violation = || WireError::ProtocolCode {
        code: crate::ErrorCode::SchemaViolation,
        message: format!("mls_group_state_material.{field} must be canonical unpadded base64url"),
    };
    if encoded.is_empty() || encoded.len() > MLS_GROUP_STATE_MATERIAL_MAX_ENCODED_CHARS {
        return Err(schema_violation());
    }
    let bytes = crate::base64url::base64url_decode(encoded).map_err(|_| schema_violation())?;
    if crate::base64url::base64url_encode(&bytes) != encoded {
        return Err(schema_violation());
    }
    Ok(bytes)
}

#[derive(Clone, Debug, PartialEq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
#[cfg_attr(feature = "openapi", derive(salvo_oapi::ToSchema))]
pub struct AgentRequestTarget {
    pub kind: String,
    #[serde(
        default,
        skip_serializing_if = "Option::is_none",
        deserialize_with = "arkret_canonical::serde_helpers::deserialize_non_null_optional"
    )]
    pub realm_id: Option<RealmId>,
    #[serde(
        default,
        skip_serializing_if = "Option::is_none",
        deserialize_with = "arkret_canonical::serde_helpers::deserialize_non_null_optional"
    )]
    pub object_ref: Option<crate::ObjectRef>,
    #[serde(
        default,
        skip_serializing_if = "Option::is_none",
        deserialize_with = "arkret_canonical::serde_helpers::deserialize_non_null_optional"
    )]
    pub operation: Option<String>,
    #[serde(
        default,
        skip_serializing_if = "Option::is_none",
        deserialize_with = "arkret_canonical::serde_helpers::deserialize_non_null_optional"
    )]
    pub account_data_key: Option<String>,
}

#[derive(Clone, Debug, PartialEq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
#[cfg_attr(feature = "openapi", derive(salvo_oapi::ToSchema))]
pub struct HomeRequestDescriptor {
    pub request_id: crate::RequestId,
    pub request_canonical_digest: Hash,
    pub proposed_action: String,
    pub target_descriptor: AgentRequestTarget,
}

impl HomeRequestDescriptor {
    pub fn digest(&self) -> Result<Hash> {
        if self.proposed_action.is_empty() {
            return Err(WireError::Protocol(
                "invalid home request descriptor".into(),
            ));
        }
        Ok(Hash::new(arkret_canonical::canonical_sha256(self)?)?)
    }
}

#[derive(Clone, Debug, PartialEq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
#[cfg_attr(feature = "openapi", derive(salvo_oapi::ToSchema))]
pub struct HomeRequestAttestation {
    pub home_station_id: DidCoreId,
    pub controller_account_id: AccountId,
    pub agent_id: DidCoreId,
    pub target_realm_id: RealmId,
    pub request_event_id: EventId,
    pub descriptor_digest: Hash,
    #[serde(with = "arkret_canonical::serde_helpers::canonical_timestamp")]
    pub request_expires_at: Timestamp,
    pub verification_method: DidUrl,
    pub signature: String,
}

impl HomeRequestAttestation {
    /// Signature verification must use the controller's independently resolved home key.
    pub fn signing_bytes(&self) -> Result<Vec<u8>> {
        self.controller_account_id.validate()?;
        if self.controller_account_id.station_id != self.home_station_id
            || !self.descriptor_digest.as_str().starts_with("sha256:")
        {
            return Err(WireError::Protocol("invalid home request binding".into()));
        }
        let value = arkret_canonical::unsigned_value(self, &["signature"])?;
        let mut bytes = b"ak.agent_action_request_attestation.v1\n".to_vec();
        bytes.extend(arkret_canonical::canonical_json_bytes(&value)?);
        Ok(bytes)
    }

    pub fn verify_descriptor(&self, descriptor: &HomeRequestDescriptor) -> Result<()> {
        self.signing_bytes()?;
        if self.descriptor_digest != descriptor.digest()?
            || descriptor.target_descriptor.realm_id.as_ref() != Some(&self.target_realm_id)
        {
            return Err(WireError::Protocol(
                "home request descriptor mismatch".into(),
            ));
        }
        Ok(())
    }

    pub fn matches_approval(
        &self,
        descriptor: &HomeRequestDescriptor,
        event: &Event,
    ) -> Result<()> {
        self.verify_descriptor(descriptor)?;
        let payload = &event.payload;
        if event.kind != crate::EventKind::AgentActionApprove
            || !matches!(&event.actor_id, ActorId::Account { account_id } if account_id == &self.controller_account_id)
            || payload.get("request_id").and_then(|v| v.as_str())
                != Some(descriptor.request_id.as_str())
            || payload.get("agent_id").and_then(|v| v.as_str()) != Some(self.agent_id.as_str())
            || payload.get("proposed_action").and_then(|v| v.as_str())
                != Some(descriptor.proposed_action.as_str())
            || payload.get("target")
                != Some(
                    &serde_json::to_value(&descriptor.target_descriptor)
                        .map_err(|e| WireError::Protocol(e.to_string()))?,
                )
        {
            return Err(WireError::Protocol(
                "approval does not match home attestation".into(),
            ));
        }
        Ok(())
    }
}

#[derive(Clone, Debug, PartialEq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
#[cfg_attr(feature = "openapi", derive(salvo_oapi::ToSchema))]
pub struct SelfAgentActionRequestSettleRequestBody {
    pub agent_id: DidCoreId,
    pub request_id: crate::RequestId,
}

#[derive(Clone, Debug, PartialEq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
#[cfg_attr(feature = "openapi", derive(salvo_oapi::ToSchema))]
pub struct PeerAgentActionRequestSettleRequestBody {
    pub attestation: HomeRequestAttestation,
}

#[derive(Clone, Debug, PartialEq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
#[cfg_attr(feature = "openapi", derive(salvo_oapi::ToSchema))]
#[serde(tag = "decision", rename_all = "snake_case")]
pub enum AgentActionRequestDecision {
    Approved {
        request_event_id: EventId,
        approve_event_id: EventId,
        commit_id: StreamCommitId,
        #[serde(with = "arkret_canonical::serde_helpers::canonical_timestamp")]
        committed_at: Timestamp,
    },
    ClosedExpired {
        request_event_id: EventId,
        #[serde(with = "arkret_canonical::serde_helpers::canonical_timestamp")]
        committed_at: Timestamp,
    },
}

#[derive(Clone, Debug, PartialEq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
#[cfg_attr(feature = "openapi", derive(salvo_oapi::ToSchema))]
pub struct AgentActionRequestView {
    pub attestation: HomeRequestAttestation,
    #[serde(
        default,
        skip_serializing_if = "Option::is_none",
        deserialize_with = "arkret_canonical::serde_helpers::deserialize_non_null_optional"
    )]
    pub terminal_decision: Option<AgentActionRequestDecision>,
    pub descriptor: HomeRequestDescriptor,
}

#[derive(Clone, Debug, PartialEq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
#[cfg_attr(feature = "openapi", derive(salvo_oapi::ToSchema))]
pub struct AgentActionRequestPage {
    pub requests: Vec<AgentActionRequestView>,
    pub subscribe_after_cursor: String,
    #[serde(
        default,
        skip_serializing_if = "Option::is_none",
        deserialize_with = "arkret_canonical::serde_helpers::deserialize_non_null_optional"
    )]
    pub next_cursor: Option<String>,
    pub has_more: bool,
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct DeviceRevokeApprovalRequestBody {
    pub account_id: crate::AccountId,
    pub authorizing_device_id: crate::DeviceId,
    pub device_generation: u64,
    pub revoke_event_id: crate::EventId,
}

#[cfg_attr(feature = "openapi", derive(salvo_oapi::ToSchema))]
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct DeviceRevokeApproval {
    pub issuer_id: crate::DidCoreId,
    pub station_id: crate::DidCoreId,
    pub account_id: crate::AccountId,
    pub authorizing_device_id: crate::DeviceId,
    pub device_generation: u64,
    pub revoke_event_id: crate::EventId,
    #[serde(with = "arkret_canonical::serde_helpers::canonical_timestamp")]
    pub issued_at: arkret_canonical::Timestamp,
    #[serde(with = "arkret_canonical::serde_helpers::canonical_timestamp")]
    pub expires_at: arkret_canonical::Timestamp,
    pub verification_method: crate::DidUrl,
    pub signature: crate::Base64UrlString,
}

impl DeviceRevokeApproval {
    pub fn signing_bytes(&self) -> Result<Vec<u8>> {
        let unsigned = arkret_canonical::canonical::unsigned_value(self, &["signature"])?;
        let mut bytes = b"ak.device_revoke_approval.v1\n".to_vec();
        bytes.extend(arkret_canonical::canonical_json_bytes(&unsigned)?);
        Ok(bytes)
    }

    pub fn validate_structural(&self) -> Result<()> {
        self.account_id.validate()?;
        let lifetime = self
            .expires_at
            .as_millisecond()
            .checked_sub(self.issued_at.as_millisecond());
        if !(1..=9_007_199_254_740_991).contains(&self.device_generation)
            || self.station_id != self.account_id.station_id
            || !matches!(lifetime, Some(1..=300_000))
            || self.signature.as_str().len() != 86
        {
            return Err(WireError::Protocol("invalid device revoke approval".into()));
        }
        Ok(())
    }
}

#[cfg_attr(feature = "openapi", derive(salvo_oapi::ToSchema))]
#[derive(Clone, Debug, PartialEq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
#[cfg_attr(
    feature = "openapi",
    salvo(schema(name = "arkret_wire.authority_commit.EventAdmissionSubmission"))
)]
pub struct EventAdmissionSubmission {
    #[cfg_attr(feature = "openapi", salvo(schema(value_type = Object)))]
    pub event: Event,
    #[serde(
        default,
        skip_serializing_if = "Option::is_none",
        deserialize_with = "deserialize_event_approval_signatures"
    )]
    #[cfg_attr(feature = "openapi", salvo(schema(value_type = Option<Vec<Object>>)))]
    pub approval_signatures: Option<Vec<ApprovalSignature>>,
    #[serde(
        default,
        skip_serializing_if = "Option::is_none",
        deserialize_with = "arkret_canonical::serde_helpers::deserialize_non_null_optional"
    )]
    pub mls_join_keypackage_grant: Option<Box<crate::MlsJoinKeypackageGrant>>,
    #[serde(
        default,
        skip_serializing_if = "Option::is_none",
        deserialize_with = "crate::serde_helpers::deserialize_non_null_optional"
    )]
    #[cfg_attr(feature = "openapi", salvo(schema(value_type = Option<Object>)))]
    pub mls_group_state_material: Option<MlsGroupStateMaterial>,
    #[serde(
        default,
        skip_serializing_if = "Option::is_none",
        deserialize_with = "crate::serde_helpers::deserialize_non_null_optional"
    )]
    #[cfg_attr(feature = "openapi", salvo(schema(value_type = Option<Object>)))]
    pub recovery_policy_approval:
        Option<Box<crate::recovery_policy_approval::RecoveryPolicyApproval>>,
    #[serde(
        default,
        skip_serializing_if = "Option::is_none",
        deserialize_with = "crate::serde_helpers::deserialize_non_null_optional"
    )]
    pub agent_runtime_key_claim: Option<Box<crate::agent_runtime_key_claim::AgentRuntimeKeyClaim>>,
    #[serde(
        default,
        skip_serializing_if = "Option::is_none",
        deserialize_with = "arkret_canonical::serde_helpers::deserialize_non_null_optional"
    )]
    pub request_attestation: Option<Box<HomeRequestAttestation>>,
    #[serde(
        default,
        skip_serializing_if = "Option::is_none",
        deserialize_with = "arkret_canonical::serde_helpers::deserialize_non_null_optional"
    )]
    #[cfg_attr(feature = "openapi", salvo(schema(value_type = Option<Object>)))]
    pub device_revoke_approval: Option<Box<DeviceRevokeApproval>>,
    #[serde(
        default,
        skip_serializing_if = "Option::is_none",
        deserialize_with = "arkret_canonical::serde_helpers::deserialize_non_null_optional"
    )]
    pub request_descriptor: Option<Box<HomeRequestDescriptor>>,
    #[serde(
        default,
        skip_serializing_if = "Option::is_none",
        deserialize_with = "arkret_canonical::serde_helpers::deserialize_non_null_optional"
    )]
    pub authority_locator_hints: Option<Vec<crate::RealmJoinCandidate>>,
}

// The registered carrier permits absence or an array, never explicit null.
// Missing members use the field default; present members must decode as Vec.
pub(super) fn deserialize_present_approval_signatures<'de, D>(
    deserializer: D,
) -> std::result::Result<Option<Vec<ApprovalSignature>>, D::Error>
where
    D: Deserializer<'de>,
{
    deserialize_bounded_approvals::<D, 16>(deserializer)
}

fn deserialize_event_approval_signatures<'de, D>(
    deserializer: D,
) -> std::result::Result<Option<Vec<ApprovalSignature>>, D::Error>
where
    D: Deserializer<'de>,
{
    deserialize_bounded_approvals::<D, 64>(deserializer)
}

fn deserialize_bounded_approvals<'de, D: Deserializer<'de>, const MAX: usize>(
    deserializer: D,
) -> std::result::Result<Option<Vec<ApprovalSignature>>, D::Error> {
    let votes = Vec::<ApprovalSignature>::deserialize(deserializer)?;
    if !(1..=MAX).contains(&votes.len()) {
        return Err(serde::de::Error::custom(format!(
            "expected 1 to {MAX} approvals"
        )));
    }
    Ok(Some(votes))
}

impl EventAdmissionSubmission {
    pub fn validate_initial_admission(&self) -> Result<()> {
        self.validate()
    }

    #[must_use]
    pub fn new(event: Event) -> Self {
        Self {
            event,
            device_revoke_approval: None,
            approval_signatures: None,
            mls_join_keypackage_grant: None,
            mls_group_state_material: None,
            recovery_policy_approval: None,
            agent_runtime_key_claim: None,
            request_attestation: None,
            authority_locator_hints: None,
            request_descriptor: None,
        }
    }

    #[must_use]
    pub fn with_agent_runtime_key_claim(
        event: Event,
        claim: crate::agent_runtime_key_claim::AgentRuntimeKeyClaim,
    ) -> Self {
        Self {
            agent_runtime_key_claim: Some(Box::new(claim)),
            ..Self::new(event)
        }
    }

    #[must_use]
    pub fn with_genesis_material(event: Event, material: MlsGroupStateMaterial) -> Self {
        Self {
            mls_group_state_material: Some(material),
            ..Self::new(event)
        }
    }

    pub fn validate(&self) -> Result<()> {
        self.event.validate_for_submit_structural()?;
        let requires_revoke = self.event.kind == crate::EventKind::DeviceRevoke
            && self.event.actor_id.as_account_id().is_some();
        if self.device_revoke_approval.is_some() != requires_revoke {
            return Err(WireError::Protocol(
                "device revoke approval scope mismatch".into(),
            ));
        }
        if let Some(approval) = &self.device_revoke_approval {
            approval.validate_structural()?;
            if self.event.event_id != approval.revoke_event_id
                || self.event.actor_id.as_account_id() != Some(&approval.account_id)
            {
                return Err(WireError::Protocol(
                    "device revoke approval target mismatch".into(),
                ));
            }
        }
        if self.recovery_policy_approval.is_some()
            && (!crate::recovery_policy_approval::is_recovery_policy_event(&self.event)
                || self.approval_signatures.is_some())
        {
            return Err(WireError::Protocol(
                "recovery-policy approval is exclusive to its single Event branch".into(),
            ));
        }
        if let Some(material) = &self.mls_group_state_material {
            if self.event.kind != crate::EventKind::MlsGenesis {
                return Err(WireError::ProtocolCode {
                    code: crate::ErrorCode::SchemaViolation,
                    message: "inline public material requires an MLS Genesis Event".into(),
                });
            }
            material.validate()?;
        }
        let requires_attestation = self.event.kind == crate::EventKind::AgentActionApprove
            && self.event.payload.contains_key("request_id");
        if self.request_attestation.is_some() != requires_attestation
            || self.request_descriptor.is_some() != requires_attestation
        {
            return Err(WireError::Protocol(
                "only request-driven approvals require an attestation".into(),
            ));
        }
        if let (Some(attestation), Some(descriptor)) =
            (&self.request_attestation, &self.request_descriptor)
        {
            attestation.matches_approval(descriptor, &self.event)?;
        }
        if let Some(claim) = &self.agent_runtime_key_claim {
            if self.event.kind != crate::EventKind::AgentKeyAuthorize {
                return Err(WireError::ProtocolCode {
                    code: crate::ErrorCode::SchemaViolation,
                    message: "agent_runtime_key_claim requires an ak.agent.key.authorize Event"
                        .into(),
                });
            }
            claim.validate()?;
            let supplied = self.event.payload.get("runtime_installation_id");
            if !matches!(
                (supplied, claim.runtime_installation_id.as_ref()),
                (None, None)
            ) && !matches!((supplied, claim.runtime_installation_id.as_ref()),
                    (Some(Value::String(id)), Some(signed)) if id == signed.as_str())
            {
                return Err(WireError::ProtocolCode {
                    code: crate::ErrorCode::SchemaViolation,
                    message: "Agent authorization and claim runtime_installation_id differ".into(),
                });
            }
        }
        if self
            .approval_signatures
            .as_ref()
            .is_some_and(|v| !(1..=64).contains(&v.len()))
        {
            return Err(WireError::Protocol(
                "approval_signatures must be omitted or have 1 to 64 items".to_owned(),
            ));
        }
        if let Some(hints) = &self.authority_locator_hints {
            crate::validate_authority_locator_hints(hints)?;
            if !(matches!(
                self.event.kind,
                crate::EventKind::InviteAccept | crate::EventKind::RealmInviteLinkAccept
            ) || self.event.kind == crate::EventKind::MemberState
                && matches!(
                    self.event.payload.get("membership").and_then(Value::as_str),
                    Some("join" | "knock")
                ))
            {
                return Err(WireError::Protocol(
                    "locator hints only apply to joining or knocking".into(),
                ));
            }
        }
        // A grant on a knock reaches G for a final mls_join_grant_not_applicable decision.
        let knock = self.event.kind == crate::EventKind::MemberState
            && self.event.payload.get("membership").and_then(Value::as_str) == Some("knock");
        if let Some(grant) = &self.mls_join_keypackage_grant
            && !knock
        {
            grant.verify_member_event(&self.event)?;
        }
        Ok(())
    }
}

impl ActorPrivateEventSubmitRequestBody {
    /// All registered actor-private Event kinds.
    pub const SUBMIT_KINDS: [crate::EventKind; 6] = [
        crate::EventKind::AccountDataSet,
        crate::EventKind::AgentActionReject,
        crate::EventKind::AgentActionRequest,
        crate::EventKind::AgentParticipationSet,
        crate::EventKind::DevicePushRoute,
        crate::EventKind::ReadCursorAdvance,
    ];

    #[must_use]
    pub fn new(event: Event) -> Self {
        Self { event }
    }

    pub fn validate(&self) -> Result<()> {
        if !Self::SUBMIT_KINDS.contains(&self.event.kind) {
            return Err(WireError::Protocol(format!(
                "{} is not submitted through the actor-private Event operation",
                self.event.kind.as_str()
            )));
        }
        self.event.validate_for_submit_structural()
    }
}

/// The position one read cursor stands at.
///
/// `read-cursor.schema.json#/$defs/position` carries exactly the Event
/// identity plus the authoring HLC. It is a single point on the actor's own
/// stream, not a set: the multi-device merge rule below compares two positions
/// by causal reachability between those two Event ids, and the HLC is a
/// tie-break input only.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
#[cfg_attr(feature = "openapi", derive(salvo_oapi::ToSchema))]
// Field declaration order is byte-for-byte the `properties` order of
// `read-cursor.schema.json#/$defs/position`.
#[cfg_attr(
    feature = "openapi",
    salvo(schema(name = "arkret_wire.authority_commit.ReadCursorPosition"))
)]
pub struct ReadCursorPosition {
    pub event_id: EventId,
    pub hlc: Hlc,
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
#[cfg_attr(feature = "openapi", derive(salvo_oapi::ToSchema))]
// Field declaration order is byte-for-byte the `properties` order of
// `read-cursor-operations.schema.json#/$defs/read_cursor_marker`.
#[cfg_attr(
    feature = "openapi",
    salvo(schema(name = "arkret_wire.authority_commit.ReadCursorMarker"))
)]
pub struct ReadCursorMarker {
    pub realm_id: RealmId,
    pub endpoint: EndpointId,
    pub read_scope: ReadCursorScope,
    pub position: ReadCursorPosition,
    #[serde(with = "arkret_canonical::serde_helpers::positive_uint64_decimal")]
    pub winner_sequence: u64,
    #[serde(with = "arkret_canonical::serde_helpers::canonical_timestamp")]
    pub updated_at: Timestamp,
}

impl ReadCursorMarker {
    pub fn sort_key(&self) -> Result<(String, Vec<u8>)> {
        self.read_scope.validate()?;
        Ok((
            self.realm_id.as_str().to_owned(),
            arkret_canonical::canonical_json_bytes(&self.read_scope)?,
        ))
    }
}

/// Outcome of `ak.self.actor_private_events.command.submit.v1`, discriminated
/// by `event_kind`. An exact retry returns the first stored outcome; no
/// StreamCommit exists for these writes.
///
/// Spec: `service-operation-dtos.schema.json#/$defs/ActorPrivateEventSubmitResponseBody`.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "event_kind", deny_unknown_fields)]
pub enum ActorPrivateEventSubmitResponseBody {
    #[serde(rename = "ak.account_data.set")]
    AccountDataSet {
        accepted_event_id: EventId,
        #[serde(with = "arkret_canonical::serde_helpers::positive_int64_decimal")]
        revision: u64,
        #[serde(with = "arkret_canonical::serde_helpers::canonical_timestamp")]
        updated_at: Timestamp,
    },
    #[serde(rename = "ak.agent.action_reject")]
    AgentActionReject { accepted_event_id: EventId },
    #[serde(rename = "ak.agent.action_request")]
    AgentActionRequest { accepted_event_id: EventId },
    #[serde(rename = "ak.agent.participation.set")]
    AgentParticipationSet {
        accepted_event_id: EventId,
        #[serde(with = "arkret_canonical::serde_helpers::positive_int64_decimal")]
        revision: u64,
    },

    /// `revision` is what the next write of this route names as
    /// `expected_server_revision`.
    #[serde(rename = "ak.device.push_route")]
    DevicePushRoute {
        accepted_event_id: EventId,
        #[serde(with = "arkret_canonical::serde_helpers::positive_int64_decimal")]
        revision: u64,
    },
    #[serde(rename = "ak.read_cursor.advance")]
    ReadCursorAdvance {
        accepted_event_id: EventId,
        marker: Box<ReadCursorMarker>,
    },
}

impl ActorPrivateEventSubmitResponseBody {
    #[must_use]
    pub fn accepted_event_id(&self) -> &EventId {
        match self {
            Self::AgentActionReject { accepted_event_id }
            | Self::AgentActionRequest { accepted_event_id }
            | Self::AgentParticipationSet {
                accepted_event_id, ..
            }
            | Self::DevicePushRoute {
                accepted_event_id, ..
            }
            | Self::AccountDataSet {
                accepted_event_id, ..
            }
            | Self::ReadCursorAdvance {
                accepted_event_id, ..
            } => accepted_event_id,
        }
    }

    #[must_use]
    pub fn event_kind(&self) -> crate::EventKind {
        match self {
            Self::AccountDataSet { .. } => crate::EventKind::AccountDataSet,
            Self::ReadCursorAdvance { .. } => crate::EventKind::ReadCursorAdvance,
            Self::AgentActionReject { .. } => crate::EventKind::AgentActionReject,
            Self::AgentActionRequest { .. } => crate::EventKind::AgentActionRequest,
            Self::AgentParticipationSet { .. } => crate::EventKind::AgentParticipationSet,

            Self::DevicePushRoute { .. } => crate::EventKind::DevicePushRoute,
        }
    }

    /// Shape check plus the binding to the exact submitted Event.
    pub fn validate_for_request(&self, request: &ActorPrivateEventSubmitRequestBody) -> Result<()> {
        if matches!(
            self,
            Self::DevicePushRoute { revision: 0, .. } | Self::AccountDataSet { revision: 0, .. }
        ) {
            return Err(WireError::Protocol(
                "actor-private outcome revision must be at least 1".to_owned(),
            ));
        }
        if self.event_kind() != request.event.kind
            || self.accepted_event_id() != &request.event.event_id
        {
            return Err(WireError::Protocol(
                "actor-private submit outcome does not bind the submitted Event".to_owned(),
            ));
        }
        if let Self::AgentParticipationSet { revision, .. }
        | Self::DevicePushRoute { revision, .. }
        | Self::AccountDataSet { revision, .. } = self
        {
            let expected = request
                .event
                .payload
                .get("expected_server_revision")
                .and_then(|v| {
                    arkret_canonical::serde_helpers::replace_expected_int64_decimal::deserialize(v)
                        .ok()
                });
            if expected.and_then(|n| n.checked_add(1)) != Some(*revision) {
                return Err(WireError::Protocol(
                    "private CAS revision must advance the submitted revision by one".to_owned(),
                ));
            }
        }
        Ok(())
    }
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "context_kind", rename_all = "snake_case", deny_unknown_fields)]
pub enum ApprovalContext {
    Grant {
        grant_id: GrantId,
    },
    RealmGovernance {},
    Management {
        management_operation: crate::ManagementOperation,
        effective_scope: ScopeRef,
        expected_commit_id: StreamCommitId,
        #[serde(with = "crate::serde_helpers::canonical_timestamp")]
        issued_at: Timestamp,
        #[serde(with = "crate::serde_helpers::canonical_timestamp")]
        expires_at: Timestamp,
    },
    /// A separate one-vote requirement of the exact target List's WIP policy.
    /// The revision is the List metadata current result at the authority cut.
    ListWip {
        list_space_id: SpaceId,
        list_policy_revision: CurrentRevision,
    },
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "target_kind", rename_all = "snake_case", deny_unknown_fields)]
pub enum ApprovalTarget {
    Event { event_id: EventId },
    Operation {},
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ApprovalSignatureInput {
    pub approval_context: ApprovalContext,
    pub approval_target: ApprovalTarget,
    pub request_canonical_digest: Hash,
    pub operation: String,
    pub action: CapabilityActionId,
    pub realm_id: RealmId,
    pub initiating_actor_id: ActorId,
    pub approver_did: Did,
    #[serde(with = "crate::serde_helpers::canonical_timestamp")]
    pub approved_at: Timestamp,
    pub nonce: String,
}

impl ApprovalSignatureInput {
    /// Check the Event target and the candidate window before signing or admission.
    /// The verifier matches the actual Event, policy Commit and business scope.
    pub fn validate_management_context(&self) -> Result<()> {
        if let ApprovalContext::Management {
            effective_scope,
            issued_at,
            expires_at,
            ..
        } = &self.approval_context
            && (!matches!(self.approval_target, ApprovalTarget::Event { .. })
                || !matches!(effective_scope, ScopeRef::Realm {realm_id} if realm_id == &self.realm_id)
                || expires_at <= issued_at
                || expires_at.as_millisecond() - issued_at.as_millisecond() > 86_400_000
                || self.approved_at < *issued_at
                || self.approved_at >= *expires_at)
        {
            return Err(WireError::Protocol(
                "management approval must bind an Event, its Realm and a valid candidate window"
                    .into(),
            ));
        }
        Ok(())
    }

    /// Validate the registry-owned future-only bound for `approved_at`.
    ///
    /// Grant-specific lower bounds (`issued_at` and a temporal constraint's
    /// `not_before`) require the authoritative grant projection and therefore
    /// remain the governing Station reducer's responsibility.
    pub fn validate_approved_at(&self, verification_time: Timestamp) -> Result<()> {
        validate_approval_timestamp(self.approved_at, verification_time)
    }

    /// Check the signed List WIP context against a move or initial placement and the
    /// authority-read List metadata revision. Signature, digest, approver
    /// capability and nonce verification still belong to the governing unit.
    pub fn validate_list_wip_binding(
        &self,
        event: &Event,
        operation: &str,
        list_space_id: &SpaceId,
        list_policy_revision: &CurrentRevision,
    ) -> Result<()> {
        if !matches!(
            &self.approval_context,
            ApprovalContext::ListWip {
                list_space_id: signed_list,
                list_policy_revision: signed_revision,
            } if signed_list == list_space_id && signed_revision == list_policy_revision
        ) || !matches!(
            &self.approval_target,
            ApprovalTarget::Event { event_id } if event_id == &event.event_id
        ) || self.action != CapabilityActionId::StrandMove
            || self.operation != operation
            || event.realm_id().as_ref() != Some(&self.realm_id)
            || self.initiating_actor_id != event.actor_id
            || match event.kind {
                crate::EventKind::StrandMove => event.payload.get("target_space_id"),
                crate::EventKind::StrandCreate => event
                    .payload
                    .get("initial_placement")
                    .and_then(|placement| placement.get("target_space_id")),
                _ => None,
            }
            .and_then(Value::as_str)
                != Some(list_space_id.as_str())
        {
            return Err(WireError::Protocol(
                "List WIP approval does not bind the exact placement and List revision".to_owned(),
            ));
        }
        Ok(())
    }
}

/// Apply the canonical `ak.time_tolerance.approval_approved_at.v1` scenario.
/// Past timestamps are not rejected by this future-only guard.
pub fn validate_approval_timestamp(
    approved_at: Timestamp,
    verification_time: Timestamp,
) -> Result<()> {
    use arkret_identifiers::{
        ProtocolTimeToleranceDirection, ProtocolTimeToleranceScenario,
        protocol_time_tolerance_scenario_descriptor,
    };

    let scenario = protocol_time_tolerance_scenario_descriptor(
        ProtocolTimeToleranceScenario::ApprovalApprovedAt,
    );
    debug_assert_eq!(
        scenario.direction,
        ProtocolTimeToleranceDirection::FutureOnly
    );
    let latest = verification_time
        .checked_add(SignedDuration::from_millis(scenario.tolerance_ms()))
        .ok_or_else(|| {
            WireError::Protocol(
                "approval verification time cannot represent the registered future bound"
                    .to_owned(),
            )
        })?;
    if approved_at > latest {
        return Err(WireError::Protocol(format!(
            "approval approved_at exceeds the registered future-only bound for {}",
            scenario.scenario_id
        )));
    }
    Ok(())
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ApprovalSignatureProof {
    pub verification_method: DidUrl,
    pub signature: String,
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ApprovalSignature {
    pub input: ApprovalSignatureInput,
    pub proof: ApprovalSignatureProof,
}

impl ApprovalSignature {
    /// Complete shape checks not already enforced by the closed serde carriers
    /// and typed IDs in approval-signature.schema.json. This establishes no
    /// signature, historical control, voting qualification, or consumed nonce.
    pub fn validate(&self) -> Result<()> {
        self.input.validate_management_context()?;
        if self.input.approver_did.as_str().len() > 512
            || !self.input.approver_did.as_str().is_ascii()
        {
            return Err(WireError::Protocol(
                "approval requires an ASCII DID of at most 512 bytes".into(),
            ));
        }
        if !(22..=256).contains(&self.input.nonce.len())
            || !self
                .input
                .nonce
                .bytes()
                .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'.' | b'_' | b'~' | b'-'))
        {
            return Err(WireError::Protocol(
                "approval nonce requires 22..=256 unreserved ASCII characters".into(),
            ));
        }
        if self.input.request_canonical_digest.digest_suite()?
            != arkret_canonical::DigestSuite::Sha256
        {
            return Err(WireError::Protocol(
                "approval request digest must use SHA-256".into(),
            ));
        }
        if crate::ServiceOperationId::from_wire(&self.input.operation).is_none() {
            return Err(WireError::Protocol(
                "approval operation is not registered".into(),
            ));
        }
        if matches!(self.input.approval_target, ApprovalTarget::Operation {})
            && !matches!(
                self.input.operation.as_str(),
                crate::ServiceOperationId::SELF_EVENTS_COMMAND_SUBMIT_V1
                    | crate::ServiceOperationId::SELF_APPLET_CONFIGURATION_COMMAND_SUBMIT_V1
            )
        {
            return Err(WireError::Protocol(
                "approval operation target has no registered evidence carrier".into(),
            ));
        }
        if !crate::base64url::base64url_decode(&self.proof.signature).is_ok_and(|bytes| {
            bytes.len() == 64 && crate::base64url::base64url_encode(bytes) == self.proof.signature
        }) {
            return Err(WireError::Protocol(
                "approval proof must be a canonical bare Ed25519 signature".into(),
            ));
        }
        arkret_canonical::canonical::validate_timestamp_canonical(
            &arkret_canonical::canonical::format_timestamp_canonical(self.input.approved_at),
        )?;
        // Existing canonical numeric validation also checks a directly
        // constructed List current revision before it can be signed.
        arkret_canonical::canonical::canonical_json_bytes(self)?;
        Ok(())
    }
}

/// Exact ordered, atomic PCR genesis unit: an identity-root signed
/// `ak.realm.create` followed by a founding-device signed
/// `ak.device.authorize` and `ak.policy.set`. These Events are replayable only inside this complete
/// unit and its accepted receipt closure, never as standalone shared-history
/// Events, and no partial acceptance is permitted.
// Field declaration order is byte-for-byte the properties order of
// principal-operations.schema.json#/$defs/pcr_genesis_unit.
#[cfg_attr(feature = "openapi", derive(salvo_oapi::ToSchema))]
#[derive(Clone, Debug, PartialEq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
#[cfg_attr(
    feature = "openapi",
    salvo(schema(name = "arkret_wire.authority_commit.PcrGenesisUnit"))
)]
pub struct PcrGenesisUnit {
    #[cfg_attr(feature = "openapi", salvo(schema(value_type = Vec<serde_json::Value>)))]
    pub events: [Event; 3],
}

impl PcrGenesisUnit {
    pub fn new(create: Event, founding_authorize: Event, initial_policy: Event) -> Result<Self> {
        let unit = Self {
            events: [create, founding_authorize, initial_policy],
        };
        unit.validate_ordered_envelopes()?;
        Ok(unit)
    }

    #[must_use]
    pub fn create(&self) -> &Event {
        &self.events[0]
    }

    #[must_use]
    pub fn founding_authorize(&self) -> &Event {
        &self.events[1]
    }

    #[must_use]
    pub fn initial_policy(&self) -> &Event {
        &self.events[2]
    }

    pub fn validate_ordered_envelopes(&self) -> Result<()> {
        let create = self.create();
        let authorize = self.founding_authorize();
        let policy = self.initial_policy();
        if !GenesisGovernance::from_genesis(create)?.is_human() {
            return Err(WireError::Protocol(
                "registration-anchor unit is not a Human genesis".into(),
            ));
        }
        let realm = RealmId::from_event_id(&create.event_id);
        if self.events.iter().any(|event| {
            event.executed_by.is_some()
                || event.authorization_ref.is_some()
                || event.producer_proof.is_none()
        }) || !matches!(create.scope_ref, crate::ScopeRef::RealmGenesis)
            || authorize.scope_ref != crate::ScopeRef::realm(realm.clone())
            || policy.scope_ref != authorize.scope_ref
            || [authorize, policy].iter().any(|event| {
                event.semantic_refs.iter().any(|reference| {
                    reference.id == create.event_id.as_str()
                        || reference.id == authorize.event_id.as_str()
                })
            })
            || create.kind != crate::EventKind::RealmCreate
            || authorize.kind != crate::EventKind::DeviceAuthorize
            || create.actor_id != authorize.actor_id
            || create.realm_id() != authorize.realm_id()
            || create.realm_id() != Some(RealmId::from_event_id(&create.event_id))
            || policy.kind != crate::EventKind::PolicySet
            || policy.actor_id != create.actor_id
            || policy.actual_signer() != &create.actor_id
            || policy.realm_id() != create.realm_id()
            || policy.event_id == create.event_id
            || policy.event_id == authorize.event_id
            || create.event_id == authorize.event_id
        {
            return Err(WireError::Protocol(
                "PCR genesis unit must be the exact ordered create/authorize/policy unit"
                    .to_owned(),
            ));
        }
        for event in &self.events {
            event.validate_for_submit_structural()?;
        }
        Ok(())
    }
}

#[derive(Clone, Debug, PartialEq, Serialize, Deserialize)]
#[serde(deny_unknown_fields, bound(deserialize = "Source: Deserialize<'de>"))]
pub struct MlsCommitJournalEntry<Source = NoRecoverySource> {
    pub commit_event: Event,
    pub welcomes: Vec<MlsWelcomeDelivery>,
    pub idempotency_key: UuidV7,
    #[serde(
        default,
        skip_serializing_if = "Option::is_none",
        deserialize_with = "crate::serde_helpers::deserialize_non_null_optional"
    )]
    pub recovery_source: Option<Source>,
    #[serde(
        default,
        skip_serializing_if = "Option::is_none",
        deserialize_with = "crate::serde_helpers::deserialize_non_null_optional"
    )]
    pub mls_group_state_material: Option<MlsGroupStateMaterial>,
    #[serde(
        default,
        skip_serializing_if = "Option::is_none",
        deserialize_with = "deserialize_present_approval_signatures"
    )]
    pub approval_signatures: Option<Vec<ApprovalSignature>>,
}

/// Frozen local operation, including the idempotency identity. Use the HTTP projection for
/// transport.
pub type MlsCommitSubmission<Source = NoRecoverySource> = MlsCommitJournalEntry<Source>;

// The journal retains request identity independently of the canonical HTTP
// entity. Never serialize a journal entry as the entity or accept its header
// inside the entity.
#[derive(Clone, Debug, PartialEq)]
pub struct MlsCommitHttpBody<Source = NoRecoverySource> {
    pub commit_event: Event,
    pub welcomes: Vec<MlsWelcomeDelivery>,
    pub recovery_source: Option<Source>,
    pub mls_group_state_material: Option<MlsGroupStateMaterial>,
    pub approval_signatures: Option<Vec<ApprovalSignature>>,
}

#[derive(Serialize, Deserialize)]
#[serde(
    remote = "MlsCommitHttpBody",
    deny_unknown_fields,
    bound(deserialize = "Source: Deserialize<'de>")
)]
struct MlsCommitHttpBodyWire<Source = NoRecoverySource> {
    commit_event: Event,
    welcomes: Vec<MlsWelcomeDelivery>,
    #[serde(
        default,
        skip_serializing_if = "Option::is_none",
        deserialize_with = "crate::serde_helpers::deserialize_non_null_optional"
    )]
    recovery_source: Option<Source>,
    #[serde(
        default,
        skip_serializing_if = "Option::is_none",
        deserialize_with = "crate::serde_helpers::deserialize_non_null_optional"
    )]
    mls_group_state_material: Option<MlsGroupStateMaterial>,
    #[serde(
        default,
        skip_serializing_if = "Option::is_none",
        deserialize_with = "deserialize_present_approval_signatures"
    )]
    approval_signatures: Option<Vec<ApprovalSignature>>,
}
/// Distinguish the two registered HTTP submission carriers. The self
/// operation requires inline material; a forwarded peer unit carries it only
/// at the enclosing authority-forward level.
pub trait MlsCommitHttpSource {
    const CLIENT_SUBMISSION: bool;
}

impl MlsCommitHttpSource for NoRecoverySource {
    const CLIENT_SUBMISSION: bool = true;
}

impl<Source: MlsCommitHttpSource> MlsCommitHttpBody<Source> {
    fn validate_material_position(&self) -> Result<()> {
        if Source::CLIENT_SUBMISSION != self.mls_group_state_material.is_some() {
            return Err(WireError::Protocol(
                "invalid MLS group-state material position".into(),
            ));
        }
        Ok(())
    }
}

impl<Source: Serialize + MlsCommitHttpSource> Serialize for MlsCommitHttpBody<Source> {
    fn serialize<S: Serializer>(&self, serializer: S) -> std::result::Result<S::Ok, S::Error> {
        self.validate_material_position()
            .map_err(serde::ser::Error::custom)?;
        MlsCommitHttpBodyWire::<Source>::serialize(self, serializer)
    }
}

impl<'de, Source: Deserialize<'de> + MlsCommitHttpSource> Deserialize<'de>
    for MlsCommitHttpBody<Source>
{
    fn deserialize<D: Deserializer<'de>>(deserializer: D) -> std::result::Result<Self, D::Error> {
        let value = MlsCommitHttpBodyWire::<Source>::deserialize(deserializer)?;
        value
            .validate_material_position()
            .map_err(serde::de::Error::custom)?;
        Ok(value)
    }
}

impl<Source: Clone> MlsCommitSubmission<Source> {
    pub fn http_body(&self) -> MlsCommitHttpBody<Source> {
        MlsCommitHttpBody {
            commit_event: self.commit_event.clone(),
            welcomes: self.welcomes.clone(),
            recovery_source: self.recovery_source.clone(),
            mls_group_state_material: self.mls_group_state_material.clone(),
            approval_signatures: self.approval_signatures.clone(),
        }
    }
}
impl<Source: MlsCommitHttpSource> MlsCommitHttpBody<Source> {
    pub fn into_submission(self, key: Option<UuidV7>) -> Result<MlsCommitSubmission<Source>> {
        self.validate_material_position()?;
        Ok(MlsCommitSubmission {
            commit_event: self.commit_event,
            welcomes: self.welcomes,
            recovery_source: self.recovery_source,
            mls_group_state_material: self.mls_group_state_material,
            approval_signatures: self.approval_signatures,
            idempotency_key: key
                .ok_or_else(|| WireError::Protocol("missing Idempotency-Key".into()))?,
        })
    }
}

/// Client submissions cannot carry a Station-issued recovery source.
/// The service peer carrier specializes the same transport type with its closed source.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub enum NoRecoverySource {}

impl MlsCommitSubmission<NoRecoverySource> {
    /// The owning Station binds its independently verified original proof.
    /// This conversion never alters the producer-signed Event bytes.
    pub fn for_origin_forward<Source>(
        self,
        recovery_source: Option<Source>,
    ) -> MlsCommitSubmission<Source> {
        MlsCommitSubmission {
            commit_event: self.commit_event,
            welcomes: self.welcomes,
            idempotency_key: self.idempotency_key,
            approval_signatures: self.approval_signatures,
            recovery_source,
            mls_group_state_material: None,
        }
    }
}

impl<Source> MlsCommitSubmission<Source> {
    pub fn validate(&self) -> Result<()> {
        self.commit_event.validate_for_submit_structural()?;
        if self.commit_event.kind != crate::EventKind::MlsCommit {
            return Err(WireError::Protocol(
                "MLS commit submission requires ak.mls.commit".to_owned(),
            ));
        }
        if let Some(votes) = &self.approval_signatures {
            if !(1..=16).contains(&votes.len())
                || self.recovery_source.is_some()
                || self.commit_event.payload.contains_key("recovery_binding")
            {
                return Err(WireError::Protocol(
                    "invalid approval array for MLS submission".into(),
                ));
            }
            for vote in votes {
                vote.validate()?;
                if !matches!(&vote.input.approval_target, ApprovalTarget::Event { .. })
                    || vote.input.operation
                        != crate::ServiceOperationId::SELF_EVENTS_COMMAND_SUBMIT_V1
                {
                    return Err(WireError::Protocol(
                        "MLS approval must target the original Event submit".into(),
                    ));
                }
            }
        }
        if self.welcomes.len() > 1000 {
            return Err(WireError::Protocol(
                "MLS commit submission exceeds 1000 Welcome deliveries".to_owned(),
            ));
        }
        if !self
            .welcomes
            .windows(2)
            .all(|pair| pair[0].welcome_id < pair[1].welcome_id)
        {
            return Err(WireError::Protocol(
                "MLS Welcome deliveries must be sorted and unique by welcome_id".to_owned(),
            ));
        }
        for welcome in &self.welcomes {
            welcome.validate_shape()?;
            if welcome.effective_scope != self.commit_event.scope_ref
                || welcome.commit_event_ref != self.commit_event.event_id
            {
                return Err(WireError::Protocol(
                    "MLS Welcome delivery must bind the exact submitted commit Event and scope"
                        .to_owned(),
                ));
            }
        }
        Ok(())
    }
}
