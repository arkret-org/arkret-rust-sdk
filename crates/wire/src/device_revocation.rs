//! Durable device-revocation state and in-process admission semantics.
//!
//! Counterpart for `spec/v1/artifacts/schemas/device-revocation-state.schema.json`.
//! The durable records fence an exact device generation. Admission inputs and
//! records are domain values used inside one Station trust boundary; they do
//! not define a canonical Arkret service operation.

use arkret_canonical::Timestamp;
use jiff::SignedDuration;
use serde::{Deserialize, Serialize};

use crate::{
    AcceptedDevicePossessionProof, AccountId, DeviceId, ErrorCode, EventId, Hash, Result,
    StreamCommitId, WireError,
};

/// Remaining local budget after a verified, request-bound current-device response.
/// A well-formed denial is never an authorization. The Station's local receipt
/// has its own independent deadline.
pub fn private_current_device_remaining_ms(
    linearized_at: Timestamp,
    expires_at: Timestamp,
    now: Timestamp,
    elapsed: std::time::Duration,
    affirmative: bool,
    delegation_depth: Option<usize>,
    min_chain_cert_expires_at: Option<Timestamp>,
) -> Option<i64> {
    if affirmative {
        match delegation_depth? {
            0 => (),
            1 | 2 if expires_at <= min_chain_cert_expires_at? => (),
            _ => return None,
        }
    }
    arkret_identifiers::ProtocolTimeToleranceScenario::PrivateCurrentDevice.remaining_ms(
        linearized_at,
        expires_at,
        now,
        elapsed,
    )
}

#[cfg(test)]
#[test]
fn current_device_request_caps_and_empty_chain() {
    let stamp = |ms| Timestamp::from_millisecond(ms).unwrap();
    let budget = |elapsed, affirmative, depth, cap| {
        private_current_device_remaining_ms(
            stamp(525),
            stamp(60525),
            stamp(0),
            std::time::Duration::from_millis(elapsed),
            affirmative,
            depth,
            cap,
        )
    };
    assert_eq!(budget(14_999, true, Some(0), None), Some(1));
    assert_eq!(budget(15_000, true, Some(0), None), None);
    assert_eq!(budget(0, true, Some(1), None), None);
    assert_eq!(budget(0, true, Some(2), Some(stamp(60524))), None);
    assert_eq!(budget(0, true, Some(2), Some(stamp(60525))), Some(15000));
    assert_eq!(budget(0, false, None, None), Some(15000));
}

/// Hard admission-use deadline bound: `expires_at` is no later than 30 seconds
/// after `linearized_at`. It is a freshness bound, not a cache TTL and not a
/// revocation deadline.
pub const MAX_DEVICE_REVOCATION_ADMISSION_LIFETIME: SignedDuration = SignedDuration::from_secs(30);

#[cfg_attr(feature = "openapi", derive(salvo_oapi::ToSchema))]
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub enum DeviceRevocationStateSchema {
    #[serde(rename = "ak.schema.device_revocation_state.v1")]
    V1,
}

/// Closed canonical action-class list blocked by `revocation_pending` on every
/// deployment. This same closed type is the action class for current-device
/// admission decisions. Session issuance and refresh share
/// `session_grant_issue_or_refresh`; the accepted-device possession proof
/// distinguishes registration/recovery issuance, returning issuance, and refresh.
#[cfg_attr(feature = "openapi", derive(salvo_oapi::ToSchema))]
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum DeviceRevocationDeniedAction {
    SessionGrantIssueOrRefresh,
    DevicePairingCodeClaim,
    KeypackageClaim,
    ToDeviceWrite,
    EventWrite,
}

pub const DEVICE_REVOCATION_DENIED_ACTIONS: [DeviceRevocationDeniedAction; 5] = [
    DeviceRevocationDeniedAction::SessionGrantIssueOrRefresh,
    DeviceRevocationDeniedAction::DevicePairingCodeClaim,
    DeviceRevocationDeniedAction::KeypackageClaim,
    DeviceRevocationDeniedAction::ToDeviceWrite,
    DeviceRevocationDeniedAction::EventWrite,
];

#[cfg_attr(feature = "openapi", derive(salvo_oapi::ToSchema))]
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub enum DeviceRevocationPendingStatus {
    #[serde(rename = "revocation_pending")]
    RevocationPending,
}

#[cfg_attr(feature = "openapi", derive(salvo_oapi::ToSchema))]
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub enum DeviceRevocationRejectedStatus {
    #[serde(rename = "revocation_rejected")]
    RevocationRejected,
}

#[cfg_attr(feature = "openapi", derive(salvo_oapi::ToSchema))]
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub enum DeviceRevokedStatus {
    #[serde(rename = "revoked")]
    Revoked,
}

#[cfg_attr(feature = "openapi", derive(salvo_oapi::ToSchema))]
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
// Field declaration order is byte-for-byte the `properties` order of
// `device-revocation-state.schema.json#/$defs/device_revocation_fields` followed by
// `device-revocation-state.schema.json#/$defs/device_revocation_pending_state`.
pub struct AccountDeviceRevocationPendingState {
    pub schema: DeviceRevocationStateSchema,
    pub account_id: AccountId,
    /// Reducer-derived accepted `ak.device.authorize` Event targeted by this
    /// proposal.
    pub target_device_authorize_event_id: EventId,
    #[serde(rename = "target_device_generation")]
    pub target_device_generation_ref: u64,
    /// The complete accepted revoke Event identifier and the sole wire source
    /// of that Event digest. Consumers recover the digest from this identifier
    /// rather than from a sibling field.
    pub proposal_event_id: EventId,
    /// Durable atomic-commit time assigned by the authority transaction, never
    /// producer supplied.
    #[serde(with = "crate::serde_helpers::canonical_timestamp")]
    pub accepted_at: Timestamp,
    pub acceptance_sequence: u64,
    pub device_id: DeviceId,
    pub status: DeviceRevocationPendingStatus,
    pub denied_actions: [DeviceRevocationDeniedAction; 5],
}

/// A rejected revocation clears only the pending gate for this exact proposal
/// and remains as audit history. The gate never consults it.
#[cfg_attr(feature = "openapi", derive(salvo_oapi::ToSchema))]
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
// Field declaration order is byte-for-byte the `properties` order of
// `device-revocation-state.schema.json#/$defs/device_revocation_fields` followed by
// `device-revocation-state.schema.json#/$defs/device_revocation_rejected_state`.
pub struct AccountDeviceRevocationRejectedState {
    pub schema: DeviceRevocationStateSchema,
    pub account_id: AccountId,
    pub target_device_authorize_event_id: EventId,
    #[serde(rename = "target_device_generation")]
    pub target_device_generation_ref: u64,
    pub proposal_event_id: EventId,
    #[serde(with = "crate::serde_helpers::canonical_timestamp")]
    pub accepted_at: Timestamp,
    pub acceptance_sequence: u64,
    pub device_id: DeviceId,
    pub status: DeviceRevocationRejectedStatus,
}

#[cfg_attr(feature = "openapi", derive(salvo_oapi::ToSchema))]
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
// Field declaration order is byte-for-byte the `properties` order of
// `device-revocation-state.schema.json#/$defs/device_revocation_fields` followed by
// `device-revocation-state.schema.json#/$defs/device_revoked_state`.
pub struct AccountDeviceRevokedState {
    pub schema: DeviceRevocationStateSchema,
    pub account_id: AccountId,
    pub target_device_authorize_event_id: EventId,
    #[serde(rename = "target_device_generation")]
    pub target_device_generation_ref: u64,
    pub proposal_event_id: EventId,
    #[serde(with = "crate::serde_helpers::canonical_timestamp")]
    pub accepted_at: Timestamp,
    pub acceptance_sequence: u64,
    pub device_id: DeviceId,
    pub status: DeviceRevokedStatus,
    #[serde(with = "crate::serde_helpers::canonical_timestamp")]
    pub committed_at: Timestamp,
}

/// Every durable Account-device record shape for one exact device generation, including the
/// rejected audit history the gate excludes.
#[cfg_attr(feature = "openapi", derive(salvo_oapi::ToSchema))]
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(untagged)]
pub enum AccountDeviceRevocationRecord {
    Pending(AccountDeviceRevocationPendingState),
    Rejected(AccountDeviceRevocationRejectedState),
    Revoked(AccountDeviceRevokedState),
}

/// Gate-relevant durable state. Pending and revoked records stay visible
/// together so committing one transaction cannot hide another surviving
/// pending transaction.
#[cfg_attr(feature = "openapi", derive(salvo_oapi::ToSchema))]
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(untagged)]
pub enum AccountDeviceRevocationGateRecord {
    Pending(AccountDeviceRevocationPendingState),
    Revoked(AccountDeviceRevokedState),
}

fn validate_account_device_record_common(
    account_id: &AccountId,
    target_device_generation_ref: u64,
    acceptance_sequence: u64,
) -> Result<()> {
    account_id.validate()?;
    if target_device_generation_ref == 0 || acceptance_sequence == 0 {
        return Err(WireError::Protocol(
            "device revocation generation and acceptance_sequence must be positive".to_owned(),
        ));
    }
    Ok(())
}

impl AccountDeviceRevocationPendingState {
    pub fn validate(&self) -> Result<()> {
        validate_account_device_record_common(
            &self.account_id,
            self.target_device_generation_ref,
            self.acceptance_sequence,
        )?;
        if self.denied_actions != DEVICE_REVOCATION_DENIED_ACTIONS {
            return Err(WireError::Protocol(
                "device revocation denied_actions must equal the canonical four-action list"
                    .to_owned(),
            ));
        }
        Ok(())
    }
}

impl AccountDeviceRevocationRejectedState {
    pub fn validate(&self) -> Result<()> {
        validate_account_device_record_common(
            &self.account_id,
            self.target_device_generation_ref,
            self.acceptance_sequence,
        )
    }
}

impl AccountDeviceRevokedState {
    pub fn validate(&self) -> Result<()> {
        validate_account_device_record_common(
            &self.account_id,
            self.target_device_generation_ref,
            self.acceptance_sequence,
        )?;
        if self.committed_at < self.accepted_at {
            return Err(WireError::Protocol(
                "device revocation committed_at precedes accepted_at".to_owned(),
            ));
        }
        Ok(())
    }
}

impl AccountDeviceRevocationRecord {
    pub fn validate(&self) -> Result<()> {
        match self {
            Self::Pending(state) => state.validate(),
            Self::Rejected(state) => state.validate(),
            Self::Revoked(state) => state.validate(),
        }
    }

    pub fn acceptance_sequence(&self) -> u64 {
        match self {
            Self::Pending(state) => state.acceptance_sequence,
            Self::Rejected(state) => state.acceptance_sequence,
            Self::Revoked(state) => state.acceptance_sequence,
        }
    }

    pub fn proposal_event_id(&self) -> &EventId {
        match self {
            Self::Pending(state) => &state.proposal_event_id,
            Self::Rejected(state) => &state.proposal_event_id,
            Self::Revoked(state) => &state.proposal_event_id,
        }
    }

    /// The gate projection of this record. A rejected record is audit history
    /// and contributes nothing to the gate.
    pub fn gate_record(&self) -> Option<AccountDeviceRevocationGateRecord> {
        match self {
            Self::Pending(state) => Some(AccountDeviceRevocationGateRecord::Pending(state.clone())),
            Self::Rejected(_) => None,
            Self::Revoked(state) => Some(AccountDeviceRevocationGateRecord::Revoked(state.clone())),
        }
    }
}

impl AccountDeviceRevocationGateRecord {
    pub fn validate(&self) -> Result<()> {
        match self {
            Self::Pending(state) => state.validate(),
            Self::Revoked(state) => state.validate(),
        }
    }

    pub fn acceptance_sequence(&self) -> u64 {
        match self {
            Self::Pending(state) => state.acceptance_sequence,
            Self::Revoked(state) => state.acceptance_sequence,
        }
    }

    pub fn proposal_event_id(&self) -> &EventId {
        match self {
            Self::Pending(state) => &state.proposal_event_id,
            Self::Revoked(state) => &state.proposal_event_id,
        }
    }

    pub fn is_pending(&self) -> bool {
        matches!(self, Self::Pending(_))
    }

    pub fn is_revoked(&self) -> bool {
        matches!(self, Self::Revoked(_))
    }
}

impl DeviceRevocationDeniedAction {
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::SessionGrantIssueOrRefresh => "session_grant_issue_or_refresh",
            Self::DevicePairingCodeClaim => "device_pairing_code_claim",
            Self::KeypackageClaim => "keypackage_claim",
            Self::ToDeviceWrite => "to_device_write",
            Self::EventWrite => "event_write",
        }
    }
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct AccountDeviceRevocationAdmissionInput {
    pub account_id: AccountId,
    pub device_id: DeviceId,
    /// Issuer-verified binding, never a client-supplied value. Present together
    /// with `expected_device_generation_ref` or not at all, and omittable only
    /// for a session-grant issue (no proof or an issue proof); both issue paths
    /// learn the current binding from the locally linearized allow record.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub expected_device_authorize_event_id: Option<EventId>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub expected_device_generation_ref: Option<u64>,
    pub action_class: DeviceRevocationDeniedAction,
    /// Digest of the complete immutable issue, refresh or revoke intent. Issue
    /// and refresh bind the exact grant id, jti, subject, device, audience,
    /// scope, holder binding, issued_at and expiry. For `DevicePairingCodeClaim`, the digest binds
    /// the operation id, exact account, caller device and canonical claim
    /// request without disclosing the plaintext pairing code to the origin.
    pub intent_digest: Hash,
    /// Accepted-device proof the origin verifies with the accepted device key
    /// from the same locked durable projection used to decide current
    /// authorization. Carried only by `SessionGrantIssueOrRefresh`, and there
    /// only for returning account-handoff issue and human refresh;
    /// registration/recovery issue, device-pairing code claim and Agent
    /// runtime issuers omit it.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub accepted_device_possession_proof: Option<AcceptedDevicePossessionProof>,
    #[serde(with = "crate::serde_helpers::canonical_timestamp")]
    pub requested_at: Timestamp,
}

impl AccountDeviceRevocationAdmissionInput {
    /// Whether this input may omit the expected binding: a session-grant issue,
    /// that is `SessionGrantIssueOrRefresh` without a refresh proof.
    #[must_use]
    pub fn is_session_grant_issue(&self) -> bool {
        self.action_class == DeviceRevocationDeniedAction::SessionGrantIssueOrRefresh
            && !matches!(
                self.accepted_device_possession_proof,
                Some(AcceptedDevicePossessionProof::Refresh(_))
            )
    }

    pub fn validate(&self) -> Result<()> {
        self.account_id.validate()?;
        if let Some(proof) = &self.accepted_device_possession_proof {
            if self.action_class != DeviceRevocationDeniedAction::SessionGrantIssueOrRefresh {
                return Err(WireError::Protocol(
                    "accepted-device proof is forbidden outside session-grant issue or refresh"
                        .to_owned(),
                ));
            }
            proof.validate()?;
            if proof.account_id() != &self.account_id
                || proof.device_id() != &self.device_id
                || proof.session_intent_digest() != &self.intent_digest
            {
                return Err(WireError::Protocol(
                    "accepted-device proof does not bind the gate principal, device and intent"
                        .to_owned(),
                ));
            }
        }
        match (
            &self.expected_device_authorize_event_id,
            self.expected_device_generation_ref,
        ) {
            (Some(_), Some(generation)) => {
                if generation == 0 {
                    return Err(WireError::Protocol(
                        "device revocation gate generation must be positive".to_owned(),
                    ));
                }
            }
            (None, None) => {
                if !self.is_session_grant_issue() {
                    return Err(WireError::Protocol(
                        "device revocation gate expected binding is required outside session-grant issue"
                            .to_owned(),
                    ));
                }
            }
            _ => {
                return Err(WireError::Protocol(
                    "device revocation gate expected binding must carry both the authorization Event and the generation"
                        .to_owned(),
                ));
            }
        }
        Ok(())
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum AccountDeviceRevocationAdmissionDecision {
    Allow,
    RevocationPending,
    Revoked,
    AuthorityMismatch,
    GenerationMismatch,
}

impl AccountDeviceRevocationAdmissionDecision {
    /// The single mapping from a current-device admission decision to the
    /// protocol error code a rejection surfaces; `None` for `Allow`.
    ///
    /// `AuthorityMismatch` is the "no complete current accepted device
    /// authorization" outcome — unknown, foreign, never authorized, or outside
    /// its authorization window — and surfaces as `device_unauthorized`.
    pub const fn error_code(self) -> Option<ErrorCode> {
        match self {
            Self::Allow => None,
            Self::RevocationPending => Some(ErrorCode::DeviceRevocationPending),
            Self::Revoked => Some(ErrorCode::DeviceRevoked),
            Self::AuthorityMismatch => Some(ErrorCode::DeviceUnauthorized),
            Self::GenerationMismatch => Some(ErrorCode::DeviceGenerationFenced),
        }
    }
}

/// Station-local durable decision made under its device lock.
///
/// This record remains inside the Station trust boundary. It is not a wire
/// receipt and carries no canonical operation identity or detached signature.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct AccountDeviceRevocationAdmissionRecord {
    pub account_id: AccountId,
    pub device_id: DeviceId,
    /// Origin-derived current device authorization Event. Present only for
    /// [`AccountDeviceRevocationAdmissionDecision::Allow`], where it is the sole source for
    /// the issued grant's device binding.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub target_device_authorize_event_id: Option<EventId>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    #[serde(rename = "target_device_generation")]
    pub target_device_generation_ref: Option<u64>,
    pub action_class: DeviceRevocationDeniedAction,
    pub intent_digest: Hash,
    /// SHA-256 of the exact canonical `AcceptedDevicePossessionProof`, present
    /// for a returning session-grant issue or human refresh once the proof was validated
    /// under the locked current accepted-device key.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub accepted_device_possession_proof_digest: Option<Hash>,
    pub decision: AccountDeviceRevocationAdmissionDecision,
    /// Monotonic sequence from the origin Station's durable
    /// device-revocation log.
    pub linearization_seq: u64,
    #[serde(with = "crate::serde_helpers::canonical_timestamp")]
    pub linearized_at: Timestamp,
    #[serde(with = "crate::serde_helpers::canonical_timestamp")]
    pub expires_at: Timestamp,
    /// Present only when `decision` is
    /// [`AccountDeviceRevocationAdmissionDecision::Revoked`].
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub accepted_commit_id: Option<StreamCommitId>,
}

/// Only `allow` discloses the origin-derived binding; withholding it from
/// `generation_mismatch` is what stops a refresh from being re-issued at a
/// replaced generation.
fn validate_gate_decision_witness(
    decision: AccountDeviceRevocationAdmissionDecision,
    target_device_authorize_event_id: Option<&EventId>,
    target_device_generation_ref: Option<u64>,
    accepted_commit_id: Option<&StreamCommitId>,
) -> Result<()> {
    let derived_binding = match (
        target_device_authorize_event_id,
        target_device_generation_ref,
    ) {
        (Some(_), Some(generation)) if generation > 0 => true,
        (None, None) => false,
        _ => {
            return Err(WireError::Protocol(
                "device revocation gate receipt derived binding must carry both the authorization Event and a positive generation"
                    .to_owned(),
            ));
        }
    };
    if derived_binding != matches!(decision, AccountDeviceRevocationAdmissionDecision::Allow) {
        return Err(WireError::Protocol(
            "device revocation gate receipt discloses the derived binding for exactly the allow decision"
                .to_owned(),
        ));
    }
    if accepted_commit_id.is_some()
        != matches!(decision, AccountDeviceRevocationAdmissionDecision::Revoked)
    {
        return Err(WireError::Protocol(
            "device revocation gate receipt carries the accepted commit for exactly the revoked decision"
                .to_owned(),
        ));
    }
    Ok(())
}

fn validate_possession_verification_presence(
    action_class: DeviceRevocationDeniedAction,
    proof_digest: Option<&Hash>,
) -> Result<()> {
    if proof_digest.is_some()
        && action_class != DeviceRevocationDeniedAction::SessionGrantIssueOrRefresh
    {
        return Err(WireError::Protocol(
            "gate receipt device-possession verification does not match its action class"
                .to_owned(),
        ));
    }
    Ok(())
}

impl AccountDeviceRevocationAdmissionRecord {
    /// Every invariant the Station-local admission record owns on its own,
    /// independent of the input it answered.
    pub fn validate(&self) -> Result<()> {
        self.account_id.validate()?;
        validate_possession_verification_presence(
            self.action_class,
            self.accepted_device_possession_proof_digest.as_ref(),
        )?;
        if self.linearization_seq == 0
            || self.expires_at <= self.linearized_at
            || self.expires_at - self.linearized_at > MAX_DEVICE_REVOCATION_ADMISSION_LIFETIME
        {
            return Err(WireError::Protocol(
                "device revocation gate receipt has invalid selector or linearization lifetime"
                    .to_owned(),
            ));
        }
        validate_gate_decision_witness(
            self.decision,
            self.target_device_authorize_event_id.as_ref(),
            self.target_device_generation_ref,
            self.accepted_commit_id.as_ref(),
        )
    }

    /// The origin-derived binding an `allow` admits. Every other decision
    /// carries no binding by construction.
    pub fn allowed_binding(&self) -> Option<(&EventId, u64)> {
        match (
            self.decision,
            self.target_device_authorize_event_id.as_ref(),
            self.target_device_generation_ref,
        ) {
            (AccountDeviceRevocationAdmissionDecision::Allow, Some(event_id), Some(generation))
                if generation > 0 =>
            {
                Some((event_id, generation))
            }
            _ => None,
        }
    }

    pub fn validate_for_request(
        &self,
        request: &AccountDeviceRevocationAdmissionInput,
    ) -> Result<()> {
        request.validate()?;
        self.validate()?;
        if self.account_id != request.account_id
            || self.device_id != request.device_id
            || self.action_class != request.action_class
            || self.intent_digest != request.intent_digest
        {
            return Err(WireError::Protocol(
                "device revocation gate receipt does not bind the request".to_owned(),
            ));
        }
        let expected_possession_proof_digest = request
            .accepted_device_possession_proof
            .as_ref()
            .map(AcceptedDevicePossessionProof::proof_digest)
            .transpose()?;
        if self.accepted_device_possession_proof_digest != expected_possession_proof_digest {
            return Err(WireError::Protocol(
                "device revocation gate receipt does not attest the request's device proof"
                    .to_owned(),
            ));
        }
        // An allow answering an expected binding MUST be that same binding: a
        // difference is generation_mismatch, never a silently upgraded allow.
        if self.decision == AccountDeviceRevocationAdmissionDecision::Allow
            && request.expected_device_authorize_event_id.is_some()
            && (self.target_device_authorize_event_id != request.expected_device_authorize_event_id
                || self.target_device_generation_ref != request.expected_device_generation_ref)
        {
            return Err(WireError::Protocol(
                "device revocation gate allow does not match the expected binding it answered"
                    .to_owned(),
            ));
        }
        Ok(())
    }
}

/// In-process result of one device-revocation admission decision.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct AccountDeviceRevocationAdmissionAssessment {
    pub admission_record: AccountDeviceRevocationAdmissionRecord,
}

impl AccountDeviceRevocationAdmissionAssessment {
    pub fn validate_for_request(
        &self,
        request: &AccountDeviceRevocationAdmissionInput,
    ) -> Result<()> {
        self.admission_record.validate_for_request(request)
    }

    /// Validate the receipt against the request it answered and reduce the
    /// origin decision to typed issuer control flow. Only `Authorized` permits
    /// issuance; setup and block outcomes issue nothing, while a stale or
    /// malformed receipt is a protocol error. The caller must never fall back
    /// to local device state.
    pub fn session_grant_admission(
        &self,
        request: &AccountDeviceRevocationAdmissionInput,
        now: Timestamp,
    ) -> Result<SessionGrantAdmission<'_>> {
        self.validate_for_request(request)?;
        if now >= self.admission_record.expires_at {
            return Err(WireError::Protocol(
                "device revocation gate receipt is no longer fresh".to_owned(),
            ));
        }
        Ok(match self.admission_record.decision {
            AccountDeviceRevocationAdmissionDecision::Allow => self
                .admission_record
                .allowed_binding()
                .map(|(authorization_event_id, device_generation_ref)| {
                    SessionGrantAdmission::Authorized {
                        authorization_event_id,
                        device_generation_ref,
                    }
                })
                .ok_or_else(|| {
                    WireError::Protocol(
                        "device revocation gate allow carries no derived binding".to_owned(),
                    )
                })?,
            AccountDeviceRevocationAdmissionDecision::AuthorityMismatch => {
                SessionGrantAdmission::DeviceSetupRequired
            }
            AccountDeviceRevocationAdmissionDecision::RevocationPending => {
                SessionGrantAdmission::Blocked {
                    reason: SessionGrantAdmissionBlockReason::RevocationPending,
                }
            }
            AccountDeviceRevocationAdmissionDecision::Revoked => SessionGrantAdmission::Blocked {
                reason: SessionGrantAdmissionBlockReason::Revoked,
            },
            AccountDeviceRevocationAdmissionDecision::GenerationMismatch => {
                SessionGrantAdmission::Blocked {
                    reason: SessionGrantAdmissionBlockReason::GenerationMismatch,
                }
            }
        })
    }
}

/// What a validated, fresh gate receipt lets a human session-grant issuer do.
///
/// Only `Authorized` permits issuance. Device setup and each current-device
/// block are typed control-flow results, never restricted-grant fallbacks.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum SessionGrantAdmission<'a> {
    /// The device has an accepted authorization the origin derived. The issued
    /// grant MUST carry exactly this binding.
    Authorized {
        authorization_event_id: &'a EventId,
        device_generation_ref: u64,
    },
    DeviceSetupRequired,
    Blocked {
        reason: SessionGrantAdmissionBlockReason,
    },
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum SessionGrantAdmissionBlockReason {
    RevocationPending,
    Revoked,
    GenerationMismatch,
}

#[cfg(test)]
mod tests;
