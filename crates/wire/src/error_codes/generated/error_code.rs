// @generated; do not edit by hand.
// Generator: tools/spec-codegen
// Input: registry/error-code-registry.json
// Entries: error_codes=20, reserved_not_emitted=0

use serde::{Deserialize, Serialize};

#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum ErrorStatusContext {
    ProtectedResource,
    SessionIssuanceOrRefresh,
}

impl ErrorStatusContext {
    pub const ALL: &'static [Self] = &[Self::ProtectedResource, Self::SessionIssuanceOrRefresh];

    pub const fn as_str(self) -> &'static str {
        match self {
            Self::ProtectedResource => "protected_resource",
            Self::SessionIssuanceOrRefresh => "session_issuance_or_refresh",
        }
    }
}

impl std::fmt::Display for ErrorStatusContext {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str(self.as_str())
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
#[repr(usize)]
pub enum ErrorCode {
    /// Account state blocked.
    AccountStateBlocked,
    /// Session, token, or grant has expired.
    AuthExpired,
    /// Capability, policy, or visibility rules deny the request.
    CapabilityDenied,
    /// Private conflicts only for registered Account Data, ak.agent.participation.set, push
    /// installation and Agent settlement slots. Only Account Data may disclose current_entry to
    /// its authorized owner. Settlement discloses no slot data.
    CasConflict,
    /// A required claim, attestation, or presentation is missing.
    ClaimRequired,
    /// The same idempotency key, non-Event stable identifier or Event identity was reused with
    /// different canonical content or canonical Event bytes. An Event Envelope whose carried
    /// event_id does not match its own digest uses event_id_digest_mismatch; confirmed full-hash
    /// collision evidence uses witness_disagreement. Includes changing a recovery census
    /// commitment for one intent or changing an existing page at the same offset.
    DuplicateConflict,
    /// Endpoint revoked or fenced.
    EndpointRevokedOrFenced,
    /// Reducer state-machine or typed CAS precondition failed. A stale typed revision writes
    /// nothing and does not carry a generic current/current_state Problem extension; authorized
    /// current is obtained only through a separately registered read. Other failures may carry a
    /// registered reason_code in the {strand,space}_not_active / _not_archived or
    /// {strand,space,message,relation}_already_terminal families, or an object-specific reason
    /// such as space_parent_cycle. See zh/models/common-fields.md §5.1 and
    /// zh/sync/current-state.md §2.
    FailedPrecondition,
    /// An internal service error occurred.
    InternalError,
    /// Invalid request.
    InvalidRequest,
    /// The target does not exist or is not visible to the requester.
    NotFound,
    /// The request or blob exceeds declared size limits.
    PayloadTooLarge,
    /// Storage, bandwidth, or compute quota was exceeded.
    QuotaExceeded,
    /// The caller exceeded the current rate limit policy.
    RateLimited,
    /// Parsed input does not satisfy the declared schema contract.
    SchemaViolation,
    /// A required signature or proof does not verify.
    SignatureInvalid,
    /// A subscription stream cannot safely continue from the supplied cursor; the client must
    /// resync from a fresh cursor or snapshot.
    StreamResyncRequired,
    /// The service is temporarily unavailable or cannot currently satisfy the request.
    TemporarilyUnavailable,
    /// Authentication material is missing or invalid.
    Unauthenticated,
    /// Unsupported.
    Unsupported,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct ErrorCodeDescriptor {
    pub code: ErrorCode,
    pub type_uri: &'static str,
    pub title: &'static str,
    pub http_status: u16,
    pub http_status_by_context: &'static [(ErrorStatusContext, u16)],
    pub scope: &'static str,
    pub applies_to: &'static [&'static str],
}

impl ErrorCode {
    pub const ALL: &'static [Self] = &[
        Self::AccountStateBlocked,
        Self::AuthExpired,
        Self::CapabilityDenied,
        Self::CasConflict,
        Self::ClaimRequired,
        Self::DuplicateConflict,
        Self::EndpointRevokedOrFenced,
        Self::FailedPrecondition,
        Self::InternalError,
        Self::InvalidRequest,
        Self::NotFound,
        Self::PayloadTooLarge,
        Self::QuotaExceeded,
        Self::RateLimited,
        Self::SchemaViolation,
        Self::SignatureInvalid,
        Self::StreamResyncRequired,
        Self::TemporarilyUnavailable,
        Self::Unauthenticated,
        Self::Unsupported,
    ];

    pub const ACCOUNT_STATE_BLOCKED: &'static str = "account_state_blocked";
    pub const AUTH_EXPIRED: &'static str = "auth_expired";
    pub const CAPABILITY_DENIED: &'static str = "capability_denied";
    pub const CAS_CONFLICT: &'static str = "cas_conflict";
    pub const CLAIM_REQUIRED: &'static str = "claim_required";
    pub const DUPLICATE_CONFLICT: &'static str = "duplicate_conflict";
    pub const ENDPOINT_REVOKED_OR_FENCED: &'static str = "endpoint_revoked_or_fenced";
    pub const FAILED_PRECONDITION: &'static str = "failed_precondition";
    pub const INTERNAL_ERROR: &'static str = "internal_error";
    pub const INVALID_REQUEST: &'static str = "invalid_request";
    pub const NOT_FOUND: &'static str = "not_found";
    pub const PAYLOAD_TOO_LARGE: &'static str = "payload_too_large";
    pub const QUOTA_EXCEEDED: &'static str = "quota_exceeded";
    pub const RATE_LIMITED: &'static str = "rate_limited";
    pub const SCHEMA_VIOLATION: &'static str = "schema_violation";
    pub const SIGNATURE_INVALID: &'static str = "signature_invalid";
    pub const STREAM_RESYNC_REQUIRED: &'static str = "stream_resync_required";
    pub const TEMPORARILY_UNAVAILABLE: &'static str = "temporarily_unavailable";
    pub const UNAUTHENTICATED: &'static str = "unauthenticated";
    pub const UNSUPPORTED: &'static str = "unsupported";

    pub const fn as_str(self) -> &'static str {
        match self {
            Self::AccountStateBlocked => "account_state_blocked",
            Self::AuthExpired => "auth_expired",
            Self::CapabilityDenied => "capability_denied",
            Self::CasConflict => "cas_conflict",
            Self::ClaimRequired => "claim_required",
            Self::DuplicateConflict => "duplicate_conflict",
            Self::EndpointRevokedOrFenced => "endpoint_revoked_or_fenced",
            Self::FailedPrecondition => "failed_precondition",
            Self::InternalError => "internal_error",
            Self::InvalidRequest => "invalid_request",
            Self::NotFound => "not_found",
            Self::PayloadTooLarge => "payload_too_large",
            Self::QuotaExceeded => "quota_exceeded",
            Self::RateLimited => "rate_limited",
            Self::SchemaViolation => "schema_violation",
            Self::SignatureInvalid => "signature_invalid",
            Self::StreamResyncRequired => "stream_resync_required",
            Self::TemporarilyUnavailable => "temporarily_unavailable",
            Self::Unauthenticated => "unauthenticated",
            Self::Unsupported => "unsupported",
        }
    }

    pub fn from_wire(value: &str) -> Option<Self> {
        match value {
            "account_state_blocked" => Some(Self::AccountStateBlocked),
            "auth_expired" => Some(Self::AuthExpired),
            "capability_denied" => Some(Self::CapabilityDenied),
            "cas_conflict" => Some(Self::CasConflict),
            "claim_required" => Some(Self::ClaimRequired),
            "duplicate_conflict" => Some(Self::DuplicateConflict),
            "endpoint_revoked_or_fenced" => Some(Self::EndpointRevokedOrFenced),
            "failed_precondition" => Some(Self::FailedPrecondition),
            "internal_error" => Some(Self::InternalError),
            "invalid_request" => Some(Self::InvalidRequest),
            "not_found" => Some(Self::NotFound),
            "payload_too_large" => Some(Self::PayloadTooLarge),
            "quota_exceeded" => Some(Self::QuotaExceeded),
            "rate_limited" => Some(Self::RateLimited),
            "schema_violation" => Some(Self::SchemaViolation),
            "signature_invalid" => Some(Self::SignatureInvalid),
            "stream_resync_required" => Some(Self::StreamResyncRequired),
            "temporarily_unavailable" => Some(Self::TemporarilyUnavailable),
            "unauthenticated" => Some(Self::Unauthenticated),
            "unsupported" => Some(Self::Unsupported),
            _ => None,
        }
    }

    /// Whether `value` is a top-level error code registered in
    /// `registry/error-code-registry.json` `codes[]`. A `reason_codes[]`
    /// member is not a top-level code: it belongs on
    /// `error.details.reason_code`, never on the wire `error.code`.
    pub fn is_registered(value: &str) -> bool {
        Self::from_wire(value).is_some()
    }

    pub fn descriptor(self) -> &'static ErrorCodeDescriptor {
        &ERROR_CODE_DESCRIPTORS[self as usize]
    }
    pub fn http_status(self) -> u16 {
        self.descriptor().http_status
    }
    pub fn type_uri(self) -> &'static str {
        self.descriptor().type_uri
    }
    pub fn title(self) -> &'static str {
        self.descriptor().title
    }
    pub fn http_status_in(self, context: ErrorStatusContext) -> u16 {
        let descriptor = self.descriptor();
        descriptor
            .http_status_by_context
            .iter()
            .find(|(entry, _)| *entry == context)
            .map_or(descriptor.http_status, |(_, status)| *status)
    }
}

impl std::fmt::Display for ErrorCode {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str(self.as_str())
    }
}

pub const ERROR_CODE_DESCRIPTORS: &[ErrorCodeDescriptor] = &[
    ErrorCodeDescriptor {
        code: ErrorCode::AccountStateBlocked,
        type_uri: "https://arkret.org/problems/account_state_blocked",
        title: "Account state blocked",
        http_status: 403,
        http_status_by_context: &[],
        scope: "both",
        applies_to: &[],
    },
    ErrorCodeDescriptor {
        code: ErrorCode::AuthExpired,
        type_uri: "https://arkret.org/problems/auth_expired",
        title: "Auth expired",
        http_status: 401,
        http_status_by_context: &[],
        scope: "both",
        applies_to: &[],
    },
    ErrorCodeDescriptor {
        code: ErrorCode::CapabilityDenied,
        type_uri: "https://arkret.org/problems/capability_denied",
        title: "Capability denied",
        http_status: 403,
        http_status_by_context: &[],
        scope: "both",
        applies_to: &[],
    },
    ErrorCodeDescriptor {
        code: ErrorCode::CasConflict,
        type_uri: "https://arkret.org/problems/cas_conflict",
        title: "Cas conflict",
        http_status: 409,
        http_status_by_context: &[],
        scope: "both",
        applies_to: &[],
    },
    ErrorCodeDescriptor {
        code: ErrorCode::ClaimRequired,
        type_uri: "https://arkret.org/problems/claim_required",
        title: "Claim required",
        http_status: 403,
        http_status_by_context: &[],
        scope: "both",
        applies_to: &[],
    },
    ErrorCodeDescriptor {
        code: ErrorCode::DuplicateConflict,
        type_uri: "https://arkret.org/problems/duplicate_conflict",
        title: "Duplicate conflict",
        http_status: 409,
        http_status_by_context: &[],
        scope: "both",
        applies_to: &[],
    },
    ErrorCodeDescriptor {
        code: ErrorCode::EndpointRevokedOrFenced,
        type_uri: "https://arkret.org/problems/endpoint_revoked_or_fenced",
        title: "Endpoint revoked or fenced",
        http_status: 403,
        http_status_by_context: &[],
        scope: "both",
        applies_to: &[],
    },
    ErrorCodeDescriptor {
        code: ErrorCode::FailedPrecondition,
        type_uri: "https://arkret.org/problems/failed_precondition",
        title: "Failed precondition",
        http_status: 409,
        http_status_by_context: &[],
        scope: "both",
        applies_to: &[],
    },
    ErrorCodeDescriptor {
        code: ErrorCode::InternalError,
        type_uri: "https://arkret.org/problems/internal_error",
        title: "Internal error",
        http_status: 500,
        http_status_by_context: &[],
        scope: "endpoint",
        applies_to: &[],
    },
    ErrorCodeDescriptor {
        code: ErrorCode::InvalidRequest,
        type_uri: "https://arkret.org/problems/invalid_request",
        title: "Invalid request",
        http_status: 400,
        http_status_by_context: &[],
        scope: "both",
        applies_to: &[],
    },
    ErrorCodeDescriptor {
        code: ErrorCode::NotFound,
        type_uri: "https://arkret.org/problems/not_found",
        title: "Not found",
        http_status: 404,
        http_status_by_context: &[],
        scope: "both",
        applies_to: &[],
    },
    ErrorCodeDescriptor {
        code: ErrorCode::PayloadTooLarge,
        type_uri: "https://arkret.org/problems/payload_too_large",
        title: "Payload too large",
        http_status: 413,
        http_status_by_context: &[],
        scope: "both",
        applies_to: &[],
    },
    ErrorCodeDescriptor {
        code: ErrorCode::QuotaExceeded,
        type_uri: "https://arkret.org/problems/quota_exceeded",
        title: "Quota exceeded",
        http_status: 403,
        http_status_by_context: &[],
        scope: "both",
        applies_to: &[],
    },
    ErrorCodeDescriptor {
        code: ErrorCode::RateLimited,
        type_uri: "https://arkret.org/problems/rate_limited",
        title: "Rate limited",
        http_status: 429,
        http_status_by_context: &[],
        scope: "both",
        applies_to: &[],
    },
    ErrorCodeDescriptor {
        code: ErrorCode::SchemaViolation,
        type_uri: "https://arkret.org/problems/schema_violation",
        title: "Schema violation",
        http_status: 422,
        http_status_by_context: &[],
        scope: "both",
        applies_to: &[],
    },
    ErrorCodeDescriptor {
        code: ErrorCode::SignatureInvalid,
        type_uri: "https://arkret.org/problems/signature_invalid",
        title: "Signature invalid",
        http_status: 401,
        http_status_by_context: &[],
        scope: "both",
        applies_to: &[],
    },
    ErrorCodeDescriptor {
        code: ErrorCode::StreamResyncRequired,
        type_uri: "https://arkret.org/problems/stream_resync_required",
        title: "Stream resync required",
        http_status: 409,
        http_status_by_context: &[],
        scope: "endpoint",
        applies_to: &[],
    },
    ErrorCodeDescriptor {
        code: ErrorCode::TemporarilyUnavailable,
        type_uri: "https://arkret.org/problems/temporarily_unavailable",
        title: "Temporarily unavailable",
        http_status: 503,
        http_status_by_context: &[],
        scope: "endpoint",
        applies_to: &[],
    },
    ErrorCodeDescriptor {
        code: ErrorCode::Unauthenticated,
        type_uri: "https://arkret.org/problems/unauthenticated",
        title: "Unauthenticated",
        http_status: 401,
        http_status_by_context: &[],
        scope: "both",
        applies_to: &[],
    },
    ErrorCodeDescriptor {
        code: ErrorCode::Unsupported,
        type_uri: "https://arkret.org/problems/unsupported",
        title: "Unsupported",
        http_status: 501,
        http_status_by_context: &[],
        scope: "both",
        applies_to: &[],
    },
];

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn enum_descriptor_and_wire_tables_are_bijective() {
        assert_eq!(ErrorCode::ALL.len(), ERROR_CODE_DESCRIPTORS.len());
        for (index, code) in ErrorCode::ALL.iter().copied().enumerate() {
            let descriptor = &ERROR_CODE_DESCRIPTORS[index];
            assert_eq!(descriptor.code, code);
            assert_eq!(code.descriptor(), descriptor);
            assert_eq!(ErrorCode::from_wire(code.as_str()), Some(code));
            assert!(ErrorCode::is_registered(code.as_str()));
        }
        assert_eq!(ErrorCode::from_wire("reserved_or_unknown"), None);
        assert!(!ErrorCode::is_registered("reserved_or_unknown"));
    }
}

pub fn problem_projection(selector: &str) -> Option<(ErrorCode, u16, crate::RecoveryClass)> {
    match selector {
        "account_state_blocked" => Some((
            ErrorCode::AccountStateBlocked,
            403,
            crate::RecoveryClass::ReauthenticateOrRecover,
        )),
        "auth_expired" => Some((
            ErrorCode::AuthExpired,
            401,
            crate::RecoveryClass::RefreshAuthAndRetry,
        )),
        "capability_denied" => Some((
            ErrorCode::CapabilityDenied,
            403,
            crate::RecoveryClass::FailTerminalNoRetry,
        )),
        "cas_conflict" => Some((
            ErrorCode::CasConflict,
            409,
            crate::RecoveryClass::ResyncStateAndRebase,
        )),
        "claim_required" => Some((
            ErrorCode::ClaimRequired,
            403,
            crate::RecoveryClass::AwaitExternalGate,
        )),
        "duplicate_conflict" => Some((
            ErrorCode::DuplicateConflict,
            409,
            crate::RecoveryClass::FailTerminalNoRetry,
        )),
        "endpoint_revoked_or_fenced" => Some((
            ErrorCode::EndpointRevokedOrFenced,
            403,
            crate::RecoveryClass::ReauthenticateOrRecover,
        )),
        "failed_precondition" => Some((
            ErrorCode::FailedPrecondition,
            409,
            crate::RecoveryClass::FailTerminalNoRetry,
        )),
        "internal_error" => Some((
            ErrorCode::InternalError,
            500,
            crate::RecoveryClass::FailTerminalNoRetry,
        )),
        "invalid_request" => Some((
            ErrorCode::InvalidRequest,
            400,
            crate::RecoveryClass::FailTerminalNoRetry,
        )),
        "not_found" => Some((
            ErrorCode::NotFound,
            404,
            crate::RecoveryClass::FailTerminalNoRetry,
        )),
        "payload_too_large" => Some((
            ErrorCode::PayloadTooLarge,
            413,
            crate::RecoveryClass::FailTerminalNoRetry,
        )),
        "quota_exceeded" => Some((
            ErrorCode::QuotaExceeded,
            403,
            crate::RecoveryClass::FailTerminalNoRetry,
        )),
        "rate_limited" => Some((
            ErrorCode::RateLimited,
            429,
            crate::RecoveryClass::RetryExactBackoff,
        )),
        "schema_violation" => Some((
            ErrorCode::SchemaViolation,
            422,
            crate::RecoveryClass::FailTerminalNoRetry,
        )),
        "signature_invalid" => Some((
            ErrorCode::SignatureInvalid,
            401,
            crate::RecoveryClass::FailTerminalNoRetry,
        )),
        "stream_resync_required" => Some((
            ErrorCode::StreamResyncRequired,
            409,
            crate::RecoveryClass::ResyncStateAndRebase,
        )),
        "temporarily_unavailable" => Some((
            ErrorCode::TemporarilyUnavailable,
            503,
            crate::RecoveryClass::RetryExactBackoff,
        )),
        "unauthenticated" => Some((
            ErrorCode::Unauthenticated,
            401,
            crate::RecoveryClass::ReauthenticateOrRecover,
        )),
        "unsupported" => Some((
            ErrorCode::Unsupported,
            501,
            crate::RecoveryClass::FailTerminalNoRetry,
        )),
        "account_data_key_not_backed_up" => Some((
            ErrorCode::FailedPrecondition,
            409,
            crate::RecoveryClass::FailTerminalNoRetry,
        )),
        "account_status_binding_rollback" => Some((
            ErrorCode::FailedPrecondition,
            409,
            crate::RecoveryClass::FailTerminalNoRetry,
        )),
        "account_status_record_fork" => Some((
            ErrorCode::FailedPrecondition,
            409,
            crate::RecoveryClass::FailTerminalNoRetry,
        )),
        "account_status_record_stale" => Some((
            ErrorCode::FailedPrecondition,
            409,
            crate::RecoveryClass::FailTerminalNoRetry,
        )),
        "account_status_transition_invalid" => Some((
            ErrorCode::FailedPrecondition,
            409,
            crate::RecoveryClass::FailTerminalNoRetry,
        )),
        "accountability_grant_missing" => Some((
            ErrorCode::CapabilityDenied,
            403,
            crate::RecoveryClass::FailTerminalNoRetry,
        )),
        "aead_nonce_counter_replay" => Some((
            ErrorCode::FailedPrecondition,
            409,
            crate::RecoveryClass::FailTerminalNoRetry,
        )),
        "agent_deactivated" => Some((
            ErrorCode::AccountStateBlocked,
            403,
            crate::RecoveryClass::ReauthenticateOrRecover,
        )),
        "agent_grant_exceeds_key_scope" => Some((
            ErrorCode::CapabilityDenied,
            403,
            crate::RecoveryClass::FailTerminalNoRetry,
        )),
        "agent_key_authorization_expired" => Some((
            ErrorCode::EndpointRevokedOrFenced,
            403,
            crate::RecoveryClass::ReauthenticateOrRecover,
        )),
        "agent_key_scope_reauthorization_required" => Some((
            ErrorCode::FailedPrecondition,
            409,
            crate::RecoveryClass::FailTerminalNoRetry,
        )),
        "agent_participation_ceiling_unresolved" => Some((
            ErrorCode::FailedPrecondition,
            409,
            crate::RecoveryClass::FailTerminalNoRetry,
        )),
        "agent_participation_ceiling_widen" => Some((
            ErrorCode::FailedPrecondition,
            409,
            crate::RecoveryClass::FailTerminalNoRetry,
        )),
        "agent_paused" => Some((
            ErrorCode::AccountStateBlocked,
            403,
            crate::RecoveryClass::ReauthenticateOrRecover,
        )),
        "agent_pcr_genesis_declaration_conflict" => Some((
            ErrorCode::FailedPrecondition,
            409,
            crate::RecoveryClass::FailTerminalNoRetry,
        )),
        "agent_pcr_genesis_declaration_missing" => Some((
            ErrorCode::FailedPrecondition,
            409,
            crate::RecoveryClass::FailTerminalNoRetry,
        )),
        "agent_provisioning_already_declared" => Some((
            ErrorCode::FailedPrecondition,
            409,
            crate::RecoveryClass::FailTerminalNoRetry,
        )),
        "agent_reply_not_permitted" => Some((
            ErrorCode::CapabilityDenied,
            403,
            crate::RecoveryClass::FailTerminalNoRetry,
        )),
        "agent_request_already_approved" => Some((
            ErrorCode::DuplicateConflict,
            409,
            crate::RecoveryClass::FailTerminalNoRetry,
        )),
        "agent_request_terminal_closed" => Some((
            ErrorCode::FailedPrecondition,
            409,
            crate::RecoveryClass::FailTerminalNoRetry,
        )),
        "agent_requested_scope_commitment_invalid" => Some((
            ErrorCode::FailedPrecondition,
            409,
            crate::RecoveryClass::FailTerminalNoRetry,
        )),
        "agent_session_scope_refresh_required" => Some((
            ErrorCode::FailedPrecondition,
            409,
            crate::RecoveryClass::FailTerminalNoRetry,
        )),
        "applet_namespace_mismatch" => Some((
            ErrorCode::CapabilityDenied,
            403,
            crate::RecoveryClass::FailTerminalNoRetry,
        )),
        "approval_already_consumed" => Some((
            ErrorCode::FailedPrecondition,
            409,
            crate::RecoveryClass::FailTerminalNoRetry,
        )),
        "approval_carrier_unregistered" => Some((
            ErrorCode::SchemaViolation,
            422,
            crate::RecoveryClass::FailTerminalNoRetry,
        )),
        "approval_nonce_reused" => Some((
            ErrorCode::FailedPrecondition,
            409,
            crate::RecoveryClass::FailTerminalNoRetry,
        )),
        "approval_required" => Some((
            ErrorCode::ClaimRequired,
            403,
            crate::RecoveryClass::AwaitExternalGate,
        )),
        "authority_expiry_widening" => Some((
            ErrorCode::FailedPrecondition,
            409,
            crate::RecoveryClass::FailTerminalNoRetry,
        )),
        "authority_regrant_denied" => Some((
            ErrorCode::FailedPrecondition,
            409,
            crate::RecoveryClass::FailTerminalNoRetry,
        )),
        "backup_delete_breaks_live_key_coverage" => Some((
            ErrorCode::FailedPrecondition,
            409,
            crate::RecoveryClass::FailTerminalNoRetry,
        )),
        "backup_omits_in_use_secret" => Some((
            ErrorCode::FailedPrecondition,
            409,
            crate::RecoveryClass::FailTerminalNoRetry,
        )),
        "backup_revision_stale" => Some((
            ErrorCode::FailedPrecondition,
            409,
            crate::RecoveryClass::ResyncStateAndRebase,
        )),
        "superseded_series_limit_exceeded" => Some((
            ErrorCode::FailedPrecondition,
            409,
            crate::RecoveryClass::ResyncStateAndRebase,
        )),
        "backup_superseded_by_replacement" => Some((
            ErrorCode::FailedPrecondition,
            409,
            crate::RecoveryClass::FailTerminalNoRetry,
        )),
        "blob_redacted" => Some((
            ErrorCode::NotFound,
            404,
            crate::RecoveryClass::FailTerminalNoRetry,
        )),
        "calendar_activation_mismatch" => Some((
            ErrorCode::SchemaViolation,
            422,
            crate::RecoveryClass::FailTerminalNoRetry,
        )),
        "calendar_tzdb_mismatch" => Some((
            ErrorCode::FailedPrecondition,
            409,
            crate::RecoveryClass::FailTerminalNoRetry,
        )),
        "call_moderation_unauthorised" => Some((
            ErrorCode::CapabilityDenied,
            403,
            crate::RecoveryClass::FailTerminalNoRetry,
        )),
        "call_participant_removed" => Some((
            ErrorCode::CapabilityDenied,
            403,
            crate::RecoveryClass::FailTerminalNoRetry,
        )),
        "call_state_terminal" => Some((
            ErrorCode::FailedPrecondition,
            409,
            crate::RecoveryClass::FailTerminalNoRetry,
        )),
        "call_state_transition_invalid" => Some((
            ErrorCode::FailedPrecondition,
            409,
            crate::RecoveryClass::FailTerminalNoRetry,
        )),
        "cbor_bounds_invalid" => Some((
            ErrorCode::SchemaViolation,
            422,
            crate::RecoveryClass::FailTerminalNoRetry,
        )),
        "cbor_not_deterministic" => Some((
            ErrorCode::SchemaViolation,
            422,
            crate::RecoveryClass::FailTerminalNoRetry,
        )),
        "challenge_expired" => Some((
            ErrorCode::FailedPrecondition,
            409,
            crate::RecoveryClass::FailTerminalNoRetry,
        )),
        "challenge_failed" => Some((
            ErrorCode::FailedPrecondition,
            409,
            crate::RecoveryClass::FailTerminalNoRetry,
        )),
        "challenge_proof_invalid" => Some((
            ErrorCode::SignatureInvalid,
            401,
            crate::RecoveryClass::FailTerminalNoRetry,
        )),
        "claim_invalid" => Some((
            ErrorCode::FailedPrecondition,
            409,
            crate::RecoveryClass::FailTerminalNoRetry,
        )),
        "cross_domain_replay_rejected" => Some((
            ErrorCode::DuplicateConflict,
            409,
            crate::RecoveryClass::FailTerminalNoRetry,
        )),
        "cross_realm_structural_relation" => Some((
            ErrorCode::FailedPrecondition,
            409,
            crate::RecoveryClass::FailTerminalNoRetry,
        )),
        "device_message_id_conflict" => Some((
            ErrorCode::DuplicateConflict,
            409,
            crate::RecoveryClass::FailTerminalNoRetry,
        )),
        "direct_conversation_binding_invalid" => Some((
            ErrorCode::FailedPrecondition,
            409,
            crate::RecoveryClass::FailTerminalNoRetry,
        )),
        "direct_conversation_founding_unit_invalid" => Some((
            ErrorCode::FailedPrecondition,
            409,
            crate::RecoveryClass::FailTerminalNoRetry,
        )),
        "direct_conversation_invite_forbidden" => Some((
            ErrorCode::FailedPrecondition,
            409,
            crate::RecoveryClass::FailTerminalNoRetry,
        )),
        "direct_conversation_member_count_invalid" => Some((
            ErrorCode::FailedPrecondition,
            409,
            crate::RecoveryClass::FailTerminalNoRetry,
        )),
        "direct_conversation_pair_materialization_conflict" => Some((
            ErrorCode::DuplicateConflict,
            409,
            crate::RecoveryClass::FailTerminalNoRetry,
        )),
        "direct_conversation_participant_authority_denied" => Some((
            ErrorCode::CapabilityDenied,
            403,
            crate::RecoveryClass::FailTerminalNoRetry,
        )),
        "direct_conversation_root_mask_violation" => Some((
            ErrorCode::FailedPrecondition,
            409,
            crate::RecoveryClass::FailTerminalNoRetry,
        )),
        "direct_conversation_slot_already_committed" => Some((
            ErrorCode::DuplicateConflict,
            409,
            crate::RecoveryClass::FailTerminalNoRetry,
        )),
        "direct_conversation_space_forbidden" => Some((
            ErrorCode::FailedPrecondition,
            409,
            crate::RecoveryClass::FailTerminalNoRetry,
        )),
        "direct_conversation_terminal_forbidden" => Some((
            ErrorCode::FailedPrecondition,
            409,
            crate::RecoveryClass::FailTerminalNoRetry,
        )),
        "direct_conversation_third_party_member_forbidden" => Some((
            ErrorCode::FailedPrecondition,
            409,
            crate::RecoveryClass::FailTerminalNoRetry,
        )),
        "direct_download_disallowed_presign_forbidden" => Some((
            ErrorCode::CapabilityDenied,
            403,
            crate::RecoveryClass::FailTerminalNoRetry,
        )),
        "effective_scope_reducer_managed" => Some((
            ErrorCode::SchemaViolation,
            422,
            crate::RecoveryClass::FailTerminalNoRetry,
        )),
        "egress_policy_denied" => Some((
            ErrorCode::CapabilityDenied,
            403,
            crate::RecoveryClass::FailTerminalNoRetry,
        )),
        "encrypted_scope_server_search_forbidden" => Some((
            ErrorCode::CapabilityDenied,
            403,
            crate::RecoveryClass::FailTerminalNoRetry,
        )),
        "epoch_update_required" => Some((
            ErrorCode::FailedPrecondition,
            409,
            crate::RecoveryClass::AwaitExternalGate,
        )),
        "erasure_pending_is_terminal" => Some((
            ErrorCode::FailedPrecondition,
            409,
            crate::RecoveryClass::FailTerminalNoRetry,
        )),
        "erasure_request_already_pending" => Some((
            ErrorCode::FailedPrecondition,
            409,
            crate::RecoveryClass::FailTerminalNoRetry,
        )),
        "erasure_status_token_expired" => Some((
            ErrorCode::AuthExpired,
            401,
            crate::RecoveryClass::RefreshAuthAndRetry,
        )),
        "event_id_digest_mismatch" => Some((
            ErrorCode::SchemaViolation,
            422,
            crate::RecoveryClass::FailTerminalNoRetry,
        )),
        "focus_mismatch" => Some((
            ErrorCode::FailedPrecondition,
            409,
            crate::RecoveryClass::FailTerminalNoRetry,
        )),
        "founding_device_commitment_mismatch" => Some((
            ErrorCode::FailedPrecondition,
            409,
            crate::RecoveryClass::FailTerminalNoRetry,
        )),
        "gate_check_failed" => Some((
            ErrorCode::CapabilityDenied,
            403,
            crate::RecoveryClass::FailTerminalNoRetry,
        )),
        "governance_binding_mismatch" => Some((
            ErrorCode::FailedPrecondition,
            409,
            crate::RecoveryClass::FailTerminalNoRetry,
        )),
        "grant_exceeds_issuer_authority" => Some((
            ErrorCode::FailedPrecondition,
            409,
            crate::RecoveryClass::FailTerminalNoRetry,
        )),
        "grant_relinquish_not_subject" => Some((
            ErrorCode::CapabilityDenied,
            403,
            crate::RecoveryClass::FailTerminalNoRetry,
        )),
        "grant_validity_window_empty" => Some((
            ErrorCode::FailedPrecondition,
            409,
            crate::RecoveryClass::FailTerminalNoRetry,
        )),
        "historical_did_evidence_invalid" => Some((
            ErrorCode::SignatureInvalid,
            401,
            crate::RecoveryClass::FailTerminalNoRetry,
        )),
        "human_approval_required" => Some((
            ErrorCode::ClaimRequired,
            403,
            crate::RecoveryClass::AwaitExternalGate,
        )),
        "identity_creation_already_accepted" => Some((
            ErrorCode::DuplicateConflict,
            409,
            crate::RecoveryClass::FailTerminalNoRetry,
        )),
        "identity_creation_lease_fenced" => Some((
            ErrorCode::FailedPrecondition,
            409,
            crate::RecoveryClass::FailTerminalNoRetry,
        )),
        "identity_method_evidence_invalid" => Some((
            ErrorCode::SignatureInvalid,
            401,
            crate::RecoveryClass::FailTerminalNoRetry,
        )),
        "initial_session_request_mismatch" => Some((
            ErrorCode::DuplicateConflict,
            409,
            crate::RecoveryClass::FailTerminalNoRetry,
        )),
        "invalid_ack_token" => Some((
            ErrorCode::InvalidRequest,
            400,
            crate::RecoveryClass::FailTerminalNoRetry,
        )),
        "invalid_membership_transition" => Some((
            ErrorCode::FailedPrecondition,
            409,
            crate::RecoveryClass::FailTerminalNoRetry,
        )),
        "invite_already_terminal" => Some((
            ErrorCode::FailedPrecondition,
            409,
            crate::RecoveryClass::FailTerminalNoRetry,
        )),
        "invite_directed_invitee_mismatch" => Some((
            ErrorCode::FailedPrecondition,
            409,
            crate::RecoveryClass::FailTerminalNoRetry,
        )),
        "invite_live_target_occupied" => Some((
            ErrorCode::FailedPrecondition,
            409,
            crate::RecoveryClass::FailTerminalNoRetry,
        )),
        "join_policy_duplicate_gate_id" => Some((
            ErrorCode::SchemaViolation,
            422,
            crate::RecoveryClass::FailTerminalNoRetry,
        )),
        "join_rule_policy_mismatch" => Some((
            ErrorCode::FailedPrecondition,
            409,
            crate::RecoveryClass::FailTerminalNoRetry,
        )),
        "key_backup_wire_schema_required" => Some((
            ErrorCode::SchemaViolation,
            422,
            crate::RecoveryClass::FailTerminalNoRetry,
        )),
        "last_resort_not_supported" => Some((
            ErrorCode::Unsupported,
            422,
            crate::RecoveryClass::FailTerminalNoRetry,
        )),
        "legal_hold_active" => Some((
            ErrorCode::FailedPrecondition,
            409,
            crate::RecoveryClass::FailTerminalNoRetry,
        )),
        "media_negotiation_timeout" => Some((
            ErrorCode::TemporarilyUnavailable,
            503,
            crate::RecoveryClass::RetryExactBackoff,
        )),
        "media_plaintext_service_not_authorised" => Some((
            ErrorCode::CapabilityDenied,
            403,
            crate::RecoveryClass::FailTerminalNoRetry,
        )),
        "media_service_binding_uncovered" => Some((
            ErrorCode::FailedPrecondition,
            409,
            crate::RecoveryClass::FailTerminalNoRetry,
        )),
        "media_service_foci_required" => Some((
            ErrorCode::FailedPrecondition,
            409,
            crate::RecoveryClass::FailTerminalNoRetry,
        )),
        "member_identity_proof_invalid" => Some((
            ErrorCode::SignatureInvalid,
            401,
            crate::RecoveryClass::FailTerminalNoRetry,
        )),
        "member_identity_state_mismatch" => Some((
            ErrorCode::FailedPrecondition,
            409,
            crate::RecoveryClass::FailTerminalNoRetry,
        )),
        "member_identity_unknown_segment" => Some((
            ErrorCode::FailedPrecondition,
            409,
            crate::RecoveryClass::FailTerminalNoRetry,
        )),
        "mimi_draft_unsupported" => Some((
            ErrorCode::Unsupported,
            422,
            crate::RecoveryClass::FailTerminalNoRetry,
        )),
        "mimi_governance_binding_mismatch" => Some((
            ErrorCode::FailedPrecondition,
            409,
            crate::RecoveryClass::FailTerminalNoRetry,
        )),
        "mimi_governance_binding_missing" => Some((
            ErrorCode::FailedPrecondition,
            409,
            crate::RecoveryClass::FailTerminalNoRetry,
        )),
        "mimi_observer_write_forbidden" => Some((
            ErrorCode::CapabilityDenied,
            403,
            crate::RecoveryClass::FailTerminalNoRetry,
        )),
        "mimi_policy_revision_mismatch" => Some((
            ErrorCode::FailedPrecondition,
            409,
            crate::RecoveryClass::FailTerminalNoRetry,
        )),
        "mimi_room_binding_migration_proof_invalid" => Some((
            ErrorCode::FailedPrecondition,
            409,
            crate::RecoveryClass::FailTerminalNoRetry,
        )),
        "mimi_room_binding_status_transition_invalid" => Some((
            ErrorCode::FailedPrecondition,
            409,
            crate::RecoveryClass::FailTerminalNoRetry,
        )),
        "mimi_room_state_incompatible" => Some((
            ErrorCode::FailedPrecondition,
            409,
            crate::RecoveryClass::FailTerminalNoRetry,
        )),
        "mls_activation_irreversible" => Some((
            ErrorCode::FailedPrecondition,
            409,
            crate::RecoveryClass::FailTerminalNoRetry,
        )),
        "mls_activation_required" => Some((
            ErrorCode::FailedPrecondition,
            409,
            crate::RecoveryClass::AwaitExternalGate,
        )),
        "mls_join_grant_not_applicable" => Some((
            ErrorCode::FailedPrecondition,
            409,
            crate::RecoveryClass::AwaitExternalGate,
        )),
        "mls_join_grant_required" => Some((
            ErrorCode::FailedPrecondition,
            409,
            crate::RecoveryClass::AwaitExternalGate,
        )),
        "mls_governance_binding_stale" => Some((
            ErrorCode::FailedPrecondition,
            409,
            crate::RecoveryClass::FailTerminalNoRetry,
        )),
        "moderation_control_split" => Some((
            ErrorCode::FailedPrecondition,
            409,
            crate::RecoveryClass::FailTerminalNoRetry,
        )),
        "moderation_state_conflict" => Some((
            ErrorCode::FailedPrecondition,
            409,
            crate::RecoveryClass::FailTerminalNoRetry,
        )),
        "not_member" => Some((
            ErrorCode::CapabilityDenied,
            403,
            crate::RecoveryClass::FailTerminalNoRetry,
        )),
        "object_id_not_event_derived" => Some((
            ErrorCode::SchemaViolation,
            422,
            crate::RecoveryClass::FailTerminalNoRetry,
        )),
        "participant_binding_invalid" => Some((
            ErrorCode::FailedPrecondition,
            409,
            crate::RecoveryClass::FailTerminalNoRetry,
        )),
        "patch_atomic_conflict" => Some((
            ErrorCode::SchemaViolation,
            422,
            crate::RecoveryClass::FailTerminalNoRetry,
        )),
        "patch_path_invalid" => Some((
            ErrorCode::SchemaViolation,
            422,
            crate::RecoveryClass::FailTerminalNoRetry,
        )),
        "patch_path_reducer_managed" => Some((
            ErrorCode::SchemaViolation,
            422,
            crate::RecoveryClass::FailTerminalNoRetry,
        )),
        "patch_unset_redactable_field" => Some((
            ErrorCode::SchemaViolation,
            422,
            crate::RecoveryClass::FailTerminalNoRetry,
        )),
        "redaction_preserve_invalid_path" => Some((
            ErrorCode::SchemaViolation,
            422,
            crate::RecoveryClass::FailTerminalNoRetry,
        )),
        "redaction_preserve_not_strict_subset" => Some((
            ErrorCode::FailedPrecondition,
            409,
            crate::RecoveryClass::ResyncStateAndRebase,
        )),
        "pcr_genesis_conflict" => Some((
            ErrorCode::FailedPrecondition,
            409,
            crate::RecoveryClass::FailTerminalNoRetry,
        )),
        "pcr_genesis_unit_invalid" => Some((
            ErrorCode::FailedPrecondition,
            409,
            crate::RecoveryClass::FailTerminalNoRetry,
        )),
        "pin_target_not_pinned" => Some((
            ErrorCode::FailedPrecondition,
            409,
            crate::RecoveryClass::FailTerminalNoRetry,
        )),
        "policy_revision_gap" => Some((
            ErrorCode::FailedPrecondition,
            409,
            crate::RecoveryClass::FailTerminalNoRetry,
        )),
        "policy_revoked" => Some((
            ErrorCode::FailedPrecondition,
            409,
            crate::RecoveryClass::FailTerminalNoRetry,
        )),
        "poll_already_closed" => Some((
            ErrorCode::FailedPrecondition,
            409,
            crate::RecoveryClass::FailTerminalNoRetry,
        )),
        "poll_close_not_creator" => Some((
            ErrorCode::CapabilityDenied,
            403,
            crate::RecoveryClass::FailTerminalNoRetry,
        )),
        "poll_close_redaction_forbidden" => Some((
            ErrorCode::FailedPrecondition,
            409,
            crate::RecoveryClass::FailTerminalNoRetry,
        )),
        "poll_immutable_field_modified" => Some((
            ErrorCode::FailedPrecondition,
            409,
            crate::RecoveryClass::FailTerminalNoRetry,
        )),
        "primary_track_required" => Some((
            ErrorCode::FailedPrecondition,
            409,
            crate::RecoveryClass::FailTerminalNoRetry,
        )),
        "principal_control_event_kind_forbidden" => Some((
            ErrorCode::FailedPrecondition,
            409,
            crate::RecoveryClass::FailTerminalNoRetry,
        )),
        "principal_deactivated" => Some((
            ErrorCode::AccountStateBlocked,
            403,
            crate::RecoveryClass::ReauthenticateOrRecover,
        )),
        "private_attachment" => Some((
            ErrorCode::CapabilityDenied,
            403,
            crate::RecoveryClass::FailTerminalNoRetry,
        )),
        "proof_invalid" => Some((
            ErrorCode::SignatureInvalid,
            401,
            crate::RecoveryClass::FailTerminalNoRetry,
        )),
        "push_route_inline_registration_required" => Some((
            ErrorCode::FailedPrecondition,
            409,
            crate::RecoveryClass::FailTerminalNoRetry,
        )),
        "push_route_limit_exceeded" => Some((
            ErrorCode::QuotaExceeded,
            403,
            crate::RecoveryClass::FailTerminalNoRetry,
        )),
        "rank_rebalance_not_needed" => Some((
            ErrorCode::FailedPrecondition,
            409,
            crate::RecoveryClass::FailTerminalNoRetry,
        )),
        "rank_rebalance_stale_snapshot" => Some((
            ErrorCode::FailedPrecondition,
            409,
            crate::RecoveryClass::FailTerminalNoRetry,
        )),
        "realm_alias_authority_mismatch" => Some((
            ErrorCode::FailedPrecondition,
            409,
            crate::RecoveryClass::FailTerminalNoRetry,
        )),
        "realm_already_exists" => Some((
            ErrorCode::FailedPrecondition,
            409,
            crate::RecoveryClass::FailTerminalNoRetry,
        )),
        "realm_authority_controller_mismatch" => Some((
            ErrorCode::FailedPrecondition,
            409,
            crate::RecoveryClass::FailTerminalNoRetry,
        )),
        "realm_authority_root_conflict" => Some((
            ErrorCode::FailedPrecondition,
            409,
            crate::RecoveryClass::FailTerminalNoRetry,
        )),
        "realm_authority_root_missing" => Some((
            ErrorCode::FailedPrecondition,
            409,
            crate::RecoveryClass::FailTerminalNoRetry,
        )),
        "realm_id_not_event_derived" => Some((
            ErrorCode::SchemaViolation,
            422,
            crate::RecoveryClass::FailTerminalNoRetry,
        )),
        "realm_link_invalid_transition" => Some((
            ErrorCode::FailedPrecondition,
            409,
            crate::RecoveryClass::FailTerminalNoRetry,
        )),
        "realm_link_self_reference" => Some((
            ErrorCode::SchemaViolation,
            422,
            crate::RecoveryClass::FailTerminalNoRetry,
        )),
        "realm_organization_authorization_invalid" => Some((
            ErrorCode::FailedPrecondition,
            409,
            crate::RecoveryClass::FailTerminalNoRetry,
        )),
        "realm_organization_expired" => Some((
            ErrorCode::FailedPrecondition,
            409,
            crate::RecoveryClass::FailTerminalNoRetry,
        )),
        "recording_consent_required" => Some((
            ErrorCode::FailedPrecondition,
            409,
            crate::RecoveryClass::FailTerminalNoRetry,
        )),
        "recording_denied" => Some((
            ErrorCode::CapabilityDenied,
            403,
            crate::RecoveryClass::FailTerminalNoRetry,
        )),
        "recording_state_transition_invalid" => Some((
            ErrorCode::FailedPrecondition,
            409,
            crate::RecoveryClass::ResyncStateAndRebase,
        )),
        "recovery_evidence_unbound" => Some((
            ErrorCode::FailedPrecondition,
            409,
            crate::RecoveryClass::FailTerminalNoRetry,
        )),
        "recovery_policy_genesis_not_v1" => Some((
            ErrorCode::SchemaViolation,
            422,
            crate::RecoveryClass::FailTerminalNoRetry,
        )),
        "recovery_policy_revision_not_monotonic" => Some((
            ErrorCode::FailedPrecondition,
            409,
            crate::RecoveryClass::FailTerminalNoRetry,
        )),
        "recovery_policy_supersedes_invalid" => Some((
            ErrorCode::FailedPrecondition,
            409,
            crate::RecoveryClass::FailTerminalNoRetry,
        )),
        "recovery_principal_isolation" => Some((
            ErrorCode::CapabilityDenied,
            403,
            crate::RecoveryClass::FailTerminalNoRetry,
        )),
        "recovery_proof_kind_unknown" => Some((
            ErrorCode::SchemaViolation,
            422,
            crate::RecoveryClass::FailTerminalNoRetry,
        )),
        "recovery_required" => Some((
            ErrorCode::FailedPrecondition,
            409,
            crate::RecoveryClass::ReauthenticateOrRecover,
        )),
        "recovery_session_challenge_mismatch" => Some((
            ErrorCode::FailedPrecondition,
            409,
            crate::RecoveryClass::FailTerminalNoRetry,
        )),
        "reducer_projection_failed" => Some((
            ErrorCode::FailedPrecondition,
            409,
            crate::RecoveryClass::FailTerminalNoRetry,
        )),
        "relation_kind_contains_derived" => Some((
            ErrorCode::SchemaViolation,
            422,
            crate::RecoveryClass::FailTerminalNoRetry,
        )),
        "relation_kind_watches_derived" => Some((
            ErrorCode::SchemaViolation,
            422,
            crate::RecoveryClass::FailTerminalNoRetry,
        )),
        "relation_replace_cross_realm_forbidden" => Some((
            ErrorCode::FailedPrecondition,
            409,
            crate::RecoveryClass::FailTerminalNoRetry,
        )),
        "relation_replace_same_target" => Some((
            ErrorCode::SchemaViolation,
            422,
            crate::RecoveryClass::FailTerminalNoRetry,
        )),
        "resolution_history_ancestor_unknown" => Some((
            ErrorCode::InvalidRequest,
            400,
            crate::RecoveryClass::FailTerminalNoRetry,
        )),
        "routing_unlinkability_presign_forbidden" => Some((
            ErrorCode::CapabilityDenied,
            403,
            crate::RecoveryClass::FailTerminalNoRetry,
        )),
        "rsvp_basis_malformed" => Some((
            ErrorCode::SchemaViolation,
            422,
            crate::RecoveryClass::FailTerminalNoRetry,
        )),
        "rsvp_occurrence_not_canonical" => Some((
            ErrorCode::SchemaViolation,
            422,
            crate::RecoveryClass::FailTerminalNoRetry,
        )),
        "scope_ref_mismatch" => Some((
            ErrorCode::FailedPrecondition,
            409,
            crate::RecoveryClass::FailTerminalNoRetry,
        )),
        "secret_id_reused_for_different_key" => Some((
            ErrorCode::FailedPrecondition,
            409,
            crate::RecoveryClass::FailTerminalNoRetry,
        )),
        "segment_bounds_invalid" => Some((
            ErrorCode::SchemaViolation,
            422,
            crate::RecoveryClass::FailTerminalNoRetry,
        )),
        "segment_replay" => Some((
            ErrorCode::DuplicateConflict,
            409,
            crate::RecoveryClass::FailTerminalNoRetry,
        )),
        "segment_sequence_invalid" => Some((
            ErrorCode::FailedPrecondition,
            409,
            crate::RecoveryClass::FailTerminalNoRetry,
        )),
        "segment_stream_truncated" => Some((
            ErrorCode::SchemaViolation,
            422,
            crate::RecoveryClass::FailTerminalNoRetry,
        )),
        "selector_actor_wildcard_forbidden" => Some((
            ErrorCode::SchemaViolation,
            422,
            crate::RecoveryClass::FailTerminalNoRetry,
        )),
        "selector_too_complex" => Some((
            ErrorCode::SchemaViolation,
            422,
            crate::RecoveryClass::FailTerminalNoRetry,
        )),
        "series_chain_broken" => Some((
            ErrorCode::FailedPrecondition,
            409,
            crate::RecoveryClass::FailTerminalNoRetry,
        )),
        "series_predecessor_not_found" => Some((
            ErrorCode::NotFound,
            404,
            crate::RecoveryClass::FailTerminalNoRetry,
        )),
        "series_seq_not_monotonic" => Some((
            ErrorCode::FailedPrecondition,
            409,
            crate::RecoveryClass::FailTerminalNoRetry,
        )),
        "service_not_plaintext_visible" => Some((
            ErrorCode::CapabilityDenied,
            403,
            crate::RecoveryClass::FailTerminalNoRetry,
        )),
        "service_prerotation_invalid" => Some((
            ErrorCode::FailedPrecondition,
            409,
            crate::RecoveryClass::FailTerminalNoRetry,
        )),
        "service_route_fork" => Some((
            ErrorCode::FailedPrecondition,
            409,
            crate::RecoveryClass::FailTerminalNoRetry,
        )),
        "session_focus_already_committed" => Some((
            ErrorCode::FailedPrecondition,
            409,
            crate::RecoveryClass::FailTerminalNoRetry,
        )),
        "sidecar_create_denied" => Some((
            ErrorCode::FailedPrecondition,
            409,
            crate::RecoveryClass::FailTerminalNoRetry,
        )),
        "snapshot_capacity_exceeded" => Some((
            ErrorCode::FailedPrecondition,
            409,
            crate::RecoveryClass::FailTerminalNoRetry,
        )),
        "state_entry_limit_exceeded" => Some((
            ErrorCode::FailedPrecondition,
            409,
            crate::RecoveryClass::FailTerminalNoRetry,
        )),
        "space_already_terminal" => Some((
            ErrorCode::FailedPrecondition,
            409,
            crate::RecoveryClass::FailTerminalNoRetry,
        )),
        "space_has_live_dependents" => Some((
            ErrorCode::FailedPrecondition,
            409,
            crate::RecoveryClass::FailTerminalNoRetry,
        )),
        "space_not_active" => Some((
            ErrorCode::FailedPrecondition,
            409,
            crate::RecoveryClass::FailTerminalNoRetry,
        )),
        "space_not_archived" => Some((
            ErrorCode::FailedPrecondition,
            409,
            crate::RecoveryClass::FailTerminalNoRetry,
        )),
        "space_parent_cycle" => Some((
            ErrorCode::FailedPrecondition,
            409,
            crate::RecoveryClass::FailTerminalNoRetry,
        )),
        "space_parent_mismatch" => Some((
            ErrorCode::FailedPrecondition,
            409,
            crate::RecoveryClass::FailTerminalNoRetry,
        )),
        "space_parent_unreadable" => Some((
            ErrorCode::NotFound,
            404,
            crate::RecoveryClass::FailTerminalNoRetry,
        )),
        "space_realm_mismatch" => Some((
            ErrorCode::FailedPrecondition,
            409,
            crate::RecoveryClass::FailTerminalNoRetry,
        )),
        "strand_already_terminal" => Some((
            ErrorCode::FailedPrecondition,
            409,
            crate::RecoveryClass::FailTerminalNoRetry,
        )),
        "strand_not_active" => Some((
            ErrorCode::FailedPrecondition,
            409,
            crate::RecoveryClass::FailTerminalNoRetry,
        )),
        "strand_not_archived" => Some((
            ErrorCode::FailedPrecondition,
            409,
            crate::RecoveryClass::FailTerminalNoRetry,
        )),
        "structure_depth_exceeded" => Some((
            ErrorCode::SchemaViolation,
            422,
            crate::RecoveryClass::FailTerminalNoRetry,
        )),
        "test_signing_material_denied" => Some((
            ErrorCode::CapabilityDenied,
            403,
            crate::RecoveryClass::FailTerminalNoRetry,
        )),
        "transcription_denied" => Some((
            ErrorCode::CapabilityDenied,
            403,
            crate::RecoveryClass::FailTerminalNoRetry,
        )),
        "unknown_event_kind" => Some((
            ErrorCode::SchemaViolation,
            422,
            crate::RecoveryClass::FailTerminalNoRetry,
        )),
        "unknown_field" => Some((
            ErrorCode::SchemaViolation,
            422,
            crate::RecoveryClass::FailTerminalNoRetry,
        )),
        "unknown_focus_type" => Some((
            ErrorCode::Unsupported,
            422,
            crate::RecoveryClass::FailTerminalNoRetry,
        )),
        "unsupported_aead_profile" => Some((
            ErrorCode::Unsupported,
            422,
            crate::RecoveryClass::FailTerminalNoRetry,
        )),
        "unsupported_attachment_scheme" => Some((
            ErrorCode::Unsupported,
            422,
            crate::RecoveryClass::FailTerminalNoRetry,
        )),
        "unsupported_ciphersuite" => Some((
            ErrorCode::Unsupported,
            422,
            crate::RecoveryClass::FailTerminalNoRetry,
        )),
        "unsupported_digest_algorithm" => Some((
            ErrorCode::Unsupported,
            422,
            crate::RecoveryClass::FailTerminalNoRetry,
        )),
        "unsupported_signature_algorithm" => Some((
            ErrorCode::Unsupported,
            422,
            crate::RecoveryClass::FailTerminalNoRetry,
        )),
        "untrusted_backup_signature" => Some((
            ErrorCode::SignatureInvalid,
            401,
            crate::RecoveryClass::FailTerminalNoRetry,
        )),
        "verification_method_principal_mismatch" => Some((
            ErrorCode::SignatureInvalid,
            401,
            crate::RecoveryClass::FailTerminalNoRetry,
        )),
        "watch_must_be_self" => Some((
            ErrorCode::FailedPrecondition,
            409,
            crate::RecoveryClass::FailTerminalNoRetry,
        )),
        "webvh_cache_too_stale" => Some((
            ErrorCode::FailedPrecondition,
            409,
            crate::RecoveryClass::FailTerminalNoRetry,
        )),
        "webvh_witness_controlling_organization_unverified" => Some((
            ErrorCode::FailedPrecondition,
            409,
            crate::RecoveryClass::FailTerminalNoRetry,
        )),
        "webvh_witness_evidence_stale" => Some((
            ErrorCode::FailedPrecondition,
            409,
            crate::RecoveryClass::FailTerminalNoRetry,
        )),
        "webvh_witness_parameter_malformed" => Some((
            ErrorCode::SchemaViolation,
            422,
            crate::RecoveryClass::FailTerminalNoRetry,
        )),
        "webvh_witness_proof_invalid" => Some((
            ErrorCode::SignatureInvalid,
            401,
            crate::RecoveryClass::FailTerminalNoRetry,
        )),
        "webvh_witness_proofs_unavailable" => Some((
            ErrorCode::TemporarilyUnavailable,
            503,
            crate::RecoveryClass::RetryExactBackoff,
        )),
        "webvh_witness_threshold_not_met" => Some((
            ErrorCode::FailedPrecondition,
            409,
            crate::RecoveryClass::FailTerminalNoRetry,
        )),
        "witness_disagreement" => Some((
            ErrorCode::FailedPrecondition,
            409,
            crate::RecoveryClass::IsolateScopeDegrade,
        )),
        "json_invalid" => Some((
            ErrorCode::InvalidRequest,
            400,
            crate::RecoveryClass::FailTerminalNoRetry,
        )),
        "query_invalid" => Some((
            ErrorCode::InvalidRequest,
            400,
            crate::RecoveryClass::FailTerminalNoRetry,
        )),
        "current_did_authority_unavailable" => Some((
            ErrorCode::TemporarilyUnavailable,
            503,
            crate::RecoveryClass::RetryExactBackoff,
        )),
        "did_method_successor_invalid" => Some((
            ErrorCode::FailedPrecondition,
            409,
            crate::RecoveryClass::FailTerminalNoRetry,
        )),
        "param_missing" => Some((
            ErrorCode::InvalidRequest,
            400,
            crate::RecoveryClass::FailTerminalNoRetry,
        )),
        "param_invalid" => Some((
            ErrorCode::InvalidRequest,
            400,
            crate::RecoveryClass::FailTerminalNoRetry,
        )),
        "grant_already_consumed" => Some((
            ErrorCode::DuplicateConflict,
            400,
            crate::RecoveryClass::FailTerminalNoRetry,
        )),
        "session_logged_out" => Some((
            ErrorCode::InvalidRequest,
            400,
            crate::RecoveryClass::FailTerminalNoRetry,
        )),
        "audience_mismatch" => Some((
            ErrorCode::InvalidRequest,
            400,
            crate::RecoveryClass::FailTerminalNoRetry,
        )),
        "soft_logged_out" => Some((
            ErrorCode::Unauthenticated,
            401,
            crate::RecoveryClass::ReauthenticateOrRecover,
        )),
        "account_locked" => Some((
            ErrorCode::AccountStateBlocked,
            401,
            crate::RecoveryClass::ReauthenticateOrRecover,
        )),
        "account_suspended" => Some((
            ErrorCode::AccountStateBlocked,
            403,
            crate::RecoveryClass::ReauthenticateOrRecover,
        )),
        "account_deactivated" => Some((
            ErrorCode::AccountStateBlocked,
            401,
            crate::RecoveryClass::ReauthenticateOrRecover,
        )),
        "account_erased" => Some((
            ErrorCode::AccountStateBlocked,
            401,
            crate::RecoveryClass::ReauthenticateOrRecover,
        )),
        "reauthentication_required" => Some((
            ErrorCode::Unauthenticated,
            401,
            crate::RecoveryClass::ReauthenticateOrRecover,
        )),
        "did_proof_required" => Some((
            ErrorCode::Unauthenticated,
            401,
            crate::RecoveryClass::ReauthenticateOrRecover,
        )),
        "http_signature_required" => Some((
            ErrorCode::Unauthenticated,
            401,
            crate::RecoveryClass::ReauthenticateOrRecover,
        )),
        "http_signature_invalid" => Some((
            ErrorCode::SignatureInvalid,
            401,
            crate::RecoveryClass::FailTerminalNoRetry,
        )),
        "signature_window_invalid" => Some((
            ErrorCode::AuthExpired,
            401,
            crate::RecoveryClass::RefreshAuthAndRetry,
        )),
        "source_refs_unverifiable" => Some((
            ErrorCode::InvalidRequest,
            400,
            crate::RecoveryClass::FailTerminalNoRetry,
        )),
        "policy_revision_rollback" => Some((
            ErrorCode::FailedPrecondition,
            409,
            crate::RecoveryClass::ResyncStateAndRebase,
        )),
        "realm_frozen" => Some((
            ErrorCode::FailedPrecondition,
            409,
            crate::RecoveryClass::FailTerminalNoRetry,
        )),
        "policy_violation" => Some((
            ErrorCode::CapabilityDenied,
            403,
            crate::RecoveryClass::FailTerminalNoRetry,
        )),
        "policy_denied" => Some((
            ErrorCode::CapabilityDenied,
            403,
            crate::RecoveryClass::FailTerminalNoRetry,
        )),
        "signal_rail_unavailable" => Some((
            ErrorCode::TemporarilyUnavailable,
            503,
            crate::RecoveryClass::RetryExactBackoff,
        )),
        "unrecognized_endpoint" => Some((
            ErrorCode::NotFound,
            404,
            crate::RecoveryClass::FailTerminalNoRetry,
        )),
        "method_not_allowed" => Some((
            ErrorCode::InvalidRequest,
            405,
            crate::RecoveryClass::FailTerminalNoRetry,
        )),
        "commit_revision_mismatch" => Some((
            ErrorCode::FailedPrecondition,
            409,
            crate::RecoveryClass::ResyncStateAndRebase,
        )),
        "discussion_track_disabled" => Some((
            ErrorCode::FailedPrecondition,
            409,
            crate::RecoveryClass::FailTerminalNoRetry,
        )),
        "track_disabled" => Some((
            ErrorCode::FailedPrecondition,
            409,
            crate::RecoveryClass::FailTerminalNoRetry,
        )),
        "device_generation_fenced" => Some((
            ErrorCode::EndpointRevokedOrFenced,
            409,
            crate::RecoveryClass::ReauthenticateOrRecover,
        )),
        "recovery_policy_mismatch" => Some((
            ErrorCode::FailedPrecondition,
            409,
            crate::RecoveryClass::FailTerminalNoRetry,
        )),
        "recovery_publication_authority_invalid" => Some((
            ErrorCode::FailedPrecondition,
            409,
            crate::RecoveryClass::FailTerminalNoRetry,
        )),
        "device_reanchor_authority_mismatch" => Some((
            ErrorCode::FailedPrecondition,
            409,
            crate::RecoveryClass::FailTerminalNoRetry,
        )),
        "device_reanchor_authorize_mismatch" => Some((
            ErrorCode::FailedPrecondition,
            409,
            crate::RecoveryClass::FailTerminalNoRetry,
        )),
        "epoch_mismatch" => Some((
            ErrorCode::FailedPrecondition,
            409,
            crate::RecoveryClass::ResyncStateAndRebase,
        )),
        "session_grant_replay_expired" => Some((
            ErrorCode::DuplicateConflict,
            410,
            crate::RecoveryClass::FailTerminalNoRetry,
        )),
        "session_grant_replay_terminal" => Some((
            ErrorCode::DuplicateConflict,
            409,
            crate::RecoveryClass::FailTerminalNoRetry,
        )),
        "session_grant_replay_indeterminate" => Some((
            ErrorCode::DuplicateConflict,
            409,
            crate::RecoveryClass::FailTerminalNoRetry,
        )),
        "digest_mismatch" => Some((
            ErrorCode::SchemaViolation,
            422,
            crate::RecoveryClass::FailTerminalNoRetry,
        )),
        "state_mismatch" => Some((
            ErrorCode::FailedPrecondition,
            409,
            crate::RecoveryClass::IsolateScopeDegrade,
        )),
        "limit_exceeded" => Some((
            ErrorCode::PayloadTooLarge,
            413,
            crate::RecoveryClass::FailTerminalNoRetry,
        )),
        "revision_stale" => Some((
            ErrorCode::TemporarilyUnavailable,
            409,
            crate::RecoveryClass::RetryExactBackoff,
        )),
        "cursor_expired" => Some((
            ErrorCode::StreamResyncRequired,
            409,
            crate::RecoveryClass::ResyncStateAndRebase,
        )),
        "cursor_integrity_invalid" => Some((
            ErrorCode::StreamResyncRequired,
            400,
            crate::RecoveryClass::ResyncStateAndRebase,
        )),
        "audience_unknown" => Some((
            ErrorCode::NotFound,
            404,
            crate::RecoveryClass::FailTerminalNoRetry,
        )),
        "blob_digest_mismatch" => Some((
            ErrorCode::SchemaViolation,
            422,
            crate::RecoveryClass::FailTerminalNoRetry,
        )),
        "blob_expired" => Some((
            ErrorCode::NotFound,
            410,
            crate::RecoveryClass::FailTerminalNoRetry,
        )),
        "blob_presign_invalid" => Some((
            ErrorCode::InvalidRequest,
            400,
            crate::RecoveryClass::FailTerminalNoRetry,
        )),
        "blob_quota_exceeded" => Some((
            ErrorCode::QuotaExceeded,
            403,
            crate::RecoveryClass::FailTerminalNoRetry,
        )),
        "did_already_exists" => Some((
            ErrorCode::DuplicateConflict,
            409,
            crate::RecoveryClass::FailTerminalNoRetry,
        )),
        "did_not_found" => Some((
            ErrorCode::NotFound,
            404,
            crate::RecoveryClass::FailTerminalNoRetry,
        )),
        "did_revoked" => Some((
            ErrorCode::NotFound,
            410,
            crate::RecoveryClass::FailTerminalNoRetry,
        )),
        "keypackage_already_consumed" => Some((
            ErrorCode::DuplicateConflict,
            409,
            crate::RecoveryClass::FailTerminalNoRetry,
        )),
        "keypackage_unknown" => Some((
            ErrorCode::NotFound,
            404,
            crate::RecoveryClass::FailTerminalNoRetry,
        )),
        "claim_failed" => Some((
            ErrorCode::InvalidRequest,
            400,
            crate::RecoveryClass::FailTerminalNoRetry,
        )),
        "principal_unknown" => Some((
            ErrorCode::NotFound,
            404,
            crate::RecoveryClass::FailTerminalNoRetry,
        )),
        "push_gateway_unreachable" => Some((
            ErrorCode::TemporarilyUnavailable,
            503,
            crate::RecoveryClass::RetryExactBackoff,
        )),
        "push_token_invalid" => Some((
            ErrorCode::InvalidRequest,
            400,
            crate::RecoveryClass::FailTerminalNoRetry,
        )),
        "quarantine" => Some((
            ErrorCode::FailedPrecondition,
            409,
            crate::RecoveryClass::FailTerminalNoRetry,
        )),
        "realm_state_snapshot_authority_unverified" => Some((
            ErrorCode::CapabilityDenied,
            403,
            crate::RecoveryClass::FailTerminalNoRetry,
        )),
        "realm_state_snapshot_unavailable" => Some((
            ErrorCode::TemporarilyUnavailable,
            503,
            crate::RecoveryClass::RetryExactBackoff,
        )),
        "stream_dropped" => Some((
            ErrorCode::StreamResyncRequired,
            409,
            crate::RecoveryClass::ResyncStateAndRebase,
        )),
        "unsupported_did_method" => Some((
            ErrorCode::Unsupported,
            422,
            crate::RecoveryClass::FailTerminalNoRetry,
        )),
        "unsupported_media_policy" => Some((
            ErrorCode::Unsupported,
            422,
            crate::RecoveryClass::FailTerminalNoRetry,
        )),
        "unsupported_event_kind" => Some((
            ErrorCode::Unsupported,
            501,
            crate::RecoveryClass::FailTerminalNoRetry,
        )),
        "not_implemented" => Some((
            ErrorCode::Unsupported,
            501,
            crate::RecoveryClass::FailTerminalNoRetry,
        )),
        "service_unavailable" => Some((
            ErrorCode::TemporarilyUnavailable,
            503,
            crate::RecoveryClass::RetryExactBackoff,
        )),
        "service_identity_provider_unavailable" => Some((
            ErrorCode::TemporarilyUnavailable,
            503,
            crate::RecoveryClass::RetryExactBackoff,
        )),
        "service_registration_denied" => Some((
            ErrorCode::InvalidRequest,
            400,
            crate::RecoveryClass::FailTerminalNoRetry,
        )),
        "service_identity_conflict" => Some((
            ErrorCode::FailedPrecondition,
            409,
            crate::RecoveryClass::FailTerminalNoRetry,
        )),
        "history_not_visible" => Some((
            ErrorCode::CapabilityDenied,
            403,
            crate::RecoveryClass::FailTerminalNoRetry,
        )),
        "organization_registration_challenge_invalid" => Some((
            ErrorCode::InvalidRequest,
            400,
            crate::RecoveryClass::FailTerminalNoRetry,
        )),
        "organization_registration_control_proof_invalid" => Some((
            ErrorCode::SignatureInvalid,
            400,
            crate::RecoveryClass::FailTerminalNoRetry,
        )),
        "organization_registration_quorum_not_met" => Some((
            ErrorCode::InvalidRequest,
            400,
            crate::RecoveryClass::FailTerminalNoRetry,
        )),
        "unsupported_organization_registration_scope" => Some((
            ErrorCode::Unsupported,
            422,
            crate::RecoveryClass::FailTerminalNoRetry,
        )),
        "organization_registration_revoked" => Some((
            ErrorCode::FailedPrecondition,
            409,
            crate::RecoveryClass::FailTerminalNoRetry,
        )),
        "organization_registration_stale" => Some((
            ErrorCode::FailedPrecondition,
            409,
            crate::RecoveryClass::FailTerminalNoRetry,
        )),
        "direct_conversation_unavailable" => Some((
            ErrorCode::FailedPrecondition,
            409,
            crate::RecoveryClass::FailTerminalNoRetry,
        )),
        "unsupported_hpke_suite" => Some((
            ErrorCode::Unsupported,
            422,
            crate::RecoveryClass::FailTerminalNoRetry,
        )),
        "unsupported_protocol_version" => Some((
            ErrorCode::Unsupported,
            422,
            crate::RecoveryClass::FailTerminalNoRetry,
        )),
        "operation_selector_required" => Some((
            ErrorCode::InvalidRequest,
            400,
            crate::RecoveryClass::FailTerminalNoRetry,
        )),
        "unsupported_operation_version" => Some((
            ErrorCode::Unsupported,
            422,
            crate::RecoveryClass::FailTerminalNoRetry,
        )),
        "turn_credential_expired" => Some((
            ErrorCode::AuthExpired,
            401,
            crate::RecoveryClass::RefreshAuthAndRetry,
        )),
        "applet_registration_unauthorized" => Some((
            ErrorCode::CapabilityDenied,
            403,
            crate::RecoveryClass::FailTerminalNoRetry,
        )),
        "applet_install_plan_mismatch" => Some((
            ErrorCode::FailedPrecondition,
            409,
            crate::RecoveryClass::ResyncStateAndRebase,
        )),
        "applet_e2ee_join_unauthorized" => Some((
            ErrorCode::CapabilityDenied,
            403,
            crate::RecoveryClass::FailTerminalNoRetry,
        )),
        "applet_revoked" => Some((
            ErrorCode::CapabilityDenied,
            403,
            crate::RecoveryClass::FailTerminalNoRetry,
        )),
        "avatar_blob_ref_invalid" => Some((
            ErrorCode::SchemaViolation,
            422,
            crate::RecoveryClass::FailTerminalNoRetry,
        )),
        "unsupported_profile_patch_path" => Some((
            ErrorCode::SchemaViolation,
            422,
            crate::RecoveryClass::FailTerminalNoRetry,
        )),
        "session_grant_not_found" => Some((
            ErrorCode::NotFound,
            404,
            crate::RecoveryClass::FailTerminalNoRetry,
        )),
        "session_revoke_selector_conflict" => Some((
            ErrorCode::SchemaViolation,
            422,
            crate::RecoveryClass::FailTerminalNoRetry,
        )),
        "call_not_found" => Some((
            ErrorCode::NotFound,
            404,
            crate::RecoveryClass::FailTerminalNoRetry,
        )),
        "call_expired" => Some((
            ErrorCode::NotFound,
            410,
            crate::RecoveryClass::FailTerminalNoRetry,
        )),
        "call_already_answered" => Some((
            ErrorCode::DuplicateConflict,
            409,
            crate::RecoveryClass::FailTerminalNoRetry,
        )),
        "media_permission_denied" => Some((
            ErrorCode::CapabilityDenied,
            403,
            crate::RecoveryClass::FailTerminalNoRetry,
        )),
        "ice_config_denied" => Some((
            ErrorCode::CapabilityDenied,
            403,
            crate::RecoveryClass::FailTerminalNoRetry,
        )),
        "sfu_not_allowed" => Some((
            ErrorCode::CapabilityDenied,
            403,
            crate::RecoveryClass::FailTerminalNoRetry,
        )),
        "applet_namespace_conflict" => Some((
            ErrorCode::FailedPrecondition,
            409,
            crate::RecoveryClass::FailTerminalNoRetry,
        )),
        "applet_namespace_pattern_invalid" => Some((
            ErrorCode::InvalidRequest,
            400,
            crate::RecoveryClass::FailTerminalNoRetry,
        )),
        "authoring_request_expired" => Some((
            ErrorCode::NotFound,
            410,
            crate::RecoveryClass::FailTerminalNoRetry,
        )),
        "applet_registration_epoch_evidence_deactivated" => Some((
            ErrorCode::FailedPrecondition,
            409,
            crate::RecoveryClass::FailTerminalNoRetry,
        )),
        "device_unauthorized" => Some((
            ErrorCode::EndpointRevokedOrFenced,
            403,
            crate::RecoveryClass::ReauthenticateOrRecover,
        )),
        "device_revoked" => Some((
            ErrorCode::EndpointRevokedOrFenced,
            409,
            crate::RecoveryClass::ReauthenticateOrRecover,
        )),
        "recovery_policy_device_unauthorized" => Some((
            ErrorCode::FailedPrecondition,
            409,
            crate::RecoveryClass::FailTerminalNoRetry,
        )),
        "recovery_policy_revoked" => Some((
            ErrorCode::FailedPrecondition,
            409,
            crate::RecoveryClass::FailTerminalNoRetry,
        )),
        "recovery_proof_kind_not_allowed" => Some((
            ErrorCode::FailedPrecondition,
            409,
            crate::RecoveryClass::FailTerminalNoRetry,
        )),
        "recovery_proof_kind_unimplemented" => Some((
            ErrorCode::Unsupported,
            501,
            crate::RecoveryClass::FailTerminalNoRetry,
        )),
        "recovery_session_not_pending" => Some((
            ErrorCode::FailedPrecondition,
            409,
            crate::RecoveryClass::FailTerminalNoRetry,
        )),
        "mimi_e2ee_boundary_unmarked" => Some((
            ErrorCode::InvalidRequest,
            400,
            crate::RecoveryClass::FailTerminalNoRetry,
        )),
        "mimi_room_binding_event_invalid" => Some((
            ErrorCode::InvalidRequest,
            400,
            crate::RecoveryClass::FailTerminalNoRetry,
        )),
        "unsupported_content_encoding" => Some((
            ErrorCode::InvalidRequest,
            415,
            crate::RecoveryClass::FailTerminalNoRetry,
        )),
        "contact_scope_stale" => Some((
            ErrorCode::FailedPrecondition,
            409,
            crate::RecoveryClass::ResyncStateAndRebase,
        )),
        "contact_lineage_conflict" => Some((
            ErrorCode::FailedPrecondition,
            409,
            crate::RecoveryClass::IsolateScopeDegrade,
        )),
        "dependency_missing" => Some((
            ErrorCode::StreamResyncRequired,
            409,
            crate::RecoveryClass::ResyncStateAndRebase,
        )),
        "cursor_invalid" => Some((
            ErrorCode::InvalidRequest,
            400,
            crate::RecoveryClass::FailTerminalNoRetry,
        )),
        "cursor_context_mismatch" => Some((
            ErrorCode::CapabilityDenied,
            403,
            crate::RecoveryClass::FailTerminalNoRetry,
        )),
        "revision_unavailable" => Some((
            ErrorCode::TemporarilyUnavailable,
            503,
            crate::RecoveryClass::RetryExactBackoff,
        )),
        "unsupported_feature" => Some((
            ErrorCode::Unsupported,
            501,
            crate::RecoveryClass::FailTerminalNoRetry,
        )),
        "account_generation_equivocation" => Some((
            ErrorCode::FailedPrecondition,
            409,
            crate::RecoveryClass::IsolateScopeDegrade,
        )),
        "endpoint_delegation_parent_revoked" => Some((
            ErrorCode::EndpointRevokedOrFenced,
            409,
            crate::RecoveryClass::ReauthenticateOrRecover,
        )),
        "recovery_policy_equivocation" => Some((
            ErrorCode::FailedPrecondition,
            409,
            crate::RecoveryClass::IsolateScopeDegrade,
        )),
        "endpoint_authorization_invalid" => Some((
            ErrorCode::EndpointRevokedOrFenced,
            409,
            crate::RecoveryClass::ReauthenticateOrRecover,
        )),
        "outgoing_higher_priority_request_active" => Some((
            ErrorCode::FailedPrecondition,
            409,
            crate::RecoveryClass::ResyncStateAndRebase,
        )),
        "agent_request_not_expired" => Some((
            ErrorCode::FailedPrecondition,
            409,
            crate::RecoveryClass::RetryExactBackoff,
        )),
        "census_page_missing" => Some((
            ErrorCode::FailedPrecondition,
            409,
            crate::RecoveryClass::ResyncStateAndRebase,
        )),
        "census_staging_capacity_exceeded" => Some((
            ErrorCode::PayloadTooLarge,
            413,
            crate::RecoveryClass::AwaitExternalGate,
        )),
        "approval_quorum_unsatisfiable" => Some((
            ErrorCode::FailedPrecondition,
            409,
            crate::RecoveryClass::FailTerminalNoRetry,
        )),
        "keypackage_welcome_binding_pending" => Some((
            ErrorCode::FailedPrecondition,
            409,
            crate::RecoveryClass::RetryExactBackoff,
        )),
        "keypackage_welcome_binding_mismatch" => Some((
            ErrorCode::FailedPrecondition,
            409,
            crate::RecoveryClass::FailTerminalNoRetry,
        )),
        _ => None,
    }
}

pub fn problem_status_in(selector: &str, context: ErrorStatusContext) -> Option<u16> {
    match (selector, context) {
        ("account_locked", ErrorStatusContext::ProtectedResource) => Some(401),
        ("account_locked", ErrorStatusContext::SessionIssuanceOrRefresh) => Some(403),
        ("account_deactivated", ErrorStatusContext::ProtectedResource) => Some(401),
        ("account_deactivated", ErrorStatusContext::SessionIssuanceOrRefresh) => Some(403),
        _ => problem_projection(selector).map(|(_, status, _)| status),
    }
}

pub fn problem_status_for_operation(
    selector: &str,
    operation: crate::ServiceOperationId,
) -> Option<u16> {
    match (selector, operation.as_str()) {
        ("cursor_expired", "ak.peer.account_status.erasure_peers.read.resolve.v1") => Some(410),
        _ => problem_projection(selector).map(|(_, status, _)| status),
    }
}
