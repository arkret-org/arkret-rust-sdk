//! Typed-ID, DID, HLC, and 33-byte suite-tagged token validation.

use arkret_canonical::{base64url_decode, base64url_encode};
use arkret_identifiers::{
    AccountStatusRecordId, ActorProfileId, AppletId, BackupId, BackupSeriesId, BlobRef, BlockId,
    BotId, CallId, ConsentId, Cursor, DeviceId, DeviceMessageId, DevicePairingRequestId, Did,
    DidCoreId, DigestSuiteCode, EventId, GhostId, GrantId, Hash, InviteId, InviteLocatorId,
    KeypackageClaimId, LocalOperationId, MessageId, MessageStreamId, MlsWelcomeDeliveryId,
    NotificationProjectionId, OrganizationRegistrationChallengeId,
    OrganizationRegistrationReceiptId, PolicyId, PushTargetId, RealmAuthorityHandoffId, RealmId,
    RealmInviteLinkId, RealmSnapshotId, ReceiptId, RecoverySessionId, RelationId, RequestId,
    RtcParticipantId, RuntimeInstallationId, ScheduledSendId, ServiceRegistrationReceiptId,
    SessionGrantId, Sha256Digest, SpaceId, StrandId, StreamCommitId, TransactionId, TrustDomainId,
    WebOrigin, WidgetTokenId, decode_digest_token, hlc,
};
use arkret_wire::generated::EVENT_KIND_DESCRIPTORS;
use arkret_wire::{
    DidUrl, EndpointBundleRef, Hlc, ProfileId, SchemaId, ServiceOperationId, SignerEvidenceRef,
};
use serde::{Deserialize, Serialize};

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct TypedIdVerdict {
    pub input: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub requested_kind: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub detected_kind: Option<String>,
    pub valid: bool,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub canonical_spelling: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub digest_suite_code: Option<u8>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub token_33_bytes_hex: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub error_class: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub error_message: Option<String>,
}

fn ok_verdict(
    input: &str,
    requested_kind: Option<&str>,
    kind: &str,
    token: Option<[u8; 33]>,
) -> TypedIdVerdict {
    TypedIdVerdict {
        input: input.to_owned(),
        requested_kind: requested_kind.map(str::to_owned),
        detected_kind: Some(kind.to_owned()),
        valid: true,
        canonical_spelling: Some(input.to_owned()),
        digest_suite_code: token.map(|bytes| bytes[0]),
        token_33_bytes_hex: token.map(hex::encode),
        error_class: None,
        error_message: None,
    }
}

fn err_verdict(
    input: &str,
    requested_kind: Option<&str>,
    detected_kind: Option<&str>,
    error_class: &str,
    message: impl Into<String>,
) -> TypedIdVerdict {
    TypedIdVerdict {
        input: input.to_owned(),
        requested_kind: requested_kind.map(str::to_owned),
        detected_kind: detected_kind.map(str::to_owned),
        valid: false,
        canonical_spelling: None,
        digest_suite_code: None,
        token_33_bytes_hex: None,
        error_class: Some(error_class.to_owned()),
        error_message: Some(message.into()),
    }
}

/// Strictly verify a 33-byte suite-tagged token (`0x01` SHA-256 header + 32-byte digest
/// encoded as 44-char unpadded Base64URL with zero terminal pad-bit bijection).
fn check_sha256_digest_token(
    input: &str,
    prefix: &str,
) -> Result<[u8; 33], (&'static str, String)> {
    let suffix = input.strip_prefix(prefix).ok_or_else(|| {
        (
            "prefix_mismatch",
            format!("identifier does not start with expected prefix '{prefix}'"),
        )
    })?;
    if suffix.len() != 44 {
        return Err((
            "invalid_token_length",
            format!(
                "expected 44-char Base64URL token after '{prefix}', got {}",
                suffix.len()
            ),
        ));
    }
    if !suffix
        .bytes()
        .all(|byte| byte.is_ascii_alphanumeric() || matches!(byte, b'-' | b'_'))
    {
        return Err((
            "invalid_base64url_character",
            "token contains characters outside unpadded Base64URL alphabet".to_owned(),
        ));
    }
    let raw = base64url_decode(suffix).map_err(|err| {
        (
            "invalid_base64url_decode",
            format!("Base64URL decode failed: {err}"),
        )
    })?;
    let arr: [u8; 33] = raw.as_slice().try_into().map_err(|_| {
        (
            "invalid_token_length",
            format!("expected 33 decoded bytes, got {}", raw.len()),
        )
    })?;
    if base64url_encode(arr) != suffix {
        return Err((
            "non_canonical_base64url_pad_bits",
            "non-zero terminal pad bits violate Base64URL bijection".to_owned(),
        ));
    }
    if (arr[0] >> 4) != 0 {
        return Err((
            "nonzero_reserved_header_nibble",
            format!(
                "reserved high nibble of suite header must be zero, got 0x{:02x}",
                arr[0]
            ),
        ));
    }
    if arr[0] != DigestSuiteCode::Sha256.as_u8() {
        return Err((
            "unsupported_digest_algorithm",
            format!(
                "fixed SHA-256 identifier kind requires suite header 0x01, got 0x{:02x}",
                arr[0]
            ),
        ));
    }
    let token = decode_digest_token(input, prefix).ok_or_else(|| {
        (
            "invalid_digest_token",
            "decode_digest_token rejected identifier".to_owned(),
        )
    })?;
    Ok(token)
}

fn check_blob_digest_token(input: &str) -> Result<[u8; 33], (&'static str, String)> {
    let prefix = "ak:blob:";
    let suffix = input.strip_prefix(prefix).ok_or_else(|| {
        (
            "prefix_mismatch",
            "identifier does not start with 'ak:blob:'".to_owned(),
        )
    })?;
    if suffix.len() != 44 {
        return Err((
            "invalid_token_length",
            format!(
                "expected 44-char Base64URL token after 'ak:blob:', got {}",
                suffix.len()
            ),
        ));
    }
    if !suffix
        .bytes()
        .all(|byte| byte.is_ascii_alphanumeric() || matches!(byte, b'-' | b'_'))
    {
        return Err((
            "invalid_base64url_character",
            "token contains characters outside unpadded Base64URL alphabet".to_owned(),
        ));
    }
    let raw = base64url_decode(suffix).map_err(|err| {
        (
            "invalid_base64url_decode",
            format!("Base64URL decode failed: {err}"),
        )
    })?;
    let arr: [u8; 33] = raw.as_slice().try_into().map_err(|_| {
        (
            "invalid_token_length",
            "expected 33 decoded bytes".to_owned(),
        )
    })?;
    if base64url_encode(arr) != suffix {
        return Err((
            "non_canonical_base64url_pad_bits",
            "non-zero terminal pad bits violate Base64URL bijection".to_owned(),
        ));
    }
    if (arr[0] >> 4) != 0 {
        return Err((
            "nonzero_reserved_header_nibble",
            format!(
                "reserved high nibble of suite header must be zero, got 0x{:02x}",
                arr[0]
            ),
        ));
    }
    if DigestSuiteCode::try_from(arr[0]).is_err() {
        return Err((
            "unsupported_digest_algorithm",
            format!("unsupported blob digest suite header 0x{:02x}", arr[0]),
        ));
    }
    decode_digest_token(input, prefix).ok_or_else(|| {
        (
            "invalid_digest_token",
            "decode_digest_token rejected blob ref".to_owned(),
        )
    })
}

fn infer_kind(input: &str) -> Option<&'static str> {
    if let Some(rest) = input.strip_prefix("ak:") {
        let (kind, _) = rest.split_once(':')?;
        return Some(match kind {
            "event" => "event",
            "realm" => "realm",
            "strand" => "strand",
            "message" => "message",
            "space" => "space",
            "relation" => "relation",
            "grant" => "grant",
            "invite" => "invite",
            "realm_invite_link" => "realm_invite_link",
            "actor_profile" => "actor_profile",
            "call" => "call",
            "bot" => "bot",
            "ghost" => "ghost",
            "stream_commit" => "stream_commit",
            "realm_snapshot" => "realm_snapshot",
            "realm_authority_handoff" => "realm_authority_handoff",
            "blob" => "blob",
            "notification_projection" => "notification_projection",
            "signer_evidence" => "signer_evidence",
            "endpoint_bundle" => "endpoint_bundle",
            "did_core" => "did_core",
            "trust_domain" => "trust_domain",
            "cursor" => "cursor",
            "push_target" => "push_target",
            "account_status_record" => "account_status_record",
            "organization_registration_challenge" => "organization_registration_challenge",
            "organization_registration_receipt" => "organization_registration_receipt",
            "service_registration_receipt" => "service_registration_receipt",
            "device" => "device",
            "runtime_installation" => "runtime_installation",
            "request" => "request",
            "receipt" => "receipt",
            "policy" => "policy",
            "applet" => "applet",
            "transaction" => "transaction",
            "session_grant" => "session_grant",
            "widget_token" => "widget_token",
            "backup" => "backup",
            "backup_series" => "backup_series",
            "recovery_session" => "recovery_session",
            "block" => "block",
            "consent" => "consent",
            "device_message" => "device_message",
            "device_pairing_request" => "device_pairing_request",
            "message_stream" => "message_stream",
            "invite_locator" => "invite_locator",
            "scheduled_send" => "scheduled_send",
            "mls_welcome_delivery" => "mls_welcome_delivery",
            "keypackage_claim" => "keypackage_claim",
            "rtc_participant" => "rtc_participant",
            _ => return None,
        });
    }
    if input.starts_with("did:") {
        if input.contains('#') {
            return Some("did_url");
        }
        return Some("did");
    }
    if input.starts_with("sha256:") || input.starts_with("blake3:") {
        return Some("hash");
    }
    if input.starts_with("ak.schema.") {
        return Some("schema_id");
    }
    if input.starts_with("ak.profile.") {
        return Some("profile_id");
    }
    if input.starts_with("ak.") {
        if ServiceOperationId::from_wire(input).is_some() {
            return Some("service_operation_id");
        }
        return Some("event_kind");
    }
    if input.starts_with("http://") || input.starts_with("https://") {
        return Some("web_origin");
    }
    if input.len() == 26
        && input.as_bytes().get(12) == Some(&b'-')
        && input.as_bytes().get(17) == Some(&b'-')
    {
        return Some("hlc");
    }
    if input.len() == 36 && input.as_bytes().get(8) == Some(&b'-') {
        return Some("local_operation");
    }
    None
}

fn normalize_kind_alias(raw: &str) -> &str {
    match raw.trim() {
        "EventId" | "ak:event" => "event",
        "RealmId" | "ak:realm" => "realm",
        "StrandId" | "ak:strand" => "strand",
        "MessageId" | "ak:message" => "message",
        "SpaceId" | "ak:space" => "space",
        "RelationId" | "ak:relation" => "relation",
        "GrantId" | "ak:grant" => "grant",
        "InviteId" | "ak:invite" => "invite",
        "RealmInviteLinkId" | "ak:realm_invite_link" => "realm_invite_link",
        "ActorProfileId" | "ak:actor_profile" => "actor_profile",
        "CallId" | "ak:call" => "call",
        "BotId" | "ak:bot" => "bot",
        "GhostId" | "ak:ghost" => "ghost",
        "StreamCommitId" | "ak:stream_commit" => "stream_commit",
        "RealmSnapshotId" | "ak:realm_snapshot" => "realm_snapshot",
        "RealmAuthorityHandoffId" | "ak:realm_authority_handoff" => "realm_authority_handoff",
        "BlobRef" | "ak:blob" => "blob",
        "NotificationProjectionId" | "ak:notification_projection" => "notification_projection",
        "SignerEvidenceRef" | "ak:signer_evidence" => "signer_evidence",
        "EndpointBundleRef" | "ak:endpoint_bundle" => "endpoint_bundle",
        "DidCoreId" | "ak:did_core" => "did_core",
        "Did" => "did",
        "DidUrl" => "did_url",
        "Hlc" => "hlc",
        "TrustDomainId" | "ak:trust_domain" => "trust_domain",
        "Cursor" | "ak:cursor" => "cursor",
        "Hash" => "hash",
        "Sha256Digest" => "sha256_digest",
        "DeviceId" | "ak:device" => "device",
        "RuntimeInstallationId" | "ak:runtime_installation" => "runtime_installation",
        "RequestId" | "ak:request" => "request",
        "ReceiptId" | "ak:receipt" => "receipt",
        "PolicyId" | "ak:policy" => "policy",
        "AppletId" | "ak:applet" => "applet",
        "TransactionId" | "ak:transaction" => "transaction",
        "SessionGrantId" | "ak:session_grant" => "session_grant",
        "WidgetTokenId" | "ak:widget_token" => "widget_token",
        other => other,
    }
}

macro_rules! validate_sha256_token_type {
    ($input:expr, $req:expr, $kind:literal, $prefix:literal, $ty:ty) => {{
        match check_sha256_digest_token($input, $prefix) {
            Ok(token) => match <$ty>::new($input) {
                Ok(_) => ok_verdict($input, $req, $kind, Some(token)),
                Err(err) => err_verdict(
                    $input,
                    $req,
                    Some($kind),
                    "schema_violation",
                    err.to_string(),
                ),
            },
            Err((code, msg)) => err_verdict($input, $req, Some($kind), code, msg),
        }
    }};
}

macro_rules! validate_simple_newtype {
    ($input:expr, $req:expr, $kind:literal, $ty:ty) => {{
        match <$ty>::new($input) {
            Ok(_) => ok_verdict($input, $req, $kind, None),
            Err(err) => err_verdict(
                $input,
                $req,
                Some($kind),
                "schema_violation",
                err.to_string(),
            ),
        }
    }};
}

/// Validate a typed identifier, DID, DID URL, HLC, or dot-namespace protocol identifier.
pub fn validate_typed_id(input: &str, requested_kind: Option<&str>) -> TypedIdVerdict {
    let normalized_requested = requested_kind.map(normalize_kind_alias);
    let Some(target_kind) = normalized_requested.or_else(|| infer_kind(input)) else {
        return err_verdict(
            input,
            requested_kind,
            None,
            "unrecognized_identifier_kind",
            format!("unable to determine Arkret identifier kind for '{input}'"),
        );
    };

    match target_kind {
        "event" => {
            validate_sha256_token_type!(input, requested_kind, "event", "ak:event:", EventId)
        }
        "realm" => {
            validate_sha256_token_type!(input, requested_kind, "realm", "ak:realm:", RealmId)
        }
        "strand" => {
            validate_sha256_token_type!(input, requested_kind, "strand", "ak:strand:", StrandId)
        }
        "message" => {
            validate_sha256_token_type!(input, requested_kind, "message", "ak:message:", MessageId)
        }
        "space" => {
            validate_sha256_token_type!(input, requested_kind, "space", "ak:space:", SpaceId)
        }
        "relation" => validate_sha256_token_type!(
            input,
            requested_kind,
            "relation",
            "ak:relation:",
            RelationId
        ),
        "grant" => {
            validate_sha256_token_type!(input, requested_kind, "grant", "ak:grant:", GrantId)
        }
        "invite" => {
            validate_sha256_token_type!(input, requested_kind, "invite", "ak:invite:", InviteId)
        }
        "realm_invite_link" => validate_sha256_token_type!(
            input,
            requested_kind,
            "realm_invite_link",
            "ak:realm_invite_link:",
            RealmInviteLinkId
        ),
        "actor_profile" => validate_sha256_token_type!(
            input,
            requested_kind,
            "actor_profile",
            "ak:actor_profile:",
            ActorProfileId
        ),
        "call" => validate_sha256_token_type!(input, requested_kind, "call", "ak:call:", CallId),
        "bot" => validate_sha256_token_type!(input, requested_kind, "bot", "ak:bot:", BotId),
        "ghost" => {
            validate_sha256_token_type!(input, requested_kind, "ghost", "ak:ghost:", GhostId)
        }
        "stream_commit" => validate_sha256_token_type!(
            input,
            requested_kind,
            "stream_commit",
            "ak:stream_commit:",
            StreamCommitId
        ),
        "realm_snapshot" => validate_sha256_token_type!(
            input,
            requested_kind,
            "realm_snapshot",
            "ak:realm_snapshot:",
            RealmSnapshotId
        ),
        "realm_authority_handoff" => validate_sha256_token_type!(
            input,
            requested_kind,
            "realm_authority_handoff",
            "ak:realm_authority_handoff:",
            RealmAuthorityHandoffId
        ),
        "notification_projection" => validate_sha256_token_type!(
            input,
            requested_kind,
            "notification_projection",
            "ak:notification_projection:",
            NotificationProjectionId
        ),
        "signer_evidence" => match check_sha256_digest_token(input, "ak:signer_evidence:") {
            Ok(token) => match SignerEvidenceRef::new(input.to_owned()) {
                Ok(_) => ok_verdict(input, requested_kind, "signer_evidence", Some(token)),
                Err(err) => err_verdict(
                    input,
                    requested_kind,
                    Some("signer_evidence"),
                    "schema_violation",
                    err.to_string(),
                ),
            },
            Err((code, msg)) => {
                err_verdict(input, requested_kind, Some("signer_evidence"), code, msg)
            }
        },
        "endpoint_bundle" => match check_sha256_digest_token(input, "ak:endpoint_bundle:") {
            Ok(token) => match EndpointBundleRef::new(input.to_owned()) {
                Ok(_) => ok_verdict(input, requested_kind, "endpoint_bundle", Some(token)),
                Err(err) => err_verdict(
                    input,
                    requested_kind,
                    Some("endpoint_bundle"),
                    "schema_violation",
                    err.to_string(),
                ),
            },
            Err((code, msg)) => {
                err_verdict(input, requested_kind, Some("endpoint_bundle"), code, msg)
            }
        },
        "blob" => match check_blob_digest_token(input) {
            Ok(token) => match BlobRef::new(input) {
                Ok(_) => ok_verdict(input, requested_kind, "blob", Some(token)),
                Err(err) => err_verdict(
                    input,
                    requested_kind,
                    Some("blob"),
                    "schema_violation",
                    err.to_string(),
                ),
            },
            Err((code, msg)) => err_verdict(input, requested_kind, Some("blob"), code, msg),
        },
        "device" => validate_simple_newtype!(input, requested_kind, "device", DeviceId),
        "runtime_installation" => validate_simple_newtype!(
            input,
            requested_kind,
            "runtime_installation",
            RuntimeInstallationId
        ),
        "request" => validate_simple_newtype!(input, requested_kind, "request", RequestId),
        "receipt" => validate_simple_newtype!(input, requested_kind, "receipt", ReceiptId),
        "policy" => validate_simple_newtype!(input, requested_kind, "policy", PolicyId),
        "applet" => validate_simple_newtype!(input, requested_kind, "applet", AppletId),
        "transaction" => {
            validate_simple_newtype!(input, requested_kind, "transaction", TransactionId)
        }
        "session_grant" => {
            validate_simple_newtype!(input, requested_kind, "session_grant", SessionGrantId)
        }
        "widget_token" => {
            validate_simple_newtype!(input, requested_kind, "widget_token", WidgetTokenId)
        }
        "backup" => validate_simple_newtype!(input, requested_kind, "backup", BackupId),
        "backup_series" => {
            validate_simple_newtype!(input, requested_kind, "backup_series", BackupSeriesId)
        }
        "recovery_session" => {
            validate_simple_newtype!(input, requested_kind, "recovery_session", RecoverySessionId)
        }
        "block" => validate_simple_newtype!(input, requested_kind, "block", BlockId),
        "consent" => validate_simple_newtype!(input, requested_kind, "consent", ConsentId),
        "device_message" => {
            validate_simple_newtype!(input, requested_kind, "device_message", DeviceMessageId)
        }
        "device_pairing_request" => validate_simple_newtype!(
            input,
            requested_kind,
            "device_pairing_request",
            DevicePairingRequestId
        ),
        "message_stream" => {
            validate_simple_newtype!(input, requested_kind, "message_stream", MessageStreamId)
        }
        "invite_locator" => {
            validate_simple_newtype!(input, requested_kind, "invite_locator", InviteLocatorId)
        }
        "scheduled_send" => {
            validate_simple_newtype!(input, requested_kind, "scheduled_send", ScheduledSendId)
        }
        "mls_welcome_delivery" => validate_simple_newtype!(
            input,
            requested_kind,
            "mls_welcome_delivery",
            MlsWelcomeDeliveryId
        ),
        "keypackage_claim" => {
            validate_simple_newtype!(input, requested_kind, "keypackage_claim", KeypackageClaimId)
        }
        "rtc_participant" => {
            validate_simple_newtype!(input, requested_kind, "rtc_participant", RtcParticipantId)
        }
        "account_status_record" => validate_simple_newtype!(
            input,
            requested_kind,
            "account_status_record",
            AccountStatusRecordId
        ),
        "did_core" => validate_simple_newtype!(input, requested_kind, "did_core", DidCoreId),
        "did" => validate_simple_newtype!(input, requested_kind, "did", Did),
        "did_url" => match DidUrl::new(input.to_owned()) {
            Ok(_) => ok_verdict(input, requested_kind, "did_url", None),
            Err(err) => err_verdict(
                input,
                requested_kind,
                Some("did_url"),
                "schema_violation",
                err,
            ),
        },
        "trust_domain" => {
            validate_simple_newtype!(input, requested_kind, "trust_domain", TrustDomainId)
        }
        "cursor" => validate_simple_newtype!(input, requested_kind, "cursor", Cursor),
        "push_target" => {
            validate_simple_newtype!(input, requested_kind, "push_target", PushTargetId)
        }
        "organization_registration_challenge" => validate_simple_newtype!(
            input,
            requested_kind,
            "organization_registration_challenge",
            OrganizationRegistrationChallengeId
        ),
        "organization_registration_receipt" => validate_simple_newtype!(
            input,
            requested_kind,
            "organization_registration_receipt",
            OrganizationRegistrationReceiptId
        ),
        "service_registration_receipt" => validate_simple_newtype!(
            input,
            requested_kind,
            "service_registration_receipt",
            ServiceRegistrationReceiptId
        ),
        "hash" => validate_simple_newtype!(input, requested_kind, "hash", Hash),
        "sha256_digest" => {
            validate_simple_newtype!(input, requested_kind, "sha256_digest", Sha256Digest)
        }
        "web_origin" => validate_simple_newtype!(input, requested_kind, "web_origin", WebOrigin),
        "local_operation" => {
            validate_simple_newtype!(input, requested_kind, "local_operation", LocalOperationId)
        }
        "hlc" => match hlc::validate_hlc_format(input).and_then(|()| {
            Hlc::new(input.to_owned())
                .map_err(|e| arkret_identifiers::IdentifierError::InvalidId(e.to_string()))
        }) {
            Ok(_) => ok_verdict(input, requested_kind, "hlc", None),
            Err(err) => err_verdict(
                input,
                requested_kind,
                Some("hlc"),
                "schema_violation",
                err.to_string(),
            ),
        },
        "event_kind" => {
            if EVENT_KIND_DESCRIPTORS.iter().any(|desc| desc.kind == input) {
                ok_verdict(input, requested_kind, "event_kind", None)
            } else {
                err_verdict(
                    input,
                    requested_kind,
                    Some("event_kind"),
                    "unsupported_event_kind",
                    format!("'{input}' is not an active registered v1 Event kind"),
                )
            }
        }
        "schema_id" => {
            match serde_json::from_value::<SchemaId>(serde_json::Value::String(input.to_owned())) {
                Ok(_) => ok_verdict(input, requested_kind, "schema_id", None),
                Err(err) => err_verdict(
                    input,
                    requested_kind,
                    Some("schema_id"),
                    "schema_violation",
                    err.to_string(),
                ),
            }
        }
        "profile_id" => {
            if ProfileId::from_wire(input).is_some() {
                ok_verdict(input, requested_kind, "profile_id", None)
            } else {
                err_verdict(
                    input,
                    requested_kind,
                    Some("profile_id"),
                    "schema_violation",
                    format!("'{input}' is not a registered v1 ProfileId"),
                )
            }
        }
        "service_operation_id" => {
            if ServiceOperationId::from_wire(input).is_some() {
                ok_verdict(input, requested_kind, "service_operation_id", None)
            } else {
                err_verdict(
                    input,
                    requested_kind,
                    Some("service_operation_id"),
                    "schema_violation",
                    format!("'{input}' is not a registered v1 ServiceOperationId"),
                )
            }
        }
        other => err_verdict(
            input,
            requested_kind,
            Some(other),
            "unknown_requested_kind",
            format!("unsupported --kind '{other}'"),
        ),
    }
}

#[cfg(test)]
mod tests {
    use super::validate_typed_id;

    #[test]
    fn runtime_installation_is_a_distinct_producer_uuid_v7() {
        let id = "ak:runtime_installation:01964137-1000-7000-8000-000000000011";
        assert!(validate_typed_id(id, None).valid);
        assert!(validate_typed_id(id, Some("RuntimeInstallationId")).valid);
        assert!(!validate_typed_id(id, Some("DeviceId")).valid);
        assert!(!validate_typed_id(&id.replace("-7000-", "-4000-"), None).valid);
    }
}
