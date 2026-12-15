//! Blind push-payload sanitizer.
//!
//! Single source of truth for the Arkret v1 push gateway "blind wakeup"
//! payload contract. Both push gateways (e.g. floria) and gateway clients
//! (e.g. chime) call into the same sanitizer so the allowed/forbidden field
//! rules cannot drift between implementations.
//!
//! ## Scope
//!
//! T0.3 promoted `blind_wakeup` to the gateway default profile. In that
//! profile the push provider's payload must contain only opaque wake-up
//! metadata — it must not carry any stable identifier, sender DID/handle,
//! human-readable name, message body, attachment metadata, call setup, or
//! correlation key that could be used to link two pushes back to the same
//! identity, device, conversation, or thread.
//!
//! ## Allowed fields
//!
//! - `push_target_id` — canonical typed pairwise pseudonym validated by [`PushTargetId`].
//! - `wakeup_kind` — closed enum (`message`, `mention`, `assignment`, `schedule`, `reaction`,
//!   `call_invite`, `reminder`, `scheduled_send`, `expiry_invalidation`).
//! - `badge`, `unread_count`, `count` — small non-negative integers (≤ `MAX_COUNT_VALUE`). May be
//!   carried inside a `counts` object.
//! - `push_hint` — closed enum (`new_message`, `incoming_call`, `mention_self`, `l10n_key`).
//! - `push_hint_l10n_key` — required iff `push_hint == "l10n_key"`; ASCII alphanumeric/`._-`, <= 64
//!   chars, never contains PII (`did:` / `ak:`).
//!
//! ## Forbidden fields
//!
//! Any presence of these top-level or nested keys triggers a
//! [`BlindPayloadReasonCode::ForbiddenField`]:
//!
//! - Correlation identifiers: `event_id`, `message_id`, `strand_id`, `realm_id`, `space_id`,
//!   `thread_id`, `correlation_id`, `request_id`, `txn_id`.
//! - Sender identity: `sender`, `sender_did`, `sender_handle`, `sender_actor_display_name`,
//!   `sender_display_name`, `sender_name`, `user_name`, `display_name`, `from`, `to`, `target_did`.
//! - Device identity: `device_did`, `device_url`, `device_id`, `device_name`. `device_did` no
//!   longer exists at the protocol layer, but it remains a forbidden field for defense in depth.
//! - Content / preview: `body`, `content`, `text`, `message`, `title`, `subtitle`, `preview`,
//!   `summary`, `alert`, `notification_body`, `notification_title`, `formatted_body`, `template`,
//!   `template_vars`, `reaction`, `reaction_value`, productivity/search plaintext such as
//!   `target_ref`, `collection_title`, `message_payload`, `blind_tokens`, `shard_key`.
//! - Attachment metadata: `filename`, `file_name`, `attachment_name`, `attachment_filename`,
//!   `attachment_preview`, `mime_type`, `media_url`.
//! - Space / strand / room names: `space_name`, `strand_name`, `room_name`, `room_display_name`.
//! - Provider escape hatches: `provider_payload`, `provider_data`, `notification_payload`,
//!   `payload`, `aps`, `android`, `webpush`, `encrypted_content`, `ciphertext`.
//! - Call setup: `sdp`, `offer`, `candidate`, `ice`, `ice_candidate`, `ice_candidates`, `turn`,
//!   `turns`, `turn_credential`, `turn_credentials`, `call_setup`.
//! - View renderers: `facet`, `facets`, `entity_facet`, `entity_facets`, `view_renderer`,
//!   `view_renderers`, `rendered_view`, `renderer`.
//!
//! In addition, any string value containing the literal substring `did:` or
//! the typed-id prefix `ak:` is rejected as a sensitive correlation key,
//! except inside `push_target_id` (which has its own opaque-pseudonym
//! contract — see [`PushTargetId`]).

use arkret_models_integration::PushTargetId;
pub use arkret_models_integration::push_vocab::{
    ALLOWED_PUSH_HINTS, ALLOWED_WAKEUP_KINDS, MAX_COUNT_VALUE, is_valid_custom_wakeup_kind,
    is_valid_push_hint, is_valid_push_hint_l10n_key, is_valid_wakeup_kind,
};
use serde_json::Value;
use thiserror::Error;

/// Fields allowed by the blind wakeup contract.
///
/// Keys not in this list are treated as forbidden when they appear in
/// payloads validated by [`sanitize_blind_payload`].
pub const ALLOWED_BLIND_FIELDS: &[&str] = &[
    "push_target_id",
    "wakeup_kind",
    "push_hint",
    "push_hint_l10n_key",
    "badge",
    "unread_count",
    "count",
    "counts",
];

/// Reason code for a [`BlindPayloadError`].
///
/// Stable, machine-readable strings so callers (and tests) can match on
/// them without parsing the human message.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum BlindPayloadReasonCode {
    /// A key in the [`ALLOWED_BLIND_FIELDS`] list had a malformed value.
    InvalidFieldValue,
    /// A key was forbidden by name (correlation id, sender info, content,
    /// provider escape hatch, call setup, view renderer, …).
    ForbiddenField,
    /// A string value contained `did:` or `ak:` substring outside the
    /// `push_target_id` opaque-pseudonym slot.
    SensitiveLiteral,
    /// A required field (e.g. `push_target_id`, `wakeup_kind`, or
    /// in strict mode) is missing.
    MissingRequiredField,
}

impl BlindPayloadReasonCode {
    pub fn as_str(self) -> &'static str {
        match self {
            Self::InvalidFieldValue => "invalid_field_value",
            Self::ForbiddenField => "forbidden_field",
            Self::SensitiveLiteral => "sensitive_literal",
            Self::MissingRequiredField => "missing_required_field",
        }
    }
}

impl std::fmt::Display for BlindPayloadReasonCode {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str(self.as_str())
    }
}

/// Error returned by [`sanitize_blind_payload`].
///
/// `field_path` is a dotted/indexed JSON path (e.g.
/// `notification.counts.unread_count`) so callers can
/// point operators at the exact offending field.
#[derive(Clone, Debug, Error, Eq, PartialEq)]
#[error("blind payload {reason_code} at `{field_path}`: {message}")]
pub struct BlindPayloadError {
    pub field_path: String,
    pub reason_code: BlindPayloadReasonCode,
    pub message: String,
}

impl BlindPayloadError {
    fn forbidden(field_path: impl Into<String>) -> Self {
        let field_path = field_path.into();
        Self {
            message: format!("field `{field_path}` is forbidden in blind wakeup payloads"),
            field_path,
            reason_code: BlindPayloadReasonCode::ForbiddenField,
        }
    }

    fn invalid(field_path: impl Into<String>, message: impl Into<String>) -> Self {
        Self {
            field_path: field_path.into(),
            reason_code: BlindPayloadReasonCode::InvalidFieldValue,
            message: message.into(),
        }
    }

    fn sensitive(field_path: impl Into<String>) -> Self {
        let field_path = field_path.into();
        Self {
            message: format!("field `{field_path}` contains a sensitive `did:` / `ak:` literal"),
            field_path,
            reason_code: BlindPayloadReasonCode::SensitiveLiteral,
        }
    }

    fn missing(field_path: impl Into<String>) -> Self {
        let field_path = field_path.into();
        Self {
            message: format!("required field `{field_path}` is missing"),
            field_path,
            reason_code: BlindPayloadReasonCode::MissingRequiredField,
        }
    }
}

/// Strictness level for [`sanitize_blind_payload_with`].
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum SanitizerMode {
    /// Default sanitizer — reject any forbidden key, sensitive literal, or
    /// out-of-range count. Unknown keys are treated as forbidden so the
    /// allow-list cannot be circumvented by typos or unfamiliar provider
    /// extensions.
    Default,
    /// Strict sanitizer — same checks as `Default` plus the requirement
    /// that `push_target_id` and `wakeup_kind`
    /// are present at the top level. Used by gateway entry points that
    /// have already extracted the wire-model `notification` object.
    Strict,
}

/// Validate that a JSON payload satisfies the blind-wakeup contract.
///
/// Accepts either:
/// * a "notification" object (allow-listed fields at the top level), or
/// * a wrapper object that contains a `notification` field — only the `notification` sub-object is
///   checked against the allow-list; the wrapper itself may carry routing metadata (`operation_id`,
///   `destination_id`, `devices`, …) and is recursively scanned only for sensitive literals and
///   forbidden keys, not against the allow-list.
///
/// Use [`sanitize_blind_payload_strict`] for the gateway ingress / push
/// provider variant that also requires `push_target_id` + `wakeup_kind` +
/// required by the wire contract.
pub fn sanitize_blind_payload(payload: &Value) -> Result<(), BlindPayloadError> {
    sanitize_blind_payload_with(payload, SanitizerMode::Default)
}

/// Like [`sanitize_blind_payload`] but also requires `push_target_id` and
/// `wakeup_kind` to be present in the
/// (extracted) notification object.
pub fn sanitize_blind_payload_strict(payload: &Value) -> Result<(), BlindPayloadError> {
    sanitize_blind_payload_with(payload, SanitizerMode::Strict)
}

/// Lower-level entry point used by [`sanitize_blind_payload`] and
/// [`sanitize_blind_payload_strict`].
pub fn sanitize_blind_payload_with(
    payload: &Value,
    mode: SanitizerMode,
) -> Result<(), BlindPayloadError> {
    let notification = match payload {
        Value::Object(map) => match map.get("notification") {
            Some(Value::Object(inner)) => {
                // Wrapper form: still scan the wrapper for forbidden keys,
                // but skip the wrapper's own allow-list check (the wrapper
                // is the gateway envelope, not the user-visible payload).
                for (key, value) in map {
                    if key == "notification" {
                        continue;
                    }
                    let path = key.clone();
                    if is_forbidden_payload_key(key) {
                        return Err(BlindPayloadError::forbidden(path));
                    }
                    scan_forbidden(&path, value)?;
                }
                inner
            }
            Some(_) => {
                return Err(BlindPayloadError::invalid(
                    "notification",
                    "notification must be a JSON object",
                ));
            }
            None => map,
        },
        _ => {
            return Err(BlindPayloadError::invalid(
                "",
                "blind payload must be a JSON object",
            ));
        }
    };

    if mode == SanitizerMode::Strict {
        if !notification.contains_key("push_target_id") {
            return Err(BlindPayloadError::missing("push_target_id"));
        }
        if !notification.contains_key("wakeup_kind") {
            return Err(BlindPayloadError::missing("wakeup_kind"));
        }
    }

    for (key, value) in notification {
        if is_forbidden_payload_key(key) {
            return Err(BlindPayloadError::forbidden(key.clone()));
        }
        if !ALLOWED_BLIND_FIELDS.contains(&key.as_str()) {
            return Err(BlindPayloadError::forbidden(key.clone()));
        }
        validate_allowed_field(key, value)?;
    }

    let push_hint = notification.get("push_hint").and_then(Value::as_str);
    let has_l10n_key = notification.contains_key("push_hint_l10n_key");
    if push_hint == Some("l10n_key") && !has_l10n_key {
        return Err(BlindPayloadError::missing("push_hint_l10n_key"));
    }
    if push_hint != Some("l10n_key") && has_l10n_key {
        return Err(BlindPayloadError::invalid(
            "push_hint_l10n_key",
            "push_hint_l10n_key is forbidden unless push_hint is `l10n_key`",
        ));
    }

    Ok(())
}

fn validate_allowed_field(key: &str, value: &Value) -> Result<(), BlindPayloadError> {
    match key {
        "push_target_id" => match value.as_str() {
            Some(raw) if PushTargetId::new(raw).is_ok() => Ok(()),
            Some(_) => Err(BlindPayloadError::invalid(
                key,
                "push_target_id must encode the complete canonical 32-octet HMAC-SHA256 tag",
            )),
            None => Err(BlindPayloadError::invalid(
                key,
                "push_target_id must be a string",
            )),
        },
        "wakeup_kind" => match value.as_str() {
            Some(raw) if is_valid_wakeup_kind(raw) => Ok(()),
            Some(_) => Err(BlindPayloadError::invalid(
                key,
                "wakeup_kind must be one of message/mention/assignment/schedule/reaction/call_invite/reminder/scheduled_send/expiry_invalidation",
            )),
            None => Err(BlindPayloadError::invalid(
                key,
                "wakeup_kind must be a string",
            )),
        },
        "push_hint" => match value.as_str() {
            Some(raw) if is_valid_push_hint(raw) => Ok(()),
            Some(_) => Err(BlindPayloadError::invalid(
                key,
                "push_hint must be one of new_message/incoming_call/mention_self/l10n_key",
            )),
            None => Err(BlindPayloadError::invalid(
                key,
                "push_hint must be a string",
            )),
        },
        "push_hint_l10n_key" => match value.as_str() {
            Some(raw) if is_valid_push_hint_l10n_key(raw) => Ok(()),
            Some(_) => Err(BlindPayloadError::invalid(
                key,
                "push_hint_l10n_key must be a safe non-empty ASCII token (<= 64 chars)",
            )),
            None => Err(BlindPayloadError::invalid(
                key,
                "push_hint_l10n_key must be a string",
            )),
        },
        "badge" | "unread_count" | "count" => validate_count_number(key, value),
        "counts" => validate_counts_tree(key, value),
        _ => Ok(()),
    }
}

fn validate_count_number(path: &str, value: &Value) -> Result<(), BlindPayloadError> {
    match value.as_u64() {
        Some(n) if n <= MAX_COUNT_VALUE => Ok(()),
        Some(_) => Err(BlindPayloadError::invalid(
            path,
            format!("count must be ≤ {MAX_COUNT_VALUE}"),
        )),
        None => Err(BlindPayloadError::invalid(
            path,
            "count must be a non-negative integer",
        )),
    }
}

fn validate_counts_tree(path: &str, value: &Value) -> Result<(), BlindPayloadError> {
    match value {
        Value::Object(map) => {
            for (key, nested) in map {
                let next_path = format!("{path}.{key}");
                if is_forbidden_payload_key(key) {
                    return Err(BlindPayloadError::forbidden(next_path));
                }
                validate_counts_tree(&next_path, nested)?;
            }
            Ok(())
        }
        Value::Number(_) => validate_count_number(path, value),
        _ => Err(BlindPayloadError::invalid(
            path,
            "counts entries must be non-negative integers or nested objects of such",
        )),
    }
}

fn scan_forbidden(path: &str, value: &Value) -> Result<(), BlindPayloadError> {
    match value {
        Value::Object(map) => {
            for (key, nested) in map {
                let next_path = format!("{path}.{key}");
                if is_forbidden_payload_key(key) {
                    return Err(BlindPayloadError::forbidden(next_path));
                }
                scan_forbidden(&next_path, nested)?;
            }
            Ok(())
        }
        Value::Array(values) => {
            for (index, nested) in values.iter().enumerate() {
                scan_forbidden(&format!("{path}[{index}]"), nested)?;
            }
            Ok(())
        }
        Value::String(raw) => check_sensitive_literal(path, raw),
        _ => Ok(()),
    }
}

fn check_sensitive_literal(path: &str, raw: &str) -> Result<(), BlindPayloadError> {
    // push_target_id can legitimately contain a `ak:pseudonym:push:` prefix
    // (the allow-list path validates the rest of the token). For everything
    // else `did:` or `ak:` substrings are correlation leaks.
    if path.ends_with("push_target_id") {
        return Ok(());
    }
    let lower = raw.to_ascii_lowercase();
    if lower.contains("did:") || lower.contains("ak:") {
        return Err(BlindPayloadError::sensitive(path));
    }
    Ok(())
}

/// Return true if `key` is a forbidden payload key for the blind wakeup
/// contract. Centralised here so chime / floria stay in sync.
pub const FORBIDDEN_BLIND_PAYLOAD_KEYS: &[&str] = &[
    "event_id",
    "message_id",
    "strand_id",
    "realm_id",
    "space_id",
    "thread_id",
    "correlation_id",
    "request_id",
    "txn_id",
    "tracking_id",
    "sender",
    "sender_did",
    "sender_handle",
    "sender_actor_display_name",
    "sender_display_name",
    "sender_name",
    "user_name",
    "display_name",
    "from",
    "to",
    "target_did",
    "actor",
    "audience",
    "audiences",
    "audience_mention",
    "audience_mentions",
    "audience_mention_policy",
    "audience_mention_routing_hint",
    "audience_recipient_count",
    "recipient_count",
    "recipient_counts",
    "expanded_recipients",
    "watcher_count",
    "participant_count",
    "engaged_count",
    "device_did",
    "device_url",
    "device_id",
    "device_name",
    "body",
    "message_content",
    "formatted_body",
    "notification_body",
    "message",
    "message_payload",
    "message_payload_digest",
    "message_text",
    "text",
    "plaintext",
    "content",
    "title",
    "subtitle",
    "notification_title",
    "alert",
    "preview",
    "summary",
    "template",
    "template_vars",
    "reaction",
    "reaction_value",
    "target_ref",
    "target_key",
    "collection_title",
    "collection_key",
    "reminder_note",
    "note",
    "draft_slot",
    "origin_device_id",
    "realm_key",
    "blind_tokens",
    "shard_key",
    "filename",
    "file_name",
    "attachment_name",
    "attachment_filename",
    "attachment_preview",
    "mime_type",
    "media_url",
    "space_name",
    "strand_name",
    "room_name",
    "room_display_name",
    "provider_payload",
    "provider_data",
    "notification_payload",
    "payload",
    "aps",
    "android",
    "webpush",
    "encrypted_content",
    "ciphertext",
    "sdp",
    "offer",
    "candidate",
    "ice",
    "ice_candidate",
    "ice_candidates",
    "turn",
    "turns",
    "turn_credential",
    "turn_credentials",
    "call_setup",
    "facet",
    "facets",
    "entity_facet",
    "entity_facets",
    "view_renderer",
    "view_renderers",
    "rendered_view",
    "renderer",
];

/// Fields accepted on the gateway-facing blind notification but stripped
/// before constructing an external provider payload. They are routing,
/// audit, preference, or encrypted-protocol state rather than provider data.
pub const PROVIDER_EGRESS_STRIP_KEYS: &[&str] = &[
    "route_tokens",
    "realm_route_token",
    "scope_route_token",
    "attestation_evidence",
    "attestation_chain",
    "size",
    "strand_body",
    "encrypted_payload",
    "encrypted_metadata",
    "metadata",
    "fields",
    "track",
    "track_name",
    "push_rules",
    "dnd",
    "dnd_schedule",
    "dnd_enabled",
    "dnd_exceptions",
    "snooze",
    "snoozed",
    "snooze_expires_at",
    "snooze_until",
    "audit_purpose",
    "audit_policy_version_digest",
    "trust_domain",
];

pub fn is_forbidden_payload_key(key: &str) -> bool {
    let key = key.to_ascii_lowercase();
    FORBIDDEN_BLIND_PAYLOAD_KEYS.contains(&key.as_str())
}

/// Return true when an internal notification field must not cross the final
/// external provider boundary.
pub fn is_forbidden_provider_egress_key(key: &str) -> bool {
    is_forbidden_payload_key(key)
        || PROVIDER_EGRESS_STRIP_KEYS
            .iter()
            .any(|name| name.eq_ignore_ascii_case(key))
}

#[cfg(test)]
mod tests {
    use serde_json::json;

    use super::*;

    fn ok_notification() -> Value {
        json!({
            "notification": {
                "push_target_id": "ak:pseudonym:push:kosc9iQ4gVct1OB-b6X364WIFIsJFVbVzn7BMBs1sm8",
                "wakeup_kind": "message",

                "push_hint": "new_message",
                "counts": { "unread_count": 1 },
            }
        })
    }

    #[test]
    fn accepts_minimal_blind_payload() {
        sanitize_blind_payload(&ok_notification()).unwrap();
        sanitize_blind_payload_strict(&ok_notification()).unwrap();
    }

    #[test]
    fn accepts_bare_notification_object() {
        sanitize_blind_payload(&json!({
            "push_target_id": "ak:pseudonym:push:kosc9iQ4gVct1OB-b6X364WIFIsJFVbVzn7BMBs1sm8",
            "wakeup_kind": "call_invite",

        }))
        .unwrap();
    }

    #[test]
    fn accepts_targeted_and_productivity_wakeup_kinds() {
        for kind in [
            "assignment",
            "schedule",
            "reminder",
            "scheduled_send",
            "expiry_invalidation",
        ] {
            sanitize_blind_payload(&json!({
                "push_target_id": "ak:pseudonym:push:kosc9iQ4gVct1OB-b6X364WIFIsJFVbVzn7BMBs1sm8",
                "wakeup_kind": kind,

            }))
            .unwrap();
            assert!(
                is_valid_wakeup_kind(kind),
                "{kind} should be in wakeup enum"
            );
        }
    }

    #[test]
    fn rejects_title_anywhere() {
        let mut v = ok_notification();
        v["notification"]["title"] = json!("Secret");
        let err = sanitize_blind_payload(&v).unwrap_err();
        assert_eq!(err.reason_code, BlindPayloadReasonCode::ForbiddenField);
        assert_eq!(err.field_path, "title");
    }

    #[test]
    fn rejects_event_id() {
        let mut v = ok_notification();
        v["notification"]["event_id"] = json!("ak:event:01JS0EV000000000000000000");
        let err = sanitize_blind_payload(&v).unwrap_err();
        assert_eq!(err.reason_code, BlindPayloadReasonCode::ForbiddenField);
    }

    #[test]
    fn rejects_audience_mention_expansion_leaks() {
        for field in [
            "audience",
            "audience_mentions",
            "audience_mention_routing_hint",
            "recipient_count",
            "expanded_recipients",
        ] {
            let mut v = ok_notification();
            v["notification"][field] = json!("strand_engaged");
            let err = sanitize_blind_payload(&v).unwrap_err();
            assert_eq!(err.reason_code, BlindPayloadReasonCode::ForbiddenField);
            assert_eq!(err.field_path, field);
        }
    }

    #[test]
    fn rejects_productivity_and_search_plaintext_leaks() {
        for field in [
            "target_ref",
            "target_key",
            "collection_title",
            "collection_key",
            "reminder_note",
            "note",
            "message_payload",
            "message_payload_digest",
            "draft_slot",
            "origin_device_id",
            "realm_key",
            "blind_tokens",
            "shard_key",
        ] {
            let mut v = ok_notification();
            v["notification"][field] = json!("leaked-value");
            let err = sanitize_blind_payload(&v).unwrap_err();
            assert_eq!(err.reason_code, BlindPayloadReasonCode::ForbiddenField);
            assert_eq!(err.field_path, field);
        }
    }

    #[test]
    fn rejects_sender_did_literal_in_extra() {
        // `provider_payload` is forbidden by key name, but even if a
        // gateway tried to smuggle a DID into a value-shaped field we
        // catch it at the wrapper-scan stage.
        let payload = json!({
            "notification": {
                "push_target_id": "ak:pseudonym:push:kosc9iQ4gVct1OB-b6X364WIFIsJFVbVzn7BMBs1sm8",
                "wakeup_kind": "message",
            },
            "operation_id": "ak.edge.push.command.notify.v1",
            "context": { "trace": "did:webvh:z6mkfixture:alice.example" },
        });
        let err = sanitize_blind_payload(&payload).unwrap_err();
        assert_eq!(err.reason_code, BlindPayloadReasonCode::SensitiveLiteral);
        assert_eq!(err.field_path, "context.trace");
    }

    #[test]
    fn rejects_unknown_field_in_notification() {
        let mut v = ok_notification();
        v["notification"]["custom_extension"] = json!("anything");
        let err = sanitize_blind_payload(&v).unwrap_err();
        assert_eq!(err.reason_code, BlindPayloadReasonCode::ForbiddenField);
    }

    #[test]
    fn rejects_oversized_count() {
        let mut v = ok_notification();
        v["notification"]["counts"] = json!({ "unread_count": MAX_COUNT_VALUE + 1 });
        let err = sanitize_blind_payload(&v).unwrap_err();
        assert_eq!(err.reason_code, BlindPayloadReasonCode::InvalidFieldValue);
    }

    #[test]
    fn rejects_did_target_id() {
        assert!(PushTargetId::new("did:webvh:z6mkfixture:alice.example").is_err());
        assert!(PushTargetId::new("ak:device:01HYZ8Z000000000000000").is_err());
        assert!(
            PushTargetId::new("ak:pseudonym:push:kosc9iQ4gVct1OB-b6X364WIFIsJFVbVzn7BMBs1sm8")
                .is_ok()
        );
        assert!(PushTargetId::new("ak:pseudonym:push:ABCDEFGHIJKLMNOPQRSTUV").is_err());
        assert!(PushTargetId::new("kosc9iQ4gVct1OB-b6X364WIFIsJFVbVzn7BMBs1sm8").is_err());
    }

    #[test]
    fn rejects_l10n_key_with_pii() {
        assert!(is_valid_push_hint("l10n_key"));
        assert!(!is_valid_push_hint("l10n_key:message.new"));
        assert!(is_valid_push_hint_l10n_key("message.new"));
        assert!(!is_valid_push_hint_l10n_key("did:webvh:z6mkfixture:alice"));
        assert!(!is_valid_push_hint_l10n_key("ak:message:123"));
        assert!(!is_valid_push_hint("title:secret"));

        let mut valid_l10n = ok_notification();
        valid_l10n["notification"]["push_hint"] = json!("l10n_key");
        valid_l10n["notification"]["push_hint_l10n_key"] = json!("message.new");
        sanitize_blind_payload(&valid_l10n).unwrap();

        let mut missing_key = ok_notification();
        missing_key["notification"]["push_hint"] = json!("l10n_key");
        assert_eq!(
            sanitize_blind_payload(&missing_key)
                .unwrap_err()
                .reason_code,
            BlindPayloadReasonCode::MissingRequiredField
        );

        let mut extra_key = ok_notification();
        extra_key["notification"]["push_hint"] = json!("new_message");
        extra_key["notification"]["push_hint_l10n_key"] = json!("message.new");
        assert_eq!(
            sanitize_blind_payload(&extra_key).unwrap_err().reason_code,
            BlindPayloadReasonCode::InvalidFieldValue
        );
    }

    #[test]
    fn strict_requires_push_target_id() {
        let payload = json!({
            "notification": {
                "wakeup_kind": "message",

            }
        });
        let err = sanitize_blind_payload_strict(&payload).unwrap_err();
        assert_eq!(
            err.reason_code,
            BlindPayloadReasonCode::MissingRequiredField
        );
        assert_eq!(err.field_path, "push_target_id");
    }

    #[test]
    fn rejects_correlation_id() {
        let mut v = ok_notification();
        v["notification"]["correlation_id"] = json!("abc");
        assert_eq!(
            sanitize_blind_payload(&v).unwrap_err().reason_code,
            BlindPayloadReasonCode::ForbiddenField
        );
    }
}
