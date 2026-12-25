use super::*;

impl PushCounts {
    pub fn validate(&self) -> WireResult<()> {
        if self.unread_increment_count.is_some_and(|count| count > 99) {
            return Err(WireError::Protocol(
                "unread_increment_count must be 0..=99".into(),
            ));
        }
        for indicator in [&self.badge, &self.missed_call].into_iter().flatten() {
            if let PushCountIndicator::Bucket(bucket) = indicator
                && !is_valid_push_count_bucket(bucket)
            {
                return Err(WireError::Protocol("invalid push count bucket".into()));
            }
        }
        Ok(())
    }
}

impl Serialize for PushCounts {
    fn serialize<S: Serializer>(&self, serializer: S) -> Result<S::Ok, S::Error> {
        self.validate().map_err(serde::ser::Error::custom)?;
        PushCounts::serialize(self, serializer)
    }
}

impl<'de> Deserialize<'de> for PushCounts {
    fn deserialize<D: Deserializer<'de>>(deserializer: D) -> Result<Self, D::Error> {
        let value = PushCounts::deserialize(deserializer)?;
        value.validate().map_err(serde::de::Error::custom)?;
        Ok(value)
    }
}

/// Privacy-preserving absolute-count indicator used by blind push payloads.
///
/// The wire value is either a boolean presence bit or a policy-declared bucket
/// label. Plain integer absolute counts are deliberately not representable.
#[cfg_attr(feature = "openapi", derive(salvo_oapi::ToSchema))]
#[derive(Clone, Debug, PartialEq, Eq, Serialize)]
#[serde(untagged)]
pub enum PushCountIndicator {
    Present(bool),
    Bucket(String),
}

impl<'de> Deserialize<'de> for PushCountIndicator {
    fn deserialize<D>(deserializer: D) -> Result<Self, D::Error>
    where
        D: Deserializer<'de>,
    {
        let value = Value::deserialize(deserializer)?;
        match value {
            Value::Bool(value) => Ok(Self::Present(value)),
            Value::String(value) if is_valid_push_count_bucket(&value) => Ok(Self::Bucket(value)),
            Value::String(_) => Err(serde::de::Error::custom("invalid push count bucket")),
            _ => Err(serde::de::Error::custom(
                "push count indicator must be a boolean or bucket string",
            )),
        }
    }
}

impl PushCountIndicator {
    #[must_use]
    pub fn is_present(&self) -> bool {
        match self {
            Self::Present(value) => *value,
            Self::Bucket(value) => value != "0",
        }
    }

    #[must_use]
    pub fn bucket(&self) -> Option<&str> {
        match self {
            Self::Present(_) => None,
            Self::Bucket(value) => Some(value),
        }
    }
}

pub(super) fn is_valid_push_count_bucket(value: &str) -> bool {
    if value.is_empty() || value.len() > 32 {
        return false;
    }
    if value == "0" {
        return true;
    }
    let parse_positive = |digits: &str| {
        !digits.is_empty()
            && !digits.starts_with('0')
            && digits.bytes().all(|byte| byte.is_ascii_digit())
    };
    if let Some(lower) = value.strip_suffix('+') {
        return parse_positive(lower);
    }
    if let Some((lower, upper)) = value.split_once('-') {
        return parse_positive(lower)
            && parse_positive(upper)
            && matches!(
                (lower.parse::<u128>(), upper.parse::<u128>()),
                (Ok(lower), Ok(upper)) if lower < upper
            );
    }
    parse_positive(value)
}

#[cfg_attr(feature = "openapi", derive(salvo_oapi::ToSchema))]
#[derive(Clone, Debug, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct PushDeviceRoute {
    pub push_registration_handle: PushRegistrationId,
}

#[cfg_attr(feature = "openapi", derive(salvo_oapi::ToSchema))]
#[derive(Clone, Debug, Default, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct PushRouteTokens {
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub realm_route_token: Option<PushRouteToken>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub scope_route_token: Option<PushRouteToken>,
}

#[cfg_attr(feature = "openapi", derive(salvo_oapi::ToSchema))]
#[derive(Clone, Debug, Default, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct PushNotificationEnvelope {
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub push_target_id: Option<PushTargetId>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub wakeup_kind: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub push_hint: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub push_hint_l10n_key: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub evaluation_locus_resolved: Option<bool>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub counts: Option<PushCounts>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub route_tokens: Option<PushRouteTokens>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub devices: Vec<PushDeviceRoute>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub realm_id: Option<RealmId>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub strand_id: Option<StrandId>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub sender_actor_id: Option<arkret_wire::ActorId>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub event_id: Option<EventId>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub message_id: Option<MessageId>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub sender_actor_display_name: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub strand_title: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub realm_title: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub user_is_target: Option<bool>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub priority: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub membership: Option<String>,
}

#[cfg_attr(feature = "openapi", derive(salvo_oapi::ToSchema))]
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct PushAuditEnvelopeMetadata {
    pub access_kind: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub late_recovery_original_event_id: Option<EventId>,
}

/// Open, validated `reason_code` for a push-notify request.
///
/// The request-side vocabulary is deliberately not an enum: the push wire
/// contract accepts every value matching `^[a-z][a-z0-9_]{0,63}$`, including
/// values introduced by newer specifications such as `historical_only`.
/// Gateway outcome reason codes remain a separate closed enum because their
/// schema is closed.
#[derive(Clone, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct PushNotifyRequestReasonCode(pub(super) String);

impl PushNotifyRequestReasonCode {
    pub fn new(value: impl Into<String>) -> Result<Self, &'static str> {
        let value = value.into();
        if !ReasonCode::is_valid_wire(&value) {
            return Err("push notify request reason_code must match ^[a-z][a-z0-9_]{0,63}$");
        }
        Ok(Self(value))
    }

    pub fn as_str(&self) -> &str {
        self.0.as_str()
    }

    pub fn into_string(self) -> String {
        self.0
    }
}

impl AsRef<str> for PushNotifyRequestReasonCode {
    fn as_ref(&self) -> &str {
        self.as_str()
    }
}

impl TryFrom<String> for PushNotifyRequestReasonCode {
    type Error = &'static str;

    fn try_from(value: String) -> Result<Self, Self::Error> {
        Self::new(value)
    }
}

impl From<PushNotifyRequestReasonCode> for String {
    fn from(value: PushNotifyRequestReasonCode) -> Self {
        value.into_string()
    }
}

impl Serialize for PushNotifyRequestReasonCode {
    fn serialize<S: Serializer>(&self, serializer: S) -> Result<S::Ok, S::Error> {
        serializer.serialize_str(self.as_str())
    }
}

impl<'de> Deserialize<'de> for PushNotifyRequestReasonCode {
    fn deserialize<D: Deserializer<'de>>(deserializer: D) -> Result<Self, D::Error> {
        Self::new(String::deserialize(deserializer)?).map_err(serde::de::Error::custom)
    }
}

#[cfg(feature = "openapi")]
impl salvo_oapi::ToSchema for PushNotifyRequestReasonCode {
    fn to_schema(
        _components: &mut salvo_oapi::Components,
    ) -> salvo_oapi::RefOr<salvo_oapi::schema::Schema> {
        salvo_oapi::schema::Object::new()
            .schema_type(salvo_oapi::schema::BasicType::String)
            .pattern("^[a-z][a-z0-9_]{0,63}$")
            .max_length(64)
            .into()
    }
}

#[cfg(feature = "openapi")]
impl salvo_oapi::ComposeSchema for PushNotifyRequestReasonCode {
    fn compose(
        components: &mut salvo_oapi::Components,
        generics: Vec<salvo_oapi::RefOr<salvo_oapi::schema::Schema>>,
    ) -> salvo_oapi::RefOr<salvo_oapi::schema::Schema> {
        let _ = generics;
        <Self as salvo_oapi::ToSchema>::to_schema(components)
    }
}

#[cfg_attr(feature = "openapi", derive(salvo_oapi::ToSchema))]
#[derive(Clone, Debug, Serialize, Deserialize)]
#[serde(transparent)]
pub struct PushNotifyRequestBody {
    pub notification: PushNotificationEnvelope,
}

#[cfg_attr(feature = "openapi", derive(salvo_oapi::ToSchema))]
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct PushNotifyResponseBody {
    pub push_target_id: PushTargetId,
    pub outcomes: Vec<PushGatewaySubmissionOutcome>,
}

impl PushNotifyResponseBody {
    /// Match each installation exactly once, independent of response order.
    pub fn validate_for_request(&self, request: &PushNotifyRequestBody) -> Result<(), String> {
        validate_push_notify_contract_shape(request)?;
        if Some(&self.push_target_id) != request.notification.push_target_id.as_ref() {
            return Err("push target does not match request".into());
        }
        let mut pending: HashSet<_> = request
            .notification
            .devices
            .iter()
            .map(|route| &route.push_registration_handle)
            .collect();
        for outcome in &self.outcomes {
            outcome.validate()?;
            if !pending.remove(&outcome.push_registration_handle) {
                return Err("unrequested or duplicate installation outcome".into());
            }
        }
        if !pending.is_empty() {
            return Err("missing installation outcome".into());
        }
        Ok(())
    }
}

impl PushGatewaySubmissionOutcome {
    pub fn accepted(push_registration_handle: PushRegistrationId) -> Self {
        Self {
            push_registration_handle,
            gateway_status: PushNotifyGatewayStatus::Accepted,
            reason_code: None,
            retry_after_ms: None,
        }
    }

    pub fn duplicate(push_registration_handle: PushRegistrationId) -> Self {
        Self {
            push_registration_handle,
            gateway_status: PushNotifyGatewayStatus::Duplicate,
            reason_code: None,
            retry_after_ms: None,
        }
    }

    pub fn rejected(
        push_registration_handle: PushRegistrationId,
        reason_code: PushNotifyReasonCode,
        retry_after_ms: Option<u64>,
    ) -> Self {
        Self {
            push_registration_handle,
            gateway_status: PushNotifyGatewayStatus::Rejected,
            reason_code: Some(reason_code),
            retry_after_ms,
        }
    }

    pub fn validate(&self) -> Result<(), String> {
        match self.gateway_status {
            PushNotifyGatewayStatus::Accepted | PushNotifyGatewayStatus::Duplicate => {
                if self.reason_code.is_some() || self.retry_after_ms.is_some() {
                    return Err(
                        "accepted and duplicate push notify outcomes must not carry rejection fields"
                            .to_owned(),
                    );
                }
            }
            PushNotifyGatewayStatus::Rejected => {
                let Some(reason_code) = self.reason_code else {
                    return Err("rejected push notify outcomes require reason_code".to_owned());
                };
                if self.retry_after_ms == Some(0) {
                    return Err("retry_after_ms must be greater than zero".to_owned());
                }
                if self.retry_after_ms.is_some() && !reason_code.is_caller_retryable() {
                    return Err(
                        "retry_after_ms is only valid for caller-retryable push notify reasons"
                            .to_owned(),
                    );
                }
            }
        }
        Ok(())
    }
}

#[cfg_attr(feature = "openapi", derive(salvo_oapi::ToSchema))]
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum PushNotifyGatewayStatus {
    Accepted,
    Duplicate,
    Rejected,
}

#[cfg_attr(feature = "openapi", derive(salvo_oapi::ToSchema))]
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum PushNotifyReasonCode {
    PushTargetUnknown,
    PushPayloadTooLarge,
    UnsupportedProfile,
    PushTokenUnknown,
    PushTokenInvalid,
    PushGatewayUnreachable,
    RateLimited,
}

impl PushNotifyReasonCode {
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::PushTargetUnknown => "push_target_unknown",
            Self::PushPayloadTooLarge => "push_payload_too_large",
            Self::UnsupportedProfile => "unsupported_profile",
            Self::PushTokenUnknown => "push_token_unknown",
            Self::PushTokenInvalid => "push_token_invalid",
            Self::PushGatewayUnreachable => "push_gateway_url_unreachable",
            Self::RateLimited => "rate_limited",
        }
    }

    pub const fn is_caller_retryable(self) -> bool {
        matches!(self, Self::PushGatewayUnreachable | Self::RateLimited)
    }
}

pub(super) const FORBIDDEN_PLAINTEXT_PARENT_LEAF: &[(&str, &str)] = &[
    ("binding_proof", "signature"),
    ("subject_proof", "signature"),
];

pub const AGENT_LIFECYCLE_SILENT_KINDS: &[&str] = &[
    arkret_wire::event_kind_str::AGENT_PAUSE,
    arkret_wire::event_kind_str::AGENT_RESUME,
    arkret_wire::event_kind_str::AGENT_DEACTIVATE,
];

pub const AGENT_ACTOR_PRIVATE_KINDS: &[&str] = &[
    arkret_wire::event_kind_str::AGENT_ACTION_REQUEST,
    arkret_wire::event_kind_str::AGENT_ACTION_APPROVE,
    arkret_wire::event_kind_str::AGENT_ACTION_REJECT,
];

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum AgentEventRouting {
    DurableLifecycle,
    ActorPrivateDrop,
}

pub fn classify_agent_event_kind(event_kind: &str) -> Option<AgentEventRouting> {
    if AGENT_LIFECYCLE_SILENT_KINDS.contains(&event_kind) {
        return Some(AgentEventRouting::DurableLifecycle);
    }
    if AGENT_ACTOR_PRIVATE_KINDS.contains(&event_kind) {
        return Some(AgentEventRouting::ActorPrivateDrop);
    }
    None
}

pub fn validate_push_notify_contract_shape(request: &PushNotifyRequestBody) -> Result<(), String> {
    let raw = serde_json::to_value(request)
        .map_err(|error| format!("push notify request serialization failed: {error}"))?;
    reject_forbidden_plaintext_fields("", &raw)?;

    let notification = &request.notification;
    if notification.push_target_id.is_none() {
        return Err("notification.push_target_id is required".to_owned());
    }
    if let Some(sender) = &notification.sender_actor_id {
        sender.validate().map_err(|err| err.to_string())?;
    }
    let visible = notification.event_id.is_some()
        || notification.realm_id.is_some()
        || notification.sender_actor_id.is_some()
        || notification.strand_id.is_some()
        || notification.message_id.is_some()
        || notification.sender_actor_display_name.is_some()
        || notification.strand_title.is_some()
        || notification.realm_title.is_some()
        || notification.user_is_target.is_some()
        || notification.priority.is_some()
        || notification.membership.is_some();
    if visible
        && (notification.event_id.is_none()
            || notification.realm_id.is_none()
            || notification.sender_actor_id.is_none())
    {
        return Err("visible push requires the event, Realm and complete sender ActorId".into());
    }
    validate_wakeup_kind(notification.wakeup_kind.as_deref())?;
    validate_push_hint_and_l10n_key(
        notification.push_hint.as_deref(),
        notification.push_hint_l10n_key.as_deref(),
    )?;

    if notification.devices.is_empty() {
        return Err("notification.devices must contain at least one device".to_owned());
    }
    let mut registration_handles = HashSet::with_capacity(notification.devices.len());
    for device in &notification.devices {
        if !registration_handles.insert(device.push_registration_handle.as_str()) {
            return Err(format!(
                "notification.devices contains duplicate push_registration_handle `{}`",
                device.push_registration_handle.as_str()
            ));
        }
    }

    Ok(())
}

pub(super) fn reject_forbidden_plaintext_fields(path: &str, value: &Value) -> Result<(), String> {
    match value {
        Value::Object(map) => {
            for (key, nested) in map {
                let leaf = key.to_ascii_lowercase();
                let next_path = if path.is_empty() {
                    key.clone()
                } else {
                    format!("{path}.{key}")
                };
                if let Some(parent_key) = path.rsplit('.').next() {
                    let parent_lower = parent_key.to_ascii_lowercase();
                    if FORBIDDEN_PLAINTEXT_PARENT_LEAF
                        .iter()
                        .any(|(parent, leaf_name)| {
                            parent.eq_ignore_ascii_case(&parent_lower)
                                && leaf_name.eq_ignore_ascii_case(&leaf)
                        })
                    {
                        return Err(format!(
                            "field `{next_path}` is forbidden on the push wire model"
                        ));
                    }
                }
                reject_forbidden_plaintext_fields(&next_path, nested)?;
            }
            Ok(())
        }
        Value::Array(values) => {
            for (index, nested) in values.iter().enumerate() {
                reject_forbidden_plaintext_fields(&format!("{path}[{index}]"), nested)?;
            }
            Ok(())
        }
        _ => Ok(()),
    }
}

pub(super) fn validate_wakeup_kind(value: Option<&str>) -> Result<(), String> {
    let Some(value) = value else {
        return Err("notification.wakeup_kind is required".to_owned());
    };
    let value = value.trim();
    if value.is_empty() {
        return Err("notification.wakeup_kind must not be empty".to_owned());
    }
    if !crate::push_vocab::is_valid_wakeup_kind(value) {
        return Err(format!(
            "notification.wakeup_kind must be one of {}",
            crate::push_vocab::ALLOWED_WAKEUP_KINDS.join(", ")
        ));
    }
    Ok(())
}

pub(super) fn validate_push_hint_and_l10n_key(
    push_hint: Option<&str>,
    push_hint_l10n_key: Option<&str>,
) -> Result<(), String> {
    if let Some(hint) = push_hint
        && !crate::push_vocab::is_valid_push_hint(hint)
    {
        return Err(format!(
            "notification.push_hint must be one of {}",
            crate::push_vocab::ALLOWED_PUSH_HINTS.join(", ")
        ));
    }
    match (push_hint, push_hint_l10n_key) {
        (Some("l10n_key"), Some(key)) => {
            if !crate::push_vocab::is_valid_push_hint_l10n_key(key) {
                return Err(
                    "notification.push_hint_l10n_key must be a safe non-empty ASCII token (<= 64 chars)"
                        .to_owned(),
                );
            }
        }
        (Some("l10n_key"), None) => {
            return Err(
                "notification.push_hint_l10n_key is required when push_hint is `l10n_key`"
                    .to_owned(),
            );
        }
        (_, Some(_)) => {
            return Err(
                "notification.push_hint_l10n_key is forbidden unless push_hint is `l10n_key`"
                    .to_owned(),
            );
        }
        (_, None) => {}
    }
    Ok(())
}

// ── Push schema artifact counterparts ────────────────────────────────────
// The `arkret` umbrella re-exports these owner-defined shapes at its root.

/// Counterpart for `spec/v1/artifacts/schemas/push-operations.schema.json`.
#[cfg_attr(feature = "openapi", derive(salvo_oapi::ToSchema))]
#[derive(Clone, Debug, Serialize, Deserialize)]
#[serde(untagged)]
#[allow(clippy::large_enum_variant)]
pub enum PushOperations {
    PushRegisterDeviceRequestBody(PushRegisterDeviceRequestBody),
    PushRegisterDeviceResponseBody(PushRegisterDeviceResponseBody),
    PushUnregisterDeviceRequestBody(PushUnregisterDeviceRequestBody),
    PushRegistrationHandoffRequestBody(PushRegistrationHandoffRequestBody),
    PushRegistrationHandoffResponseBody(PushRegistrationHandoffResponseBody),
    PushNotifyRequestBody(PushNotifyRequestBody),
    PushNotifyResponseBody(PushNotifyResponseBody),
}

impl PushOperations {
    pub const SCHEMA: &'static str = SchemaId::PUSH_OPERATIONS_V1;
}
