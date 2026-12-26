use std::collections::BTreeMap;
use std::fmt;
use std::result::Result as StdResult;

use serde::{Deserialize, Serialize};
use serde_json::Value;

/// Account stale-prefix continuation, not a newly installable checkpoint.
#[derive(Clone, Debug, PartialEq, Eq, Serialize)]
pub struct AccountRevisionStaleProblemExtensions {
    continuation_cursor: String,
}

impl AccountRevisionStaleProblemExtensions {
    pub fn new(continuation_cursor: impl Into<String>) -> crate::Result<Self> {
        let continuation_cursor = continuation_cursor.into();
        crate::cursor::validate_stream_cursor(&continuation_cursor, "Account continuation")?;
        Ok(Self {
            continuation_cursor,
        })
    }

    pub fn continuation_cursor(&self) -> &str {
        &self.continuation_cursor
    }

    pub fn validate_after(&self, after: &str) -> crate::Result<()> {
        if self.continuation_cursor != after {
            return Err(crate::WireError::Protocol(
                "Account continuation differs from request after".into(),
            ));
        }
        Ok(())
    }
}

impl<'de> Deserialize<'de> for AccountRevisionStaleProblemExtensions {
    fn deserialize<D>(deserializer: D) -> StdResult<Self, D::Error>
    where
        D: serde::Deserializer<'de>,
    {
        #[derive(Deserialize)]
        #[serde(deny_unknown_fields)]
        struct AccountRevisionStaleDetailsWire {
            continuation_cursor: String,
        }
        let wire = AccountRevisionStaleDetailsWire::deserialize(deserializer)?;
        Self::new(wire.continuation_cursor).map_err(serde::de::Error::custom)
    }
}

/// Closed issuer-ledger state returned for an exact replay whose recorded
/// grant has expired. This is not a hint to transparently issue again.
#[derive(Clone, Debug, PartialEq, Eq, Serialize)]
pub struct SessionGrantReplayExpiredProblemExtensions {
    session_grant_id: crate::SessionGrantId,
    state: &'static str,
}

impl SessionGrantReplayExpiredProblemExtensions {
    pub fn new(session_grant_id: crate::SessionGrantId) -> Self {
        Self {
            session_grant_id,
            state: "expired",
        }
    }

    pub fn session_grant_id(&self) -> &crate::SessionGrantId {
        &self.session_grant_id
    }

    pub const fn state(&self) -> &'static str {
        self.state
    }
}

impl<'de> Deserialize<'de> for SessionGrantReplayExpiredProblemExtensions {
    fn deserialize<D>(deserializer: D) -> StdResult<Self, D::Error>
    where
        D: serde::Deserializer<'de>,
    {
        #[derive(Deserialize)]
        #[serde(deny_unknown_fields)]
        struct SessionGrantReplayExpiredDetailsWire {
            session_grant_id: crate::SessionGrantId,
            state: String,
        }

        let wire = SessionGrantReplayExpiredDetailsWire::deserialize(deserializer)?;
        if wire.state != "expired" {
            return Err(serde::de::Error::custom("state must be expired"));
        }
        Ok(Self::new(wire.session_grant_id))
    }
}

/// Durable terminal states returned for an exact replay. The client must not
/// convert either state into an automatic re-issuance attempt.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum SessionGrantReplayTerminalState {
    Revoked,
    Superseded,
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct SessionGrantReplayTerminalProblemExtensions {
    session_grant_id: crate::SessionGrantId,
    state: SessionGrantReplayTerminalState,
}

impl SessionGrantReplayTerminalProblemExtensions {
    pub fn new(
        session_grant_id: crate::SessionGrantId,
        state: SessionGrantReplayTerminalState,
    ) -> Self {
        Self {
            session_grant_id,
            state,
        }
    }

    pub fn session_grant_id(&self) -> &crate::SessionGrantId {
        &self.session_grant_id
    }

    pub const fn state(&self) -> SessionGrantReplayTerminalState {
        self.state
    }
}

#[derive(Debug, thiserror::Error)]
pub enum SessionGrantReplayProblemError {
    #[error("invalid session-grant replay error details: {0}")]
    InvalidDetails(#[from] serde_json::Error),
}

/// Closed details carried by a `claim_required` error when an agent action
/// needs out-of-band controller approval.
///
/// The fields are private so callers cannot construct a value with a different
/// reason code or an empty approval request handle.
#[derive(Clone, Debug, PartialEq, Eq, Serialize)]
pub struct AgentHumanApprovalProblemExtensions {
    reason_code: &'static str,
    approval_request_handle: crate::OpaqueLocalId,
}

impl AgentHumanApprovalProblemExtensions {
    pub fn new(
        approval_request_handle: impl Into<String>,
    ) -> StdResult<Self, AgentHumanApprovalProblemError> {
        let approval_request_handle = crate::OpaqueLocalId::new(approval_request_handle)
            .map_err(AgentHumanApprovalProblemError::InvalidApprovalRequestHandle)?;
        Ok(Self {
            reason_code: crate::ReasonCode::HUMAN_APPROVAL_REQUIRED,
            approval_request_handle,
        })
    }

    pub const fn reason_code(&self) -> &'static str {
        self.reason_code
    }

    pub fn approval_request_handle(&self) -> &str {
        self.approval_request_handle.as_str()
    }

    fn into_wire_details(self) -> BTreeMap<String, Value> {
        BTreeMap::from([
            (
                "reason_code".to_owned(),
                Value::String(self.reason_code.to_owned()),
            ),
            (
                "approval_request_handle".to_owned(),
                Value::String(self.approval_request_handle.into_string()),
            ),
        ])
    }
}

impl<'de> Deserialize<'de> for AgentHumanApprovalProblemExtensions {
    fn deserialize<D>(deserializer: D) -> StdResult<Self, D::Error>
    where
        D: serde::Deserializer<'de>,
    {
        #[derive(Deserialize)]
        #[serde(deny_unknown_fields)]
        struct AgentHumanApprovalDetailsWire {
            reason_code: String,
            approval_request_handle: String,
        }

        let wire = AgentHumanApprovalDetailsWire::deserialize(deserializer)?;
        if wire.reason_code != crate::ReasonCode::HUMAN_APPROVAL_REQUIRED {
            return Err(serde::de::Error::custom(format!(
                "reason_code must be {}",
                crate::ReasonCode::HUMAN_APPROVAL_REQUIRED
            )));
        }
        Self::new(wire.approval_request_handle).map_err(serde::de::Error::custom)
    }
}

#[derive(Debug, thiserror::Error)]
pub enum AgentHumanApprovalProblemError {
    #[error("invalid approval_request_handle: {0}")]
    InvalidApprovalRequestHandle(&'static str),
    #[error("invalid agent human-approval error details: {0}")]
    InvalidDetails(#[from] serde_json::Error),
}

/// Closed details carried by the `failed_precondition` that rejects an
/// `ak.invite.create` whose invitee already holds the Realm live-target slot
/// (`zh/models/governance-objects.md` section 5.3).
///
/// Both identifiers name the same 33-octet token under two prefixes. The pair
/// is derived here, never accepted from two independent inputs, so a producer
/// cannot emit an `invite_id` and a `create_event_id` that disagree and a
/// client cannot be handed an `expected_revision` value it has to re-spell
/// itself. The slot stores the `ak:event:` spelling verbatim:
/// [`Self::create_event_id`] is the value a release Event must assert, and
/// `invite_id` is only the object name to show a human or look a lifecycle up
/// by.
#[derive(Clone, Debug, PartialEq, Eq, Serialize)]
pub struct InviteLiveTargetOccupiedProblemExtensions {
    reason_code: &'static str,
    invite_id: crate::InviteId,
    create_event_id: crate::EventId,
}

impl InviteLiveTargetOccupiedProblemExtensions {
    /// Build the closed details from the slot value itself.
    ///
    /// The slot stores the occupying `ak.invite.create` Event id, so that is
    /// the only input: `invite_id` is its retype and cannot be passed in.
    pub fn new(create_event_id: crate::EventId) -> Self {
        Self {
            reason_code: crate::ReasonCode::INVITE_LIVE_TARGET_OCCUPIED,
            invite_id: crate::InviteId::from_event_id(&create_event_id),
            create_event_id,
        }
    }

    pub const fn reason_code(&self) -> &'static str {
        self.reason_code
    }

    pub fn invite_id(&self) -> &crate::InviteId {
        &self.invite_id
    }

    /// The current slot value, and therefore the exact `expected_revision`
    /// value a release Event must carry. Always the `ak:event:` spelling.
    pub fn create_event_id(&self) -> &crate::EventId {
        &self.create_event_id
    }

    fn into_wire_details(self) -> BTreeMap<String, Value> {
        BTreeMap::from([
            (
                "reason_code".to_owned(),
                Value::String(self.reason_code.to_owned()),
            ),
            (
                "invite_id".to_owned(),
                Value::String(self.invite_id.into_string()),
            ),
            (
                "create_event_id".to_owned(),
                Value::String(self.create_event_id.into_string()),
            ),
        ])
    }
}

impl<'de> Deserialize<'de> for InviteLiveTargetOccupiedProblemExtensions {
    fn deserialize<D>(deserializer: D) -> StdResult<Self, D::Error>
    where
        D: serde::Deserializer<'de>,
    {
        #[derive(Deserialize)]
        #[serde(deny_unknown_fields)]
        struct InviteLiveTargetOccupiedDetailsWire {
            reason_code: String,
            invite_id: crate::InviteId,
            create_event_id: crate::EventId,
        }

        let wire = InviteLiveTargetOccupiedDetailsWire::deserialize(deserializer)?;
        if wire.reason_code != crate::ReasonCode::INVITE_LIVE_TARGET_OCCUPIED {
            return Err(serde::de::Error::custom(format!(
                "reason_code must be {}",
                crate::ReasonCode::INVITE_LIVE_TARGET_OCCUPIED
            )));
        }
        let details = Self::new(wire.create_event_id);
        // The two members are one token under two prefixes. A pair that does
        // not retype into itself is a producer that spelled one of them by
        // hand, which is the exact failure that leaks the slot forever.
        if details.invite_id != wire.invite_id {
            return Err(serde::de::Error::custom(
                "invite_id must be the retype of create_event_id",
            ));
        }
        Ok(details)
    }
}

#[derive(Debug, thiserror::Error)]
pub enum InviteLiveTargetOccupiedProblemError {
    #[error("invalid invite live-target occupied error details: {0}")]
    InvalidDetails(#[from] serde_json::Error),
}

/// Canonical RFC 9457 Problem Details wire object.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum RecoveryClass {
    RetryExactBackoff,
    RefreshAuthAndRetry,
    ResyncStateAndRebase,
    AwaitExternalGate,
    IsolateScopeDegrade,
    ReauthenticateOrRecover,
    FailTerminalNoRetry,
}

#[derive(Clone, Debug, PartialEq, Serialize, Deserialize)]
#[serde(remote = "Self")]
pub struct Problem {
    pub recovery_class: RecoveryClass,
    #[serde(rename = "type")]
    pub problem_type: String,
    pub title: String,
    pub status: u16,
    pub detail: String,
    #[serde(
        default,
        skip_serializing_if = "Option::is_none",
        deserialize_with = "arkret_canonical::serde_helpers::deserialize_non_null_optional"
    )]
    pub instance: Option<String>,
    #[serde(default, flatten)]
    pub extensions: BTreeMap<String, Value>,
}

impl Serialize for Problem {
    fn serialize<S: serde::Serializer>(&self, serializer: S) -> StdResult<S::Ok, S::Error> {
        self.validate().map_err(serde::ser::Error::custom)?;
        Self::serialize(self, serializer)
    }
}

impl<'de> Deserialize<'de> for Problem {
    fn deserialize<D: serde::Deserializer<'de>>(deserializer: D) -> StdResult<Self, D::Error> {
        let problem = Self::deserialize(deserializer)?;
        problem.validate().map_err(serde::de::Error::custom)?;
        Ok(problem)
    }
}

#[cfg(feature = "openapi")]
impl salvo_oapi::ToSchema for Problem {
    fn to_schema(
        _components: &mut salvo_oapi::Components,
    ) -> salvo_oapi::RefOr<salvo_oapi::schema::Schema> {
        use salvo_oapi::schema::{BasicType, Object};

        let string = || Object::new().schema_type(BasicType::String);
        Object::new()
            .property("type", string())
            .property("recovery_class", string())
            .required("recovery_class")
            .property("title", string())
            .property("status", Object::new().schema_type(BasicType::Integer))
            .property("detail", string())
            .property("instance", string())
            .required("type")
            .required("title")
            .required("status")
            .required("detail")
            .additional_properties(Object::new())
            .into()
    }
}

#[cfg(feature = "openapi")]
impl salvo_oapi::ComposeSchema for Problem {
    fn compose(
        components: &mut salvo_oapi::Components,
        _generics: Vec<salvo_oapi::RefOr<salvo_oapi::schema::Schema>>,
    ) -> salvo_oapi::RefOr<salvo_oapi::schema::Schema> {
        <Self as salvo_oapi::ToSchema>::to_schema(components)
    }
}

const PROBLEM_TYPE_BASE: &str = "https://arkret.org/problems/";

fn problem_title(code: &str) -> String {
    let mut title = code.replace('_', " ");
    if let Some(first) = title.get_mut(0..1) {
        first.make_ascii_uppercase();
    }
    title
}

/// Transport-level retry advice. An invalid explicit hint is terminal at every layer.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum RetryHint {
    Absent,
    FloorMs(u64),
    MalformedOrOverflow,
}

impl RetryHint {
    pub fn from_http<'a>(
        status: u16,
        lines: impl IntoIterator<Item = &'a [u8]>,
        problem: Option<&Problem>,
        now: arkret_canonical::Timestamp,
    ) -> Self {
        let mut lines = lines.into_iter();
        if let Some(line) = lines.next() {
            if lines.next().is_some() {
                return Self::MalformedOrOverflow;
            }
            return Self::parse_delay(line, now).map_or(Self::MalformedOrOverflow, Self::FloorMs);
        }
        Self::from_problem(status, problem)
    }

    pub fn from_problem(status: u16, problem: Option<&Problem>) -> Self {
        if let Some(problem) = problem.filter(|p| {
            p.status == status
                && p.error_code()
                    .is_some_and(|code| code.http_status() == status)
                && p.validate().is_ok()
        }) {
            problem.retry_after_ms().map_or(Self::Absent, Self::FloorMs)
        } else if status == 429 {
            Self::MalformedOrOverflow
        } else {
            Self::Absent
        }
    }

    pub fn parse_delay(line: &[u8], now: arkret_canonical::Timestamp) -> Option<u64> {
        let text = std::str::from_utf8(line).ok()?.trim_matches([' ', '\t']);
        let ms = if !text.is_empty() && text.bytes().all(|b| b.is_ascii_digit()) {
            text.parse::<u64>().ok()?.checked_mul(1000)?
        } else {
            let target = jiff::fmt::rfc2822::DateTimeParser::new()
                .parse_timestamp(text)
                .ok()?;
            if jiff::fmt::rfc2822::DateTimePrinter::new()
                .timestamp_to_rfc9110_string(&target)
                .ok()?
                != text
            {
                return None;
            }
            let delta = target.as_nanosecond() - now.as_nanosecond();
            u64::try_from((delta.max(0) as u128).div_ceil(1_000_000)).ok()?
        };
        (ms <= 9_007_199_254_740_991).then_some(ms)
    }

    pub fn delay_ms(self) -> Option<u64> {
        match self {
            Self::FloorMs(ms) => Some(ms),
            _ => None,
        }
    }
}

impl Problem {
    /// An authenticated caller has insufficient votes at a known approval gate.
    pub fn approval_shortfall(
        action: crate::CapabilityActionId,
        required: u64,
        counted: u64,
    ) -> crate::Result<Self> {
        let problem = Self::from_members(
            "approval_required".into(),
            403,
            "Additional approvals are required".into(),
        )
        .with_extension("action", Value::from(action.as_str()))
        .with_extension("effective_min_approver_count", Value::from(required))
        .with_extension("counted_approver_count", Value::from(counted));
        problem.validate()?;
        Ok(problem)
    }

    /// Validate the core RFC 9457 fields against the Arkret Problem schema.
    pub fn validate(&self) -> crate::Result<()> {
        let invalid = || crate::WireError::Protocol("invalid Arkret HTTP Problem Details".into());
        let code = self
            .problem_type
            .strip_prefix(PROBLEM_TYPE_BASE)
            .ok_or_else(invalid)?;
        if code.is_empty()
            || code.len() > 128
            || !code.as_bytes()[0].is_ascii_lowercase()
            || !code
                .bytes()
                .all(|byte| byte.is_ascii_lowercase() || byte.is_ascii_digit() || byte == b'_')
            || !(400..=599).contains(&self.status)
            || !(1..=160).contains(&self.title.chars().count())
            || !(1..=4096).contains(&self.detail.chars().count())
        {
            return Err(invalid());
        }
        if let Some(instance) = &self.instance {
            if !(1..=512).contains(&instance.chars().count())
                || instance
                    .chars()
                    .any(|c| c.is_whitespace() || c.is_control())
                || url::Url::options()
                    .base_url(Some(
                        &url::Url::parse(PROBLEM_TYPE_BASE).expect("constant URL"),
                    ))
                    .parse(instance)
                    .is_err()
            {
                return Err(invalid());
            }
        }
        if let Some(value) = self.extensions.get("retry_after_ms") {
            if !value
                .as_u64()
                .is_some_and(|ms| (1..=9_007_199_254_740_991).contains(&ms))
            {
                return Err(invalid());
            }
        }
        if let Some(value) = self.extensions.get("reason_code") {
            if !value
                .as_str()
                .is_some_and(|code| (1..=128).contains(&code.chars().count()))
            {
                return Err(invalid());
            }
        }
        let selector = self
            .extensions
            .get("reason_code")
            .and_then(Value::as_str)
            .filter(|reason| crate::error_codes::problem_projection(reason).is_some())
            .unwrap_or(code);
        let (base, status, class) =
            crate::error_codes::problem_projection(selector).ok_or_else(invalid)?;
        let expired_predecessor = code == "auth_expired"
            && self.status == 401
            && self.extensions.is_empty()
            && self.recovery_class == RecoveryClass::ReauthenticateOrRecover;
        if base.as_str() != code || (class != self.recovery_class && !expired_predecessor) {
            return Err(invalid());
        }
        match selector {
            crate::ReasonCode::SESSION_GRANT_REPLAY_EXPIRED
            | crate::ReasonCode::SESSION_GRANT_REPLAY_TERMINAL => {
                if self.status != status || self.extensions.len() != 3 {
                    return Err(invalid());
                }
                self.session_grant_replay_expired_details()
                    .map_err(|_| invalid())?;
                self.session_grant_replay_terminal_details()
                    .map_err(|_| invalid())?;
            }
            _ if self.extensions.contains_key("session_grant_id")
                || (code == "duplicate_conflict" && self.extensions.contains_key("state")) =>
            {
                return Err(invalid());
            }
            _ => {}
        }
        if matches!(
            selector,
            "http_signature_required"
                | "http_signature_invalid"
                | "signature_window_invalid"
                | "blob_digest_mismatch"
                | "grant_already_consumed"
                | "session_grant_replay_indeterminate"
                | crate::ReasonCode::CURSOR_INVALID
                | crate::ReasonCode::CURSOR_INTEGRITY_INVALID
                | crate::ReasonCode::CURSOR_EXPIRED
                | crate::ReasonCode::ERASURE_FEEDBACK_ORIGIN_SUPERSEDED
                | crate::ReasonCode::REVISION_UNAVAILABLE
        ) && self.status != status
        {
            return Err(invalid());
        }
        if selector == "approval_required" {
            let required = self
                .extensions
                .get("effective_min_approver_count")
                .and_then(Value::as_u64)
                .ok_or_else(invalid)?;
            let counted = self
                .extensions
                .get("counted_approver_count")
                .and_then(Value::as_u64)
                .ok_or_else(invalid)?;
            if self.status != 403
                || !(1..=8).contains(&required)
                || counted >= required
                || self.extensions.len() != 4
                || self
                    .extensions
                    .get("action")
                    .and_then(Value::as_str)
                    .and_then(crate::CapabilityActionId::from_wire)
                    .is_none()
            {
                return Err(invalid());
            }
        }
        if [
            "type",
            "title",
            "status",
            "detail",
            "instance",
            "recovery_class",
        ]
        .iter()
        .any(|key| self.extensions.contains_key(*key))
        {
            return Err(invalid());
        }
        Ok(())
    }

    /// Construct a validated Problem when the caller supplies untrusted values.
    pub fn try_new(
        code: impl Into<String>,
        status: u16,
        detail: impl Into<String>,
    ) -> crate::Result<Self> {
        let problem = Self::from_members(code.into(), status, detail.into());
        problem.validate()?;
        Ok(problem)
    }

    pub fn new(code: impl Into<String>, status: u16, detail: impl Into<String>) -> Self {
        Self::try_new(code, status, detail).unwrap_or_else(|_| {
            Self::from_members(
                "internal_error".to_owned(),
                500,
                "Invalid error response".to_owned(),
            )
        })
    }

    fn from_members(code: String, status: u16, detail: String) -> Self {
        let mut extensions = BTreeMap::new();
        let (problem_type, title, recovery_class) =
            match crate::error_codes::problem_projection(&code) {
                Some((base, _, class)) => {
                    if base.as_str() != code {
                        extensions.insert("reason_code".to_owned(), Value::String(code));
                    }
                    (base.type_uri().to_owned(), base.title().to_owned(), class)
                }
                None => (
                    format!("{PROBLEM_TYPE_BASE}{code}"),
                    problem_title(&code),
                    RecoveryClass::FailTerminalNoRetry,
                ),
            };
        Self {
            problem_type,
            title,
            recovery_class,
            status,
            detail,
            instance: None,
            extensions,
        }
    }

    pub fn code(&self) -> &str {
        self.problem_type
            .strip_prefix(PROBLEM_TYPE_BASE)
            .unwrap_or_default()
    }

    /// A former domain code is usable only under its registered base error.
    /// Additional operation-specific reasons never replace the base category.
    pub fn diagnostic_code(&self) -> &str {
        self.extensions
            .get("reason_code")
            .and_then(Value::as_str)
            .filter(|reason| {
                crate::error_codes::problem_projection(reason)
                    .is_some_and(|(base, ..)| base.as_str() == self.code())
            })
            .unwrap_or_else(|| self.code())
    }

    /// Typed registry view of the wire code, so callers can `match` on
    /// [`crate::error_codes::ErrorCode`] instead of comparing strings.
    /// `None` when the code is not (or not yet) in the registry.
    #[must_use]
    pub fn error_code(&self) -> Option<crate::error_codes::ErrorCode> {
        crate::error_codes::ErrorCode::from_wire(self.code())
    }

    /// Override the HTTP status the registry chose for this code.
    ///
    /// A transport that already decided the response status uses this so the
    /// rendered body and the response line cannot disagree.
    #[must_use]
    pub const fn with_status(mut self, status: u16) -> Self {
        self.status = status;
        self
    }

    pub fn with_instance(mut self, instance: impl Into<String>) -> Self {
        self.instance = Some(instance.into());
        self
    }

    pub fn with_extension(mut self, key: impl Into<String>, value: Value) -> Self {
        let key = key.into();
        if key == "reason_code" {
            let selector = value
                .as_str()
                .and_then(crate::error_codes::problem_projection)
                .filter(|(base, ..)| base.as_str() == self.code())
                .or_else(|| crate::error_codes::problem_projection(self.code()));
            if let Some((_, _, class)) = selector {
                self.recovery_class = class;
            }
        }
        self.extensions.insert(key, value);
        self
    }

    /// Build a Problem from a registered error code, taking the HTTP status
    /// from the registry.
    ///
    /// This is the constructor most call sites want: they know the code and
    /// the message, and the status is a property of the code. [`Self::new`]
    /// stays for the caller that must override the registry's status.
    ///
    /// An unregistered code has no registry status; 500 is the same fallback
    /// the compatibility envelope used before it was removed.
    pub fn from_code(code: impl Into<String>, detail: impl Into<String>) -> Self {
        let code = code.into();
        let status =
            crate::error_codes::problem_projection(&code).map_or(500, |(_, status, _)| status);
        Self::new(code, status, detail)
    }

    /// The `claim_required` problem carrying the closed human-approval object.
    pub fn claim_required_human_approval(
        detail: impl Into<String>,
        details: AgentHumanApprovalProblemExtensions,
    ) -> Self {
        Self::from_code(crate::error_codes::ErrorCode::CLAIM_REQUIRED, detail)
            .with_extensions(details.into_wire_details())
    }

    /// The closed `failed_precondition` problem returned when an
    /// `ak.invite.create` hits an occupied Realm live-target slot.
    ///
    /// The rejection is atomic: the Event is not accepted, enters no canonical
    /// history and derives no projection or notification.
    pub fn invite_live_target_occupied(
        detail: impl Into<String>,
        details: InviteLiveTargetOccupiedProblemExtensions,
    ) -> Self {
        Self::from_code(crate::error_codes::ErrorCode::FAILED_PRECONDITION, detail)
            .with_extensions(details.into_wire_details())
    }

    fn with_extensions(mut self, extensions: BTreeMap<String, Value>) -> Self {
        for (key, value) in extensions {
            self = self.with_extension(key, value);
        }
        self
    }

    /// Producer helper for the registered Account operation branch only.
    pub fn account_revision_stale(
        detail: impl Into<String>,
        details: AccountRevisionStaleProblemExtensions,
    ) -> Self {
        Self::from_code(crate::ReasonCode::REVISION_STALE, detail).with_extension(
            "continuation_cursor",
            Value::String(details.continuation_cursor),
        )
    }

    /// Only an Account continuation consumer may interpret this extension.
    /// Unknown RFC 9457 members remain tolerated; missing or malformed recovery
    /// material is not a command to reset or to install a new checkpoint.
    pub fn account_revision_stale_details(
        &self,
    ) -> crate::Result<Option<AccountRevisionStaleProblemExtensions>> {
        if self.extensions.get("reason_code").and_then(Value::as_str)
            != Some(crate::ReasonCode::REVISION_STALE)
        {
            return Ok(None);
        }
        if self.status != 409 {
            return Err(crate::WireError::Protocol(
                "Account revision_stale requires status 409".into(),
            ));
        }
        let cursor = self
            .extensions
            .get("continuation_cursor")
            .and_then(Value::as_str)
            .ok_or_else(|| {
                crate::WireError::Protocol("Account revision_stale lacks its continuation".into())
            })?;
        AccountRevisionStaleProblemExtensions::new(cursor).map(Some)
    }

    /// Set (or clear) the retry hint carried as the `retry_after_ms` extension.
    pub fn with_retry_after_ms(mut self, retry_after_ms: Option<u64>) -> Self {
        match retry_after_ms.filter(|value| (1..=9_007_199_254_740_991).contains(value)) {
            Some(value) => {
                self.extensions
                    .insert("retry_after_ms".to_owned(), Value::Number(value.into()));
            }
            None => {
                self.extensions.remove("retry_after_ms");
            }
        }
        self
    }

    /// The retry hint, when the peer sent one as a non-negative integer.
    #[must_use]
    pub fn retry_after_ms(&self) -> Option<u64> {
        self.extensions
            .get("retry_after_ms")
            .and_then(Value::as_u64)
    }

    /// Decode the occupied-slot details only when the enclosing code is
    /// `failed_precondition` and the details carry the matching reason code.
    ///
    /// Any other `failed_precondition` returns `Ok(None)`: the top-level code
    /// is shared by many sub-reasons, so the reason code inside the closed
    /// object is what selects this shape.
    pub fn invite_live_target_occupied_details(
        &self,
    ) -> StdResult<
        Option<InviteLiveTargetOccupiedProblemExtensions>,
        InviteLiveTargetOccupiedProblemError,
    > {
        if self.code() != crate::error_codes::ErrorCode::FAILED_PRECONDITION {
            return Ok(None);
        }
        if self.extensions.get("reason_code").and_then(Value::as_str)
            != Some(crate::ReasonCode::INVITE_LIVE_TARGET_OCCUPIED)
        {
            return Ok(None);
        }
        self.decode_extensions()
            .map(Some)
            .map_err(InviteLiveTargetOccupiedProblemError::from)
    }

    /// Parse human-approval details only when the enclosing error code is
    /// `claim_required`. Other codes return `Ok(None)` without interpreting
    /// their open extensions.
    pub fn agent_human_approval_details(
        &self,
    ) -> StdResult<Option<AgentHumanApprovalProblemExtensions>, AgentHumanApprovalProblemError>
    {
        if self.code() != crate::error_codes::ErrorCode::CLAIM_REQUIRED {
            return Ok(None);
        }
        self.decode_extensions()
            .map(Some)
            .map_err(AgentHumanApprovalProblemError::from)
    }

    /// The recorded result of this exact issuance or refresh has expired.
    pub fn session_grant_replay_expired(
        detail: impl Into<String>,
        details: SessionGrantReplayExpiredProblemExtensions,
    ) -> Self {
        Self::from_members(
            crate::ReasonCode::SESSION_GRANT_REPLAY_EXPIRED.into(),
            410,
            detail.into(),
        )
        .with_extension(
            "session_grant_id",
            serde_json::json!(details.session_grant_id),
        )
        .with_extension("state", Value::from(details.state))
    }

    /// The recorded result of this exact issuance or refresh was revoked or replaced.
    pub fn session_grant_replay_terminal(
        detail: impl Into<String>,
        details: SessionGrantReplayTerminalProblemExtensions,
    ) -> Self {
        Self::from_members(
            crate::ReasonCode::SESSION_GRANT_REPLAY_TERMINAL.into(),
            409,
            detail.into(),
        )
        .with_extension(
            "session_grant_id",
            serde_json::json!(details.session_grant_id),
        )
        .with_extension("state", serde_json::json!(details.state))
    }

    /// Decode the closed expired-record details only for the matching registry
    /// code. An indeterminate replay deliberately has no typed terminal
    /// details.
    pub fn session_grant_replay_expired_details(
        &self,
    ) -> StdResult<Option<SessionGrantReplayExpiredProblemExtensions>, SessionGrantReplayProblemError>
    {
        if self.extensions.get("reason_code").and_then(Value::as_str)
            != Some(crate::ReasonCode::SESSION_GRANT_REPLAY_EXPIRED)
        {
            return Ok(None);
        }
        self.decode_extensions()
            .map(Some)
            .map_err(SessionGrantReplayProblemError::from)
    }

    /// Decode the closed revoked/superseded record details only for the
    /// matching registry code.
    pub fn session_grant_replay_terminal_details(
        &self,
    ) -> StdResult<
        Option<SessionGrantReplayTerminalProblemExtensions>,
        SessionGrantReplayProblemError,
    > {
        if self.extensions.get("reason_code").and_then(Value::as_str)
            != Some(crate::ReasonCode::SESSION_GRANT_REPLAY_TERMINAL)
        {
            return Ok(None);
        }
        self.decode_extensions()
            .map(Some)
            .map_err(SessionGrantReplayProblemError::from)
    }

    /// The extensions map as the closed object a typed decoder expects.
    ///
    /// `retry_after_ms` is a transport hint rather than part of any closed
    /// details object, so it is dropped before decoding: leaving it in would
    /// make every `deny_unknown_fields` details type fail on a problem that
    /// merely carried a retry hint alongside them.
    fn decode_extensions<T: serde::de::DeserializeOwned>(&self) -> serde_json::Result<T> {
        let mut extensions = self.extensions.clone();
        extensions.remove("retry_after_ms");
        if self.code() == "duplicate_conflict" {
            extensions.remove("reason_code");
        }
        serde_json::from_value(Value::Object(extensions.into_iter().collect()))
    }
}

impl fmt::Display for Problem {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "{}: {}", self.code(), self.detail)
    }
}

#[cfg(test)]
mod tests;

#[test]
fn http_retry_sources_are_disjoint() {
    use RetryHint::*;
    let now = "2026-09-19T08:00:00.000Z".parse().unwrap();
    let body =
        Problem::new("temporarily_unavailable", 503, "later").with_retry_after_ms(Some(1200));
    let hint = |lines: &[&[u8]]| RetryHint::from_http(503, lines.iter().copied(), Some(&body), now);
    assert_eq!(hint(&[]), FloorMs(1200));
    assert_eq!(hint(&[b"4"]), FloorMs(4000));
    assert_eq!(hint(&[b"\t0 "]), FloorMs(0));
    assert_eq!(hint(&[b"Sat, 19 Sep 2026 07:59:00 GMT"]), FloorMs(0));
    assert_eq!(hint(&[b"1", b"2"]), MalformedOrOverflow);
    for invalid in [
        "+1",
        "9007199254741",
        "1.0",
        "Sat, 19 Sep 2026 09:00:00 +0000",
        "",
    ] {
        assert_eq!(hint(&[invalid.as_bytes()]), MalformedOrOverflow);
    }
    assert_eq!(
        RetryHint::from_problem(429, Some(&body)),
        MalformedOrOverflow
    );
    assert_eq!(RetryHint::from_problem(503, None), Absent);
}
