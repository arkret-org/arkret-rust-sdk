//! Reads contracts within the authority commit wire domain.

use super::*;

#[derive(Clone, Debug, PartialEq, Serialize, Deserialize)]
#[serde(untagged)]
pub enum AuthoritySubmitRequestBody {
    Event(EventAdmissionSubmission),
    MlsCommit(MlsCommitSubmission),
}

impl AuthoritySubmitRequestBody {
    pub fn validate(&self) -> Result<()> {
        match self {
            Self::Event(submission) => {
                submission.validate_initial_admission()?;
                if submission.event.kind == crate::EventKind::MlsGenesis
                    && submission.mls_group_state_material.is_none()
                {
                    return Err(WireError::ProtocolCode {
                        code: crate::ErrorCode::SchemaViolation,
                        message: "MLS Genesis requires inline public material".into(),
                    });
                }
                if submission.event.kind == crate::EventKind::MlsCommit {
                    return Err(WireError::ProtocolCode {
                        code: crate::ErrorCode::SchemaViolation,
                        message: "first MLS admission requires the complete MlsCommitSubmission"
                            .to_owned(),
                    });
                }
                Ok(())
            }
            Self::MlsCommit(submission) => {
                submission
                    .mls_group_state_material
                    .as_ref()
                    .ok_or_else(|| WireError::ProtocolCode {
                        code: crate::ErrorCode::SchemaViolation,
                        message: "MLS Commit requires inline public material".into(),
                    })?
                    .validate()?;
                submission.validate()
            }
        }
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum AuthorityCommitStatus {
    Committed,
    Duplicate,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum AuthorityRejectionStatus {
    Rejected,
    RetryableUnavailable,
}

#[derive(Clone, Debug, PartialEq, Serialize, Deserialize)]
#[serde(untagged, deny_unknown_fields)]
#[allow(clippy::large_enum_variant)]
pub enum AuthoritySubmitResponseBody {
    Accepted {
        status: AuthorityCommitStatus,
        commit: StreamCommit,
    },
    Rejected {
        status: AuthorityRejectionStatus,
        reason_code: String,
    },
}

impl AuthoritySubmitResponseBody {
    pub fn validate_shape(&self) -> Result<()> {
        match self {
            Self::Accepted { commit, .. } => commit.validate_shape(),
            Self::Rejected { reason_code, .. } if !reason_code.is_empty() => Ok(()),
            Self::Rejected { .. } => Err(WireError::Protocol(
                "authority rejection requires a non-empty reason_code".to_owned(),
            )),
        }
    }

    pub fn validate_for_request(&self, request: &AuthoritySubmitRequestBody) -> Result<()> {
        request.validate()?;
        self.validate_shape()?;
        let event = match request {
            AuthoritySubmitRequestBody::Event(submission) => &submission.event,
            AuthoritySubmitRequestBody::MlsCommit(submission) => &submission.commit_event,
        };
        if let Self::Accepted { commit, .. } = self {
            let expected_stream = event.stream_ref()?;
            if commit.stream_ref != expected_stream || commit.event_ref != event.event_id {
                return Err(WireError::Protocol(
                    "authority submit outcome does not commit the submitted Event in its scope stream"
                        .to_owned(),
                ));
            }
        }
        Ok(())
    }
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct StreamScanRequestBody {
    pub stream_ref: StreamRef,
    pub direction: StreamScanDirection,
    pub limit: u16,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum StreamScanDirection {
    After(Option<u64>),
    Before(Option<u64>),
}

impl Serialize for StreamScanRequestBody {
    fn serialize<S>(&self, serializer: S) -> std::result::Result<S::Ok, S::Error>
    where
        S: Serializer,
    {
        let mut map = serializer.serialize_map(Some(3))?;
        map.serialize_entry("stream_ref", &self.stream_ref)?;
        match self.direction {
            StreamScanDirection::After(position) => {
                map.serialize_entry("after_position", &position)?
            }
            StreamScanDirection::Before(position) => {
                map.serialize_entry("before_position", &position)?
            }
        }
        map.serialize_entry("limit", &self.limit)?;
        map.end()
    }
}

impl<'de> Deserialize<'de> for StreamScanRequestBody {
    fn deserialize<D>(deserializer: D) -> std::result::Result<Self, D::Error>
    where
        D: Deserializer<'de>,
    {
        use serde::de::Error as _;
        #[derive(Deserialize)]
        #[serde(deny_unknown_fields)]
        struct Raw {
            stream_ref: StreamRef,
            #[serde(default)]
            after_position: Option<Value>,
            #[serde(default)]
            before_position: Option<Value>,
            limit: u16,
        }
        let value = Value::deserialize(deserializer)?;
        let object = value
            .as_object()
            .ok_or_else(|| D::Error::custom("stream scan request must be an object"))?;
        let has_after = object.contains_key("after_position");
        let has_before = object.contains_key("before_position");
        if has_after == has_before {
            return Err(D::Error::custom(
                "stream scan requires exactly one position direction",
            ));
        }
        let raw: Raw = serde_json::from_value(value).map_err(D::Error::custom)?;
        let parse_position = |value: Option<Value>| -> std::result::Result<Option<u64>, D::Error> {
            match value {
                None | Some(Value::Null) => Ok(None),
                Some(value) => serde_json::from_value::<u64>(value)
                    .map(Some)
                    .map_err(D::Error::custom),
            }
        };
        let direction = if has_after {
            StreamScanDirection::After(parse_position(raw.after_position)?)
        } else {
            StreamScanDirection::Before(parse_position(raw.before_position)?)
        };
        Ok(Self {
            stream_ref: raw.stream_ref,
            direction,
            limit: raw.limit,
        })
    }
}

impl StreamScanRequestBody {
    pub fn validate(&self) -> Result<()> {
        if !(1..=1000).contains(&self.limit) {
            return Err(WireError::Protocol(
                "stream scan limit must be in 1..=1000".to_owned(),
            ));
        }
        Ok(())
    }
}

#[cfg_attr(feature = "openapi", derive(salvo_oapi::ToSchema))]
#[derive(Clone, Debug, PartialEq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
#[cfg_attr(
    feature = "openapi",
    salvo(schema(name = "arkret_wire.authority_commit.CommittedEventFullView"))
)]
pub struct CommittedEventFullView {
    pub commit: StreamCommit,
    #[cfg_attr(feature = "openapi", salvo(schema(value_type = serde_json::Value)))]
    pub event: Event,
}

impl CommittedEventFullView {
    pub fn validate_shape(&self) -> Result<()> {
        self.commit.validate_shape()?;
        let expected_stream = self.event.stream_ref()?;
        if self.commit.stream_ref != expected_stream || self.commit.event_ref != self.event.event_id
        {
            return Err(WireError::Protocol(
                "committed Event view must bind the exact Event and its independent scope stream"
                    .to_owned(),
            ));
        }
        Ok(())
    }
}

#[cfg_attr(feature = "openapi", derive(salvo_oapi::ToSchema))]
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
#[cfg_attr(
    feature = "openapi",
    salvo(schema(name = "arkret_wire.authority_commit.EventDisclosureStatus"))
)]
pub enum EventDisclosureStatus {
    Withheld,
}

#[cfg_attr(feature = "openapi", derive(salvo_oapi::ToSchema))]
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
#[cfg_attr(
    feature = "openapi",
    salvo(schema(name = "arkret_wire.authority_commit.EventDisclosure"))
)]
pub struct EventDisclosure {
    pub status: EventDisclosureStatus,
}

#[cfg_attr(feature = "openapi", derive(salvo_oapi::ToSchema))]
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
#[cfg_attr(
    feature = "openapi",
    salvo(schema(name = "arkret_wire.authority_commit.CommittedEventWithheldView"))
)]
pub struct CommittedEventWithheldView {
    pub commit: StreamCommit,
    pub event_disclosure: EventDisclosure,
}

#[cfg_attr(feature = "openapi", derive(salvo_oapi::ToSchema))]
#[derive(Clone, Debug, PartialEq, Serialize, Deserialize)]
#[serde(untagged)]
#[allow(clippy::large_enum_variant)]
#[cfg_attr(
    feature = "openapi",
    salvo(schema(name = "arkret_wire.authority_commit.CommittedEventView"))
)]
pub enum CommittedEventView {
    Full(CommittedEventFullView),
    Withheld(CommittedEventWithheldView),
}

impl CommittedEventView {
    pub fn validate_shape(&self) -> Result<()> {
        match self {
            Self::Full(view) => view.validate_shape(),
            Self::Withheld(view) => view.commit.validate_shape(),
        }
    }

    #[must_use]
    pub fn commit(&self) -> &StreamCommit {
        match self {
            Self::Full(view) => &view.commit,
            Self::Withheld(view) => &view.commit,
        }
    }

    /// Scope of the disclosed resource, derived from its commit stream.
    /// This structural projection does not authenticate or authorize the source.
    pub fn disclosure_scope(&self) -> Result<ScopeRef> {
        self.validate_shape()?;
        Ok(self.commit().stream_ref.scope_ref())
    }

    /// Narrow an already authorized audience to one exact data scope. Never
    /// promote withheld bytes; retain the exact Commit when only its stream is
    /// in scope. Other scopes yield no result rather than a partial Full Event.
    pub fn into_effective_scope(self, scope: &ScopeRef) -> Result<Option<Self>> {
        Ok((self.disclosure_scope()? == *scope).then_some(self))
    }

    #[must_use]
    pub fn reducer_input(&self) -> Option<&Event> {
        match self {
            Self::Full(view) => Some(&view.event),
            Self::Withheld(_) => None,
        }
    }
}

/// Public and private coordinates frozen at the original managed admission cut.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
#[cfg_attr(feature = "openapi", derive(salvo_oapi::ToSchema))]
#[cfg_attr(
    feature = "openapi",
    salvo(schema(name = "arkret_wire.authority_commit.AppletAdmission"))
)]
pub struct AppletAdmission {
    pub applet_id: AppletId,
    pub service_id: DidCoreId,
    pub registration_instance_event_ref: EventId,
    pub registration_commit_ref: CommittedEventRef,
    pub parent_grant_commit_ref: CommittedEventRef,
    #[serde(
        default,
        skip_serializing_if = "Option::is_none",
        deserialize_with = "arkret_canonical::serde_helpers::deserialize_non_null_optional"
    )]
    pub child_grant_commit_ref: Option<CommittedEventRef>,
    pub actor_role: AppletAdmissionRole,
    pub actor_create_commit_ref: CommittedEventRef,
    pub manager_commit_ref: CommittedEventRef,
    pub actor_status_commit_ref: CommittedEventRef,
    pub device_authorize_commit_ref: CommittedEventRef,
    pub unique_scope_gateway: bool,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
#[cfg_attr(feature = "openapi", derive(salvo_oapi::ToSchema))]
#[cfg_attr(
    feature = "openapi",
    salvo(schema(name = "arkret_wire.authority_commit.AppletAdmissionRole"))
)]
pub enum AppletAdmissionRole {
    Bot,
}

/// No external user mapping or mapping digest is disclosed to replicas.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
#[cfg_attr(feature = "openapi", derive(salvo_oapi::ToSchema))]
#[cfg_attr(
    feature = "openapi",
    salvo(schema(name = "arkret_wire.authority_commit.GhostBinding"))
)]
pub struct GhostBinding {
    pub realm_ghost_id: crate::RealmGhostId,
    pub ghost_create_commit_ref: CommittedEventRef,
    pub ghost_status_commit_ref: CommittedEventRef,
    #[serde(with = "crate::applet_protocol")]
    pub protocol: String,
    #[serde(deserialize_with = "crate::deserialize_bounded_non_typed_identifier")]
    pub external_instance_id: String,
}

/// Closed reference used when another service must verify an exact committed
/// Event without scanning or trusting a caller-supplied Event alone.
#[derive(Clone, Debug, PartialEq, Eq, PartialOrd, Ord, Serialize, Deserialize)]
#[cfg_attr(feature = "openapi", derive(salvo_oapi::ToSchema))]
#[serde(deny_unknown_fields)]
#[cfg_attr(
    feature = "openapi",
    salvo(schema(name = "arkret_wire.authority_commit.CommittedEventRef"))
)]
pub struct CommittedEventRef {
    pub event_id: EventId,
    pub commit_id: StreamCommitId,
    pub stream_ref: StreamRef,
    #[serde(with = "arkret_canonical::serde_helpers::json_safe_u64")]
    pub stream_position: u64,
}

impl CommittedEventRef {
    pub fn matches(&self, item: &CommittedEventView) -> bool {
        let commit = item.commit();
        item.validate_shape().is_ok()
            && self.event_id == commit.event_ref
            && self.commit_id == commit.commit_id
            && self.stream_ref == commit.stream_ref
            && self.stream_position == commit.stream_position
    }
}

#[derive(Clone, Debug, PartialEq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct StreamScanResponseBody {
    pub committed_events: Vec<CommittedEventView>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    #[serde(deserialize_with = "arkret_canonical::serde_helpers::deserialize_non_null_optional")]
    pub readable_floor: Option<ReadableFloor>,
    pub truncated: bool,
    #[serde(
        default,
        skip_serializing_if = "Vec::is_empty",
        deserialize_with = "crate::deserialize_endpoint_auth_bundles"
    )]
    pub endpoint_auth_bundles: Vec<crate::EndpointAuthBundleEntry>,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum ReadableFloorReason {
    StreamStart,
    MembershipJoin,
    HistoryAccessPolicy,
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ReadableFloor {
    pub oldest_position: u64,
    pub floor_commit_id: StreamCommitId,
    #[serde(rename = "floor_reason_code")]
    pub floor_reason: ReadableFloorReason,
}

impl StreamScanResponseBody {
    /// Additional scope narrowing after the caller proved the actual requested
    /// stream and member interval. Empty pages carry no structural scope proof.
    pub fn into_effective_scope(mut self, scope: &ScopeRef) -> Result<Option<Self>> {
        let mut events = Vec::with_capacity(self.committed_events.len());
        for event in self.committed_events {
            let Some(event) = event.into_effective_scope(scope)? else {
                return Ok(None);
            };
            events.push(event);
        }
        self.committed_events = events;
        Ok(Some(self))
    }

    pub fn validate_for_request(&self, request: &StreamScanRequestBody) -> Result<()> {
        request.validate()?;
        if self.committed_events.len() > usize::from(request.limit) {
            return Err(WireError::Protocol(
                "stream scan returned more items than requested".to_owned(),
            ));
        }
        if self.committed_events.is_empty() && self.truncated {
            return Err(WireError::Protocol(
                "empty stream scan cannot be truncated".to_owned(),
            ));
        }
        if self.readable_floor.as_ref().is_some_and(|floor| {
            (floor.floor_reason == ReadableFloorReason::StreamStart) != (floor.oldest_position == 0)
        }) {
            return Err(WireError::Protocol(
                "stream scan floor reason does not match its position".to_owned(),
            ));
        }
        for item in &self.committed_events {
            item.validate_shape()?;
            if item.commit().stream_ref != request.stream_ref {
                return Err(WireError::Protocol(
                    "stream scan item does not belong to the requested stream".to_owned(),
                ));
            }
        }
        if let Some(first) = self.committed_events.first() {
            match request.direction {
                StreamScanDirection::After(Some(position)) => {
                    let next = position.checked_add(1);
                    let starts_at_floor = self.readable_floor.as_ref().is_some_and(|floor| {
                        position < floor.oldest_position
                            && first.commit().stream_position == floor.oldest_position
                    });
                    if next != Some(first.commit().stream_position) && !starts_at_floor {
                        if let Some(expected) = next
                            && first.commit().stream_position > expected
                        {
                            return Err(WireError::StreamPositionGap {
                                stream_ref: request.stream_ref.clone(),
                                expected,
                                actual: first.commit().stream_position,
                            });
                        }
                        return Err(WireError::Protocol(
                            "after_position scan skipped or repeated a readable position"
                                .to_owned(),
                        ));
                    }
                }
                StreamScanDirection::Before(Some(position))
                    if first.commit().stream_position >= position =>
                {
                    return Err(WireError::Protocol(
                        "before_position scan returned a newer position".to_owned(),
                    ));
                }
                StreamScanDirection::After(None)
                    if self.readable_floor.as_ref().is_none_or(|floor| {
                        first.commit().stream_position != floor.oldest_position
                    }) =>
                {
                    return Err(WireError::Protocol(
                        "after_position null scan must start at readable floor".to_owned(),
                    ));
                }
                _ => {}
            }
        }
        for pair in self.committed_events.windows(2) {
            match request.direction {
                StreamScanDirection::After(_) => {
                    pair[1].commit().validate_successor_of(pair[0].commit())?
                }
                StreamScanDirection::Before(_) => {
                    pair[0].commit().validate_successor_of(pair[1].commit())?
                }
            }
        }
        if let Some(floor) = &self.readable_floor {
            for item in &self.committed_events {
                let commit = item.commit();
                if commit.stream_position < floor.oldest_position
                    || (commit.stream_position == floor.oldest_position
                        && commit.commit_id != floor.floor_commit_id)
                {
                    return Err(WireError::Protocol(
                        "stream scan row conflicts with readable floor".to_owned(),
                    ));
                }
            }
        }
        if let StreamScanDirection::Before(_) = request.direction
            && let Some(last) = self.committed_events.last()
        {
            if self.truncated
                && self
                    .readable_floor
                    .as_ref()
                    .is_some_and(|floor| last.commit().stream_position == floor.oldest_position)
            {
                return Err(WireError::Protocol(
                    "before_position scan cannot truncate at readable floor".to_owned(),
                ));
            }
            if !self.truncated
                && self
                    .readable_floor
                    .as_ref()
                    .is_none_or(|floor| last.commit().stream_position != floor.oldest_position)
            {
                return Err(WireError::Protocol(
                    "before_position scan reached floor without its anchor".to_owned(),
                ));
            }
        }
        Ok(())
    }
}

/// Maximum rows in one `ak.self.realm_stream.read.list.v1` page.
pub const REALM_STREAM_LIST_MAX_ITEMS: usize = 500;

#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum RealmStreamKind {
    Realm,
    RealmControl,
}

impl RealmStreamView {
    pub fn stream_ref(&self, realm: &RealmId) -> StreamRef {
        match self.stream_kind {
            RealmStreamKind::Realm => StreamRef::Realm {
                realm_id: realm.clone(),
            },
            RealmStreamKind::RealmControl => StreamRef::RealmControl {
                realm_id: realm.clone(),
            },
        }
    }
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct SnapshotHeadRequestBody {
    pub stream_ref: StreamRef,
    #[serde(
        default,
        skip_serializing_if = "Option::is_none",
        deserialize_with = "crate::serde_helpers::deserialize_non_null_optional"
    )]
    pub include_authority_signatures: Option<bool>,
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct EffectiveGrantsRequestBody {
    pub realm_id: RealmId,
    #[serde(
        default,
        skip_serializing_if = "Option::is_none",
        deserialize_with = "crate::serde_helpers::deserialize_non_null_optional"
    )]
    pub subject_actor_id: Option<ActorId>,
    #[serde(
        default,
        skip_serializing_if = "Option::is_none",
        with = "arkret_canonical::serde_helpers::non_null_optional_canonical_timestamp"
    )]
    pub evaluation_at: Option<Timestamp>,
    #[serde(
        default,
        skip_serializing_if = "Option::is_none",
        deserialize_with = "arkret_canonical::serde_helpers::deserialize_non_null_optional"
    )]
    pub cursor: Option<String>,
    #[serde(
        default,
        skip_serializing_if = "Option::is_none",
        deserialize_with = "arkret_canonical::serde_helpers::deserialize_non_null_optional"
    )]
    pub limit: Option<u16>,
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ServiceRegistrationResolveRequestBody {
    #[serde(with = "registered_service")]
    pub service_kind: crate::ServiceKind,
    pub public_base_url: String,
}

impl RealmStreamPage {
    /// Check the page invariants of the closed schema and its operation:
    /// rows belong to the Realm, are strictly ordered by the unsigned bytes of
    /// RFC 8785 JCS(stream_ref), carry an established head, and `has_more`
    /// agrees with the continuation cursor.
    pub fn validate(&self, realm_id: &RealmId) -> Result<()> {
        if self.streams.len() > REALM_STREAM_LIST_MAX_ITEMS {
            return Err(WireError::Protocol(format!(
                "realm stream list carries more than {REALM_STREAM_LIST_MAX_ITEMS} rows"
            )));
        }
        if self.has_more != self.next_cursor.is_some() {
            return Err(WireError::Protocol(
                "realm stream list has_more must agree with next_cursor".to_owned(),
            ));
        }
        if let Some(cursor) = &self.next_cursor {
            let handle = cursor.strip_prefix("ak:cursor:").unwrap_or_default();
            if handle.is_empty()
                || !handle
                    .bytes()
                    .all(|byte| byte.is_ascii_alphanumeric() || byte == b'-' || byte == b'_')
            {
                return Err(WireError::Protocol(
                    "realm stream list next_cursor is not an opaque ak:cursor token".to_owned(),
                ));
            }
        }
        Self::validate_rows(realm_id, &self.streams)
    }

    /// Validate an internal full discovery cut before it is divided into wire
    /// pages. The 500-item wire bound remains enforced by `validate`.
    pub fn validate_rows(realm_id: &RealmId, streams: &[RealmStreamView]) -> Result<()> {
        let mut previous: Option<Vec<u8>> = None;
        for row in streams {
            if row.next_position == 0 {
                return Err(WireError::Protocol(
                    "realm stream list row has no established Commit chain".to_owned(),
                ));
            }
            if let Some(floor) = &row.readable_floor
                && ((floor.floor_reason == ReadableFloorReason::StreamStart)
                    != (floor.oldest_position == 0)
                    || floor.oldest_position >= row.next_position)
            {
                return Err(WireError::Protocol(
                    "realm stream list readable_floor is outside the stream".to_owned(),
                ));
            }
            let key = arkret_canonical::canonical::canonical_json_bytes(&row.stream_ref(realm_id))?;
            if previous.as_ref().is_some_and(|previous| previous >= &key) {
                return Err(WireError::Protocol(
                    "realm stream list rows must be strictly ordered by JCS(stream_ref)".to_owned(),
                ));
            }
            previous = Some(key);
        }
        Ok(())
    }
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct RealmAuthorityBundleRequestBody {
    pub realm_id: RealmId,
    pub nonce: Base64UrlString,
}

impl RealmAuthorityBundleRequestBody {
    pub fn validate(&self) -> Result<()> {
        if self.nonce.as_str().len() != 43
            || !self
                .nonce
                .as_str()
                .bytes()
                .all(|byte| byte.is_ascii_alphanumeric() || matches!(byte, b'-' | b'_'))
        {
            return Err(WireError::Protocol(
                "authority bundle request nonce must contain exactly 43 base64url characters"
                    .to_owned(),
            ));
        }
        Ok(())
    }
}

crate::wire_enum_subset!(
    registered_service,
    crate::ServiceKind,
    Station | IdentityRegistry
);
