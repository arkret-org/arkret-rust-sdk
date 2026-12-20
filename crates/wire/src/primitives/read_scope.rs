use super::*;

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
#[cfg_attr(feature = "openapi", derive(salvo_oapi::ToSchema))]
pub enum ReadScopeKind {
    Realm,
    Space,
    Strand,
    Thread,
    Message,
}

impl ReadScopeKind {
    pub fn as_str(&self) -> &'static str {
        match self {
            Self::Realm => "realm",
            Self::Space => "space",
            Self::Strand => "strand",
            Self::Thread => "thread",
            Self::Message => "message",
        }
    }

    /// Read-scope kinds valid for a `ak.read_cursor` object
    /// (`read-cursor.schema.json`: realm/space/strand/thread).
    pub fn valid_for_read_cursor(&self) -> bool {
        matches!(
            self,
            Self::Realm | Self::Space | Self::Strand | Self::Thread
        )
    }

    /// Read-scope kinds valid for a `ak.read_receipt` object
    /// (`read-receipt.schema.json`: realm/strand/thread/message).
    pub fn valid_for_read_receipt(&self) -> bool {
        matches!(
            self,
            Self::Realm | Self::Strand | Self::Thread | Self::Message
        )
    }
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(try_from = "ReadCursorScopeWire")]
#[cfg_attr(feature = "openapi", derive(salvo_oapi::ToSchema))]
pub struct ReadCursorScope {
    pub kind: ReadScopeKind,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub container_ref: Option<String>,
    #[serde(rename = "track_name", skip_serializing_if = "Option::is_none")]
    pub track: Option<String>,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
pub(super) struct ReadCursorScopeWire {
    pub(super) kind: ReadScopeKind,
    #[serde(
        default,
        deserialize_with = "crate::serde_helpers::deserialize_non_null_optional"
    )]
    pub(super) container_ref: Option<String>,
    #[serde(
        default,
        deserialize_with = "crate::serde_helpers::deserialize_non_null_optional"
    )]
    pub(super) track_name: Option<String>,
}

impl TryFrom<ReadCursorScopeWire> for ReadCursorScope {
    type Error = WireError;

    fn try_from(value: ReadCursorScopeWire) -> Result<Self> {
        let scope = Self {
            kind: value.kind,
            container_ref: value.container_ref,
            track: value.track_name,
        };
        scope.validate()?;
        Ok(scope)
    }
}

impl ReadCursorScope {
    pub fn realm() -> Self {
        Self {
            kind: ReadScopeKind::Realm,
            container_ref: None,
            track: None,
        }
    }

    pub fn strand(strand_id: impl Into<String>, track: Option<impl Into<String>>) -> Self {
        Self {
            kind: ReadScopeKind::Strand,
            container_ref: Some(strand_id.into()),
            track: track.map(Into::into),
        }
    }

    pub fn thread(thread_id: impl Into<String>) -> Self {
        Self {
            kind: ReadScopeKind::Thread,
            container_ref: Some(thread_id.into()),
            track: None,
        }
    }

    pub fn space(space_id: impl Into<String>) -> Self {
        Self {
            kind: ReadScopeKind::Space,
            container_ref: Some(space_id.into()),
            track: None,
        }
    }

    pub fn validate(&self) -> Result<()> {
        if !self.kind.valid_for_read_cursor() {
            return Err(WireError::Protocol(format!(
                "read_scope kind '{}' is not valid for read cursors",
                self.kind.as_str()
            )));
        }
        if self.kind == ReadScopeKind::Realm {
            if self.container_ref.is_some() {
                return Err(WireError::Protocol(
                    "read_scope.container_ref must be omitted when kind is realm".to_owned(),
                ));
            }
            if self.track.is_some() {
                return Err(WireError::Protocol(
                    "read_scope.track_name must be omitted when kind is realm".to_owned(),
                ));
            }
        } else {
            let reference = self.container_ref.as_deref().unwrap_or_default();
            let valid = match self.kind {
                ReadScopeKind::Strand => StrandId::new(reference).is_ok(),
                ReadScopeKind::Space => SpaceId::new(reference).is_ok(),
                ReadScopeKind::Thread => MessageId::new(reference).is_ok(),
                _ => false,
            };
            if !valid {
                return Err(WireError::Protocol(
                    "read_scope.container_ref must identify an object of the selected kind".into(),
                ));
            }
        }

        match self.kind {
            ReadScopeKind::Strand => {
                if let Some(track) = self.track.as_deref() {
                    validate_read_scope_track(track)?;
                }
            }
            _ if self.track.is_some() => {
                return Err(WireError::Protocol(
                    "read_scope.track_name is only valid when kind is strand".to_owned(),
                ));
            }
            _ => {}
        }

        Ok(())
    }
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ReadReceiptScope {
    pub kind: ReadScopeKind,
    pub object_ref: Option<String>,
    pub track: Option<String>,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub(super) enum ReadReceiptTrackScope {
    All,
}

#[derive(Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub(super) struct ReadReceiptScopeWire {
    pub(super) kind: ReadScopeKind,
    #[serde(
        default,
        skip_serializing_if = "Option::is_none",
        deserialize_with = "crate::serde_helpers::deserialize_non_null_optional"
    )]
    pub(super) object_ref: Option<String>,
    #[serde(
        default,
        skip_serializing_if = "Option::is_none",
        deserialize_with = "crate::serde_helpers::deserialize_non_null_optional"
    )]
    pub(super) track_name: Option<String>,
    #[serde(
        default,
        skip_serializing_if = "Option::is_none",
        deserialize_with = "crate::serde_helpers::deserialize_non_null_optional"
    )]
    pub(super) track_scope: Option<ReadReceiptTrackScope>,
}

impl Serialize for ReadReceiptScope {
    fn serialize<S: serde::Serializer>(
        &self,
        serializer: S,
    ) -> std::result::Result<S::Ok, S::Error> {
        self.validate().map_err(serde::ser::Error::custom)?;
        ReadReceiptScopeWire {
            kind: self.kind.clone(),
            object_ref: self.object_ref.clone(),
            track_name: self.track.clone(),
            track_scope: (self.kind == ReadScopeKind::Strand && self.track.is_none())
                .then_some(ReadReceiptTrackScope::All),
        }
        .serialize(serializer)
    }
}

impl<'de> Deserialize<'de> for ReadReceiptScope {
    fn deserialize<D: serde::Deserializer<'de>>(
        deserializer: D,
    ) -> std::result::Result<Self, D::Error> {
        let wire = ReadReceiptScopeWire::deserialize(deserializer)?;
        if (wire.kind == ReadScopeKind::Strand
            && wire.track_name.is_some() == wire.track_scope.is_some())
            || (wire.kind != ReadScopeKind::Strand && wire.track_scope.is_some())
        {
            return Err(serde::de::Error::custom(
                "read scope must select one strand track or track_scope=all",
            ));
        }
        let scope = Self {
            kind: wire.kind,
            object_ref: wire.object_ref,
            track: wire.track_name,
        };
        scope.validate().map_err(serde::de::Error::custom)?;
        Ok(scope)
    }
}

impl ReadReceiptScope {
    pub fn realm() -> Self {
        Self {
            kind: ReadScopeKind::Realm,
            object_ref: None,
            track: None,
        }
    }

    pub fn strand(strand_id: impl Into<String>, track: Option<impl Into<String>>) -> Self {
        Self {
            kind: ReadScopeKind::Strand,
            object_ref: Some(strand_id.into()),
            track: track.map(Into::into),
        }
    }

    pub fn thread(thread_id: impl Into<String>) -> Self {
        Self {
            kind: ReadScopeKind::Thread,
            object_ref: Some(thread_id.into()),
            track: None,
        }
    }

    pub fn message(message_id: impl Into<String>) -> Self {
        Self {
            kind: ReadScopeKind::Message,
            object_ref: Some(message_id.into()),
            track: None,
        }
    }

    pub fn validate(&self) -> Result<()> {
        if !self.kind.valid_for_read_receipt() {
            return Err(WireError::Protocol(format!(
                "read_scope kind '{}' is not valid for read receipts",
                self.kind.as_str()
            )));
        }
        if self.kind == ReadScopeKind::Realm {
            if self.object_ref.is_some() {
                return Err(WireError::Protocol(
                    "read_scope.object_ref must be omitted when kind is realm".to_owned(),
                ));
            }
            if self.track.is_some() {
                return Err(WireError::Protocol(
                    "read_scope.track_name must be omitted when kind is realm".to_owned(),
                ));
            }
        } else {
            let object_ref = self.object_ref.as_deref().ok_or_else(|| {
                WireError::Protocol(
                    "read_scope.object_ref is required when kind is not realm".into(),
                )
            })?;
            let valid = match self.kind {
                ReadScopeKind::Strand => StrandId::new(object_ref).is_ok(),
                ReadScopeKind::Thread | ReadScopeKind::Message => {
                    MessageId::new(object_ref).is_ok()
                }
                _ => false,
            };
            if !valid {
                return Err(WireError::Protocol(
                    "read_scope.object_ref must identify an object of the selected kind".into(),
                ));
            }
        }

        match self.kind {
            ReadScopeKind::Strand => {
                if let Some(track) = self.track.as_deref() {
                    validate_read_scope_track(track)?;
                }
            }
            _ if self.track.is_some() => {
                return Err(WireError::Protocol(
                    "read_scope.track_name is only valid when kind is strand".to_owned(),
                ));
            }
            _ => {}
        }
        Ok(())
    }
}

pub(super) fn validate_read_scope_track(track: &str) -> Result<()> {
    let mut bytes = track.bytes();
    let Some(first) = bytes.next() else {
        return Err(WireError::Protocol(
            "read_scope.track_name must not be empty".to_owned(),
        ));
    };
    if !first.is_ascii_lowercase() {
        return Err(WireError::Protocol(format!(
            "invalid read_scope.track_name '{track}'"
        )));
    }
    if track.len() > 64
        || !bytes.all(|byte| byte.is_ascii_lowercase() || byte.is_ascii_digit() || byte == b'_')
    {
        return Err(WireError::Protocol(format!(
            "invalid read_scope.track_name '{track}'"
        )));
    }
    Ok(())
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum OperationKind {
    Create,
    Update,
    Delete,
    Redact,
    Grant,
    Revoke,
    RealmStateSnapshotRef,
    Move,
    Reorder,
    Rebalance,
    Link,
    Unlink,
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum SortDirection {
    Asc,
    Desc,
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum NullsOrder {
    First,
    Last,
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum FilterOperator {
    Eq,
    Neq,
    In,
    NotIn,
    Lt,
    Lte,
    Gt,
    Gte,
    Contains,
    Exists,
    Prefix,
    FullText,
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum RelationDirection {
    Out,
    In,
    Both,
}
