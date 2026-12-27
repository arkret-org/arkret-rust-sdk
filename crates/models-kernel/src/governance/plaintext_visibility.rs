use arkret_wire::{DidCoreId, PlaintextDataClassKind, ServiceKind, WireError};
use serde::{Deserialize, Serialize};

/// Registered service roles allowed in `plaintext_visible_services`
/// (`event-payload.schema.json#/$defs/realm_settings/properties/plaintext_visible_services/items/
/// properties/service_kind`).
#[cfg_attr(feature = "openapi", derive(salvo_oapi::ToSchema))]
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum PlaintextVisibleServiceKind {
    AppletService,
    BlobNode,
    DirectoryService,
    MediaService,
    PushGateway,
    Station,
}

impl PlaintextVisibleServiceKind {
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::AppletService => "applet_service",
            Self::BlobNode => "blob_node",
            Self::DirectoryService => "directory_service",
            Self::MediaService => "media_service",
            Self::PushGateway => "push_gateway",
            Self::Station => "station",
        }
    }

    pub const fn as_service_kind(self) -> ServiceKind {
        match self {
            Self::AppletService => ServiceKind::AppletService,
            Self::BlobNode => ServiceKind::BlobNode,
            Self::DirectoryService => ServiceKind::DirectoryService,
            Self::MediaService => ServiceKind::MediaService,
            Self::PushGateway => ServiceKind::PushGateway,
            Self::Station => ServiceKind::Station,
        }
    }
}

impl From<PlaintextVisibleServiceKind> for ServiceKind {
    fn from(kind: PlaintextVisibleServiceKind) -> Self {
        kind.as_service_kind()
    }
}

impl TryFrom<ServiceKind> for PlaintextVisibleServiceKind {
    type Error = WireError;

    fn try_from(kind: ServiceKind) -> Result<Self, Self::Error> {
        match kind {
            ServiceKind::AppletService => Ok(Self::AppletService),
            ServiceKind::BlobNode => Ok(Self::BlobNode),
            ServiceKind::DirectoryService => Ok(Self::DirectoryService),
            ServiceKind::MediaService => Ok(Self::MediaService),
            ServiceKind::PushGateway => Ok(Self::PushGateway),
            ServiceKind::Station => Ok(Self::Station),
            ServiceKind::MimiProviderFacade => Err(WireError::Protocol(
                "mimi_provider_facade is not permitted in plaintext_visible_services".into(),
            )),
        }
    }
}

/// Exposure level at
/// `event-payload.schema.json#/$defs/realm_settings/properties/plaintext_visible_services/items/
/// properties/visibility`.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum PlaintextServiceVisibility {
    PrivatePlaintext,
    DerivedPlaintext,
}

/// One declared plaintext-visible service
/// (`event-payload.schema.json#/$defs/realm_settings/properties/plaintext_visible_services/items`).
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct PlaintextVisibleService {
    pub service_id: DidCoreId,
    pub service_kind: PlaintextVisibleServiceKind,
    pub purposes: Vec<String>,
    pub data_classes: Vec<PlaintextDataClassKind>,
    pub visibility: PlaintextServiceVisibility,
    #[serde(
        default,
        skip_serializing_if = "Option::is_none",
        with = "arkret_canonical::serde_helpers::non_null_optional_canonical_timestamp"
    )]
    pub expires_at: Option<arkret_canonical::Timestamp>,
}

impl PlaintextVisibleService {
    pub fn new(
        service_id: DidCoreId,
        service_kind: PlaintextVisibleServiceKind,
        data_classes: Vec<PlaintextDataClassKind>,
        purposes: Vec<String>,
        visibility: PlaintextServiceVisibility,
    ) -> Self {
        Self {
            service_id,
            service_kind,
            data_classes,
            purposes,
            visibility,
            expires_at: None,
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn absent_expiry_is_omitted_and_explicit_null_is_invalid() {
        let service = PlaintextVisibleService::new(
            DidCoreId::new("ak:did_core:web:station.example").unwrap(),
            PlaintextVisibleServiceKind::Station,
            Vec::new(),
            Vec::new(),
            PlaintextServiceVisibility::PrivatePlaintext,
        );
        let mut value = serde_json::to_value(&service).unwrap();
        assert!(value.get("expires_at").is_none());
        assert_eq!(
            serde_json::from_value::<PlaintextVisibleService>(value.clone()).unwrap(),
            service
        );
        value["expires_at"] = serde_json::Value::Null;
        assert!(serde_json::from_value::<PlaintextVisibleService>(value).is_err());
    }
}
