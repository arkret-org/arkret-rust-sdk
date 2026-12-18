use arkret_canonical::serde_helpers::optional_canonical_timestamp;
use arkret_identifiers::{DidCoreId, EventId, RealmId};
use arkret_models_identity::handle::Handle;
use arkret_models_identity::{HandleClaim, RouteAssistance, ServiceResolutionCarrier};
use arkret_models_kernel::governance::invite_addressing::PrincipalLocator;
use chrono::{DateTime, Utc};
use serde::{Deserialize, Serialize};

use crate::contact_operations::ContactPeer;

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct PeerContactAddress {
    pub recipient: ContactPeer,
    pub service_resolution: ServiceResolutionCarrier,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub route_assistance: Option<RouteAssistance>,
}

impl PeerContactAddress {
    pub const RECIPIENT_SERVICE_KIND: &'static str = "station";

    pub fn for_recipient(
        recipient: ContactPeer,
        service_resolution: ServiceResolutionCarrier,
    ) -> Self {
        Self {
            recipient,
            service_resolution,
            route_assistance: None,
        }
    }

    pub fn delivery_station_id(&self) -> &DidCoreId {
        self.recipient.delivery_station_id()
    }

    /// Validate transport shape and exact stable service binding only.
    ///
    /// A carrier URL, route-assistance notice, or mirror hint is discovery
    /// material, never authorization. Consumers must independently verify the
    /// fetched/supplied signed resolution record before routing.
    pub fn validate_shape(&self) -> arkret_wire::Result<()> {
        let delivery_station_id = self.delivery_station_id();
        self.service_resolution
            .validate_shape(delivery_station_id)?;
        if let ServiceResolutionCarrier::Inline { inline } = &self.service_resolution {
            let projected =
                arkret_wire::project_did_to_core_id(&inline.normalized_did_document.id)?;
            if projected != *delivery_station_id
                || inline.service_kind != Self::RECIPIENT_SERVICE_KIND
            {
                return Err(arkret_wire::WireError::Protocol(
                    "Contact inline service resolution does not bind the recipient Station"
                        .to_owned(),
                ));
            }
        }
        if let Some(route_assistance) = &self.route_assistance {
            route_assistance.validate_shape()?;
        }
        Ok(())
    }
}

/// Current Contact introduction evidence. Contact acceptance is directional
/// and is not coupled to a Consent grant.
#[derive(Clone, Debug, PartialEq, Serialize, Deserialize)]
#[serde(tag = "kind", rename_all = "snake_case", deny_unknown_fields)]
#[cfg_attr(feature = "openapi", derive(salvo_oapi::ToSchema))]
#[allow(clippy::large_enum_variant)]
pub enum ContactIntroductionEvidence {
    LocatorRef {
        principal_locator: PrincipalLocator,
    },
    SharedRealm {
        realm_id: RealmId,
        #[serde(rename = "requester_member_event_id")]
        requester_member_ref: EventId,
        #[serde(rename = "target_member_event_id")]
        target_member_ref: EventId,
    },
    HandleClaim {
        #[cfg_attr(feature = "openapi", salvo(schema(value_type = serde_json::Value)))]
        handle: Handle,
        #[cfg_attr(feature = "openapi", salvo(schema(value_type = serde_json::Value)))]
        handle_claim: Box<HandleClaim>,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        resolved_by: Option<DidCoreId>,
        #[serde(
            default,
            skip_serializing_if = "Option::is_none",
            with = "optional_canonical_timestamp"
        )]
        resolved_at: Option<DateTime<Utc>>,
    },
    SameStation,
    ExplicitAddress,
}
