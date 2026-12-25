//! Event query request body wire models and the readable row shapes a query
//! answers with.
//!
//! The `arkret` umbrella re-exports these owner-defined shapes at its root.

use arkret_wire::{DidCoreId, WireError};
use serde::{Deserialize, Serialize};

/// Ordering for event query scans.
#[cfg_attr(feature = "openapi", derive(salvo_oapi::ToSchema))]
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum EventsQueryOrder {
    #[default]
    Default,
    Ascending,
    Descending,
}

impl EventsQueryOrder {
    pub fn as_str(self) -> &'static str {
        match self {
            Self::Default => "default",
            Self::Ascending => "ascending",
            Self::Descending => "descending",
        }
    }
}

/// Caller-scoped, non-durable view of one authority-committed shared Event.
///
/// The full branch carries the exact independently signed Event and StreamCommit.
/// The withheld branch carries only the Commit plus a minimal disclosure marker
/// and is never reducer input.
pub use arkret_wire::{
    CommittedEventFullView, CommittedEventView, CommittedEventWithheldView, EventDisclosure,
    EventDisclosureStatus,
};
/// Opaque, stable identifier of one frozen Event fanout target.
///
/// This value deliberately cannot carry a service DID: the grammar is the
/// exact non-enumerating token shape published by
/// `EventDeliveryTargetStatus.delivery_target_key`.
#[derive(Clone, Debug, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize)]
#[serde(transparent)]
#[cfg_attr(feature = "openapi", derive(salvo_oapi::ToSchema))]
pub struct EventDeliveryTargetId(String);

impl EventDeliveryTargetId {
    pub fn new(value: impl Into<String>) -> arkret_wire::Result<Self> {
        let value = value.into();
        let bytes = value.as_bytes();
        let valid = (16..=128).contains(&bytes.len())
            && bytes
                .first()
                .is_some_and(|byte| byte.is_ascii_alphanumeric())
            && bytes
                .iter()
                .skip(1)
                .all(|byte| byte.is_ascii_alphanumeric() || matches!(byte, b'_' | b'-'));
        if !valid {
            return Err(WireError::Protocol(
                "event delivery delivery_target_key must match ^[A-Za-z0-9][A-Za-z0-9_-]{15,127}$"
                    .to_owned(),
            ));
        }
        Ok(Self(value))
    }

    #[must_use]
    pub fn as_str(&self) -> &str {
        &self.0
    }
}

impl TryFrom<String> for EventDeliveryTargetId {
    type Error = WireError;

    fn try_from(value: String) -> arkret_wire::Result<Self> {
        Self::new(value)
    }
}

impl<'de> Deserialize<'de> for EventDeliveryTargetId {
    fn deserialize<D>(deserializer: D) -> Result<Self, D::Error>
    where
        D: serde::Deserializer<'de>,
    {
        Self::new(String::deserialize(deserializer)?).map_err(serde::de::Error::custom)
    }
}

/// Closed lifecycle of one member of an Event's frozen fanout target set.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
#[cfg_attr(feature = "openapi", derive(salvo_oapi::ToSchema))]
pub enum EventDeliveryTargetState {
    PendingRoute,
    PendingDelivery,
    Delivered,
    CancelledAuthorityLost,
}

/// Authorized projection of one frozen Event fanout target.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
#[cfg_attr(feature = "openapi", derive(salvo_oapi::ToSchema))]
pub struct EventDeliveryTargetStatus {
    pub delivery_target_key: EventDeliveryTargetId,
    pub status: EventDeliveryTargetState,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    #[serde(deserialize_with = "arkret_canonical::serde_helpers::deserialize_non_null_optional")]
    pub service_id: Option<DidCoreId>,
}

const MAX_EVENT_DELIVERY_TARGETS: usize = 1000;

fn validate_event_delivery_targets(
    targets: &[EventDeliveryTargetStatus],
) -> arkret_wire::Result<()> {
    if targets.len() > MAX_EVENT_DELIVERY_TARGETS {
        return Err(WireError::Protocol(
            "event delivery status exceeds 1000 frozen targets".to_owned(),
        ));
    }
    if targets
        .windows(2)
        .any(|rows| rows[0].delivery_target_key >= rows[1].delivery_target_key)
    {
        return Err(WireError::Protocol(
            "event delivery targets must be strictly sorted by unique delivery_target_key"
                .to_owned(),
        ));
    }
    Ok(())
}

fn deserialize_event_delivery_targets<'de, D>(
    deserializer: D,
) -> Result<Vec<EventDeliveryTargetStatus>, D::Error>
where
    D: serde::Deserializer<'de>,
{
    let targets = Vec::<EventDeliveryTargetStatus>::deserialize(deserializer)?;
    validate_event_delivery_targets(&targets).map_err(serde::de::Error::custom)?;
    Ok(targets)
}

fn serialize_event_delivery_targets<S>(
    targets: &[EventDeliveryTargetStatus],
    serializer: S,
) -> Result<S::Ok, S::Error>
where
    S: serde::Serializer,
{
    validate_event_delivery_targets(targets).map_err(serde::ser::Error::custom)?;
    targets.serialize(serializer)
}

/// Complete durable frozen fanout target set for one caller-visible Event.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
#[cfg_attr(feature = "openapi", derive(salvo_oapi::ToSchema))]
pub struct EventDeliveryStatusResponseBody {
    #[serde(
        deserialize_with = "deserialize_event_delivery_targets",
        serialize_with = "serialize_event_delivery_targets"
    )]
    pub targets: Vec<EventDeliveryTargetStatus>,
}

impl EventDeliveryStatusResponseBody {
    pub fn validate(&self) -> arkret_wire::Result<()> {
        validate_event_delivery_targets(&self.targets)
    }
}

#[cfg(test)]
mod event_delivery_status_tests {
    use serde_json::{Value, json};

    use super::*;

    fn outcome_value() -> Value {
        json!({

            "targets": [
                {
                    "delivery_target_key": "A_frozen_target_0001",
                    "status": "delivered",
                    "service_id": "ak:did_core:web:station.example"
                },
                {
                    "delivery_target_key": "B_frozen_target_0002",
                    "status": "pending_delivery"
                }
            ]
        })
    }

    #[test]
    fn delivery_status_outcome_round_trips_as_a_closed_shape() {
        let outcome: EventDeliveryStatusResponseBody =
            serde_json::from_value(outcome_value()).unwrap();
        outcome.validate().unwrap();
        assert_eq!(serde_json::to_value(outcome).unwrap(), outcome_value());

        let mut open = outcome_value();
        open["unregistered_member"] = json!(true);
        assert!(serde_json::from_value::<EventDeliveryStatusResponseBody>(open).is_err());
    }

    #[test]
    fn delivery_status_rejects_invalid_opaque_ids_and_noncanonical_sets() {
        let mut invalid_id = outcome_value();
        invalid_id["targets"][0]["delivery_target_key"] = json!("ak:did_core:web:station.example");
        assert!(serde_json::from_value::<EventDeliveryStatusResponseBody>(invalid_id).is_err());

        let mut unsorted = outcome_value();
        unsorted["targets"].as_array_mut().unwrap().reverse();
        assert!(serde_json::from_value::<EventDeliveryStatusResponseBody>(unsorted).is_err());

        let mut duplicate = outcome_value();
        duplicate["targets"][1]["delivery_target_key"] = json!("A_frozen_target_0001");
        assert!(serde_json::from_value::<EventDeliveryStatusResponseBody>(duplicate).is_err());

        let target = json!({
            "delivery_target_key": "A_frozen_target_0001",
            "status": "delivered",
            "unregistered_member": true
        });
        assert!(serde_json::from_value::<EventDeliveryTargetStatus>(target).is_err());
    }

    #[test]
    fn delivery_status_rejects_more_than_the_registered_target_limit() {
        let targets = (0..=MAX_EVENT_DELIVERY_TARGETS)
            .map(|index| {
                json!({
                    "delivery_target_key": format!("T{index:015}"),
                    "status": "pending_route"
                })
            })
            .collect::<Vec<_>>();
        assert!(
            serde_json::from_value::<EventDeliveryStatusResponseBody>(json!({

                "targets": targets
            }))
            .is_err()
        );
    }
}
