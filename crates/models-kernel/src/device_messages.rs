//! Ephemeral per-device queue DTOs.
//!
//! Device messages are not Realm Events and never participate in an authority
//! commit stream. They are retained here only as the typed HTTP queue surface.

use std::collections::BTreeMap;

use arkret_canonical::Timestamp;
use arkret_wire::serde_helpers::canonical_timestamp;
use arkret_wire::{
    AccountId, ActorPrivateUpdateKind, DeviceId, DeviceMessageId, DidCoreId, DidUrl, EventId,
    MlsWelcomeDelivery, ProtocolKind,
};
use serde::{Deserialize, Deserializer, Serialize};
use serde_json::Value;

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(untagged)]
pub enum DeviceMessageSender {
    Account {
        sender_account_id: AccountId,
        sender_device_id: DeviceId,
    },
    Agent {
        sender_agent_account_id: AccountId,
        sender_agent_verification_method: DidUrl,
        sender_agent_key_authorize_event_id: EventId,
    },
    Station {
        sender_station_id: DidCoreId,
    },
}

/// Decode the complete Station projection after the caller authenticates delivery.
pub fn decode_read_cursor_update(
    content: &BTreeMap<String, Value>,
    recipient: &AccountId,
) -> Result<arkret_wire::ReadCursorMarker, String> {
    let mut projection = content.clone();
    if projection.remove("schema").as_ref().and_then(Value::as_str)
        != Some(arkret_wire::SchemaId::READ_CURSOR_UPDATE_V1)
        || projection.remove("actor_id")
            != Some(serde_json::json!(arkret_wire::ActorId::account(
                recipient.clone()
            )))
    {
        return Err("read cursor update schema or recipient mismatch".into());
    }
    let marker: arkret_wire::ReadCursorMarker =
        serde_json::from_value(Value::Object(projection.into_iter().collect()))
            .map_err(|error| error.to_string())?;
    if !matches!(marker.endpoint, arkret_wire::EndpointId::Device { .. }) {
        return Err("read cursor update requires a human device endpoint".into());
    }
    marker
        .read_scope
        .validate()
        .map_err(|error| error.to_string())?;
    Ok(marker)
}

/// To-device queue envelope, `device-message.schema.json`.
///
/// `kind` is an open `ak.*` transport discriminator, so `content` stays the
/// schema's open object; closed kinds such as `ak.read_cursor.update` are
/// authored from their typed content and decoded before use.
#[derive(Clone, Debug, Serialize)]
pub struct DeviceMessageEnvelope {
    pub device_message_id: DeviceMessageId,
    pub kind: ProtocolKind,
    #[serde(flatten)]
    pub sender: DeviceMessageSender,
    pub recipient_account_id: AccountId,
    pub recipient_device_id: DeviceId,
    #[serde(with = "canonical_timestamp")]
    pub sent_at: Timestamp,
    #[serde(with = "canonical_timestamp")]
    pub expires_at: Timestamp,
    pub content: BTreeMap<String, Value>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub unsigned: Option<BTreeMap<String, Value>>,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct DeviceMessageEnvelopeFields {
    device_message_id: DeviceMessageId,
    kind: ProtocolKind,
    #[serde(
        default,
        deserialize_with = "arkret_canonical::serde_helpers::deserialize_non_null_optional"
    )]
    sender_account_id: Option<AccountId>,
    #[serde(
        default,
        deserialize_with = "arkret_canonical::serde_helpers::deserialize_non_null_optional"
    )]
    sender_device_id: Option<DeviceId>,
    #[serde(
        default,
        deserialize_with = "arkret_canonical::serde_helpers::deserialize_non_null_optional"
    )]
    sender_agent_account_id: Option<AccountId>,
    #[serde(
        default,
        deserialize_with = "arkret_canonical::serde_helpers::deserialize_non_null_optional"
    )]
    sender_agent_verification_method: Option<DidUrl>,
    #[serde(
        default,
        deserialize_with = "arkret_canonical::serde_helpers::deserialize_non_null_optional"
    )]
    sender_agent_key_authorize_event_id: Option<EventId>,
    #[serde(
        default,
        deserialize_with = "arkret_canonical::serde_helpers::deserialize_non_null_optional"
    )]
    sender_station_id: Option<DidCoreId>,
    recipient_account_id: AccountId,
    recipient_device_id: DeviceId,
    #[serde(with = "canonical_timestamp")]
    sent_at: Timestamp,
    #[serde(with = "canonical_timestamp")]
    expires_at: Timestamp,
    content: BTreeMap<String, Value>,
    #[serde(
        default,
        deserialize_with = "arkret_canonical::serde_helpers::deserialize_non_null_optional"
    )]
    unsigned: Option<BTreeMap<String, Value>>,
}

impl<'de> Deserialize<'de> for DeviceMessageEnvelope {
    fn deserialize<D: Deserializer<'de>>(deserializer: D) -> Result<Self, D::Error> {
        use serde::de::Error;

        let fields = DeviceMessageEnvelopeFields::deserialize(deserializer)?;
        let sender = match (
            fields.sender_account_id,
            fields.sender_device_id,
            fields.sender_agent_account_id,
            fields.sender_agent_verification_method,
            fields.sender_agent_key_authorize_event_id,
            fields.sender_station_id,
        ) {
            (Some(sender_account_id), Some(sender_device_id), None, None, None, None) => {
                DeviceMessageSender::Account {
                    sender_account_id,
                    sender_device_id,
                }
            }
            (
                None,
                None,
                Some(sender_agent_account_id),
                Some(sender_agent_verification_method),
                Some(sender_agent_key_authorize_event_id),
                None,
            ) => {
                let bare = sender_agent_verification_method
                    .as_str()
                    .split(['/', '?', '#'])
                    .next()
                    .unwrap_or_default();
                let did = arkret_wire::Did::new(bare.to_owned()).map_err(D::Error::custom)?;
                if arkret_wire::project_did_to_core_id(&did).map_err(D::Error::custom)?
                    != sender_agent_account_id.principal_id
                {
                    return Err(D::Error::custom(
                        "Agent sender method does not belong to the sender account",
                    ));
                }
                DeviceMessageSender::Agent {
                    sender_agent_account_id,
                    sender_agent_verification_method,
                    sender_agent_key_authorize_event_id,
                }
            }
            (None, None, None, None, None, Some(sender_station_id)) => {
                if !matches!(
                    fields.kind.as_str(),
                    ActorPrivateUpdateKind::ACCOUNT_DATA_UPDATE
                        | ActorPrivateUpdateKind::READ_CURSOR_UPDATE
                ) {
                    return Err(D::Error::custom(
                        "Station sender requires an actor-private update kind",
                    ));
                }
                if sender_station_id != fields.recipient_account_id.station_id {
                    return Err(D::Error::custom(
                        "Station sender must equal the recipient Account station_id",
                    ));
                }
                DeviceMessageSender::Station { sender_station_id }
            }
            _ => {
                return Err(D::Error::custom(
                    "device message sender branch is incomplete or mixed",
                ));
            }
        };
        if fields.kind.as_str() == ActorPrivateUpdateKind::READ_CURSOR_UPDATE {
            if !matches!(sender, DeviceMessageSender::Station { .. }) {
                return Err(D::Error::custom(
                    "read cursor updates require a Station sender",
                ));
            }
            decode_read_cursor_update(&fields.content, &fields.recipient_account_id)
                .map_err(D::Error::custom)?;
        }
        Ok(Self {
            device_message_id: fields.device_message_id,
            kind: fields.kind,
            sender,
            recipient_account_id: fields.recipient_account_id,
            recipient_device_id: fields.recipient_device_id,
            sent_at: fields.sent_at,
            expires_at: fields.expires_at,
            content: fields.content,
            unsigned: fields.unsigned,
        })
    }
}

#[derive(Clone, Debug, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct DeviceMessageTarget {
    pub device_message_id: DeviceMessageId,
    pub kind: ProtocolKind,
    #[serde(with = "canonical_timestamp")]
    pub expires_at: Timestamp,
    pub content: BTreeMap<String, Value>,
}

#[derive(Clone, Debug, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct DeviceMessagesSendRequestBody {
    pub messages: BTreeMap<DidCoreId, BTreeMap<DeviceId, DeviceMessageTarget>>,
}

#[derive(Clone, Debug, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct DeviceMessageDeliveredEntry {
    pub device_message_id: DeviceMessageId,
    pub status: DeviceMessageDeliveredStatus,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub enum DeviceMessageDeliveredStatus {
    #[serde(rename = "delivered")]
    Delivered,
}

/// A target the recipient Station cannot deliver to and will not enumerate.
/// Presence in `unknown_devices` is the whole signal; sender-side `expires_at`
/// defects fail the entire send request instead of producing a row.
#[derive(Clone, Debug, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct DeviceMessageUnknownEntry {
    pub device_message_id: DeviceMessageId,
    pub status: DeviceMessageUnknownStatus,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub enum DeviceMessageUnknownStatus {
    #[serde(rename = "unknown")]
    Unknown,
}

#[derive(Clone, Debug, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct DeviceMessagesSendResponseBody {
    pub delivered: BTreeMap<DidCoreId, BTreeMap<DeviceId, DeviceMessageDeliveredEntry>>,
    pub unknown_devices: BTreeMap<DidCoreId, BTreeMap<DeviceId, DeviceMessageUnknownEntry>>,
}

#[derive(Clone, Debug, Default, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct DeviceMessagesGetResponseBody {
    pub deliveries: Vec<RecipientDelivery>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    #[serde(deserialize_with = "arkret_canonical::serde_helpers::deserialize_non_null_optional")]
    pub acknowledgement_token: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    #[serde(deserialize_with = "arkret_canonical::serde_helpers::deserialize_non_null_optional")]
    pub next_cursor: Option<String>,
    pub has_more: bool,

    #[serde(default, skip_serializing_if = "Option::is_none")]
    #[serde(deserialize_with = "arkret_canonical::serde_helpers::deserialize_non_null_optional")]
    pub lost: Option<bool>,
}

impl DeviceMessagesGetResponseBody {
    pub fn validate(&self) -> arkret_wire::Result<()> {
        if self.has_more != self.next_cursor.is_some()
            || self.deliveries.len() > 100
            || self.deliveries.is_empty() != self.acknowledgement_token.is_none()
            || self
                .acknowledgement_token
                .as_deref()
                .is_some_and(|token| token.is_empty() || token.chars().count() > 1024)
        {
            return Err(arkret_wire::WireError::Protocol(
                "invalid recipient queue continuation or acknowledgement".into(),
            ));
        }
        if let Some(cursor) = &self.next_cursor {
            arkret_wire::cursor::validate_stream_cursor(cursor, "device messages cursor")?;
        }
        for (index, item) in self.deliveries.iter().enumerate() {
            if self.deliveries[..index]
                .iter()
                .any(|prior| prior.same_identity(item))
            {
                return Err(arkret_wire::WireError::Protocol(
                    "repeated recipient delivery identity".into(),
                ));
            }
        }
        Ok(())
    }

    /// Indices refer to this immutable page before filtering or presentation.
    pub fn acknowledgement(
        &self,
        indices: Vec<u8>,
    ) -> arkret_wire::Result<DeviceMessagesAcknowledgementRequestBody> {
        self.validate()?;
        let body = DeviceMessagesAcknowledgementRequestBody {
            acknowledgement_token: self.acknowledgement_token.clone().ok_or_else(|| {
                arkret_wire::WireError::Protocol("empty page has no acknowledgement".into())
            })?,
            acknowledged_indices: indices,
        };
        body.validate()?;
        if body
            .acknowledged_indices
            .iter()
            .any(|&i| usize::from(i) >= self.deliveries.len())
        {
            return Err(arkret_wire::WireError::Protocol(
                "selection outside the delivery page".into(),
            ));
        }
        Ok(body)
    }

    /// Realm-managed Devices use this queue for Welcome only. This validates
    /// the closed recipient binding, not Welcome cryptography or current access.
    pub fn validate_realm_device_recipient(
        &self,
        actor: &arkret_wire::ActorId,
        device: &DeviceId,
        scope: &arkret_wire::ScopeRef,
    ) -> arkret_wire::Result<()> {
        self.validate()?;
        let invalid = || {
            arkret_wire::WireError::Protocol(
                "Realm Device queue requires only exact-scope recipient Welcome deliveries".into(),
            )
        };
        let realm_actor = actor.as_realm_actor_id().ok_or_else(invalid)?;
        if !matches!(scope, arkret_wire::ScopeRef::Realm { .. })
            || scope.realm_id() != Some(&realm_actor.realm_id)
        {
            return Err(invalid());
        }
        for delivery in &self.deliveries {
            let RecipientDelivery::MlsWelcome { mls_welcome } = delivery else {
                return Err(invalid());
            };
            mls_welcome.validate_shape()?;
            if &mls_welcome.recipient_actor_id != actor
                || &mls_welcome.effective_scope != scope
                || !matches!(&mls_welcome.recipient_endpoint,
                    arkret_wire::EndpointId::Device { device_id } if device_id == device)
            {
                return Err(invalid());
            }
        }
        Ok(())
    }
}

/// One item from the recipient-private queue shared by device messages and
/// producer-signed MLS Welcome deliveries. The original payload is preserved
/// byte-for-byte at the object boundary; it is never rewrapped as the other
/// protocol object.
#[derive(Clone, Debug, Serialize, Deserialize)]
#[serde(tag = "delivery_kind", rename_all = "snake_case", deny_unknown_fields)]
pub enum RecipientDelivery {
    DeviceMessage {
        device_message: DeviceMessageEnvelope,
    },
    MlsWelcome {
        mls_welcome: MlsWelcomeDelivery,
    },
}

impl RecipientDelivery {
    fn same_identity(&self, other: &Self) -> bool {
        match (self, other) {
            (Self::MlsWelcome { mls_welcome: a }, Self::MlsWelcome { mls_welcome: b }) => {
                a.recipient_actor_id == b.recipient_actor_id
                    && a.recipient_endpoint == b.recipient_endpoint
                    && a.welcome_id == b.welcome_id
            }
            (
                Self::DeviceMessage { device_message: a },
                Self::DeviceMessage { device_message: b },
            ) => {
                a.device_message_id == b.device_message_id
                    && match (&a.sender, &b.sender) {
                        (
                            DeviceMessageSender::Agent {
                                sender_agent_account_id: left,
                                sender_agent_verification_method: left_method,
                                ..
                            },
                            DeviceMessageSender::Agent {
                                sender_agent_account_id: right,
                                sender_agent_verification_method: right_method,
                                ..
                            },
                        ) => left == right && left_method == right_method,
                        (left, right) => left == right,
                    }
            }
            _ => false,
        }
    }
}

#[derive(Clone, Debug, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct DeviceMessagesAcknowledgementRequestBody {
    pub acknowledgement_token: String,
    pub acknowledged_indices: Vec<u8>,
}

impl DeviceMessagesAcknowledgementRequestBody {
    /// Static validation must complete before consulting token storage.
    pub fn validate(&self) -> arkret_wire::Result<()> {
        if !(1..=1024).contains(&self.acknowledgement_token.chars().count())
            || !(1..=100).contains(&self.acknowledged_indices.len())
            || self.acknowledged_indices.iter().any(|&i| i >= 100)
            || self
                .acknowledged_indices
                .windows(2)
                .any(|pair| pair[0] >= pair[1])
        {
            return Err(arkret_wire::WireError::Protocol(
                "invalid delivery acknowledgement selection".into(),
            ));
        }
        Ok(())
    }
}

#[derive(Clone, Debug, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct DeviceMessagesAcknowledgementResponseBody {
    pub pruned_count: u64,
}

#[cfg(test)]
mod tests {
    use serde_json::json;

    use super::*;

    #[test]
    fn ack_selection_is_required_and_uses_original_page_order() {
        assert!(
            serde_json::from_value::<DeviceMessagesAcknowledgementRequestBody>(
                json!({"acknowledgement_token":"old"})
            )
            .is_err()
        );
        let mut page = DeviceMessagesGetResponseBody {
            acknowledgement_token: Some("page".into()),
            ..Default::default()
        };
        assert!(page.validate().is_err());
        page.deliveries.push(RecipientDelivery::DeviceMessage {
            device_message: serde_json::from_value(device_message()).unwrap(),
        });
        assert!(page.acknowledgement(vec![0]).is_ok());
        for indices in [vec![], vec![0, 0], vec![1, 0], vec![1], vec![100]] {
            assert!(page.acknowledgement(indices).is_err());
        }
        page.deliveries.push(page.deliveries[0].clone());
        assert!(page.validate().is_err());
    }

    #[test]
    fn realm_device_queue_rejects_device_messages_and_account_substitution() {
        let event = EventId::from_digest(arkret_canonical::DigestSuite::Sha256, [31; 32]);
        let realm = arkret_wire::RealmId::from_event_id(&event);
        let actor = arkret_wire::ActorId::realm(arkret_wire::RealmActorId::from_creation(
            realm.clone(),
            &event,
        ));
        let device = "ak:device:01964137-0000-7000-8000-000000000003"
            .parse()
            .unwrap();
        let scope = arkret_wire::ScopeRef::Realm { realm_id: realm };
        let mut outcome = DeviceMessagesGetResponseBody {
            deliveries: Vec::new(),
            acknowledgement_token: None,
            next_cursor: None,
            has_more: false,
            lost: None,
        };
        outcome
            .validate_realm_device_recipient(&actor, &device, &scope)
            .unwrap();
        outcome.acknowledgement_token = Some("managed-page".into());
        outcome.deliveries.push(RecipientDelivery::DeviceMessage {
            device_message: serde_json::from_value(device_message()).unwrap(),
        });
        assert!(
            outcome
                .validate_realm_device_recipient(&actor, &device, &scope)
                .is_err()
        );
        let mut wire = device_message();
        wire.as_object_mut().unwrap().remove("recipient_account_id");
        wire["recipient_actor_id"] = json!(actor);
        assert!(serde_json::from_value::<DeviceMessageEnvelope>(wire).is_err());
        let mut wire = device_message();
        wire.as_object_mut().unwrap().remove("sender_account_id");
        wire["sender_actor_id"] = json!(actor);
        assert!(serde_json::from_value::<DeviceMessageEnvelope>(wire).is_err());
    }

    fn device_message() -> Value {
        json!({
            "device_message_id": "ak:device_message:01964137-0000-7000-8000-000000000001",
            "kind": "ak.secret.request",
            "sender_account_id": {
                "principal_id": "ak:did_core:web:sender.example",
                "station_id": "ak:did_core:web:station.example"
            },
            "sender_device_id": "ak:device:01964137-0000-7000-8000-000000000002",
            "recipient_account_id": {
                "principal_id": "ak:did_core:web:recipient.example",
                "station_id": "ak:did_core:web:station.example"
            },
            "recipient_device_id": "ak:device:01964137-0000-7000-8000-000000000003",
            "sent_at": "2026-09-23T00:00:00.000Z",
            "expires_at": "2026-09-24T00:00:00.000Z",
            "content": {
                "request_id": "req-1",
                "secret_key": "example_mls_account_secret",
                "from_device_id": "ak:device:01964137-0000-7000-8000-000000000002",
                "recipient_hpke_public_key": "example-key"
            }
        })
    }

    #[test]
    fn accepts_flat_account_sender_and_rejects_invalid_branch_shapes() {
        let wire = device_message();
        let parsed: DeviceMessageEnvelope = serde_json::from_value(wire.clone()).unwrap();
        assert!(matches!(parsed.sender, DeviceMessageSender::Account { .. }));
        assert_eq!(serde_json::to_value(parsed).unwrap(), wire);

        let mut half = wire.clone();
        half.as_object_mut().unwrap().remove("sender_device_id");
        assert!(serde_json::from_value::<DeviceMessageEnvelope>(half).is_err());

        let mut mixed = wire.clone();
        mixed["sender_station_id"] = json!("ak:did_core:web:station.example");
        assert!(serde_json::from_value::<DeviceMessageEnvelope>(mixed).is_err());

        let mut null_sender = wire.clone();
        null_sender["sender_account_id"] = Value::Null;
        assert!(serde_json::from_value::<DeviceMessageEnvelope>(null_sender).is_err());

        let mut unknown = wire;
        unknown["extra"] = json!(true);
        assert!(serde_json::from_value::<DeviceMessageEnvelope>(unknown).is_err());

        let mut null_unsigned = device_message();
        null_unsigned["unsigned"] = Value::Null;
        assert!(serde_json::from_value::<DeviceMessageEnvelope>(null_unsigned).is_err());
    }

    #[test]
    fn accepts_complete_agent_and_restricted_station_senders() {
        let mut agent = device_message();
        agent.as_object_mut().unwrap().remove("sender_account_id");
        agent.as_object_mut().unwrap().remove("sender_device_id");
        agent["sender_agent_account_id"] = json!({"principal_id":"ak:did_core:web:agent.example","station_id":"ak:did_core:web:station.example"});
        agent["sender_agent_verification_method"] = json!("did:web:agent.example#key-1");
        agent["sender_agent_key_authorize_event_id"] =
            json!("ak:event:ARn9Y97Ha81FH12YY8HLiDixId_wA5Wx2c25p82mJcJ5");
        let parsed: DeviceMessageEnvelope = serde_json::from_value(agent.clone()).unwrap();
        assert!(matches!(parsed.sender, DeviceMessageSender::Agent { .. }));
        assert_eq!(serde_json::to_value(parsed).unwrap(), agent);

        let delivery = |value: Value| RecipientDelivery::DeviceMessage {
            device_message: serde_json::from_value(value).unwrap(),
        };
        let first = delivery(agent.clone());
        let mut rotated = agent.clone();
        rotated["sender_agent_verification_method"] = json!("did:web:agent.example#key-2");
        assert!(!first.same_identity(&delivery(rotated)));
        let mut remote = agent.clone();
        remote["sender_agent_account_id"]["station_id"] = json!("ak:did_core:web:other.example");
        assert!(!first.same_identity(&delivery(remote)));
        let mut reauthorized = agent.clone();
        reauthorized["sender_agent_key_authorize_event_id"] =
            json!("ak:event:Abbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb");
        assert!(first.same_identity(&delivery(reauthorized)));
        let mut mismatch = agent.clone();
        mismatch["sender_agent_verification_method"] = json!("did:web:other.example#key-1");
        assert!(serde_json::from_value::<DeviceMessageEnvelope>(mismatch).is_err());
        let mut station = device_message();
        station.as_object_mut().unwrap().remove("sender_account_id");
        station.as_object_mut().unwrap().remove("sender_device_id");
        station["sender_station_id"] = json!("ak:did_core:web:station.example");
        station["kind"] = json!("ak.account_data.update");
        station["content"] = json!({});
        let parsed: DeviceMessageEnvelope = serde_json::from_value(station.clone()).unwrap();
        assert!(matches!(parsed.sender, DeviceMessageSender::Station { .. }));
        assert_eq!(serde_json::to_value(parsed).unwrap(), station);
        station["sender_station_id"] = json!("ak:did_core:web:other-station.example");
        assert!(serde_json::from_value::<DeviceMessageEnvelope>(station.clone()).is_err());
        station["sender_station_id"] = json!("ak:did_core:web:station.example");
        station["kind"] = json!("ak.secret.request");
        assert!(serde_json::from_value::<DeviceMessageEnvelope>(station).is_err());
    }

    #[test]
    fn unknown_device_row_carries_no_reason_code() {
        let row = json!({
            "device_message_id": "ak:device_message:01964137-0000-7000-8000-000000000001",
            "status": "unknown"
        });
        let parsed: DeviceMessageUnknownEntry = serde_json::from_value(row.clone()).unwrap();
        assert_eq!(serde_json::to_value(parsed).unwrap(), row);
        let mut retired = row;
        retired["reason_code"] = json!("device_result_unavailable");
        assert!(serde_json::from_value::<DeviceMessageUnknownEntry>(retired).is_err());
    }
}
