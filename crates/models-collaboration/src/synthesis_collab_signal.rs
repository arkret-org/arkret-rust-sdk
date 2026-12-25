//! Synthesis track realtime collaboration Signal plaintext DTOs
//! (`synthesis-collab-signal-plaintext.schema.json`,
//! `ak.profile.synthesis_realtime_collab.v1`).

use arkret_wire::{Result, StrandId, StreamCommitId, WireError};
use serde::{Deserialize, Deserializer, Serialize, Serializer};

use crate::signal_plaintext::SignalSequence;

const MAX_SAFE_INTEGER: u64 = 9_007_199_254_740_991;

fn serialize_signal_sequence_decimal<S>(
    value: &SignalSequence,
    serializer: S,
) -> std::result::Result<S::Ok, S::Error>
where
    S: Serializer,
{
    let raw = value.get();
    arkret_canonical::serde_helpers::uint64_decimal::serialize(&raw, serializer)
}

fn deserialize_signal_sequence_decimal<'de, D>(
    deserializer: D,
) -> std::result::Result<SignalSequence, D::Error>
where
    D: Deserializer<'de>,
{
    let raw = arkret_canonical::serde_helpers::uint64_decimal::deserialize(deserializer)?;
    Ok(SignalSequence::new(raw))
}

fn is_unpadded_base64url(value: &str) -> bool {
    !value.is_empty()
        && value
            .bytes()
            .all(|byte| byte.is_ascii_alphanumeric() || matches!(byte, b'_' | b'-'))
}

/// Sole v1 deterministic CRDT incremental binary format for Synthesis realtime collaboration.
#[cfg_attr(feature = "openapi", derive(salvo_oapi::ToSchema))]
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash, Serialize, Deserialize)]
pub enum SynthesisCrdtFormat {
    #[serde(rename = "yjs_update_v2")]
    YjsUpdateV2,
}

/// Closed end-to-end encrypted Signal plaintext payload profile for Synthesis track
/// realtime cursor presence and deterministic Yjs v2 incremental updates.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "kind", rename_all = "snake_case", deny_unknown_fields)]
pub enum SynthesisCollabSignalPlaintext {
    CursorPresence(SynthesisCursorPresence),
    IncrementalUpdate(SynthesisIncrementalUpdate),
}

impl SynthesisCollabSignalPlaintext {
    pub fn strand_id(&self) -> &StrandId {
        match self {
            Self::CursorPresence(inner) => &inner.strand_id,
            Self::IncrementalUpdate(inner) => &inner.strand_id,
        }
    }

    pub fn base_synthesis_commit_id(&self) -> Option<&StreamCommitId> {
        match self {
            Self::CursorPresence(inner) => inner.base_synthesis_commit_id.as_ref(),
            Self::IncrementalUpdate(inner) => inner.base_synthesis_commit_id.as_ref(),
        }
    }

    pub fn payload_sequence(&self) -> SignalSequence {
        match self {
            Self::CursorPresence(inner) => inner.payload_sequence,
            Self::IncrementalUpdate(inner) => inner.payload_sequence,
        }
    }

    pub fn validate(&self) -> Result<()> {
        match self {
            Self::CursorPresence(inner) => inner.validate(),
            Self::IncrementalUpdate(inner) => inner.validate(),
        }
    }
}

/// Cursor presence payload
/// (`synthesis-collab-signal-plaintext.schema.json#/$defs/cursor_presence`).
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct SynthesisCursorPresence {
    pub strand_id: StrandId,
    #[serde(deserialize_with = "arkret_canonical::serde_helpers::deserialize_required_nullable")]
    pub base_synthesis_commit_id: Option<StreamCommitId>,
    #[serde(
        serialize_with = "serialize_signal_sequence_decimal",
        deserialize_with = "deserialize_signal_sequence_decimal"
    )]
    pub payload_sequence: SignalSequence,
    pub anchor_offset: u64,
    pub head_offset: u64,
}

impl SynthesisCursorPresence {
    pub fn validate(&self) -> Result<()> {
        if self.anchor_offset > MAX_SAFE_INTEGER || self.head_offset > MAX_SAFE_INTEGER {
            return Err(WireError::Protocol(
                "synthesis cursor offset exceeds safe integer range".into(),
            ));
        }
        Ok(())
    }
}

/// Yjs v2 incremental CRDT update payload
/// (`synthesis-collab-signal-plaintext.schema.json#/$defs/incremental_update`).
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct SynthesisIncrementalUpdate {
    pub strand_id: StrandId,
    #[serde(deserialize_with = "arkret_canonical::serde_helpers::deserialize_required_nullable")]
    pub base_synthesis_commit_id: Option<StreamCommitId>,
    #[serde(
        serialize_with = "serialize_signal_sequence_decimal",
        deserialize_with = "deserialize_signal_sequence_decimal"
    )]
    pub payload_sequence: SignalSequence,
    pub crdt_format: SynthesisCrdtFormat,
    #[serde(
        default,
        skip_serializing_if = "Option::is_none",
        deserialize_with = "arkret_canonical::serde_helpers::deserialize_non_null_optional"
    )]
    pub state_vector_base64url: Option<String>,
    pub update_base64url: String,
}

impl SynthesisIncrementalUpdate {
    pub fn validate(&self) -> Result<()> {
        if let Some(sv) = &self.state_vector_base64url
            && !is_unpadded_base64url(sv)
        {
            return Err(WireError::Protocol(
                "synthesis state_vector_base64url must be non-empty unpadded Base64URL".into(),
            ));
        }
        if !is_unpadded_base64url(&self.update_base64url) {
            return Err(WireError::Protocol(
                "synthesis update_base64url must be non-empty unpadded Base64URL".into(),
            ));
        }
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use serde_json::json;

    use super::*;

    fn sample_strand_id() -> StrandId {
        let mut bytes = [0u8; 33];
        bytes[0] = 0x01;
        bytes[1] = 0x2a;
        StrandId::new(arkret_identifiers::encode_event_token("ak:strand:", bytes)).unwrap()
    }

    #[test]
    fn cursor_presence_round_trips_with_null_base_commit_and_decimal_sequence() {
        let wire = json!({
            "kind": "cursor_presence",
            "strand_id": sample_strand_id().as_str(),
            "base_synthesis_commit_id": null,
            "payload_sequence": "42",
            "anchor_offset": 10,
            "head_offset": 25
        });
        let decoded: SynthesisCollabSignalPlaintext = serde_json::from_value(wire.clone()).unwrap();
        decoded.validate().unwrap();
        assert_eq!(decoded.payload_sequence().get(), 42);
        assert!(decoded.base_synthesis_commit_id().is_none());
        assert_eq!(serde_json::to_value(&decoded).unwrap(), wire);
    }

    #[test]
    fn incremental_update_validates_base64url_and_format() {
        let wire = json!({
            "kind": "incremental_update",
            "strand_id": sample_strand_id().as_str(),
            "base_synthesis_commit_id": null,
            "payload_sequence": "7",
            "crdt_format": "yjs_update_v2",
            "update_base64url": "AQIDBA"
        });
        let decoded: SynthesisCollabSignalPlaintext = serde_json::from_value(wire.clone()).unwrap();
        decoded.validate().unwrap();
        assert_eq!(serde_json::to_value(&decoded).unwrap(), wire);

        let mut bad = wire.clone();
        bad["update_base64url"] = json!("AQID+w==");
        let bad_decoded: SynthesisCollabSignalPlaintext = serde_json::from_value(bad).unwrap();
        assert!(bad_decoded.validate().is_err());

        let mut unknown_fmt = wire;
        unknown_fmt["crdt_format"] = json!("automerge_v1");
        assert!(serde_json::from_value::<SynthesisCollabSignalPlaintext>(unknown_fmt).is_err());
    }
}
