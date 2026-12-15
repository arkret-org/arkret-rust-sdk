//! Kernel reducer coordinates.

use std::fmt;

use arkret_wire::{EventId, Result, WireError};
use serde::{Deserialize, Deserializer, Serialize, Serializer};

/// Canonical `<event_id>:<write_index>` reducer dot.
#[derive(Clone, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct CanonicalEventDot {
    event_id: EventId,
    write_index: u16,
}

impl CanonicalEventDot {
    pub fn new(event_id: EventId, write_index: u16) -> Result<Self> {
        if write_index > 999 {
            return Err(WireError::Protocol(
                "canonical Event dot write_index must be 0..=999".to_owned(),
            ));
        }
        Ok(Self {
            event_id,
            write_index,
        })
    }

    pub fn event_id(&self) -> &EventId {
        &self.event_id
    }

    pub const fn write_index(&self) -> u16 {
        self.write_index
    }
}

impl fmt::Display for CanonicalEventDot {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(formatter, "{}:{}", self.event_id.as_str(), self.write_index)
    }
}

impl Serialize for CanonicalEventDot {
    fn serialize<S>(&self, serializer: S) -> std::result::Result<S::Ok, S::Error>
    where
        S: Serializer,
    {
        serializer.serialize_str(&self.to_string())
    }
}

impl<'de> Deserialize<'de> for CanonicalEventDot {
    fn deserialize<D>(deserializer: D) -> std::result::Result<Self, D::Error>
    where
        D: Deserializer<'de>,
    {
        let value = String::deserialize(deserializer)?;
        let (event_id, write_index) = value
            .rsplit_once(':')
            .ok_or_else(|| serde::de::Error::custom("canonical Event dot lacks write_index"))?;
        if write_index.len() > 1 && write_index.starts_with('0') {
            return Err(serde::de::Error::custom(
                "canonical Event dot write_index has a leading zero",
            ));
        }
        let write_index = write_index
            .parse::<u16>()
            .map_err(serde::de::Error::custom)?;
        let event_id = EventId::new(event_id).map_err(serde::de::Error::custom)?;
        Self::new(event_id, write_index).map_err(serde::de::Error::custom)
    }
}

#[cfg(test)]
mod canonical_dot_order_tests {
    use super::*;

    #[test]
    fn dots_compare_numeric_write_indices_after_event_id_bytes() {
        let event = EventId::from_digest(arkret_canonical::DigestSuite::Sha256, [0x11; 32]);
        let two = CanonicalEventDot::new(event.clone(), 2).unwrap();
        let ten = CanonicalEventDot::new(event, 10).unwrap();
        assert!(two < ten);
        assert!(two.to_string() > ten.to_string());
        let other = CanonicalEventDot::new(
            EventId::from_digest(arkret_canonical::DigestSuite::Sha256, [0x22; 32]),
            0,
        )
        .unwrap();
        assert_eq!(
            two.cmp(&other),
            two.event_id()
                .as_str()
                .as_bytes()
                .cmp(other.event_id().as_str().as_bytes())
        );
    }
}
