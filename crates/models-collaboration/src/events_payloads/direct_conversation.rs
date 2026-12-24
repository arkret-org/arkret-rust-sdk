//! Direct Conversation projection of the first accepted exact-pair Commit.

use std::collections::BTreeSet;

use arkret_wire::{ActorId, EventId, Hash, Result, StrandId, WireError};
use serde::{Deserialize, Serialize};

use crate::objects::direct_conversation::DirectConversationAuthorizationBasis;

impl DirectConversationBindingFacts {
    pub fn validate_shape(&self) -> Result<()> {
        if self.unordered_participant_ids.len() != 2
            || self
                .unordered_participant_ids
                .iter()
                .collect::<BTreeSet<_>>()
                .len()
                != 2
        {
            return Err(WireError::Protocol(
                "Direct Conversation binding requires exactly two distinct participants".into(),
            ));
        }
        self.authorization_basis.validate_shape()
    }
}

impl DirectConversationBindingFacts {
    pub fn validate(&self) -> Result<()> {
        self.validate_shape()
    }
    pub fn references(&self, event_id: &EventId) -> bool {
        &self.initial_exact_pair_group_state_ref == event_id
    }
}

include!("generated/direct_conversation_contracts.rs");
