//! Typed current-state results committed by the governance Station.
//!
//! A selector is a domain coordinate and a revision is an authority commit
//! coordinate; those two are the whole vocabulary this surface exposes.

use arkret_wire::{CommitStreamHead, RealmId, Result, WireError};
pub use arkret_wire::{
    CurrentRevision, CurrentSelector, CurrentState, MemberStateValue, MembershipState,
    MlsGroupValue,
};
use serde::{Deserialize, Serialize};

impl AccountCurrentCoverage {
    /// Each covered stream may appear at most once: two heads for one stream
    /// would be two answers to a single-valued question.
    pub fn validate(&self) -> Result<()> {
        unique_stream_heads(&self.stream_heads, "current-state coverage")
    }
}

#[derive(Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
struct AccountStateViewWire {
    realm_id: RealmId,
    #[serde(with = "arkret_canonical::serde_helpers::uint64_decimal")]
    governance_generation: u64,
    stream_heads: Vec<CommitStreamHead>,
    entries: Vec<CurrentState>,
}

impl TryFrom<AccountStateViewWire> for AccountStateView {
    type Error = WireError;

    fn try_from(wire: AccountStateViewWire) -> Result<Self> {
        let entries = wire
            .entries
            .iter()
            .map(|entry| entry.materialize_for_realm(&wire.realm_id))
            .collect::<Result<Vec<_>>>()?;
        Ok(Self {
            realm_id: wire.realm_id,
            governance_generation: wire.governance_generation,
            stream_heads: wire.stream_heads,
            entries,
        })
    }
}

impl Serialize for AccountStateView {
    fn serialize<S: serde::Serializer>(
        &self,
        serializer: S,
    ) -> std::result::Result<S::Ok, S::Error> {
        let entries = self
            .entries
            .iter()
            .map(|entry| entry.compact_for_realm(&self.realm_id))
            .collect::<Result<Vec<_>>>()
            .map_err(serde::ser::Error::custom)?;
        AccountStateViewWire {
            realm_id: self.realm_id.clone(),
            governance_generation: self.governance_generation,
            stream_heads: self.stream_heads.clone(),
            entries,
        }
        .serialize(serializer)
    }
}

impl AccountStateView {
    /// One head per stream, and one entry per selector: a repeated selector
    /// would be two current values for one single-valued coordinate.
    pub fn validate(&self) -> Result<()> {
        unique_stream_heads(&self.stream_heads, "current-state result")?;
        let mut seen = std::collections::BTreeSet::new();
        for entry in &self.entries {
            let selector = arkret_canonical::canonical_json_bytes(selector_of(entry))?;
            if !seen.insert(selector) {
                return Err(WireError::Protocol(
                    "current-state result repeats a domain selector".to_owned(),
                ));
            }
        }
        Ok(())
    }

    /// The current entry for one domain selector, if this result carries it.
    pub fn entry(&self, selector: &CurrentSelector) -> Option<&CurrentState> {
        self.entries
            .iter()
            .find(|entry| selector_of(entry) == selector)
    }
}

const fn selector_of(entry: &CurrentState) -> &CurrentSelector {
    match entry {
        CurrentState::Value { selector, .. } => selector,
    }
}

fn unique_stream_heads(heads: &[CommitStreamHead], what: &str) -> Result<()> {
    let mut seen = std::collections::BTreeSet::new();
    for head in heads {
        if !seen.insert(&head.stream_ref) {
            return Err(WireError::Protocol(format!(
                "{what} repeats a commit stream"
            )));
        }
    }
    Ok(())
}

include!("generated/current_state_contracts.rs");
