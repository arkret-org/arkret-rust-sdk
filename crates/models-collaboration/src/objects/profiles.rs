//! Strand track profiles.

use std::collections::BTreeMap;

use arkret_wire::{Result, WireError};
use serde_json::Value;

pub use crate::objects::object_facets::StrandTrack;

/// Standard track profile names.
pub const STRAND_TRACK_NAME_SYNTHESIS: &str = "synthesis";
pub const STRAND_TRACK_NAME_DISCUSSION: &str = "discussion";

impl StrandTrack {
    pub fn new() -> Self {
        Self::default()
    }

    /// Standard `synthesis` track entry.
    pub fn synthesis() -> Self {
        Self::default()
    }

    /// Standard `discussion` track entry.
    pub fn discussion() -> Self {
        Self {
            profile: Some("discussion".to_owned()),
            ..Self::default()
        }
    }

    /// Standard `discussion` track entry marked as the Strand's primary entry point.
    pub fn discussion_primary() -> Self {
        Self {
            is_primary: Some(true),
            ..Self::discussion()
        }
    }

    /// Set the track as the Strand's primary entry point.
    pub fn primary(mut self) -> Self {
        self.is_primary = Some(true);
        self
    }

    /// Set a profile string.
    pub fn with_profile(mut self, profile: impl Into<String>) -> Self {
        self.profile = Some(profile.into());
        self
    }

    /// Add one track-local UI metadata field.
    pub fn with_metadata_field(mut self, key: impl Into<String>, value: Value) -> Self {
        self.metadata.make_present().insert(key.into(), value);
        self
    }
}

/// Validate a `StrandTrack` map key against `^[a-z][a-z0-9_]{0,63}$`.
pub fn validate_strand_track_name(name: &str) -> Result<()> {
    if name.is_empty() || name.len() > 64 {
        return Err(WireError::Protocol(
            "StrandTrack name must be 1..=64 chars".to_owned(),
        ));
    }
    let mut chars = name.chars();
    let first = chars
        .next()
        .ok_or_else(|| WireError::Protocol("StrandTrack name must not be empty".to_owned()))?;
    if !first.is_ascii_lowercase() {
        return Err(WireError::Protocol(
            "StrandTrack name must start with [a-z]".to_owned(),
        ));
    }
    for c in chars {
        if !(c.is_ascii_lowercase() || c.is_ascii_digit() || c == '_') {
            return Err(WireError::Protocol(format!(
                "StrandTrack name contains invalid character '{c}'"
            )));
        }
    }
    Ok(())
}

/// Resolve the primary track of a Strand.
pub fn resolve_primary_track<'a>(
    tracks: &'a BTreeMap<String, StrandTrack>,
    profile_default: Option<&str>,
) -> Result<Option<(&'a String, &'a StrandTrack)>> {
    if tracks.is_empty() {
        return Ok(None);
    }
    let explicit: Vec<(&String, &StrandTrack)> = tracks
        .iter()
        .filter(|(_, cfg)| cfg.is_primary == Some(true))
        .collect();
    match explicit.len() {
        0 => {}
        1 if explicit[0].1.enabled != Some(false) => return Ok(Some(explicit[0])),
        1 => {
            return Err(WireError::Protocol(
                "track_disabled: explicit primary track is disabled".to_owned(),
            ));
        }
        _ => {
            return Err(WireError::Protocol(
                "Strand has more than one track with primary=true".to_owned(),
            ));
        }
    }
    let enabled = tracks
        .iter()
        .filter(|(_, config)| config.enabled != Some(false))
        .collect::<Vec<_>>();
    if let Some((k, v)) = tracks.get_key_value(STRAND_TRACK_NAME_SYNTHESIS)
        && v.enabled != Some(false)
    {
        return Ok(Some((k, v)));
    }
    if enabled.len() == 1 {
        return Ok(enabled.into_iter().next());
    }
    if let Some(default_name) = profile_default
        && let Some((k, v)) = tracks.get_key_value(default_name)
        && v.enabled != Some(false)
    {
        return Ok(Some((k, v)));
    }
    Err(WireError::Protocol(
        "primary_track_required: enabled tracks require one primary track".to_owned(),
    ))
}

pub fn validate_primary_track_transition(
    previous: &BTreeMap<String, StrandTrack>,
    next: &BTreeMap<String, StrandTrack>,
    profile_default: Option<&str>,
) -> Result<()> {
    let previous_primary = resolve_primary_track(previous, profile_default)?;
    let next_primary = resolve_primary_track(next, profile_default)?;
    if let Some((previous_name, _)) = previous_primary {
        let previous_still_enabled = next
            .get(previous_name)
            .is_some_and(|config| config.enabled != Some(false));
        if !previous_still_enabled && next_primary.is_none() {
            return Err(WireError::Protocol(
                "primary_track_required: disabling or deleting the primary track requires an atomic migration"
                    .to_owned(),
            ));
        }
    }
    Ok(())
}
