//! Strand track profiles, identity-link binding, and
//! federation actor validation wire shapes.

use std::collections::BTreeMap;

use arkret_canonical::binding_contexts;
use arkret_models_crypto::protected_payload::MlsPayloadType;
use arkret_wire::{
    Base64UrlString, DeviceId, Did, DidCoreId, DidUrl, Hash, PolicyId, RealmId, Result, SchemaId,
    StrandId, TrustDomainId, WireError, canonical, project_did_to_core_id,
};
use chrono::{DateTime, Utc};
use serde::{Deserialize, Serialize};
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
        self.metadata.insert(key.into(), value);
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
                "Strand has more than one track with is_primary=true".to_owned(),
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

/// Constraint evaluation class (constraint-schema.md §2.1).
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum IdentityLinkStatus {
    Active,
    Revoked,
}

#[cfg_attr(feature = "openapi", derive(salvo_oapi::ToSchema))]
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub enum IdentityLinkResponseSigningAlgorithm {
    Ed25519,
}

pub const IDENTITY_LINK_MLS_CONTENT_TYPE: &str = "application/vnd.arkret.identity-link+json";

impl MlsPayloadType for IdentityLink {
    const MLS_CONTENT_TYPE: &'static str = IDENTITY_LINK_MLS_CONTENT_TYPE;
}

impl IdentityLink {
    pub const SCHEMA: &'static str = SchemaId::IDENTITY_LINK_V1;
    pub fn validate_minimal(&self) -> Result<()> {
        if self.schema != SchemaId::IDENTITY_LINK_V1 {
            return Err(WireError::Protocol(
                "identity_link schema must be ak.schema.identity_link.v1".to_owned(),
            ));
        }
        if self.strand_id.is_some() && self.track.as_deref().is_none_or(str::is_empty) {
            return Err(WireError::Protocol(
                "identity_link strand_id requires track_name".to_owned(),
            ));
        }
        if let Some(track_name) = self.track.as_deref() {
            validate_strand_track_name(track_name)?;
        }
        if self.proof.verification_method.trim().is_empty()
            || self.proof.signature_algorithm != "Ed25519"
            || self.proof.signature.trim().is_empty()
        {
            return Err(WireError::Protocol(
                "identity_link proof requires verification_method, signature_algorithm, and signature"
                    .to_owned(),
            ));
        }
        let (response_controller, _) = self
            .response_signing_verification_method
            .as_str()
            .split_once('#')
            .ok_or_else(|| {
                WireError::Protocol(
                    "identity_link response-signing verification method lacks fragment".to_owned(),
                )
            })?;
        let response_controller = Did::new(response_controller.to_owned())?;
        let response_key = arkret_wire::base64url::base64url_decode(
            self.response_signing_public_key_base64url
                .as_str()
                .as_bytes(),
        )?;
        if project_did_to_core_id(&response_controller)? != self.pairwise_id
            || response_key.len() != 32
            || self.response_signing_public_key_digest
                != Hash::new(arkret_canonical::sha256_digest(&response_key))?
        {
            return Err(WireError::Protocol(
                "identity_link response-signing key binding mismatch".to_owned(),
            ));
        }
        let expected = self.canonical_payload_digest()?;
        if self.proof.payload_digest != expected {
            return Err(WireError::Protocol(
                "identity_link proof payload_digest mismatch".to_owned(),
            ));
        }
        Ok(())
    }

    pub fn canonical_proof_input(&self) -> Result<Vec<u8>> {
        let mut value = serde_json::to_value(self).map_err(|error| {
            WireError::Protocol(format!("identity_link serialization failed: {error}"))
        })?;
        if let Value::Object(object) = &mut value
            && let Some(Value::Object(proof)) = object.get_mut("proof")
        {
            proof.remove("payload_digest");
            proof.remove("signature");
        }
        let canonical = canonical::canonical_json_bytes(&value)?;
        let mut input =
            Vec::with_capacity(binding_contexts::IDENTITY_LINK_PREFIX.len() + canonical.len());
        input.extend_from_slice(binding_contexts::IDENTITY_LINK_PREFIX);
        input.extend_from_slice(&canonical);
        Ok(input)
    }

    pub fn canonical_payload_digest(&self) -> Result<Hash> {
        let input = self.canonical_proof_input()?;
        Hash::new(canonical::sha256_digest(&input)).map_err(|error| {
            WireError::Protocol(format!("identity_link payload hash invalid: {error}"))
        })
    }
}

include!("generated/profiles_contracts.rs");
