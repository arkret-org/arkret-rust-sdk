use std::collections::BTreeMap;

use arkret_canonical::Timestamp;
use arkret_models_identity::did_document::W3cDidDocument;
use arkret_models_identity::{
    DidBindingEvidenceReceipt, ResolutionMethodEvidenceBoundary, ResolutionMethodHistoryEvidence,
};
use arkret_wire::{
    AppletId, Did, DidCoreId, DidUrl, EventKind, Hash, PayloadSigner, ProfileId, Result, SchemaId,
    WireError, XExtensionMap, canonical,
};
use serde::{Deserialize, Deserializer, Serialize};
use serde_json::Value;

use super::command_catalog::{
    AppletCommandCatalog, validate_applet_command_catalog_profile_coupling,
};
use super::namespace_match::namespace_patterns_overlap;
use crate::{AppletPackageE2eePolicy, DelegationPolicy, DetachedProof, Widget};

#[derive(Clone, Copy, Debug, Eq, PartialEq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum AppletManagedActorRole {
    Bot,
    Ghost,
}

/// Closed v1 history evidence for a long-lived Applet-managed principal.
/// The general resolution evidence enum also supports non-rotatable snapshots;
/// this carrier deliberately cannot deserialize those branches.
#[derive(Clone, Debug, PartialEq, Serialize)]
#[serde(transparent)]
pub struct AppletManagedActorMethodHistoryEvidence(ResolutionMethodHistoryEvidence);

impl AppletManagedActorMethodHistoryEvidence {
    #[must_use]
    pub fn boundary(&self) -> &ResolutionMethodEvidenceBoundary {
        self.0.boundary()
    }

    #[must_use]
    pub fn webvh_material(&self) -> (&DidBindingEvidenceReceipt, &[Value], &[Value]) {
        let ResolutionMethodHistoryEvidence::WebvhLog {
            evidence,
            log_entries,
            witness_records,
            ..
        } = &self.0
        else {
            unreachable!("constructor and deserializer admit only WebVH evidence")
        };
        (evidence, log_entries, witness_records)
    }

    pub fn validate_shape(&self) -> Result<()> {
        self.0.validate_shape()
    }
}

impl TryFrom<ResolutionMethodHistoryEvidence> for AppletManagedActorMethodHistoryEvidence {
    type Error = WireError;

    fn try_from(value: ResolutionMethodHistoryEvidence) -> Result<Self> {
        if !matches!(value, ResolutionMethodHistoryEvidence::WebvhLog { .. }) {
            return Err(WireError::Protocol(
                "Applet-managed actor v1 requires WebVH log evidence".to_owned(),
            ));
        }
        Ok(Self(value))
    }
}

impl<'de> Deserialize<'de> for AppletManagedActorMethodHistoryEvidence {
    fn deserialize<D>(deserializer: D) -> std::result::Result<Self, D::Error>
    where
        D: Deserializer<'de>,
    {
        ResolutionMethodHistoryEvidence::deserialize(deserializer)?
            .try_into()
            .map_err(serde::de::Error::custom)
    }
}

/// Which namespace bucket a claim lives in. The wire model
/// (`applet-schema.md` §1.namespaces) groups claims into exactly
/// `realms` / `handles`; the bucket — not a separate `kind`
/// field — determines the segment separator set used for pattern
/// matching (§2).
#[cfg_attr(feature = "openapi", derive(salvo_oapi::ToSchema))]
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum AppletNamespaceDomain {
    /// Realm / portal namespace. Separators: `:` and `/`.
    Realms,
    /// Handle namespace. Separators: `:` and `/`.
    Handles,
}

impl AppletNamespaceDomain {
    /// Segment separators for this domain per `applet-schema.md` §2.
    pub(super) fn separators(self) -> &'static [u8] {
        match self {
            AppletNamespaceDomain::Realms | AppletNamespaceDomain::Handles => b":/",
        }
    }
}

/// Overlap between two exclusive namespace claims in the same domain
/// (`applet-schema.md` §4.1). Surfaced in
/// `InstallPlan::namespace_conflicts` and by
/// [`AppletWireNamespaces::conflicts_with`].
#[cfg_attr(feature = "openapi", derive(salvo_oapi::ToSchema))]
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct AppletNamespaceConflict {
    pub domain: AppletNamespaceDomain,
    pub pattern: String,
    pub conflicting_pattern: String,
}

// ─── wire-format `ak.applet.registration` (spec `applet-schema.md` §1) ─────

/// A single namespace claim entry. Wire shape per `applet-schema.md`
/// §2: an `{ exclusive, pattern }` object, NOT a bare pattern string.
/// `exclusive` claims reject any later registrant whose pattern overlaps
/// (see [`AppletWireNamespaces::conflicts_with`]); non-exclusive claims
/// may coexist.
#[cfg_attr(feature = "openapi", derive(salvo_oapi::ToSchema))]
#[derive(Clone, Debug, PartialEq, Eq, PartialOrd, Ord, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct AppletNamespaceEntry {
    #[serde(default)]
    pub exclusive: bool,
    pub pattern: String,
}

impl AppletNamespaceEntry {
    /// An exclusive claim over `pattern`.
    pub fn exclusive(pattern: impl Into<String>) -> Self {
        Self {
            exclusive: true,
            pattern: pattern.into(),
        }
    }

    /// A shared (non-exclusive) claim over `pattern`.
    pub fn shared(pattern: impl Into<String>) -> Self {
        Self {
            exclusive: false,
            pattern: pattern.into(),
        }
    }
}

/// Per-domain namespaces an Applet claims on registration. Wire shape
/// per `applet-schema.md` §1.namespaces / §2: each domain holds an array
/// of `{ exclusive, pattern }` entries (S-13: was a bare `Vec<String>`,
/// which could not express exclusivity and so could not round-trip the
/// spec's object-form namespace entries).
#[cfg_attr(feature = "openapi", derive(salvo_oapi::ToSchema))]
#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct AppletWireNamespaces {
    #[serde(default)]
    pub realms: Vec<AppletNamespaceEntry>,
    #[serde(default)]
    pub handles: Vec<AppletNamespaceEntry>,
}

impl AppletWireNamespaces {
    /// Find exclusive-claim overlaps between `self` and `other`, per
    /// domain (`applet-schema.md` §4.1). Two entries conflict iff they
    /// sit in the same domain, at least one is `exclusive`, and their
    /// patterns overlap.
    pub fn conflicts_with(&self, other: &AppletWireNamespaces) -> Vec<AppletNamespaceConflict> {
        let mut conflicts = Vec::new();
        for (domain, mine, theirs) in [
            (AppletNamespaceDomain::Realms, &self.realms, &other.realms),
            (
                AppletNamespaceDomain::Handles,
                &self.handles,
                &other.handles,
            ),
        ] {
            for a in mine {
                for b in theirs {
                    if (a.exclusive || b.exclusive)
                        && namespace_patterns_overlap(domain, &a.pattern, &b.pattern)
                    {
                        conflicts.push(AppletNamespaceConflict {
                            domain,
                            pattern: a.pattern.clone(),
                            conflicting_pattern: b.pattern.clone(),
                        });
                    }
                }
            }
        }
        conflicts
    }
}

#[cfg_attr(feature = "openapi", derive(salvo_oapi::ToSchema))]
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum WebhookAuthKind {
    HttpMessageSignature,
}

#[cfg_attr(feature = "openapi", derive(salvo_oapi::ToSchema))]
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub enum HttpMessageSignatureAlgorithm {
    #[serde(rename = "ed25519")]
    Ed25519,
    #[serde(rename = "ecdsa-p256-sha256")]
    EcdsaP256Sha256,
}

impl HttpMessageSignatureAlgorithm {
    /// Wire name used for serialization and canonical epoch-transcript
    /// ordering (`AppletRegistrationEpochTranscript` in the `arkret` umbrella).
    pub fn as_wire_name(self) -> &'static str {
        match self {
            Self::Ed25519 => "ed25519",
            Self::EcdsaP256Sha256 => "ecdsa-p256-sha256",
        }
    }
}

/// Optional inbound-webhook auth metadata. Wire shape mirrors
/// `applet-package.schema.json#/$defs/webhook_signature_policy`.
#[cfg_attr(feature = "openapi", derive(salvo_oapi::ToSchema))]
#[derive(Clone, Debug, PartialEq, Serialize, Deserialize)]
pub struct WebhookSignaturePolicy {
    pub key_ref: DidUrl,
    pub accepted_signature_algorithms: Vec<HttpMessageSignatureAlgorithm>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    #[serde(deserialize_with = "arkret_canonical::serde_helpers::deserialize_non_null_optional")]
    pub signature_header: Option<String>,
    pub kind: WebhookAuthKind,
    #[serde(default, flatten, skip_serializing_if = "BTreeMap::is_empty")]
    pub extra: XExtensionMap,
}

impl WebhookSignaturePolicy {
    pub fn http_message_signature(
        key_ref: DidUrl,
        accepted_signature_algorithms: Vec<HttpMessageSignatureAlgorithm>,
    ) -> Self {
        Self {
            key_ref,
            accepted_signature_algorithms,
            signature_header: None,
            kind: WebhookAuthKind::HttpMessageSignature,
            extra: XExtensionMap::default(),
        }
    }
}

/// HTTP method of a single supported Applet API endpoint
/// (`applet-package.schema.json#/$defs/endpoint_entry.method`).
#[cfg_attr(feature = "openapi", derive(salvo_oapi::ToSchema))]
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Serialize, Deserialize)]
pub enum AppletEndpointMethod {
    #[serde(rename = "GET")]
    Get,
    #[serde(rename = "POST")]
    Post,
    #[serde(rename = "PUT")]
    Put,
    #[serde(rename = "PATCH")]
    Patch,
    #[serde(rename = "DELETE")]
    Delete,
}

/// Auth requirement of a single supported Applet API endpoint
/// (`applet-package.schema.json#/$defs/endpoint_entry.authentication_kind`).
#[cfg_attr(feature = "openapi", derive(salvo_oapi::ToSchema))]
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum AppletEndpointAuth {
    None,
    WebhookSignature,
    Bearer,
    Mtls,
}

/// One supported Applet API endpoint and its auth requirement
/// (`applet-package.schema.json#/$defs/endpoint_entry`).
#[cfg_attr(feature = "openapi", derive(salvo_oapi::ToSchema))]
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct AppletEndpointEntry {
    pub method: AppletEndpointMethod,
    pub path: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    #[serde(deserialize_with = "arkret_canonical::serde_helpers::deserialize_non_null_optional")]
    pub authentication_kind: Option<AppletEndpointAuth>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    #[serde(deserialize_with = "arkret_canonical::serde_helpers::deserialize_non_null_optional")]
    pub description: Option<String>,
    /// `x_`-prefixed protocol extension members
    /// (`patternProperties ^x_[a-z][a-z0-9_]{0,63}$`).
    #[serde(default, flatten, skip_serializing_if = "BTreeMap::is_empty")]
    pub extra: XExtensionMap,
}

/// Supported Applet API endpoints and their auth requirements
/// (`applet-package.schema.json#/$defs/endpoint_policy`). The manifest's
/// endpoint surface is checked at compile time. The spec requires `endpoints`
/// `minItems: 1`; that cardinality is
/// enforced at schema-validation time, while the type permits an empty list
/// during registration assembly (consistent with the rest of the wire models).
#[cfg_attr(feature = "openapi", derive(salvo_oapi::ToSchema))]
#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct AppletEndpointPolicy {
    pub endpoints: Vec<AppletEndpointEntry>,
    #[serde(default, flatten, skip_serializing_if = "BTreeMap::is_empty")]
    pub extra: XExtensionMap,
}

/// Service-side resource hints derived into the registration manifest
/// (`applet-package.schema.json#/$defs/limits`). All members are optional.
#[cfg_attr(feature = "openapi", derive(salvo_oapi::ToSchema))]
#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(remote = "Self")]
pub struct AppletLimits {
    #[serde(
        default,
        skip_serializing_if = "Option::is_none",
        deserialize_with = "arkret_canonical::serde_helpers::deserialize_non_null_optional"
    )]
    pub max_transaction_event_count: Option<u64>,
    #[serde(
        default,
        skip_serializing_if = "Option::is_none",
        deserialize_with = "arkret_canonical::serde_helpers::deserialize_non_null_optional"
    )]
    pub max_payload_bytes: Option<u64>,
    #[serde(
        default,
        skip_serializing_if = "Option::is_none",
        deserialize_with = "arkret_canonical::serde_helpers::deserialize_non_null_optional"
    )]
    pub max_transaction_count_per_minute: Option<u64>,
    #[serde(default, flatten, skip_serializing_if = "BTreeMap::is_empty")]
    pub extra: XExtensionMap,
}

impl AppletLimits {
    pub fn validate(&self) -> Result<()> {
        if self.max_payload_bytes == Some(0) {
            return Err(WireError::Protocol(
                "Applet max_payload_bytes must be at least one".into(),
            ));
        }
        validate_applet_extension_fields("limits", &self.extra)?;
        Ok(())
    }
}

impl Serialize for AppletLimits {
    fn serialize<S: serde::Serializer>(
        &self,
        serializer: S,
    ) -> std::result::Result<S::Ok, S::Error> {
        self.validate().map_err(serde::ser::Error::custom)?;
        AppletLimits::serialize(self, serializer)
    }
}

impl<'de> Deserialize<'de> for AppletLimits {
    fn deserialize<D: Deserializer<'de>>(deserializer: D) -> std::result::Result<Self, D::Error> {
        let value = AppletLimits::deserialize(deserializer)?;
        value.validate().map_err(serde::de::Error::custom)?;
        Ok(value)
    }
}

/// Ghost Actor support and accountability template
/// (`applet-package.schema.json#/$defs/ghost_policy`). `enabled` is required;
/// it carries no `default` in the schema, so it is a non-`Option` field that
/// the producer MUST set explicitly.
#[cfg_attr(feature = "openapi", derive(salvo_oapi::ToSchema))]
#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct AppletGhostPolicy {
    pub enabled: bool,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    #[serde(deserialize_with = "arkret_canonical::serde_helpers::deserialize_non_null_optional")]
    pub accountability_template: Option<String>,
    #[serde(default, flatten, skip_serializing_if = "BTreeMap::is_empty")]
    pub extra: XExtensionMap,
}

#[cfg_attr(feature = "openapi", derive(salvo_oapi::ToSchema))]
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct AppletAcceptedSigningKeyEvidence {
    pub key_ref: String,
    pub public_key_digest: Hash,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct AppletDidMethodVersionEvidenceWire {
    method: String,
    #[serde(
        default,
        deserialize_with = "arkret_canonical::serde_helpers::deserialize_non_null_optional"
    )]
    version_id: Option<String>,
    #[serde(
        default,
        deserialize_with = "arkret_canonical::serde_helpers::deserialize_non_null_optional_timestamp"
    )]
    version_created_at: Option<Timestamp>,
    #[serde(rename = "unversioned_refetch_performed")]
    unversioned_refetch: bool,
}

impl<'de> Deserialize<'de> for AppletDidMethodVersionEvidence {
    fn deserialize<D>(deserializer: D) -> std::result::Result<Self, D::Error>
    where
        D: Deserializer<'de>,
    {
        let wire = AppletDidMethodVersionEvidenceWire::deserialize(deserializer)?;
        let evidence = Self {
            method: wire.method,
            version_id: wire.version_id,
            version_created_at: wire.version_created_at,
            unversioned_refetch: wire.unversioned_refetch,
        };
        evidence.validate().map_err(serde::de::Error::custom)?;
        Ok(evidence)
    }
}

impl AppletDidMethodVersionEvidence {
    pub fn versioned(
        method: impl Into<String>,
        version_id: Option<String>,
        version_created_at: Option<Timestamp>,
    ) -> Result<Self> {
        let evidence = Self {
            method: method.into(),
            version_id,
            version_created_at,
            unversioned_refetch: false,
        };
        evidence.validate()?;
        Ok(evidence)
    }

    /// The closed `did_method_version` shape.
    pub fn validate(&self) -> Result<()> {
        if self.unversioned_refetch {
            return Err(WireError::Protocol(
                "applet registration epoch DID method version evidence is always versioned"
                    .to_owned(),
            ));
        }
        // `non_empty_string` + `non_typed_identifier_floor`.
        if self
            .version_id
            .as_deref()
            .is_some_and(|version_id| version_id.is_empty() || version_id.starts_with("ak:"))
        {
            return Err(WireError::Protocol(
                "applet registration epoch DID version_id must be a non-empty untyped identifier"
                    .to_owned(),
            ));
        }
        match self.method.as_str() {
            "did:key" if self.version_id.is_none() => Err(WireError::Protocol(
                "did:key registration epoch evidence requires its synthetic immutable version_id"
                    .to_owned(),
            )),
            "did:webvh" if self.version_id.is_none() && self.version_created_at.is_none() => {
                Err(WireError::Protocol(
                    "did:webvh registration epoch evidence requires version_id or version_created_at"
                        .to_owned(),
                ))
            }
            "did:webvh" | "did:key" => Ok(()),
            _ => Err(WireError::Protocol(
                "applet registration epoch DID method must be did:webvh or did:key".to_owned(),
            )),
        }
    }

    pub fn validate_for_did(&self, did: &Did) -> Result<()> {
        self.validate()?;
        if !did.as_str().starts_with(&format!("{}:", self.method)) {
            return Err(WireError::Protocol(
                "applet registration epoch DID method does not match did".to_owned(),
            ));
        }
        Ok(())
    }
}

/// Security-relevant registration fields included in the epoch transcript.
#[cfg_attr(feature = "openapi", derive(salvo_oapi::ToSchema))]
#[derive(Clone, Debug, PartialEq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct AppletRegistrationEpochDerivedRegistration {
    pub kind: String,
    pub applet_id: AppletId,
    pub service_id: DidCoreId,
    pub controller_principal_id: DidCoreId,
    pub base_url: String,
    #[serde(serialize_with = "serialize_protocols")]
    #[serde(deserialize_with = "deserialize_protocols")]
    pub protocols: Vec<String>,
    pub namespaces: AppletWireNamespaces,
    #[serde(rename = "events_subscribed")]
    pub receive_events: bool,
    #[serde(rename = "signals_subscribed")]
    pub receive_signals: bool,
    pub rate_limited: bool,
    pub requested_scopes: Vec<String>,
    #[serde(with = "arkret_canonical::serde_helpers::canonical_timestamp")]
    pub created_at: Timestamp,
}

#[cfg_attr(feature = "openapi", derive(salvo_oapi::ToSchema))]
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct AppletRegistrationEpochDidDocument {
    pub did: Did,
    pub document_digest: Hash,
    pub method_version: AppletDidMethodVersionEvidence,
}

/// Wire-format `ak.applet.registration` Event content per spec
/// `applet-schema.md` §1 (authoritative `applet_registration_payload`).
///
/// This is the on-the-wire shape every external Applet implementation
/// sends. Derive it from an [`AppletPackage`] with
/// [`AppletPackage::to_registration`].
#[cfg_attr(feature = "openapi", derive(salvo_oapi::ToSchema))]
#[derive(Clone, Debug, PartialEq, Serialize)]
pub struct AppletRegistrationPayload {
    pub applet_id: AppletId,
    pub service_id: DidCoreId,
    pub expected_commit_id: Option<arkret_wire::StreamCommitId>,
    pub controller_principal_id: DidCoreId,
    pub base_url: String,
    pub claimed_profiles: Vec<String>,
    #[serde(serialize_with = "serialize_protocols")]
    pub protocols: Vec<String>,
    pub namespaces: AppletWireNamespaces,
    #[serde(rename = "events_subscribed")]
    pub receive_events: bool,
    #[serde(rename = "signals_subscribed")]
    pub receive_signals: bool,
    pub rate_limited: bool,
    pub requested_scopes: Vec<String>,
    /// Canonical security epoch hash (`sha256:<hex>`) over the derived
    /// registration plus DID Document / signing-key / endpoint / auth
    /// evidence. **Required** per `applet-schema.md` §1 and the
    /// authoritative `applet_registration_payload`; delegated-agent
    /// grants bind this epoch (`applet-integration.md` §11). Direct wire
    /// builders supply the value; package producers compute it with
    /// `AppletRegistrationEpochTranscript` or
    /// [`AppletPackage::stamp_registration_epoch`].
    pub registration_epoch: Hash,
    pub webhook_signature_policy: WebhookSignaturePolicy,
    /// Required manifest snapshot (claimed profiles, limits, policies,
    /// widget, and registration-epoch evidence) per
    /// `applet_registration_payload.manifest`. Populated by
    /// `AppletPackage::to_registration`; never a substitute for the
    /// top-level required fields.
    pub manifest: AppletRegistrationManifest,
    pub proof: DetachedProof,
}

#[cfg_attr(feature = "openapi", derive(salvo_oapi::ToSchema))]
#[derive(Clone, Debug, PartialEq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct AppletRegistrationManifest {
    pub claimed_profiles: Vec<String>,
    pub limits: AppletLimits,
    pub ghost_policy: AppletGhostPolicy,
    pub delegation_policy: DelegationPolicy,
    pub e2ee_policy: AppletPackageE2eePolicy,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub widget: Option<Widget>,
    #[serde(
        default,
        skip_serializing_if = "Option::is_none",
        deserialize_with = "arkret_canonical::serde_helpers::deserialize_non_null_optional"
    )]
    pub command_catalog: Option<AppletCommandCatalog>,
    pub registration_epoch_evidence: AppletRegistrationEpochEvidence,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct AppletRegistrationPayloadWire {
    applet_id: AppletId,
    service_id: DidCoreId,
    #[serde(deserialize_with = "arkret_canonical::serde_helpers::deserialize_required_nullable")]
    expected_commit_id: Option<arkret_wire::StreamCommitId>,
    controller_principal_id: DidCoreId,
    base_url: String,
    claimed_profiles: Vec<String>,
    #[serde(deserialize_with = "deserialize_protocols")]
    protocols: Vec<String>,
    namespaces: AppletWireNamespaces,
    #[serde(rename = "events_subscribed")]
    receive_events: bool,
    #[serde(rename = "signals_subscribed")]
    receive_signals: bool,
    rate_limited: bool,
    requested_scopes: Vec<String>,
    registration_epoch: Hash,
    webhook_signature_policy: WebhookSignaturePolicy,
    manifest: AppletRegistrationManifest,
    proof: DetachedProof,
}

impl<'de> Deserialize<'de> for AppletRegistrationPayload {
    fn deserialize<D>(deserializer: D) -> std::result::Result<Self, D::Error>
    where
        D: Deserializer<'de>,
    {
        let wire = AppletRegistrationPayloadWire::deserialize(deserializer)?;
        Ok(Self {
            applet_id: wire.applet_id,
            service_id: wire.service_id,
            expected_commit_id: wire.expected_commit_id,
            controller_principal_id: wire.controller_principal_id,
            base_url: wire.base_url,
            claimed_profiles: wire.claimed_profiles,
            protocols: wire.protocols,
            namespaces: wire.namespaces,
            receive_events: wire.receive_events,
            receive_signals: wire.receive_signals,
            rate_limited: wire.rate_limited,
            requested_scopes: wire.requested_scopes,
            registration_epoch: wire.registration_epoch,
            webhook_signature_policy: wire.webhook_signature_policy,
            manifest: wire.manifest,
            proof: wire.proof,
        })
    }
}

impl AppletRegistrationPayload {
    /// Durable event kind this registration is published under.
    pub const KIND: &'static str = arkret_wire::event_kind_str::APPLET_REGISTRATION;
}

pub fn applet_signing_key_material_digest(public_key_material: &str) -> Result<Hash> {
    if let Ok(value) = serde_json::from_str::<Value>(public_key_material) {
        return Hash::new(canonical::canonical_sha256(&value)?).map_err(Into::into);
    }
    Hash::new(canonical::sha256_digest(public_key_material.as_bytes())).map_err(Into::into)
}

/// `common-ids.schema.json#/$defs/webvh_did`:
/// `^did:webvh:[^\s:/?#]+:[^\s/?#]+$`.
fn is_bare_webvh_did(did: &str) -> bool {
    did.strip_prefix("did:webvh:")
        .and_then(|rest| rest.split_once(':'))
        .is_some_and(|(scid, tail)| {
            !scid.is_empty()
                && !tail.is_empty()
                && !scid.contains(is_did_delimiter)
                && !tail.contains(|ch: char| ch != ':' && is_did_delimiter(ch))
        })
}

/// The `did:key` branch of `applet-registration-epoch-evidence.schema.json`:
/// `^did:key:[^\s/?#]+$`.
fn is_bare_key_did(did: &str) -> bool {
    did.strip_prefix("did:key:").is_some_and(|key| {
        !key.is_empty() && !key.contains(|ch: char| ch != ':' && is_did_delimiter(ch))
    })
}

fn is_did_delimiter(ch: char) -> bool {
    ch.is_whitespace() || matches!(ch, ':' | '/' | '?' | '#')
}

pub fn normalize_applet_signing_key_ref(service_did: &Did, key_ref: &str) -> String {
    if key_ref.starts_with("did:") {
        key_ref.to_owned()
    } else if key_ref.starts_with('#') {
        format!("{}{}", service_did.as_str(), key_ref)
    } else {
        format!("{}#{}", service_did.as_str(), key_ref)
    }
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct AppletRegistrationEpochEvidenceWire {
    did: Did,
    document_digest: Hash,
    method_version_evidence: AppletDidMethodVersionEvidence,
    accepted_signing_keys: Vec<AppletAcceptedSigningKeyEvidence>,
}

impl<'de> Deserialize<'de> for AppletRegistrationEpochEvidence {
    fn deserialize<D>(deserializer: D) -> std::result::Result<Self, D::Error>
    where
        D: Deserializer<'de>,
    {
        let wire = AppletRegistrationEpochEvidenceWire::deserialize(deserializer)?;
        let evidence = Self {
            did: wire.did,
            document_digest: wire.document_digest,
            method_version_evidence: wire.method_version_evidence,
            accepted_signing_keys: wire.accepted_signing_keys,
        };
        evidence
            .validate_schema_shape()
            .map_err(serde::de::Error::custom)?;
        Ok(evidence)
    }
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub enum AppletEpochEvidenceError {
    DidCoreIdMismatch,
    DidDocumentDeactivated,
    DidDocumentDigestMismatch,
    SigningKeySetEmpty,
    SigningKeySetMismatch,
    SigningKeyMissing(String),
    DidDocumentDigestFailed(String),
    SigningKeyDigestFailed(String),
}

impl std::fmt::Display for AppletEpochEvidenceError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::DidCoreIdMismatch => write!(f, "service DID does not match DID document"),
            Self::DidDocumentDeactivated => write!(f, "service DID document is deactivated"),
            Self::DidDocumentDigestMismatch => write!(f, "DID document digest mismatch"),
            Self::SigningKeySetEmpty => write!(f, "accepted signing key set is empty"),
            Self::SigningKeySetMismatch => write!(f, "accepted signing key set mismatch"),
            Self::SigningKeyMissing(key_ref) => {
                write!(
                    f,
                    "accepted signing key is missing from DID document: {key_ref}"
                )
            }
            Self::DidDocumentDigestFailed(error) => {
                write!(f, "DID document digest failed: {error}")
            }
            Self::SigningKeyDigestFailed(error) => {
                write!(f, "signing key digest failed: {error}")
            }
        }
    }
}

include!("generated/registration_contracts.rs");

mod evidence;
pub use evidence::*;
mod package;
pub(crate) use package::*;
