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

impl std::error::Error for AppletEpochEvidenceError {}

impl AppletRegistrationEpochEvidence {
    pub fn new(
        did: Did,
        document_digest: Hash,
        method_version_evidence: AppletDidMethodVersionEvidence,
        accepted_signing_keys: Vec<AppletAcceptedSigningKeyEvidence>,
    ) -> Self {
        Self {
            did,
            document_digest,
            method_version_evidence,
            accepted_signing_keys,
        }
    }

    pub fn from_did_document(
        document: &W3cDidDocument,
        method_version_evidence: AppletDidMethodVersionEvidence,
    ) -> Result<Self> {
        method_version_evidence.validate_for_did(&document.id)?;
        if document
            .raw_properties
            .get("deactivated")
            .and_then(Value::as_bool)
            == Some(true)
        {
            return Err(WireError::Protocol(
                "applet registration_epoch evidence cannot use a deactivated DID document"
                    .to_owned(),
            ));
        }
        let document_digest = applet_document_digest(document)?;
        let mut accepted_signing_keys = Vec::with_capacity(document.verification_methods.len());
        for (key_ref, public_key_material) in &document.verification_methods {
            accepted_signing_keys.push(AppletAcceptedSigningKeyEvidence {
                key_ref: normalize_applet_signing_key_ref(&document.id, key_ref),
                public_key_digest: applet_signing_key_material_digest(public_key_material)?,
            });
        }
        if accepted_signing_keys.is_empty() {
            return Err(WireError::Protocol(
                "applet registration_epoch evidence has no signing keys".to_owned(),
            ));
        }
        let evidence = Self {
            did: document.id.clone(),
            document_digest,
            method_version_evidence,
            accepted_signing_keys,
        };
        evidence.validate_schema_shape()?;
        Ok(evidence)
    }

    pub fn validate_against_did_document(
        &self,
        document: &W3cDidDocument,
    ) -> std::result::Result<(), AppletEpochEvidenceError> {
        if self.did != document.id {
            return Err(AppletEpochEvidenceError::DidCoreIdMismatch);
        }
        if document
            .raw_properties
            .get("deactivated")
            .and_then(Value::as_bool)
            == Some(true)
        {
            return Err(AppletEpochEvidenceError::DidDocumentDeactivated);
        }
        let actual_document_digest = applet_document_digest(document).map_err(|error| {
            AppletEpochEvidenceError::DidDocumentDigestFailed(error.to_string())
        })?;
        if self.document_digest != actual_document_digest {
            return Err(AppletEpochEvidenceError::DidDocumentDigestMismatch);
        }
        if self.accepted_signing_keys.is_empty() {
            return Err(AppletEpochEvidenceError::SigningKeySetEmpty);
        }
        if self
            .method_version_evidence
            .validate_for_did(&self.did)
            .is_err()
        {
            return Err(AppletEpochEvidenceError::DidDocumentDigestFailed(
                "invalid or mismatched DID method version evidence".to_owned(),
            ));
        }

        let mut captured = BTreeMap::new();
        for key in &self.accepted_signing_keys {
            if captured
                .insert(key.key_ref.clone(), key.public_key_digest.clone())
                .is_some()
            {
                return Err(AppletEpochEvidenceError::SigningKeySetMismatch);
            }
        }
        let mut current = BTreeMap::new();
        for (key_ref, public_key_material) in &document.verification_methods {
            let normalized = normalize_applet_signing_key_ref(&document.id, key_ref);
            let digest =
                applet_signing_key_material_digest(public_key_material).map_err(|error| {
                    AppletEpochEvidenceError::SigningKeyDigestFailed(error.to_string())
                })?;
            current.insert(normalized, digest);
        }
        for key_ref in captured.keys() {
            if !current.contains_key(key_ref) {
                return Err(AppletEpochEvidenceError::SigningKeyMissing(key_ref.clone()));
            }
        }
        if captured != current {
            return Err(AppletEpochEvidenceError::SigningKeySetMismatch);
        }
        Ok(())
    }

    /// The closed schema shape: the `did:webvh` / `did:key` method branch
    /// bound to `method_version_evidence.method`, and a non-empty accepted
    /// signing key set without duplicate members.
    pub fn validate_schema_shape(&self) -> Result<()> {
        self.method_version_evidence.validate()?;
        let method_matches = match self.method_version_evidence.method.as_str() {
            "did:webvh" => is_bare_webvh_did(self.did.as_str()),
            "did:key" => is_bare_key_did(self.did.as_str()),
            _ => false,
        };
        if !method_matches {
            return Err(WireError::Protocol(
                "applet registration epoch evidence did must be a bare did:webvh or did:key matching method_version_evidence.method"
                    .to_owned(),
            ));
        }
        if self.accepted_signing_keys.is_empty() {
            return Err(WireError::Protocol(
                "applet registration epoch evidence accepted_signing_keys must not be empty"
                    .to_owned(),
            ));
        }
        for (index, key) in self.accepted_signing_keys.iter().enumerate() {
            if self.accepted_signing_keys[..index].contains(key) {
                return Err(WireError::Protocol(
                    "applet registration epoch evidence accepted_signing_keys must be unique"
                        .to_owned(),
                ));
            }
        }
        Ok(())
    }

    pub fn contains_signing_key(&self, verification_method: &str) -> bool {
        self.accepted_signing_keys
            .iter()
            .any(|key| key.key_ref == verification_method)
    }
}

#[cfg_attr(feature = "openapi", derive(salvo_oapi::ToSchema))]
#[derive(Clone, Debug, PartialEq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct AppletRegistrationEpochSecurityPolicy {
    pub claimed_profiles: Vec<String>,
    pub limits: AppletLimits,
    pub ghost_policy: AppletGhostPolicy,
    pub delegation_policy: DelegationPolicy,
    pub e2ee_policy: AppletPackageE2eePolicy,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub widget: Option<Widget>,
}

/// Closed normalized transcript hashed to derive `registration_epoch`.
#[cfg_attr(feature = "openapi", derive(salvo_oapi::ToSchema))]
#[derive(Clone, Debug, PartialEq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct AppletRegistrationEpochTranscript {
    pub schema: String,
    pub derived_registration: AppletRegistrationEpochDerivedRegistration,
    pub service_did_document: AppletRegistrationEpochDidDocument,
    pub accepted_signing_keys: Vec<AppletAcceptedSigningKeyEvidence>,
    pub endpoint_policy: AppletEndpointPolicy,
    pub webhook_signature_policy: WebhookSignaturePolicy,
    pub security_policy: AppletRegistrationEpochSecurityPolicy,
}

impl AppletRegistrationEpochTranscript {
    pub const SCHEMA: &'static str = SchemaId::APPLET_REGISTRATION_EPOCH_TRANSCRIPT_V1;
    pub const DOMAIN_SEPARATOR: &'static [u8] = b"arkret-applet-registration-epoch-v1\n";

    pub fn from_package(
        package: &AppletPackage,
        evidence: &AppletRegistrationEpochEvidence,
    ) -> Result<Self> {
        evidence
            .method_version_evidence
            .validate_for_did(&evidence.did)?;
        if evidence.accepted_signing_keys.is_empty() {
            return Err(WireError::Protocol(
                "applet registration epoch evidence has no signing keys".to_owned(),
            ));
        }
        if package.service_id != arkret_wire::project_did_to_core_id(&evidence.did)? {
            return Err(WireError::Protocol(
                "applet registration epoch evidence service_id mismatch".to_owned(),
            ));
        }
        let mut transcript = Self {
            schema: SchemaId::APPLET_REGISTRATION_EPOCH_TRANSCRIPT_V1.to_owned(),
            derived_registration: AppletRegistrationEpochDerivedRegistration {
                kind: EventKind::AppletRegistration.to_string(),
                applet_id: package.applet_id.clone(),
                service_id: package.service_id.clone(),
                controller_principal_id: package.controller_principal_id.clone(),
                base_url: package.base_url.clone(),
                protocols: package.protocols.clone(),
                namespaces: package.namespaces.clone(),
                receive_events: package.receive_events,
                receive_signals: package.receive_signals,
                rate_limited: package.rate_limited,
                requested_scopes: package.requested_scopes.clone(),
                created_at: package.created_at,
            },
            service_did_document: AppletRegistrationEpochDidDocument {
                did: evidence.did.clone(),
                document_digest: evidence.document_digest.clone(),
                method_version: evidence.method_version_evidence.clone(),
            },
            accepted_signing_keys: evidence.accepted_signing_keys.clone(),
            endpoint_policy: package.endpoint_policy.clone(),
            webhook_signature_policy: package.webhook_signature_policy.clone(),
            security_policy: AppletRegistrationEpochSecurityPolicy {
                claimed_profiles: package.claimed_profiles.clone(),
                limits: package.limits.clone(),
                ghost_policy: package.ghost_policy.clone(),
                delegation_policy: package.delegation_policy.clone(),
                e2ee_policy: package.e2ee_policy.clone(),
                widget: package.widget.clone(),
            },
        };
        transcript.normalize()?;
        transcript.validate_normalized()?;
        Ok(transcript)
    }

    pub fn normalize(&mut self) -> Result<()> {
        validate_protocols(&self.derived_registration.protocols)?;
        sort_namespace_entries(
            "namespaces.realms",
            &mut self.derived_registration.namespaces.realms,
        )?;
        sort_namespace_entries(
            "namespaces.handles",
            &mut self.derived_registration.namespaces.handles,
        )?;
        sort_unique_strings(
            "requested_scopes",
            &mut self.derived_registration.requested_scopes,
        )?;
        sort_unique_strings(
            "claimed_profiles",
            &mut self.security_policy.claimed_profiles,
        )?;
        self.accepted_signing_keys
            .sort_by(|left, right| left.key_ref.as_bytes().cmp(right.key_ref.as_bytes()));
        reject_duplicate_adjacent_by(
            "accepted_signing_keys",
            &self.accepted_signing_keys,
            |left, right| left.key_ref == right.key_ref,
        )?;
        self.webhook_signature_policy
            .accepted_signature_algorithms
            .sort_by(|left, right| {
                left.as_wire_name()
                    .as_bytes()
                    .cmp(right.as_wire_name().as_bytes())
            });
        reject_duplicate_adjacent_by(
            "webhook_signature_policy.accepted_signature_algorithms",
            &self.webhook_signature_policy.accepted_signature_algorithms,
            |left, right| left == right,
        )?;
        self.endpoint_policy.endpoints.sort_by(|left, right| {
            (left.method, left.path.as_bytes(), left.authentication_kind).cmp(&(
                right.method,
                right.path.as_bytes(),
                right.authentication_kind,
            ))
        });
        reject_duplicate_adjacent_by(
            "endpoint_policy.endpoints",
            &self.endpoint_policy.endpoints,
            |left, right| {
                left.method == right.method
                    && left.path == right.path
                    && left.authentication_kind == right.authentication_kind
            },
        )
    }

    pub fn validate_normalized(&self) -> Result<()> {
        if self.schema != SchemaId::APPLET_REGISTRATION_EPOCH_TRANSCRIPT_V1 {
            return Err(WireError::Protocol(
                "applet registration epoch transcript schema mismatch".to_owned(),
            ));
        }
        if self.derived_registration.kind != arkret_wire::event_kind_str::APPLET_REGISTRATION {
            return Err(WireError::Protocol(
                "applet registration epoch transcript kind mismatch".to_owned(),
            ));
        }
        let service_id = arkret_wire::project_did_to_core_id(&self.service_did_document.did)?;
        if self.derived_registration.service_id != service_id {
            return Err(WireError::Protocol(
                "applet registration epoch transcript service_id mismatch".to_owned(),
            ));
        }
        self.service_did_document.method_version.validate()?;
        let expected_method = core_method_name(&service_id)?;
        if self.service_did_document.method_version.method != expected_method {
            return Err(WireError::Protocol(
                "applet registration epoch DID method evidence mismatch".to_owned(),
            ));
        }
        if verification_method_controller_core(self.webhook_signature_policy.key_ref.as_str())?
            != service_id
        {
            return Err(WireError::Protocol(
                "applet registration epoch signing key is outside service DID".to_owned(),
            ));
        }
        for key in &self.accepted_signing_keys {
            if verification_method_controller_core(key.key_ref.as_str())? != service_id {
                return Err(WireError::Protocol(
                    "applet registration epoch signing key is outside service DID".to_owned(),
                ));
            }
        }
        if !self
            .accepted_signing_keys
            .iter()
            .any(|key| key.key_ref == self.webhook_signature_policy.key_ref)
        {
            return Err(WireError::Protocol(
                "applet registration epoch webhook key is not accepted".to_owned(),
            ));
        }
        validate_protocols(&self.derived_registration.protocols)?;
        validate_namespace_entries(
            "namespaces.realms",
            &self.derived_registration.namespaces.realms,
        )?;
        validate_namespace_entries(
            "namespaces.handles",
            &self.derived_registration.namespaces.handles,
        )?;
        validate_strictly_sorted_strings(
            "requested_scopes",
            &self.derived_registration.requested_scopes,
        )?;
        validate_strictly_sorted_strings(
            "claimed_profiles",
            &self.security_policy.claimed_profiles,
        )?;
        validate_strictly_sorted_by(
            "accepted_signing_keys",
            &self.accepted_signing_keys,
            |left, right| left.key_ref.as_bytes().cmp(right.key_ref.as_bytes()),
        )?;
        validate_strictly_sorted_by(
            "webhook_signature_policy.accepted_signature_algorithms",
            &self.webhook_signature_policy.accepted_signature_algorithms,
            |left, right| {
                left.as_wire_name()
                    .as_bytes()
                    .cmp(right.as_wire_name().as_bytes())
            },
        )?;
        validate_strictly_sorted_by(
            "endpoint_policy.endpoints",
            &self.endpoint_policy.endpoints,
            |left, right| {
                (left.method, left.path.as_bytes(), left.authentication_kind).cmp(&(
                    right.method,
                    right.path.as_bytes(),
                    right.authentication_kind,
                ))
            },
        )?;
        if self.accepted_signing_keys.is_empty()
            || self.endpoint_policy.endpoints.is_empty()
            || self
                .webhook_signature_policy
                .accepted_signature_algorithms
                .is_empty()
            || self.security_policy.claimed_profiles.is_empty()
        {
            return Err(WireError::Protocol(
                "applet registration epoch transcript contains an empty required set".to_owned(),
            ));
        }
        Ok(())
    }

    pub fn canonical_json_bytes(&self) -> Result<Vec<u8>> {
        self.validate_normalized()?;
        Ok(canonical::canonical_json_bytes(self)?)
    }

    pub fn signing_bytes(&self) -> Result<Vec<u8>> {
        let canonical_bytes = self.canonical_json_bytes()?;
        let mut bytes = Vec::with_capacity(Self::DOMAIN_SEPARATOR.len() + canonical_bytes.len());
        bytes.extend_from_slice(Self::DOMAIN_SEPARATOR);
        bytes.extend_from_slice(&canonical_bytes);
        Ok(bytes)
    }

    pub fn registration_epoch(&self) -> Result<Hash> {
        Hash::new(canonical::sha256_digest(&self.signing_bytes()?)).map_err(Into::into)
    }
}

fn sort_unique_strings(context: &str, values: &mut [String]) -> Result<()> {
    values.sort_by(|left, right| left.as_bytes().cmp(right.as_bytes()));
    reject_duplicate_adjacent_by(context, values, |left, right| left == right)
}

fn sort_namespace_entries(context: &str, values: &mut [AppletNamespaceEntry]) -> Result<()> {
    values.sort_by(|left, right| {
        (left.pattern.as_bytes(), left.exclusive).cmp(&(right.pattern.as_bytes(), right.exclusive))
    });
    reject_duplicate_adjacent_by(context, values, |left, right| left.pattern == right.pattern)
}

fn validate_namespace_entries(context: &str, values: &[AppletNamespaceEntry]) -> Result<()> {
    validate_strictly_sorted_by(context, values, |left, right| {
        (left.pattern.as_bytes(), left.exclusive).cmp(&(right.pattern.as_bytes(), right.exclusive))
    })
}

pub(crate) fn validate_protocols(values: &[String]) -> Result<()> {
    if values.is_empty() || values.iter().any(|p| !arkret_wire::valid_ghost_protocol(p)) {
        return Err(WireError::Protocol("invalid Applet protocols".into()));
    }
    validate_strictly_sorted_strings("protocols", values)
}

fn deserialize_protocols<'de, D: Deserializer<'de>>(
    deserializer: D,
) -> std::result::Result<Vec<String>, D::Error> {
    let values = Vec::<String>::deserialize(deserializer)?;
    validate_protocols(&values).map_err(serde::de::Error::custom)?;
    Ok(values)
}

fn serialize_protocols<S: serde::Serializer>(
    values: &[String],
    serializer: S,
) -> std::result::Result<S::Ok, S::Error> {
    validate_protocols(values).map_err(serde::ser::Error::custom)?;
    values.serialize(serializer)
}

#[test]
fn external_protocols_are_exact_ordered_identifiers() {
    validate_protocols(&["a.0_-".into(), "z".repeat(64)]).unwrap();
    for invalid in ["", "Slack", "a/b", "slack\n", " slack", &"a".repeat(65)] {
        assert!(validate_protocols(&[invalid.to_owned()]).is_err());
    }
    assert!(validate_protocols(&[]).is_err());
    assert!(validate_protocols(&["a".into(), "a".into()]).is_err());
    assert!(validate_protocols(&["b".into(), "a".into()]).is_err());
}

fn validate_strictly_sorted_strings(context: &str, values: &[String]) -> Result<()> {
    validate_strictly_sorted_by(context, values, |left, right| {
        left.as_bytes().cmp(right.as_bytes())
    })
}

fn validate_strictly_sorted_by<T>(
    context: &str,
    values: &[T],
    compare: impl Fn(&T, &T) -> std::cmp::Ordering,
) -> Result<()> {
    if values
        .windows(2)
        .any(|pair| compare(&pair[0], &pair[1]) != std::cmp::Ordering::Less)
    {
        return Err(WireError::Protocol(format!(
            "applet registration epoch {context} is unsorted or contains duplicates"
        )));
    }
    Ok(())
}

fn reject_duplicate_adjacent_by<T>(
    context: &str,
    values: &[T],
    equal: impl Fn(&T, &T) -> bool,
) -> Result<()> {
    if values.windows(2).any(|pair| equal(&pair[0], &pair[1])) {
        return Err(WireError::Protocol(format!(
            "applet registration epoch {context} contains duplicate entries"
        )));
    }
    Ok(())
}

fn core_method_name(service_id: &DidCoreId) -> Result<String> {
    let method = service_id
        .as_str()
        .strip_prefix("ak:did_core:")
        .and_then(|value| value.split(':').next())
        .filter(|value| !value.is_empty())
        .ok_or_else(|| WireError::Protocol("service_id has no DID method name".to_owned()))?;
    Ok(format!("did:{method}"))
}

fn verification_method_controller_core(verification_method: &str) -> Result<DidCoreId> {
    let controller = verification_method
        .split_once('#')
        .map(|(controller, _)| controller)
        .ok_or_else(|| {
            WireError::Protocol("applet signing key requires a DID URL fragment".to_owned())
        })?;
    arkret_wire::project_did_to_core_id(&Did::new(controller)?).map_err(Into::into)
}

pub fn applet_document_digest(document: &W3cDidDocument) -> Result<Hash> {
    arkret_models_identity::normalized_did_document_digest(document)
}

// ─── S-13 (2026-06-04): Applet Package + install aggregate objects ────────
//
// Spec `applet-schema.md` §1a/§1b + `applet-integration.md` §4a/§4b. The
// Package is a controller-signed *distribution* object: it is NOT Realm
// history and NOT a grant. The Station authorization capability derives a
// canonical `ak.applet.registration` and capability grants during
// `ak.self.applet.command.install.v1`.

/// Controller-signed installable Applet package (`ak.schema.applet_package.v1`).
///
/// Build it unsigned via [`AppletPackage::new`],
/// [`stamp_package_digest`](Self::stamp_package_digest) to
/// stamp `package_digest`, then [`sign`](Self::sign) with the controller
/// signer. [`to_registration`](Self::to_registration) performs the
/// spec §1a Package→registration derivation.
#[cfg_attr(feature = "openapi", derive(salvo_oapi::ToSchema))]
#[derive(Clone, Debug, PartialEq)]
pub struct AppletPackage {
    /// Always `ak.schema.applet_package.v1`.
    pub schema: String,
    /// Distribution identifier only — never a grant subject.
    pub package_id: String,
    /// Canonical `ak:applet:<uuidv7>` identifier.
    pub applet_id: AppletId,
    pub service_id: DidCoreId,
    pub controller_principal_id: DidCoreId,
    pub base_url: String,
    /// MUST contain at least `ak.profile.applet_service.v1`.
    pub claimed_profiles: Vec<String>,
    pub protocols: Vec<String>,
    pub namespaces: AppletWireNamespaces,
    /// Capability action request list for approval UI only, never a grant.
    pub requested_scopes: Vec<String>,
    /// Supported Applet API endpoints + auth requirements
    /// (`applet-package.schema.json#/$defs/endpoint_policy`).
    /// Renamed `endpoint_set` → `endpoint_policy` (2026-06-10, hard_reject;
    /// `normative-language.md` §7 forbids `*_set` wire suffixes).
    pub endpoint_policy: AppletEndpointPolicy,
    /// HTTP message signature key ref / accepted algorithms.
    pub webhook_signature_policy: WebhookSignaturePolicy,
    pub receive_events: bool,
    pub receive_signals: bool,
    pub rate_limited: bool,
    /// Max transaction events / payload bytes / rate-limit hint
    /// (`applet-package.schema.json#/$defs/limits`).
    pub limits: AppletLimits,
    /// Ghost Actor support + accountability template
    /// (`applet-package.schema.json#/$defs/ghost_policy`).
    pub ghost_policy: AppletGhostPolicy,
    /// Delegated native-user acting request; defaults to disabled.
    pub delegation_policy: DelegationPolicy,
    /// MLS join request; defaults to disabled.
    pub e2ee_policy: AppletPackageE2eePolicy,
    /// Widget origin / CSP / token scope / consent.
    pub widget: Option<Widget>,
    /// Canonical package hash (excludes `package_digest` + `proof`).
    /// `None` until [`stamp_package_digest`](Self::stamp_package_digest).
    pub package_digest: Option<Hash>,
    /// Canonical security epoch hash. New packages start with the all-zero
    /// sentinel and MUST call
    /// [`stamp_registration_epoch`](Self::stamp_registration_epoch)
    /// after all security-relevant fields and evidence are finalized.
    pub registration_epoch: Hash,
    pub expires_at: Option<Timestamp>,
    pub created_at: Timestamp,
    /// Controller DID detached proof. `None` until [`sign`](Self::sign).
    pub proof: Option<DetachedProof>,
}

#[derive(Serialize, Deserialize)]
#[serde(remote = "AppletPackage", deny_unknown_fields)]
struct PackageProjection {
    schema: String,
    #[serde(deserialize_with = "arkret_wire::deserialize_bounded_non_typed_identifier")]
    package_id: String,
    applet_id: AppletId,
    service_id: DidCoreId,
    controller_principal_id: DidCoreId,
    base_url: String,
    claimed_profiles: Vec<String>,
    #[serde(serialize_with = "serialize_protocols")]
    #[serde(deserialize_with = "deserialize_protocols")]
    protocols: Vec<String>,
    namespaces: AppletWireNamespaces,
    requested_scopes: Vec<String>,
    endpoint_policy: AppletEndpointPolicy,
    webhook_signature_policy: WebhookSignaturePolicy,
    #[serde(rename = "events_subscribed")]
    receive_events: bool,
    #[serde(rename = "signals_subscribed")]
    receive_signals: bool,
    rate_limited: bool,
    limits: AppletLimits,
    ghost_policy: AppletGhostPolicy,
    delegation_policy: DelegationPolicy,
    e2ee_policy: AppletPackageE2eePolicy,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    #[serde(deserialize_with = "arkret_canonical::serde_helpers::deserialize_non_null_optional")]
    widget: Option<Widget>,
    #[serde(
        skip_serializing_if = "Option::is_none",
        deserialize_with = "arkret_canonical::serde_helpers::deserialize_non_null_optional"
    )]
    package_digest: Option<Hash>,
    registration_epoch: Hash,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    #[serde(with = "arkret_canonical::serde_helpers::non_null_optional_canonical_timestamp")]
    expires_at: Option<Timestamp>,
    #[serde(with = "arkret_canonical::serde_helpers::canonical_timestamp")]
    created_at: Timestamp,
    #[serde(
        skip_serializing_if = "Option::is_none",
        deserialize_with = "arkret_canonical::serde_helpers::deserialize_non_null_optional"
    )]
    proof: Option<DetachedProof>,
}

impl Serialize for AppletPackage {
    fn serialize<S: serde::Serializer>(
        &self,
        serializer: S,
    ) -> std::result::Result<S::Ok, S::Error> {
        if self.package_digest.is_none() || self.proof.is_none() {
            return Err(serde::ser::Error::custom(
                "package digest and proof are required",
            ));
        }
        PackageProjection::serialize(self, serializer)
    }
}

impl<'de> Deserialize<'de> for AppletPackage {
    fn deserialize<D: Deserializer<'de>>(deserializer: D) -> std::result::Result<Self, D::Error> {
        PackageProjection::deserialize(deserializer)
    }
}

impl AppletPackage {
    fn projection(&self) -> Result<Value> {
        Ok(PackageProjection::serialize(
            self,
            serde_json::value::Serializer,
        )?)
    }

    pub const SCHEMA: &'static str = SchemaId::APPLET_PACKAGE_V1;

    /// Build an unsigned package without a stamped digest. Caller MUST
    /// [`stamp_package_digest`](Self::stamp_package_digest), then
    /// [`sign`](Self::sign) before publishing.
    #[allow(clippy::too_many_arguments)]
    pub fn new(
        package_id: impl Into<String>,
        applet_id: AppletId,
        service_id: DidCoreId,
        service_did: Did,
        controller_principal_id: DidCoreId,
        base_url: impl Into<String>,
        mut protocols: Vec<String>,
        namespaces: AppletWireNamespaces,
    ) -> Self {
        protocols.sort_unstable();
        let webhook_key_ref = DidUrl::new(format!("{service_did}#applet-webhook"))
            .expect("full service DID yields a valid key ref");
        Self {
            schema: SchemaId::APPLET_PACKAGE_V1.to_owned(),
            package_id: package_id.into(),
            applet_id,
            service_id,
            controller_principal_id,
            base_url: base_url.into(),
            claimed_profiles: vec![ProfileId::APPLET_SERVICE_V1.to_owned()],
            protocols,
            namespaces,
            requested_scopes: Vec::new(),
            endpoint_policy: AppletEndpointPolicy::default(),
            webhook_signature_policy: WebhookSignaturePolicy::http_message_signature(
                webhook_key_ref,
                vec![HttpMessageSignatureAlgorithm::Ed25519],
            ),
            receive_events: false,
            receive_signals: false,
            rate_limited: true,
            limits: AppletLimits::default(),
            ghost_policy: AppletGhostPolicy::default(),
            delegation_policy: DelegationPolicy::default(),
            e2ee_policy: AppletPackageE2eePolicy {
                enabled: false,
                mls_join_requested: Some(false),
                extensions: XExtensionMap::default(),
            },
            widget: None,
            package_digest: None,
            registration_epoch: Hash::new(format!("sha256:{}", "0".repeat(64)))
                .expect("the registration epoch sentinel is a valid SHA-256 hash"),
            created_at: Timestamp::now(),
            expires_at: None,
            proof: None,
        }
    }

    /// Build the normalized closed transcript for the package's current
    /// security-relevant fields.
    pub fn registration_epoch_transcript(
        &self,
        evidence: &AppletRegistrationEpochEvidence,
    ) -> Result<AppletRegistrationEpochTranscript> {
        AppletRegistrationEpochTranscript::from_package(self, evidence)
    }

    /// Recompute the registration epoch using the v1 domain-separated
    /// transcript algorithm.
    pub fn compute_registration_epoch(
        &self,
        evidence: &AppletRegistrationEpochEvidence,
    ) -> Result<Hash> {
        self.registration_epoch_transcript(evidence)?
            .registration_epoch()
    }

    /// Stamp the registration epoch from explicit install-time evidence.
    /// The evidence is not stored in or serialized with the distribution
    /// package and therefore never enters its digest or controller proof.
    pub fn stamp_registration_epoch(
        &mut self,
        evidence: &AppletRegistrationEpochEvidence,
    ) -> Result<()> {
        self.registration_epoch = self.compute_registration_epoch(evidence)?;
        self.package_digest = None;
        self.proof = None;
        Ok(())
    }

    /// Package identity is independent of both the derived epoch and the outer proof.
    pub fn compute_package_digest(&self) -> Result<Hash> {
        self.validate_package_id()?;
        let mut bare = self.projection()?;
        let fields = bare.as_object_mut().expect("package object");
        for name in ["proof", "package_digest", "registration_epoch"] {
            fields.remove(name);
        }
        Hash::new(canonical::canonical_sha256(&bare)?).map_err(Into::into)
    }

    /// Compute and stamp `package_digest`.
    pub fn stamp_package_digest(&mut self) -> Result<()> {
        self.package_digest = Some(self.compute_package_digest()?);
        self.proof = None;
        Ok(())
    }

    /// Sign the canonical package (with `proof` removed) using the
    /// controller signer and stamp `proof`. Call
    /// [`stamp_package_digest`](Self::stamp_package_digest)
    /// first so the digest is part of the signed bytes.
    pub fn sign<S: PayloadSigner + ?Sized>(
        &mut self,
        signer: &S,
        verification_method: &DidUrl,
    ) -> Result<()> {
        self.validate_package_id()?;
        if signer.verification_method_id() != verification_method {
            return Err(WireError::Protocol(
                "package signer does not match verification method".into(),
            ));
        }
        let mut proof = DetachedProof {
            verification_method: verification_method.clone(),
            created_at: Timestamp::now(),
            domain: None,
            audience: None,
            signature: String::new(),
        };
        proof.signature = arkret_canonical::base64url_encode(
            signer.sign_raw(&self.package_proof_transcript(&proof)?)?,
        );
        self.proof = Some(proof);
        Ok(())
    }

    /// Recompute the complete publisher binding from the original package.
    pub fn package_proof_transcript(&self, proof: &DetachedProof) -> Result<Vec<u8>> {
        if self.package_digest.as_ref() != Some(&self.compute_package_digest()?) {
            return Err(WireError::Protocol(
                "missing or stale package digest".into(),
            ));
        }
        let mut unsigned = self.projection()?;
        unsigned
            .as_object_mut()
            .expect("package object")
            .remove("proof");
        let context = arkret_wire::ProofContextId::APPLET_PACKAGE_PROOF_V1;
        let mut binding = serde_json::to_value(proof)?;
        binding
            .as_object_mut()
            .expect("proof object")
            .remove("signature");
        binding["context"] = context.into();
        binding["payload_digest"] = arkret_canonical::canonical_sha256(&unsigned)?.into();
        binding["applet_id"] = serde_json::to_value(&self.applet_id)?;
        binding["controller_principal_id"] = serde_json::to_value(&self.controller_principal_id)?;
        let mut bytes = context.as_bytes().to_vec();
        bytes.push(b'\n');
        bytes.extend(canonical::canonical_json_bytes(&binding)?);
        Ok(bytes)
    }

    /// Validate the digest-stamped, signed package against the spec §1a required
    /// fields. Rejects a missing base profile, empty protocol /
    /// requested-scope lists, and a digest-unstamped or unsigned package.
    pub fn validate(&self) -> Result<()> {
        self.validate_wire()
    }

    fn validate_package_id(&self) -> Result<()> {
        arkret_wire::validate_bounded_non_typed_identifier(&self.package_id, 256)
            .map_err(|reason| WireError::Protocol(reason.into()))
    }

    pub fn validate_wire(&self) -> Result<()> {
        self.validate_package_id()?;
        if self.schema != SchemaId::APPLET_PACKAGE_V1 {
            return Err(WireError::Protocol(
                "applet package schema mismatch".to_owned(),
            ));
        }
        if !self.base_url.starts_with("https://") || self.endpoint_policy.endpoints.is_empty() {
            return Err(WireError::Protocol(
                "applet package missing required fields".to_owned(),
            ));
        }
        if !self
            .claimed_profiles
            .iter()
            .any(|profile| profile == ProfileId::APPLET_SERVICE_V1)
        {
            return Err(WireError::Protocol(
                "applet package MUST claim ak.profile.applet_service.v1".to_owned(),
            ));
        }
        validate_protocols(&self.protocols)?;
        if self.requested_scopes.is_empty() {
            return Err(WireError::Protocol(
                "applet package requested_scopes are empty".to_owned(),
            ));
        }
        validate_applet_extension_fields("endpoint_policy", &self.endpoint_policy.extra)?;
        for endpoint in &self.endpoint_policy.endpoints {
            validate_applet_extension_fields("endpoint_policy.endpoints", &endpoint.extra)?;
        }
        self.limits.validate()?;
        validate_applet_extension_fields("ghost_policy", &self.ghost_policy.extra)?;
        validate_applet_extension_fields("delegation_policy", &self.delegation_policy.extra)?;
        validate_applet_extension_fields("e2ee_policy", &self.e2ee_policy.extensions)?;
        let Some(package_digest) = &self.package_digest else {
            return Err(WireError::Protocol(
                "applet package digest is not stamped".to_owned(),
            ));
        };
        if package_digest != &self.compute_package_digest()? {
            return Err(WireError::Protocol(
                "applet package digest does not match its canonical content".to_owned(),
            ));
        }
        let proof = self
            .proof
            .as_ref()
            .ok_or_else(|| WireError::Protocol("applet package is not signed".to_owned()))?;
        proof.validate()?;
        Ok(())
    }

    pub fn validate_with_epoch_evidence(
        &self,
        evidence: &AppletRegistrationEpochEvidence,
    ) -> Result<()> {
        self.validate_wire()?;
        if arkret_wire::project_did_to_core_id(&evidence.did)? != self.service_id {
            return Err(WireError::Protocol(
                "applet package registration_epoch_evidence service_id mismatch".to_owned(),
            ));
        }
        if evidence.accepted_signing_keys.is_empty() {
            return Err(WireError::Protocol(
                "applet package registration_epoch_evidence signing keys are empty".to_owned(),
            ));
        }
        let recomputed = self.compute_registration_epoch(evidence)?;
        if recomputed != self.registration_epoch {
            return Err(WireError::Protocol(
                "applet package registration_epoch does not match its transcript".to_owned(),
            ));
        }
        Ok(())
    }

    /// Manifest snapshot folded into the derived registration's
    /// `manifest` slot (spec §1a derivation row `manifest`).
    pub fn manifest_snapshot(
        &self,
        registration_epoch_evidence: &AppletRegistrationEpochEvidence,
    ) -> AppletRegistrationManifest {
        AppletRegistrationManifest {
            claimed_profiles: self.claimed_profiles.clone(),
            limits: self.limits.clone(),
            ghost_policy: self.ghost_policy.clone(),
            delegation_policy: self.delegation_policy.clone(),
            e2ee_policy: self.e2ee_policy.clone(),
            widget: self.widget.clone(),
            registration_epoch_evidence: registration_epoch_evidence.clone(),
        }
    }

    /// Derive the canonical `ak.applet.registration` payload per the
    /// spec §1a mapping table. This is payload derivation only: the formal
    /// install request supplies its caller-signed registration Event, and the
    /// Station validates and atomically commits the fixed local unit
    /// without re-signing or federation fan-out.
    pub fn to_registration(
        &self,
        registration_epoch_evidence: &AppletRegistrationEpochEvidence,
        expected_commit_id: Option<arkret_wire::StreamCommitId>,
    ) -> Result<AppletRegistrationPayload> {
        self.validate_with_epoch_evidence(registration_epoch_evidence)?;
        Ok(AppletRegistrationPayload {
            applet_id: self.applet_id.clone(),
            service_id: self.service_id.clone(),
            expected_commit_id,
            controller_principal_id: self.controller_principal_id.clone(),
            base_url: self.base_url.clone(),
            claimed_profiles: self.claimed_profiles.clone(),
            protocols: self.protocols.clone(),
            namespaces: self.namespaces.clone(),
            receive_events: self.receive_events,
            receive_signals: self.receive_signals,
            rate_limited: self.rate_limited,
            requested_scopes: self.requested_scopes.clone(),
            registration_epoch: self.registration_epoch.clone(),
            webhook_signature_policy: self.webhook_signature_policy.clone(),
            manifest: self.manifest_snapshot(registration_epoch_evidence),
            proof: self.proof.clone().ok_or_else(|| {
                WireError::Protocol(
                    "applet package must be signed before deriving its registration payload"
                        .to_owned(),
                )
            })?,
        })
    }
}

fn validate_applet_extension_fields(context: &str, fields: &BTreeMap<String, Value>) -> Result<()> {
    for name in fields.keys() {
        let Some(suffix) = name.strip_prefix("x_") else {
            return Err(WireError::Protocol(format!(
                "{context} contains non-extension field {name}"
            )));
        };
        if suffix.is_empty()
            || suffix.len() > 64
            || !suffix.bytes().enumerate().all(|(index, byte)| {
                if index == 0 {
                    byte.is_ascii_lowercase()
                } else {
                    byte.is_ascii_lowercase() || byte.is_ascii_digit() || byte == b'_'
                }
            })
        {
            return Err(WireError::Protocol(format!(
                "{context} contains invalid extension field {name}"
            )));
        }
    }
    Ok(())
}

include!("generated/registration_contracts.rs");

// A plan carries the package snapshot before commit-only epoch evidence is attached.
#[allow(dead_code)]
#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct PlannedRegistration {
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
    manifest: PlannedManifest,
    #[serde(with = "arkret_canonical::serde_helpers::canonical_timestamp")]
    created_at: Timestamp,
    proof: DetachedProof,
}

#[allow(dead_code)]
#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct PlannedManifest {
    claimed_profiles: Vec<String>,
    limits: AppletLimits,
    ghost_policy: AppletGhostPolicy,
    delegation_policy: DelegationPolicy,
    e2ee_policy: AppletPackageE2eePolicy,
    #[serde(
        default,
        deserialize_with = "arkret_canonical::serde_helpers::deserialize_non_null_optional"
    )]
    widget: Option<Widget>,
}

pub(crate) fn check_registration_projection(payload: serde_json::Value) -> Result<()> {
    let planned: PlannedRegistration = serde_json::from_value(payload)?;
    if !planned.base_url.starts_with("https://")
        || planned.claimed_profiles.is_empty()
        || planned.claimed_profiles != planned.manifest.claimed_profiles
    {
        return Err(WireError::Protocol(
            "inconsistent planned registration manifest".into(),
        ));
    }
    Ok(())
}
