use super::*;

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
    #[serde(
        default,
        skip_serializing_if = "Option::is_none",
        deserialize_with = "arkret_canonical::serde_helpers::deserialize_non_null_optional"
    )]
    pub command_catalog: Option<AppletCommandCatalog>,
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
                command_catalog: package.command_catalog.clone(),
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
        validate_applet_command_catalog_profile_coupling(
            &self.security_policy.claimed_profiles,
            self.security_policy.widget.is_some(),
            self.security_policy.command_catalog.as_ref(),
        )?;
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

pub(super) fn sort_unique_strings(context: &str, values: &mut [String]) -> Result<()> {
    values.sort_by(|left, right| left.as_bytes().cmp(right.as_bytes()));
    reject_duplicate_adjacent_by(context, values, |left, right| left == right)
}

pub(super) fn sort_namespace_entries(
    context: &str,
    values: &mut [AppletNamespaceEntry],
) -> Result<()> {
    values.sort_by(|left, right| {
        (left.pattern.as_bytes(), left.exclusive).cmp(&(right.pattern.as_bytes(), right.exclusive))
    });
    reject_duplicate_adjacent_by(context, values, |left, right| left.pattern == right.pattern)
}

pub(super) fn validate_namespace_entries(
    context: &str,
    values: &[AppletNamespaceEntry],
) -> Result<()> {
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

pub(super) fn deserialize_protocols<'de, D: Deserializer<'de>>(
    deserializer: D,
) -> std::result::Result<Vec<String>, D::Error> {
    let values = Vec::<String>::deserialize(deserializer)?;
    validate_protocols(&values).map_err(serde::de::Error::custom)?;
    Ok(values)
}

pub(super) fn serialize_protocols<S: serde::Serializer>(
    values: &[String],
    serializer: S,
) -> std::result::Result<S::Ok, S::Error> {
    validate_protocols(values).map_err(serde::ser::Error::custom)?;
    values.serialize(serializer)
}

#[test]
pub(super) fn external_protocols_are_exact_ordered_identifiers() {
    validate_protocols(&["a.0_-".into(), "z".repeat(64)]).unwrap();
    for invalid in ["", "Slack", "a/b", "slack\n", " slack", &"a".repeat(65)] {
        assert!(validate_protocols(&[invalid.to_owned()]).is_err());
    }
    assert!(validate_protocols(&[]).is_err());
    assert!(validate_protocols(&["a".into(), "a".into()]).is_err());
    assert!(validate_protocols(&["b".into(), "a".into()]).is_err());
}

pub(super) fn validate_strictly_sorted_strings(context: &str, values: &[String]) -> Result<()> {
    validate_strictly_sorted_by(context, values, |left, right| {
        left.as_bytes().cmp(right.as_bytes())
    })
}

pub(super) fn validate_strictly_sorted_by<T>(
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

pub(super) fn reject_duplicate_adjacent_by<T>(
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

pub(super) fn core_method_name(service_id: &DidCoreId) -> Result<String> {
    let method = service_id
        .as_str()
        .strip_prefix("ak:did_core:")
        .and_then(|value| value.split(':').next())
        .filter(|value| !value.is_empty())
        .ok_or_else(|| WireError::Protocol("service_id has no DID method name".to_owned()))?;
    Ok(format!("did:{method}"))
}

pub(super) fn verification_method_controller_core(verification_method: &str) -> Result<DidCoreId> {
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
    /// Distribution handle only — never a grant subject.
    pub package_handle: String,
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
    /// Bounded static Applet command catalog (`ak.profile.applet_commands.v1`).
    pub command_catalog: Option<AppletCommandCatalog>,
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
pub(super) struct PackageProjection {
    pub(super) schema: String,
    #[serde(deserialize_with = "arkret_wire::deserialize_bounded_non_typed_identifier")]
    pub(super) package_handle: String,
    pub(super) applet_id: AppletId,
    pub(super) service_id: DidCoreId,
    pub(super) controller_principal_id: DidCoreId,
    pub(super) base_url: String,
    pub(super) claimed_profiles: Vec<String>,
    #[serde(serialize_with = "serialize_protocols")]
    #[serde(deserialize_with = "deserialize_protocols")]
    pub(super) protocols: Vec<String>,
    pub(super) namespaces: AppletWireNamespaces,
    pub(super) requested_scopes: Vec<String>,
    pub(super) endpoint_policy: AppletEndpointPolicy,
    pub(super) webhook_signature_policy: WebhookSignaturePolicy,
    #[serde(rename = "events_subscribed")]
    pub(super) receive_events: bool,
    #[serde(rename = "signals_subscribed")]
    pub(super) receive_signals: bool,
    pub(super) rate_limited: bool,
    pub(super) limits: AppletLimits,
    pub(super) ghost_policy: AppletGhostPolicy,
    pub(super) delegation_policy: DelegationPolicy,
    pub(super) e2ee_policy: AppletPackageE2eePolicy,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    #[serde(deserialize_with = "arkret_canonical::serde_helpers::deserialize_non_null_optional")]
    pub(super) widget: Option<Widget>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    #[serde(deserialize_with = "arkret_canonical::serde_helpers::deserialize_non_null_optional")]
    pub(super) command_catalog: Option<AppletCommandCatalog>,
    #[serde(
        skip_serializing_if = "Option::is_none",
        deserialize_with = "arkret_canonical::serde_helpers::deserialize_non_null_optional"
    )]
    pub(super) package_digest: Option<Hash>,
    pub(super) registration_epoch: Hash,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    #[serde(with = "arkret_canonical::serde_helpers::non_null_optional_canonical_timestamp")]
    pub(super) expires_at: Option<Timestamp>,
    #[serde(with = "arkret_canonical::serde_helpers::canonical_timestamp")]
    pub(super) created_at: Timestamp,
    #[serde(
        skip_serializing_if = "Option::is_none",
        deserialize_with = "arkret_canonical::serde_helpers::deserialize_non_null_optional"
    )]
    pub(super) proof: Option<DetachedProof>,
}
