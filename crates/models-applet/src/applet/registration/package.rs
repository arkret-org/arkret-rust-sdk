use super::*;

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
    pub(super) fn projection(&self) -> Result<Value> {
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
        package_handle: impl Into<String>,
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
            package_handle: package_handle.into(),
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
            command_catalog: None,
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
        self.validate_package_handle()?;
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
        self.validate_package_handle()?;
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

    pub(super) fn validate_package_handle(&self) -> Result<()> {
        arkret_wire::validate_bounded_non_typed_identifier(&self.package_handle, 256)
            .map_err(|reason| WireError::Protocol(reason.into()))
    }

    pub fn validate_wire(&self) -> Result<()> {
        self.validate_package_handle()?;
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
        validate_applet_command_catalog_profile_coupling(
            &self.claimed_profiles,
            self.widget.is_some(),
            self.command_catalog.as_ref(),
        )?;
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
            command_catalog: self.command_catalog.clone(),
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

pub(super) fn validate_applet_extension_fields(
    context: &str,
    fields: &BTreeMap<String, Value>,
) -> Result<()> {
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

// A plan carries the package snapshot before commit-only epoch evidence is attached.
#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct PlannedRegistration {
    #[serde(rename = "applet_id")]
    _applet_id: AppletId,
    #[serde(rename = "service_id")]
    _service_id: DidCoreId,
    #[serde(deserialize_with = "arkret_canonical::serde_helpers::deserialize_required_nullable")]
    #[serde(rename = "expected_commit_id")]
    _expected_commit_id: Option<arkret_wire::StreamCommitId>,
    #[serde(rename = "controller_principal_id")]
    _controller_principal_id: DidCoreId,
    base_url: String,
    claimed_profiles: Vec<String>,
    #[serde(deserialize_with = "deserialize_protocols")]
    #[serde(rename = "protocols")]
    _protocols: Vec<String>,
    #[serde(rename = "namespaces")]
    _namespaces: AppletWireNamespaces,
    #[serde(rename = "events_subscribed")]
    _receive_events: bool,
    #[serde(rename = "signals_subscribed")]
    _receive_signals: bool,
    #[serde(rename = "rate_limited")]
    _rate_limited: bool,
    #[serde(rename = "requested_scopes")]
    _requested_scopes: Vec<String>,
    #[serde(rename = "registration_epoch")]
    _registration_epoch: Hash,
    #[serde(rename = "webhook_signature_policy")]
    _webhook_signature_policy: WebhookSignaturePolicy,
    manifest: PlannedManifest,
    #[serde(with = "arkret_canonical::serde_helpers::canonical_timestamp")]
    #[serde(rename = "created_at")]
    _created_at: Timestamp,
    #[serde(rename = "proof")]
    _proof: DetachedProof,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct PlannedManifest {
    claimed_profiles: Vec<String>,
    #[serde(rename = "limits")]
    _limits: AppletLimits,
    #[serde(rename = "ghost_policy")]
    _ghost_policy: AppletGhostPolicy,
    #[serde(rename = "delegation_policy")]
    _delegation_policy: DelegationPolicy,
    #[serde(rename = "e2ee_policy")]
    _e2ee_policy: AppletPackageE2eePolicy,
    #[serde(
        default,
        deserialize_with = "arkret_canonical::serde_helpers::deserialize_non_null_optional"
    )]
    widget: Option<Widget>,
    #[serde(
        default,
        deserialize_with = "arkret_canonical::serde_helpers::deserialize_non_null_optional"
    )]
    command_catalog: Option<AppletCommandCatalog>,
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
    validate_applet_command_catalog_profile_coupling(
        &planned.claimed_profiles,
        planned.manifest.widget.is_some(),
        planned.manifest.command_catalog.as_ref(),
    )?;
    Ok(())
}
