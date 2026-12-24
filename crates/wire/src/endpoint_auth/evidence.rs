use arkret_canonical::Timestamp;

use super::*;

pub fn deserialize_endpoint_auth_bundles<'de, D: serde::Deserializer<'de>>(
    d: D,
) -> std::result::Result<Vec<EndpointAuthBundleEntry>, D::Error> {
    let rows = Vec::<EndpointAuthBundleEntry>::deserialize(d)?;
    if rows.is_empty()
        || rows
            .windows(2)
            .any(|w| w[0].endpoint_bundle_id >= w[1].endpoint_bundle_id)
    {
        return Err(serde::de::Error::custom(
            "endpoint_auth_bundles must be nonempty and strictly ordered",
        ));
    }
    for row in &rows {
        row.validate_content_address()
            .map_err(serde::de::Error::custom)?;
    }
    Ok(rows)
}

impl EndpointAuthBundleEntry {
    pub fn validate_content_address(&self) -> Result<()> {
        if arkret_canonical::canonical_json_bytes(self)?.len() > 262_144 {
            return Err(invalid(
                "endpoint bundle entry exceeds the canonical byte limit",
            ));
        }
        if self.endpoint_bundle_id != self.bundle.content_id()? {
            return Err(invalid("endpoint bundle digest mismatch"));
        }
        self.bundle.validate_shape()
    }
}

pub(super) fn canonical_digest<T: Serialize>(value: &T) -> Result<Hash> {
    Ok(Hash::new(crate::canonical::canonical_sha256(value)?)?)
}

impl AccountGenerationCert {
    /// Validate a bounded chain rooted in the exact generation anchor.
    /// A leaf key or an issuer is never inferred from a directory response.
    pub fn validate_path(&self, path: &[EndpointCapabilityCert]) -> Result<()> {
        if path.len() > 2 {
            return Err(invalid("invalid endpoint delegation depth"));
        }
        let mut seen = BTreeSet::from([self.anchor_device_id.as_str()]);
        let mut issuer = Some(&self.anchor_device_id);
        let mut start = self.issued_at;
        let mut end = None;
        for (i, cert) in path.iter().enumerate() {
            cert.validate_shape()?;
            if issuer != Some(&cert.issuer_device_id)
                || cert.account_id != self.account_id
                || cert.delegation_depth != i as u64 + 1
                || cert.device_generation != self.device_generation
                || cert.not_before < start
                || end.is_some_and(|until| cert.expires_at > until)
            {
                return Err(invalid("endpoint delegation path is discontinuous"));
            }
            start = cert.not_before;
            end = Some(cert.expires_at);
            issuer = match &cert.endpoint_subject {
                EndpointSubject::HumanDevice { device_id, .. } => {
                    if !seen.insert(device_id.as_str()) {
                        return Err(invalid("endpoint authorization cycle"));
                    }
                    Some(device_id)
                }
                _ => None,
            };
        }
        Ok(())
    }
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
#[cfg_attr(feature = "openapi", derive(salvo_oapi::ToSchema))]
pub struct AuthenticatedServiceResolution {
    pub service_id: DidCoreId,
    pub service_kind: String,
    pub method_history_evidence: ResolutionMethodHistoryEvidence,
    pub normalized_did_document: crate::NormalizedDidDocument,
}

impl ServiceResolutionProjection {
    /// Closed shape check for a projection that arrives over the wire.
    ///
    /// It proves the projection is internally consistent - the DID projects
    /// onto `service_id`, the adapter coordinate is a registered method-state
    /// position, and `base_url` is the canonical HTTPS entry - without
    /// resolving anything. Whether the *content* is current is the issuing
    /// Station's responsibility.
    pub fn validate(&self) -> Result<()> {
        let projection_error = |message: &str| WireError::ProtocolCode {
            code: crate::ErrorCode::SchemaViolation,
            message: message.to_owned(),
        };
        if !crate::ServiceKind::ALL
            .iter()
            .any(|kind| kind.as_str() == self.service_kind)
        {
            return Err(projection_error(
                "service route projection carries an unregistered service_kind",
            ));
        }
        if crate::project_did_to_core_id(&self.did)? != self.service_id {
            return Err(projection_error(
                "service route projection DID does not project onto its service_id",
            ));
        }
        if self.method_history_head.is_empty()
            || self.method_history_head.chars().count() > 512
            || self.version_id.is_empty()
            || self.version_id.chars().count() > 512
            || self.version_id.starts_with("ak:")
        {
            return Err(projection_error(
                "service route projection method state coordinates are out of bounds",
            ));
        }
        let Some((adapter, digest)) = self.resolution_event_ref.split_once(':') else {
            return Err(projection_error(
                "service route projection resolution_event_ref is not an adapter coordinate",
            ));
        };
        if !matches!(
            adapter,
            "did-webvh-entry-sha256" | "did-web-document-sha256" | "did-key-did-sha256"
        ) || digest.len() != 64
            || !digest
                .bytes()
                .all(|byte| byte.is_ascii_hexdigit() && !byte.is_ascii_uppercase())
        {
            return Err(projection_error(
                "service route projection resolution_event_ref is not a registered adapter coordinate",
            ));
        }
        let canonical = crate::CanonicalServiceUrl::new(&self.base_url)?;
        canonical.require_https()?;
        if !self.base_url.ends_with('/') {
            return Err(projection_error(
                "service route projection base_url must carry exactly one trailing slash",
            ));
        }
        Ok(())
    }
}

impl AuthenticatedServiceResolution {
    pub fn validate_shape(&self, expected_service_id: &DidCoreId, _now: Timestamp) -> Result<()> {
        self.method_history_evidence.validate_shape()?;
        self.normalized_did_document.validate()?;
        if !crate::ServiceKind::ALL
            .iter()
            .any(|kind| kind.as_str() == self.service_kind)
            || arkret_canonical::canonical_json_bytes(self)?.len() > 1_376_256
            || &self.service_id != expected_service_id
            || crate::project_did_to_core_id(&self.normalized_did_document.id)? != self.service_id
            || self.method_history_evidence.evidence().document_digest
                != crate::did_document::normalized_did_document_digest(
                    &self.normalized_did_document,
                )?
        {
            return Err(WireError::Protocol(
                "invalid authenticated service resolution binding".to_owned(),
            ));
        }
        Ok(())
    }
    /// Derive the route only after method-native verification by the caller.
    pub fn projection(&self) -> Result<ServiceResolutionProjection> {
        self.validate_shape(&self.service_id, Timestamp::now())?;
        let did = &self.normalized_did_document.id;
        let normalized = crate::normalized_did_document(&self.normalized_did_document)?;
        let entries = normalized["services"].as_array().ok_or_else(|| {
            WireError::Protocol("service DID document omits service endpoints".to_owned())
        })?;
        let matches: Vec<_> = entries
            .iter()
            .filter(|entry| {
                entry["protocol_names"]
                    .as_array()
                    .is_some_and(|types| types.len() == 1 && types[0] == "ArkretService")
                    && entry["extensions"].as_array().is_some_and(|extensions| {
                        extensions.iter().any(|row| {
                            row["name"] == "service_kind" && row["value"] == self.service_kind
                        })
                    })
            })
            .collect();
        if matches.len() != 1 {
            return Err(WireError::Protocol(
                "service DID endpoint is missing or ambiguous".to_owned(),
            ));
        }
        let endpoint = matches[0];
        let id = endpoint
            .get("uri")
            .and_then(serde_json::Value::as_str)
            .unwrap_or("");
        if !id.starts_with(&format!("{did}#")) || id.ends_with('#') {
            return Err(WireError::Protocol(
                "service endpoint id is not bound to its DID".to_owned(),
            ));
        }
        let base_url = endpoint
            .get("endpoint")
            .and_then(serde_json::Value::as_str)
            .ok_or_else(|| WireError::Protocol("service endpoint must be a URL".to_owned()))?;
        let canonical = crate::CanonicalServiceUrl::new(base_url)?;
        canonical.require_https()?;
        if canonical.as_str() != base_url {
            return Err(WireError::Protocol(
                "service endpoint is not canonical".to_owned(),
            ));
        }
        let boundary = self.method_history_evidence.boundary();
        Ok(ServiceResolutionProjection {
            service_id: self.service_id.clone(),
            service_kind: self.service_kind.clone(),
            did: did.clone(),
            method_history_head: boundary.to_method_history_head.clone(),
            version_id: boundary.to_version_id.clone(),
            resolution_event_ref: format!(
                "{}:{}",
                match did.method() {
                    "webvh" => "did-webvh-entry-sha256",
                    "web" => "did-web-document-sha256",
                    _ => "did-key-did-sha256",
                },
                boundary
                    .to_method_history_head
                    .strip_prefix("sha256:")
                    .unwrap_or(&boundary.to_method_history_head)
            ),
            base_url: base_url.to_owned(),
        })
    }
}

pub(super) fn recovery_service_id(method: &DidUrl) -> Result<DidCoreId> {
    let (did, fragment) = method
        .as_str()
        .split_once('#')
        .ok_or_else(|| invalid("missing recovery service key fragment"))?;
    if fragment.is_empty() {
        return Err(invalid("empty recovery service key fragment"));
    }
    Ok(crate::project_did_to_core_id(&Did::new(did)?)?)
}

pub(super) fn deserialize_service_histories<'de, D: serde::Deserializer<'de>>(
    de: D,
) -> std::result::Result<Vec<AuthenticatedServiceResolution>, D::Error> {
    let rows = Vec::<AuthenticatedServiceResolution>::deserialize(de)?;
    if rows.is_empty() {
        return Err(serde::de::Error::custom("empty recovery service histories"));
    }
    Ok(rows)
}

impl EndpointAuthBundle {
    pub fn content_id(&self) -> Result<EndpointAuthBundleId> {
        EndpointAuthBundleId::new(format!(
            "ak:endpoint_bundle:{}",
            crate::canonical::canonical_sha256(self)?
        ))
    }

    pub fn validate_shape(&self) -> Result<()> {
        if !matches!(
            self.did_webvh_control_proof,
            ResolutionMethodHistoryEvidence::WebvhLog { .. }
        ) {
            return Err(invalid("endpoint authority requires did:webvh history"));
        }
        self.did_webvh_control_proof.validate_shape()?;
        let mut expected = BTreeSet::new();
        for generation in &self.generation_entries {
            for proof in std::iter::once(&generation.certificate.authority_proof).chain(
                generation
                    .policy_updates
                    .iter()
                    .map(|update| &update.authority_proof),
            ) {
                if proof.method == EndpointAuthorityMethod::TrustedRecoveryService {
                    proof.validate_shape()?;
                    expected.insert(recovery_service_id(&proof.signer_kids[0])?.to_string());
                }
            }
        }
        if !expected.iter().map(String::as_str).eq(self
            .service_resolutions
            .iter()
            .map(|row| row.service_id.as_str()))
        {
            return Err(invalid(
                "missing, unsorted or extraneous recovery service history",
            ));
        }
        let mut prev: Option<&AccountGenerationCert> = None;
        let mut policy: Option<&EndpointRecoveryPolicyCore> = None;
        for (i, entry) in self.generation_entries.iter().enumerate() {
            let cert = &entry.certificate;
            cert.initial_recovery_policy.validate_shape()?;
            cert.authority_proof.validate_shape()?;
            if cert.device_generation != i as u64 + 1
                || cert.account_id != self.account_id
                || !fixed_bytes(&cert.anchor_signing_key, 32)
                || !fixed_bytes(&cert.anchor_hpke_key, 32)
                || !fixed_bytes(&cert.anchor_device_pop_signature, 64)
                || !valid_names(&cert.anchor_algorithms)
                || prev.map(canonical_digest).transpose()? != cert.previous_generation_cert_digest
                || policy.map(canonical_digest).transpose()? != cert.previous_policy_digest
                || prev.is_none()
                    && (cert.authority_proof.method != EndpointAuthorityMethod::DidRoot
                        || cert.initial_recovery_policy.policy_revision != 1)
                || prev.is_some_and(|old| old.issued_at > cert.issued_at)
                || policy.is_some_and(|old| {
                    old.not_before > cert.issued_at
                        || old.not_before > cert.initial_recovery_policy.not_before
                })
                || policy.is_some_and(|old| {
                    old != &cert.initial_recovery_policy
                        && old.policy_revision.checked_add(1)
                            != Some(cert.initial_recovery_policy.policy_revision)
                })
            {
                return Err(invalid(
                    "endpoint authority generation or predecessor mismatch",
                ));
            }
            if let Some(old) = prev {
                for path in &cert.authority_proof.device_witnesses {
                    old.validate_path(path)?;
                }
            }
            let mut current = &cert.initial_recovery_policy;
            for update in &entry.policy_updates {
                update.policy.validate_shape()?;
                update.authority_proof.validate_shape()?;
                if update.account_id != self.account_id
                    || update.device_generation != cert.device_generation
                    || update.policy.not_before < cert.issued_at
                    || update.policy.not_before < current.not_before
                    || update.previous_policy_digest != canonical_digest(current)?
                    || current.policy_revision.checked_add(1) != Some(update.policy.policy_revision)
                {
                    return Err(invalid("endpoint policy update predecessor mismatch"));
                }
                for path in &update.authority_proof.device_witnesses {
                    cert.validate_path(path)?;
                }
                match (
                    current.methods.is_empty(),
                    update.policy.methods.is_empty(),
                    &update.republication_device_approval,
                ) {
                    (true, true, _) => {
                        return Err(invalid("empty policy cannot supersede an empty policy"));
                    }
                    (true, false, Some(approval)) => {
                        cert.validate_path(&approval.capability_path)?;
                        let expected = match approval
                            .capability_path
                            .last()
                            .map(|hop| &hop.endpoint_subject)
                        {
                            None => &cert.anchor_device_id,
                            Some(EndpointSubject::HumanDevice { device_id, .. }) => device_id,
                            _ => return Err(invalid("republication approver is not human")),
                        };
                        if expected != &approval.approver_device_id {
                            return Err(invalid("wrong republication approver device"));
                        }
                    }
                    (true, false, None) => {
                        return Err(invalid("missing independent republication approval"));
                    }
                    (false, _, Some(_)) => {
                        return Err(invalid("unexpected independent republication approval"));
                    }
                    (false, _, None) => {}
                }
                current = &update.policy;
            }
            policy = Some(current);
            prev = Some(cert);
        }
        prev.ok_or_else(|| invalid("missing account generation"))?
            .validate_path(&self.capability_certificates)
    }
}

/// Durable per-account anti-rollback state. Persist only in the same
/// transaction as successful verification. Historical reads do not advance it.
#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct EndpointAuthPins {
    pub(super) account_id: Option<AccountId>,
    pub(super) control_history: Vec<Hash>,
    pub(super) generation_certificates: Vec<Hash>,
    pub(super) policies: std::collections::BTreeMap<u64, Hash>,
    pub(super) revoked_devices: std::collections::BTreeMap<DeviceId, Timestamp>,
}

impl EndpointAuthPins {
    /// Highest independently accepted generation, or zero before enrollment.
    pub fn current_generation(&self) -> u64 {
        self.generation_certificates.len() as u64
    }

    /// Compare independently authenticated histories only up to their common
    /// cut. The caller must check device liveness at the original event cut.
    /// No current authority or revocations are transferred to historical state.
    pub fn verify_historical_prefix(&self, entry: &EndpointAuthBundleEntry) -> Result<()> {
        let mut old = Self::default();
        old.advance(entry)?;
        self.verify_common_prefix(&old)
    }

    /// Collect the longest independently authenticated prefix in each
    /// dimension. Historical cuts may arrive out of order and WebVH updates
    /// need not coincide with a new generation or a policy change. Use only
    /// on a separate history accumulator, never to advance live authority.
    pub fn observe_authenticated_history(&mut self, entry: &EndpointAuthBundleEntry) -> Result<()> {
        let mut incoming = Self::default();
        incoming.advance(entry)?;
        self.verify_common_prefix(&incoming)?;
        self.account_id = incoming.account_id;
        if incoming.control_history.len() > self.control_history.len() {
            self.control_history = incoming.control_history;
        }
        if incoming.generation_certificates.len() > self.generation_certificates.len() {
            self.generation_certificates = incoming.generation_certificates;
        }
        if incoming.policies.len() > self.policies.len() {
            self.policies = incoming.policies;
        }
        Ok(())
    }

    pub(super) fn verify_common_prefix(&self, old: &Self) -> Result<()> {
        if self.account_id.is_some() && self.account_id != old.account_id {
            return Err(invalid(
                "historical endpoint pins belong to another account",
            ));
        }
        if self
            .control_history
            .iter()
            .zip(&old.control_history)
            .any(|(a, b)| a != b)
        {
            return Err(invalid("historical endpoint control fork"));
        }
        if self
            .generation_certificates
            .iter()
            .zip(&old.generation_certificates)
            .any(|(a, b)| a != b)
        {
            return Err(invalid("account_generation_equivocation"));
        }
        if self.policies.iter().zip(&old.policies).any(|(a, b)| a != b) {
            return Err(invalid("recovery_policy_equivocation"));
        }
        Ok(())
    }

    /// Device IDs cannot be reused. Retain the first authenticated effective
    /// cut, including when the same decision arrives again through a later sync.
    pub fn record_device_revocation(&mut self, device: DeviceId, effective_at: Timestamp) {
        self.revoked_devices
            .entry(device)
            .and_modify(|t| *t = (*t).min(effective_at))
            .or_insert(effective_at);
    }
    pub fn is_revoked_at(&self, device: &DeviceId, at: Timestamp) -> bool {
        self.revoked_devices
            .get(device)
            .is_some_and(|effective| *effective <= at)
    }

    pub fn is_revoked(&self, device: &DeviceId) -> bool {
        self.revoked_devices.contains_key(device)
    }

    /// Advance an already authenticated live history. No partial changes are
    /// applied on conflict or rollback. Revocations survive updates.
    pub fn advance(&mut self, entry: &EndpointAuthBundleEntry) -> Result<()> {
        self.advance_checked(entry, true)
    }

    /// Pin independently verified generation and policy history for recovery.
    /// A revoked anchor is still historical evidence. No endpoint becomes live,
    /// and future live checks retain every recorded revocation.
    pub fn advance_recovery_history(&mut self, entry: &EndpointAuthBundleEntry) -> Result<()> {
        if !entry.bundle.capability_certificates.is_empty() {
            return Err(invalid("recovery history must omit endpoint delegations"));
        }
        self.advance_checked(entry, false)
    }

    fn advance_checked(&mut self, entry: &EndpointAuthBundleEntry, live: bool) -> Result<()> {
        entry.validate_content_address()?;
        let bundle = &entry.bundle;
        if self
            .account_id
            .as_ref()
            .is_some_and(|account| account != &bundle.account_id)
        {
            return Err(invalid("endpoint pins belong to another account"));
        }
        let ResolutionMethodHistoryEvidence::WebvhLog { log_entries, .. } =
            &bundle.did_webvh_control_proof
        else {
            return Err(invalid("missing control log"));
        };
        let history = log_entries
            .iter()
            .map(canonical_digest)
            .collect::<Result<Vec<_>>>()?;
        if !history.starts_with(&self.control_history) {
            return Err(invalid("endpoint control history fork or rollback"));
        }
        let anchors = bundle
            .generation_entries
            .iter()
            .map(|g| canonical_digest(&g.certificate))
            .collect::<Result<Vec<_>>>()?;
        if !anchors.starts_with(&self.generation_certificates) {
            return Err(invalid(
                "account_generation_equivocation or generation rollback",
            ));
        }
        let mut policies = std::collections::BTreeMap::new();
        for generation in &bundle.generation_entries {
            for policy in std::iter::once(&generation.certificate.initial_recovery_policy).chain(
                generation
                    .policy_updates
                    .iter()
                    .map(|update| &update.policy),
            ) {
                let digest = canonical_digest(policy)?;
                if policies
                    .insert(policy.policy_revision, digest.clone())
                    .is_some_and(|old| old != digest)
                {
                    return Err(invalid("recovery_policy_equivocation"));
                }
            }
        }
        if self
            .policies
            .iter()
            .any(|(revision, digest)| policies.get(revision) != Some(digest))
        {
            return Err(invalid("recovery_policy_equivocation or policy rollback"));
        }
        let anchor = &bundle
            .generation_entries
            .last()
            .ok_or_else(|| invalid("empty generation chain"))?
            .certificate;
        if live && (self.is_revoked(&anchor.anchor_device_id) || bundle.capability_certificates.iter().any(|c| matches!(&c.endpoint_subject, EndpointSubject::HumanDevice { device_id, .. } if self.is_revoked(device_id)))) {
            return Err(invalid("endpoint path includes revoked device"));
        }
        self.account_id = Some(bundle.account_id.clone());
        self.control_history = history;
        self.generation_certificates = anchors;
        self.policies = policies;
        Ok(())
    }
}
