//! Device authorization payload and possession-proof binding.

use std::collections::BTreeSet;

use arkret_canonical::Timestamp;
use arkret_models_crypto::RecoveryAuthorityKind;
use arkret_wire::{
    AccountId, AppletId, CapabilityActionId, DeviceId, DidCoreId, DomainSeparationId, Event,
    EventKind, Hash, NonEmptyString, PolicyId, RecoverySessionId, Result, ScopeRef, WireError,
    canonical,
};
use serde::{Deserialize, Serialize};
use serde_json::Value;

use super::SignatureMaterial;

/// Counterpart for
/// `event-payload.schema.json#/$defs/device_reanchor_payload`.
///
/// The payload fixes the account-local recovery decision and the exact
/// replacement authorization payload. Ordering and commit identifiers are
/// assigned later by the governance Station, so no `StreamCommit` or producer
/// ordering coordinate is accepted here.
// Field declaration order is byte-for-byte the properties order of
// event-payload.schema.json#/$defs/device_reanchor_payload.
#[derive(Clone, Debug, PartialEq, Eq, Serialize)]
#[serde(deny_unknown_fields)]
pub struct DeviceReanchorPayload {
    pub recovery_authority_kind: RecoveryAuthorityKind,
    pub recovery_policy_id: PolicyId,
    pub recovery_policy_revision: u64,
    pub recovery_session_id: RecoverySessionId,
    pub previous_device_generation: u64,
    pub new_device_generation: u64,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub did_root_evidence_digest: Option<Hash>,
    pub replacement_authorize_payload_digest: Hash,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub account_generation_certificate: Option<arkret_wire::AccountGenerationCert>,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct DeviceReanchorPayloadWire {
    #[serde(
        rename = "account_generation_certificate",
        default,
        deserialize_with = "arkret_canonical::serde_helpers::deserialize_non_null_optional"
    )]
    account_generation_certificate: Option<arkret_wire::AccountGenerationCert>,
    recovery_authority_kind: RecoveryAuthorityKind,
    recovery_policy_id: PolicyId,
    recovery_policy_revision: u64,
    recovery_session_id: RecoverySessionId,
    previous_device_generation: u64,
    new_device_generation: u64,
    #[serde(
        default,
        deserialize_with = "arkret_canonical::serde_helpers::deserialize_non_null_optional"
    )]
    did_root_evidence_digest: Option<Hash>,
    replacement_authorize_payload_digest: Hash,
}

impl<'de> Deserialize<'de> for DeviceReanchorPayload {
    fn deserialize<D>(deserializer: D) -> std::result::Result<Self, D::Error>
    where
        D: serde::Deserializer<'de>,
    {
        let wire = DeviceReanchorPayloadWire::deserialize(deserializer)?;
        let payload = Self {
            account_generation_certificate: wire.account_generation_certificate,
            recovery_authority_kind: wire.recovery_authority_kind,
            recovery_policy_id: wire.recovery_policy_id,
            recovery_policy_revision: wire.recovery_policy_revision,
            recovery_session_id: wire.recovery_session_id,
            previous_device_generation: wire.previous_device_generation,
            new_device_generation: wire.new_device_generation,
            did_root_evidence_digest: wire.did_root_evidence_digest,
            replacement_authorize_payload_digest: wire.replacement_authorize_payload_digest,
        };
        payload.validate().map_err(serde::de::Error::custom)?;
        Ok(payload)
    }
}

impl DeviceReanchorPayload {
    pub fn validate(&self) -> Result<()> {
        if !self
            .account_generation_certificate
            .as_ref()
            .is_some_and(|c| c.device_generation == self.new_device_generation)
        {
            return Err(WireError::Protocol(
                "missing or mismatched reanchor generation certificate".into(),
            ));
        }
        if self.recovery_policy_revision == 0 {
            return Err(WireError::Protocol(
                "device reanchor recovery_policy_revision must be at least 1".to_owned(),
            ));
        }
        if self.previous_device_generation == 0
            || Some(self.new_device_generation) != self.previous_device_generation.checked_add(1)
        {
            return Err(WireError::Protocol(
                "device reanchor generation must be one immediate monotonic successor".to_owned(),
            ));
        }
        if (self.recovery_authority_kind == RecoveryAuthorityKind::DidRoot)
            != self.did_root_evidence_digest.is_some()
        {
            return Err(WireError::Protocol(
                "device reanchor did_root evidence presence must match recovery authority kind"
                    .to_owned(),
            ));
        }
        Ok(())
    }
}

#[cfg(test)]
mod device_reanchor_tests;

#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum DeviceAuthorizationBindingKind {
    RegistrationAnchor,
    PcrRecovery,
    AcceptedDevice,
    Reconfirmation,
    RealmManagedDelegation,
}

impl DeviceAuthorizationBindingKind {
    pub const fn possession_proof_context(self) -> &'static str {
        match self {
            Self::RegistrationAnchor => DomainSeparationId::DEVICE_AUTHORIZE_POSSESSION_PROOF_V1,
            Self::PcrRecovery => DomainSeparationId::DEVICE_AUTHORIZE_RECOVERY_POSSESSION_PROOF_V1,
            Self::Reconfirmation => DomainSeparationId::ENDPOINT_AUTH_CAPABILITY_CANDIDATE_POP_V1,
            Self::AcceptedDevice => {
                DomainSeparationId::DEVICE_AUTHORIZE_ACCEPTED_DEVICE_POSSESSION_PROOF_V1
            }
            Self::RealmManagedDelegation => {
                DomainSeparationId::DEVICE_AUTHORIZE_REALM_ACTOR_POSSESSION_PROOF_V1
            }
        }
    }
}

#[derive(Clone, Debug, Serialize, Deserialize)]
#[serde(untagged)]
pub enum DeviceOrPrincipalRef {
    DeviceId(DeviceId),
    Principal(DidCoreId),
}

/// Canonical, non-empty signed pairs; constructors never normalize signed data.
#[derive(Clone, Debug, PartialEq, Eq, Serialize)]
#[serde(transparent)]
pub struct AppletManagedDeviceScopes(Vec<AppletManagedDeviceScope>);

impl AppletManagedDeviceScopes {
    pub fn new(entries: Vec<AppletManagedDeviceScope>) -> Result<Self> {
        if entries.is_empty() {
            return Err(WireError::Protocol(
                "managed Device scopes must not be empty".into(),
            ));
        }
        let mut previous: Option<Vec<u8>> = None;
        for entry in &entries {
            if !matches!(entry.effective_scope, ScopeRef::Realm { .. })
                || entry.actions.is_empty()
                || entry
                    .actions
                    .windows(2)
                    .any(|pair| pair[0].as_str().as_bytes() >= pair[1].as_str().as_bytes())
            {
                return Err(WireError::Protocol(
                    "invalid managed Device scope/action pair".into(),
                ));
            }
            let key = canonical::canonical_json_bytes(&entry.effective_scope)?;
            if previous.as_ref().is_some_and(|prior| prior >= &key) {
                return Err(WireError::Protocol(
                    "managed Device scopes must be sorted and unique".into(),
                ));
            }
            previous = Some(key);
        }
        Ok(Self(entries))
    }

    pub fn entries(&self) -> &[AppletManagedDeviceScope] {
        &self.0
    }

    /// Only exact authoritative scopes match. No ancestor or cross-entry union.
    pub fn permits(&self, scope: &ScopeRef, actions: &[CapabilityActionId]) -> bool {
        !actions.is_empty()
            && self.0.iter().any(|entry| {
                &entry.effective_scope == scope
                    && actions.iter().all(|action| entry.actions.contains(action))
            })
    }

    /// Scope membership for the four registered Device control operations only.
    pub fn contains_scope(&self, scope: &ScopeRef) -> bool {
        self.0.iter().any(|entry| &entry.effective_scope == scope)
    }
}

impl<'de> Deserialize<'de> for AppletManagedDeviceScopes {
    fn deserialize<D: serde::Deserializer<'de>>(
        deserializer: D,
    ) -> std::result::Result<Self, D::Error> {
        Self::new(Vec::<AppletManagedDeviceScope>::deserialize(deserializer)?)
            .map_err(serde::de::Error::custom)
    }
}

/// Branch-discriminated by DeviceAuthorizePayload, never a managed string codec.
#[derive(Clone, Debug, Serialize, Deserialize)]
#[serde(untagged)]
pub enum DeviceAuthorizationScopes {
    AppletManaged(AppletManagedDeviceScopes),
    Ordinary(Vec<NonEmptyString>),
}

#[derive(Clone, Debug, Serialize)]
#[serde(deny_unknown_fields)]
pub struct DeviceAuthorizePayload {
    pub device_id: DeviceId,
    pub device_public_key_did: arkret_wire::DidKey,
    pub hpke_key: NonEmptyString,
    pub algorithms: Vec<NonEmptyString>,
    pub device_key_algorithm: NonEmptyString,
    pub authorized_by: DeviceOrPrincipalRef,
    pub authorization_binding_kind: DeviceAuthorizationBindingKind,
    /// PCR-local device generation accepted by the governing Station. This is
    /// never a DID `versionId`.
    pub authorized_device_generation: u64,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub scopes: Option<DeviceAuthorizationScopes>,
    #[serde(serialize_with = "arkret_canonical::serde_helpers::serialize_canonical_timestamp")]
    pub not_before: Timestamp,
    #[serde(
        default,
        skip_serializing_if = "Option::is_none",
        serialize_with = "arkret_canonical::serde_helpers::non_null_optional_canonical_timestamp::serialize"
    )]
    pub expires_at: Option<Timestamp>,
    pub device_signature: SignatureMaterial,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub recovery_session_id: Option<RecoverySessionId>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub pairing_challenge_transcript_digest: Option<Hash>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub applet_id: Option<AppletId>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub expected_control_commit_id: Option<arkret_wire::StreamCommitId>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub expected_device_commit_id: Option<Option<arkret_wire::StreamCommitId>>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub pairing_proof_context: Option<crate::device_pairing::PairingProofContext>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub account_generation_certificate: Option<arkret_wire::AccountGenerationCert>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub endpoint_capability_certificate: Option<arkret_wire::EndpointCapabilityCert>,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct DeviceAuthorizePayloadWire {
    #[serde(
        rename = "account_generation_certificate",
        default,
        deserialize_with = "arkret_canonical::serde_helpers::deserialize_non_null_optional"
    )]
    account_generation_certificate: Option<arkret_wire::AccountGenerationCert>,
    #[serde(
        rename = "endpoint_capability_certificate",
        default,
        deserialize_with = "arkret_canonical::serde_helpers::deserialize_non_null_optional"
    )]
    endpoint_capability_certificate: Option<arkret_wire::EndpointCapabilityCert>,
    device_id: DeviceId,
    device_public_key_did: arkret_wire::DidKey,
    hpke_key: NonEmptyString,
    algorithms: Vec<NonEmptyString>,
    device_key_algorithm: NonEmptyString,
    authorized_by: DeviceOrPrincipalRef,
    #[serde(
        default,
        deserialize_with = "arkret_canonical::serde_helpers::deserialize_non_null_optional"
    )]
    scopes: Option<DeviceAuthorizationScopes>,
    #[serde(deserialize_with = "arkret_canonical::serde_helpers::deserialize_canonical_timestamp")]
    not_before: Timestamp,
    #[serde(
        default,
        deserialize_with = "arkret_canonical::serde_helpers::non_null_optional_canonical_timestamp::deserialize"
    )]
    expires_at: Option<Timestamp>,
    authorization_binding_kind: DeviceAuthorizationBindingKind,
    authorized_device_generation: u64,
    device_signature: SignatureMaterial,
    #[serde(
        default,
        deserialize_with = "arkret_canonical::serde_helpers::deserialize_non_null_optional"
    )]
    recovery_session_id: Option<RecoverySessionId>,
    #[serde(
        default,
        deserialize_with = "arkret_canonical::serde_helpers::deserialize_non_null_optional"
    )]
    pairing_challenge_transcript_digest: Option<Hash>,
    #[serde(
        default,
        deserialize_with = "arkret_wire::serde_helpers::deserialize_non_null_optional"
    )]
    pairing_proof_context: Option<crate::device_pairing::PairingProofContext>,
    #[serde(
        default,
        deserialize_with = "arkret_canonical::serde_helpers::deserialize_non_null_optional"
    )]
    applet_id: Option<AppletId>,
    #[serde(
        default,
        deserialize_with = "arkret_canonical::serde_helpers::deserialize_non_null_optional"
    )]
    expected_control_commit_id: Option<arkret_wire::StreamCommitId>,
    #[serde(
        default,
        deserialize_with = "arkret_canonical::serde_helpers::deserialize_optional_value_preserving_null"
    )]
    expected_device_commit_id: Option<Option<arkret_wire::StreamCommitId>>,
}

impl<'de> Deserialize<'de> for DeviceAuthorizePayload {
    fn deserialize<D>(deserializer: D) -> std::result::Result<Self, D::Error>
    where
        D: serde::Deserializer<'de>,
    {
        let wire = DeviceAuthorizePayloadWire::deserialize(deserializer)?;
        let payload = Self {
            account_generation_certificate: wire.account_generation_certificate,
            endpoint_capability_certificate: wire.endpoint_capability_certificate,
            device_id: wire.device_id,
            device_public_key_did: wire.device_public_key_did,
            hpke_key: wire.hpke_key,
            algorithms: wire.algorithms,
            device_key_algorithm: wire.device_key_algorithm,
            authorized_by: wire.authorized_by,
            scopes: wire.scopes,
            not_before: wire.not_before,
            expires_at: wire.expires_at,
            authorization_binding_kind: wire.authorization_binding_kind,
            authorized_device_generation: wire.authorized_device_generation,
            device_signature: wire.device_signature,
            recovery_session_id: wire.recovery_session_id,
            pairing_challenge_transcript_digest: wire.pairing_challenge_transcript_digest,
            pairing_proof_context: wire.pairing_proof_context,
            applet_id: wire.applet_id,
            expected_control_commit_id: wire.expected_control_commit_id,
            expected_device_commit_id: wire.expected_device_commit_id,
        };
        payload
            .validate_wire_constraints()
            .map_err(serde::de::Error::custom)?;
        Ok(payload)
    }
}

impl DeviceAuthorizePayload {
    pub fn validate_wire_constraints(&self) -> std::result::Result<(), &'static str> {
        if self.device_key_algorithm.as_str() != "Ed25519" {
            return Err("device_authorize_device_key_algorithm_unsupported");
        }
        let generation = self.authorized_device_generation;
        let algorithms_match = |names: &[String]| {
            names
                .iter()
                .map(String::as_str)
                .eq(self.algorithms.iter().map(NonEmptyString::as_str))
        };
        match (
            &self.authorization_binding_kind,
            &self.account_generation_certificate,
            &self.endpoint_capability_certificate,
        ) {
            (
                DeviceAuthorizationBindingKind::RegistrationAnchor
                | DeviceAuthorizationBindingKind::PcrRecovery,
                Some(cert),
                None,
            ) if cert.anchor_device_id == self.device_id
                && cert.device_generation == generation
                && algorithms_match(&cert.anchor_algorithms)
                && matches!(&self.authorized_by,DeviceOrPrincipalRef::Principal(p) if p==&cert.account_id.principal_id) =>
                {}
            (
                DeviceAuthorizationBindingKind::AcceptedDevice
                | DeviceAuthorizationBindingKind::Reconfirmation,
                None,
                Some(cert),
            ) if cert.device_generation == generation
                && cert.validate_shape().is_ok()
                && matches!(&cert.endpoint_subject,arkret_wire::EndpointSubject::HumanDevice{device_id,algorithms,..} if device_id==&self.device_id&&algorithms_match(algorithms))
                && matches!(&self.authorized_by,DeviceOrPrincipalRef::DeviceId(id) if id==&cert.issuer_device_id) =>
                {}
            (DeviceAuthorizationBindingKind::RealmManagedDelegation, None, None) => {}
            _ => return Err("device_authorize_endpoint_authority_mismatch"),
        }
        // Signed endpoint material must match the exact device keys in the
        // original Event, even when both credentials are independently valid.
        let keys = if let Some(cert) = &self.account_generation_certificate {
            Some((&cert.anchor_signing_key, &cert.anchor_hpke_key))
        } else if let Some(cert) = &self.endpoint_capability_certificate {
            let arkret_wire::EndpointSubject::HumanDevice {
                signing_key,
                hpke_key,
                ..
            } = &cert.endpoint_subject
            else {
                return Err("expected_human_device_endpoint");
            };
            if cert.not_before != self.not_before || self.expires_at != Some(cert.expires_at) {
                return Err("device_authorize_certificate_window_mismatch");
            }
            if self.authorization_binding_kind == DeviceAuthorizationBindingKind::Reconfirmation
                && (cert.device_generation < 2
                    || !matches!(&self.device_signature,SignatureMaterial::NonEmptyString(sig) if sig.as_str()==cert.candidate_pop_signature.as_str()))
            {
                return Err("device_reconfirmation_authority_mismatch");
            }
            Some((signing_key, hpke_key))
        } else {
            None
        };
        if let Some((signing_key, hpke_key)) = keys {
            let did = self
                .device_public_key_did
                .as_str()
                .strip_prefix("did:key:")
                .ok_or("invalid_endpoint_device_key")?;
            let ed = arkret_canonical::decode_ed25519_multibase(did)
                .map_err(|_| "invalid_endpoint_device_key")?;
            let hpke = arkret_canonical::decode_multibase_base58btc(self.hpke_key.as_str())
                .map_err(|_| "invalid_endpoint_hpke_key")?;
            if arkret_canonical::base64url_encode(ed) != signing_key.as_str()
                || hpke.len() != 34
                || hpke[..2] != [0xec, 1]
                || arkret_canonical::base64url_encode(&hpke[2..]) != hpke_key.as_str()
            {
                return Err("device_authorize_endpoint_key_mismatch");
            }
        }
        if self.authorized_device_generation == 0 {
            return Err("device_authorize_generation_ref_must_be_positive");
        }
        if self.authorization_binding_kind == DeviceAuthorizationBindingKind::RegistrationAnchor
            && self.authorized_device_generation != 1
        {
            return Err("device_authorize_registration_generation_ref_must_be_one");
        }
        if self.algorithms.is_empty()
            || self
                .algorithms
                .windows(2)
                .any(|pair| pair[0].as_bytes() >= pair[1].as_bytes())
        {
            return Err("device_authorize_algorithms_not_canonical");
        }
        if (self.authorization_binding_kind == DeviceAuthorizationBindingKind::AcceptedDevice)
            != self.pairing_challenge_transcript_digest.is_some()
            || self.pairing_proof_context.is_some()
                != self.pairing_challenge_transcript_digest.is_some()
        {
            return Err("device_authorize_pairing_challenge_binding_mismatch");
        }
        match (&self.authorization_binding_kind, &self.authorized_by) {
            (
                DeviceAuthorizationBindingKind::RegistrationAnchor,
                DeviceOrPrincipalRef::Principal(_),
            ) if self.recovery_session_id.is_none() => {}
            (DeviceAuthorizationBindingKind::PcrRecovery, DeviceOrPrincipalRef::Principal(_))
                if self.recovery_session_id.is_some() => {}
            (
                DeviceAuthorizationBindingKind::AcceptedDevice
                | DeviceAuthorizationBindingKind::Reconfirmation,
                DeviceOrPrincipalRef::DeviceId(_),
            ) if self.recovery_session_id.is_none() => {}
            (
                DeviceAuthorizationBindingKind::RealmManagedDelegation,
                DeviceOrPrincipalRef::Principal(_),
            ) if self.recovery_session_id.is_none() => {}
            _ => return Err("device_authorize_authorization_binding_mismatch"),
        }
        let applet_branch = self.authorization_binding_kind
            == DeviceAuthorizationBindingKind::RealmManagedDelegation;
        if applet_branch != self.applet_id.is_some()
            || applet_branch != self.expected_control_commit_id.is_some()
            || applet_branch != self.expected_device_commit_id.is_some()
        {
            return Err("device_authorize_applet_binding_mismatch");
        }
        if applet_branch && (self.expires_at.is_none() || self.scopes.is_none()) {
            return Err("device_authorize_applet_managed_delegation_requires_bounds");
        }
        match &self.scopes {
            Some(DeviceAuthorizationScopes::AppletManaged(_)) if !applet_branch => {
                return Err("device_authorize_managed_scopes_on_ordinary_branch");
            }
            Some(DeviceAuthorizationScopes::Ordinary(_)) if applet_branch => {
                return Err("device_authorize_managed_scopes_require_pairs");
            }
            Some(DeviceAuthorizationScopes::Ordinary(scopes))
                if scopes.is_empty()
                    || scopes.iter().collect::<BTreeSet<_>>().len() != scopes.len() =>
            {
                return Err("device_authorize_scopes_must_be_non_empty_and_unique");
            }
            _ => {}
        }
        Ok(())
    }

    pub fn realm_device_possession_signature_input(
        &self,
        actor_id: &arkret_wire::ActorId,
    ) -> Result<Vec<u8>> {
        self.validate_wire_constraints()
            .map_err(|reason| WireError::Protocol(reason.into()))?;
        actor_id.validate()?;
        let actor = actor_id
            .as_realm_actor_id()
            .ok_or_else(|| WireError::Protocol("Realm Device requires a Realm ActorId".into()))?;
        let Some(DeviceAuthorizationScopes::AppletManaged(scopes)) = &self.scopes else {
            return Err(WireError::Protocol(
                "Realm Device requires bounded scope/action pairs".into(),
            ));
        };
        if self.authorization_binding_kind != DeviceAuthorizationBindingKind::RealmManagedDelegation
            || !matches!(&self.authorized_by, DeviceOrPrincipalRef::Principal(id) if id == &actor.principal_id)
            || scopes
                .entries()
                .iter()
                .any(|entry| entry.effective_scope.realm_id() != Some(&actor.realm_id))
            || self
                .expires_at
                .is_none_or(|expires| expires <= self.not_before)
        {
            return Err(WireError::Protocol(
                "Realm Device authority, expiry or scope does not match its owner".into(),
            ));
        }
        let body = serde_json::json!({
            "actor_id": actor_id, "device_id": self.device_id,
            "device_public_key_did": self.device_public_key_did, "hpke_key": self.hpke_key,
            "algorithms": self.algorithms, "device_key_algorithm": self.device_key_algorithm,
            "authorized_by": self.authorized_by, "authorization_binding_kind": self.authorization_binding_kind,
            "authorized_device_generation": self.authorized_device_generation,
            "not_before": canonical::format_timestamp_canonical(self.not_before),
            "expires_at": self.expires_at.map(canonical::format_timestamp_canonical),
            "scopes": self.scopes, "applet_id": self.applet_id,
            "expected_control_commit_id": self.expected_control_commit_id,
            "expected_device_commit_id": self.expected_device_commit_id,
        });
        let mut bytes = self
            .authorization_binding_kind
            .possession_proof_context()
            .as_bytes()
            .to_vec();
        bytes.push(b'\n');
        bytes.extend(canonical::canonical_json_bytes(&body)?);
        Ok(bytes)
    }

    pub fn device_possession_signature_input(
        &self,
        subject_account_id: &AccountId,
    ) -> Result<Vec<u8>> {
        self.validate_wire_constraints()
            .map_err(|reason| WireError::Protocol(reason.into()))?;
        let authorized_by = match &self.authorized_by {
            DeviceOrPrincipalRef::DeviceId(id) => id.as_str(),
            DeviceOrPrincipalRef::Principal(id) => id.as_str(),
        };
        if self.authorization_binding_kind == DeviceAuthorizationBindingKind::RealmManagedDelegation
        {
            return Err(WireError::Protocol(
                "Realm Device proof requires its full Realm ActorId, not an AccountId".into(),
            ));
        }
        if self.authorization_binding_kind == DeviceAuthorizationBindingKind::Reconfirmation {
            let cert = self
                .endpoint_capability_certificate
                .as_ref()
                .ok_or_else(|| WireError::Protocol("missing reconfirmation certificate".into()))?;
            if &cert.account_id != subject_account_id {
                return Err(WireError::Protocol(
                    "reconfirmation account mismatch".into(),
                ));
            }
            let mut bytes = self
                .authorization_binding_kind
                .possession_proof_context()
                .as_bytes()
                .to_vec();
            bytes.push(b'\n');
            bytes.extend(arkret_canonical::canonical_json_bytes(
                &arkret_canonical::unsigned_value(
                    cert,
                    &[
                        "candidate_pop_signature",
                        "issuer_signature",
                        "delegation_depth",
                        "issuer_device_id",
                        "not_before",
                        "expires_at",
                    ],
                )?,
            )?);
            return Ok(bytes);
        }
        if self.authorization_binding_kind == DeviceAuthorizationBindingKind::AcceptedDevice {
            return crate::device_pairing::device_pairing_target_proof_signing_input(
                subject_account_id,
                &self.algorithms,
                self.device_id.as_str(),
                self.device_public_key_did.as_str(),
                self.hpke_key.as_str(),
                self.pairing_proof_context.as_ref().expect("validated"),
            );
        }
        let expires_at = self.expires_at.as_ref();
        let mut body = serde_json::json!({
            "account_id": subject_account_id,
            "device_id": self.device_id.as_str(),
            "device_public_key_did": self.device_public_key_did.as_str(),
            "hpke_key": self.hpke_key.as_str(),
            "algorithms": self.algorithms,
            "device_key_algorithm": self.device_key_algorithm,
            "authorized_by": authorized_by,
            "authorized_device_generation": self.authorized_device_generation,
            "not_before": canonical::format_timestamp_canonical(self.not_before),
            "expires_at": expires_at.copied().map(canonical::format_timestamp_canonical),
            "scopes": self.scopes,
            "recovery_session_id": self.recovery_session_id,
            "authorization_binding_kind": self.authorization_binding_kind,
        });
        if let Some(applet_id) = &self.applet_id {
            body.as_object_mut()
                .expect("device authorization transcript is an object")
                .insert(
                    "applet_id".into(),
                    Value::String(applet_id.as_str().to_owned()),
                );
        }
        let context = self.authorization_binding_kind.possession_proof_context();
        let mut bytes = Vec::with_capacity(context.len() + 1);
        bytes.extend_from_slice(context.as_bytes());
        bytes.push(b'\n');
        bytes.extend(canonical::canonical_json_bytes(&body)?);
        Ok(bytes)
    }
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub enum DeviceAuthorizePayloadError {
    UnexpectedKind(String),
    InvalidPayload(String),
}

impl std::fmt::Display for DeviceAuthorizePayloadError {
    fn fmt(&self, formatter: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::UnexpectedKind(kind) => write!(
                formatter,
                "event kind must be ak.device.authorize, got {kind}"
            ),
            Self::InvalidPayload(reason) => write!(
                formatter,
                "ak.device.authorize payload is invalid: {reason}"
            ),
        }
    }
}

impl std::error::Error for DeviceAuthorizePayloadError {}

impl TryFrom<&Event> for DeviceAuthorizePayload {
    type Error = DeviceAuthorizePayloadError;

    fn try_from(event: &Event) -> std::result::Result<Self, Self::Error> {
        if event.kind != EventKind::DeviceAuthorize {
            return Err(DeviceAuthorizePayloadError::UnexpectedKind(
                event.kind.as_str().to_owned(),
            ));
        }
        serde_path_to_error::deserialize(Value::Object(event.payload.clone().into_iter().collect()))
            .map_err(|error| DeviceAuthorizePayloadError::InvalidPayload(error.to_string()))
    }
}

/// Canonical digest of an `ak.device.authorize` payload as it appears on the
/// wire.
///
/// This is the value a root-anchored unit commits to. A root commitment cannot
/// name the authorize Event id or envelope digest, because every `event_id`
/// derives from its own signed content and the committing Event is referenced
/// from the authorize envelope — the two would be preimages of each other.
/// Committing to the payload keeps the binding one-directional while still
/// fixing which device is authorized.
///
/// It takes the wire `payload` object rather than [`DeviceAuthorizePayload`] on
/// purpose: the producer and the verifier must hash the same bytes, and a
/// parse-then-reserialize round trip is one normalization away from disagreeing.
pub fn device_authorize_payload_digest(
    payload: &Value,
    digest_suite: canonical::DigestSuite,
) -> Result<Hash> {
    let bytes = canonical::canonical_json_bytes(payload)?;
    Ok(Hash::new(canonical::digest(digest_suite, &bytes))?)
}

/// Canonical digest for a locally constructed, typed
/// [`DeviceAuthorizePayload`].
///
/// Producers should use this entry point so an untyped JSON value cannot be
/// substituted while constructing a root commitment. Verifiers that already
/// received wire JSON must continue to use [`device_authorize_payload_digest`]
/// to hash the exact admitted payload object without a parse/reserialize
/// round-trip.
pub fn typed_device_authorize_payload_digest(
    payload: &DeviceAuthorizePayload,
    digest_suite: canonical::DigestSuite,
) -> Result<Hash> {
    payload
        .validate_wire_constraints()
        .map_err(|reason| WireError::Protocol(reason.to_owned()))?;
    let bytes = canonical::canonical_json_bytes(payload)?;
    Ok(Hash::new(canonical::digest(digest_suite, &bytes))?)
}

/// Verify that a root-anchored commitment names this exact authorize payload.
pub fn validate_root_anchored_authorize_payload_digest(
    committed_digest: &Hash,
    payload: &Value,
    digest_suite: canonical::DigestSuite,
) -> Result<()> {
    let authorize: DeviceAuthorizePayload = serde_json::from_value(payload.clone())?;
    if !matches!(
        authorize.authorization_binding_kind,
        DeviceAuthorizationBindingKind::RegistrationAnchor
            | DeviceAuthorizationBindingKind::PcrRecovery
    ) {
        return Err(WireError::Protocol(
            "root-anchored unit requires a registration_anchor or pcr_recovery binding".to_owned(),
        ));
    }
    if device_authorize_payload_digest(payload, digest_suite)? != *committed_digest {
        return Err(WireError::Protocol(
            "root-anchored authorize payload digest mismatch".to_owned(),
        ));
    }
    Ok(())
}

/// Registered revocation reason of `ak.device.revoke`.
///
/// `event-payload.schema.json#/$defs/device_revoke_payload` constrains the
/// member to `^[a-z][a-z0-9_]{0,63}$`. The newtype keeps that pattern on the
/// deserialization path so an unconstrained `String` can never reach a signed
/// payload.
#[derive(Clone, Debug, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize)]
#[serde(transparent)]
pub struct DeviceRevocationReason(String);

impl DeviceRevocationReason {
    pub const MAX_BYTES: usize = 64;

    pub fn new(value: impl Into<String>) -> Result<Self> {
        let value = value.into();
        let mut characters = value.chars();
        let Some(first) = characters.next() else {
            return Err(WireError::Protocol(
                "device revocation reason must not be empty".to_owned(),
            ));
        };
        if value.len() > Self::MAX_BYTES
            || !first.is_ascii_lowercase()
            || !characters.all(|character| {
                character.is_ascii_lowercase() || character.is_ascii_digit() || character == '_'
            })
        {
            return Err(WireError::Protocol(
                "device revocation reason must match ^[a-z][a-z0-9_]{0,63}$".to_owned(),
            ));
        }
        Ok(Self(value))
    }

    #[must_use]
    pub fn as_str(&self) -> &str {
        &self.0
    }
}

impl std::fmt::Display for DeviceRevocationReason {
    fn fmt(&self, formatter: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        formatter.write_str(self.as_str())
    }
}

impl<'de> Deserialize<'de> for DeviceRevocationReason {
    fn deserialize<D>(deserializer: D) -> std::result::Result<Self, D::Error>
    where
        D: serde::Deserializer<'de>,
    {
        Self::new(String::deserialize(deserializer)?).map_err(serde::de::Error::custom)
    }
}

// Counterpart for
// `event-payload.schema.json#/$defs/device_revoke_payload`.
//
// The revoked subject account is derived exclusively from the Event envelope
// `actor_id`, so the payload carries no `principal_id` mirror. It likewise
// carries no checkpoint, generation or pending-selector member: the permanent
// cutoff is the accepted `StreamCommit` covering this Event, and the
// `revocation_pending` record for the reducer-derived authorization and
// generation is created by first durable acceptance, never self-reported by
// the producer.
// Field declaration order is byte-for-byte the properties order of
// event-payload.schema.json#/$defs/device_revoke_payload.

impl DeviceRevokePayload {
    /// The subject of a revocation is the envelope author, so a payload that
    /// names a device the author does not control is refused before it is
    /// authored rather than after it is committed.
    pub fn validate(&self) -> Result<()> {
        if let DeviceOrPrincipalRef::DeviceId(revoking_device) = &self.revoked_by
            && *revoking_device == self.device_id
        {
            return Err(WireError::Protocol(
                "ak.device.revoke must not name the revoked device as its own revoking authority"
                    .to_owned(),
            ));
        }
        Ok(())
    }
}

#[cfg(test)]
mod device_authorize_tests;

#[cfg(test)]
mod device_revoke_tests;

include!("generated/device_identity_contracts.rs");

#[cfg(test)]
mod managed_scope_tests;
