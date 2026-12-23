use super::*;

/// Local retention of one exact row from the authenticated own-Station self
/// keys/query surface. It is not portable origin evidence and must never be
/// exposed to a peer as an attestation.
#[derive(Clone, Debug, PartialEq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct MlsCreatorBootstrapDeviceAuthority {
    pub(super) account_id: arkret_wire::AccountId,
    pub(super) device_id: DeviceId,
    pub(super) projection: arkret_models_crypto::VerifiedDeviceProjection,
    pub(super) generation: arkret_models_crypto::DeviceGenerationState,
    #[serde(with = "arkret_canonical::serde_helpers::canonical_timestamp")]
    pub(super) verified_at: arkret_canonical::Timestamp,
}

impl MlsCreatorBootstrapDeviceAuthority {
    pub fn from_self_keys_query(
        intent: &MlsCreatorBootstrapIntent,
        outcome: &arkret_models_crypto::KeysQueryResponseBody,
        verified_at: arkret_canonical::Timestamp,
    ) -> Result<Self> {
        outcome.validate()?;
        let account_id = intent.owner_actor_id().as_account_id().ok_or_else(|| {
            WireError::Protocol("Device creator needs an exact Account ActorId".into())
        })?;
        let row = outcome
            .devices_for(account_id)
            .and_then(|rows| rows.get(intent.creator_device_id()))
            .ok_or_else(|| {
                WireError::Protocol("creator Device authorization unavailable".into())
            })?;
        row.validate_projection()?;
        let generation = outcome
            .generation_for(account_id)
            .ok_or_else(|| WireError::Protocol("creator Device generation unavailable".into()))?;
        Self::from_verified_projection(
            intent,
            row.device_projection.clone(),
            generation.current_device_generation,
            verified_at,
        )
    }

    /// The host authenticates the retained projection and its current generation
    /// against the same exact account/device before invoking this constructor.
    pub fn from_verified_projection(
        intent: &MlsCreatorBootstrapIntent,
        projection: arkret_models_crypto::VerifiedDeviceProjection,
        current_device_generation: u64,
        verified_at: arkret_canonical::Timestamp,
    ) -> Result<Self> {
        let account_id = intent.owner_actor_id().as_account_id().ok_or_else(|| {
            WireError::Protocol("Device creator needs an exact Account ActorId".into())
        })?;
        let value = Self {
            account_id: account_id.clone(),
            device_id: intent.creator_device_id().clone(),
            projection,
            generation: arkret_models_crypto::DeviceGenerationState {
                current_device_generation,
            },
            verified_at: arkret_canonical::normalize_timestamp_canonical(verified_at),
        };
        value.validate_binding(intent)?;
        Ok(value)
    }

    pub fn validate_binding(&self, intent: &MlsCreatorBootstrapIntent) -> Result<()> {
        let window = &self.projection.authorization_window;
        if intent.owner_actor_id().as_account_id() != Some(&self.account_id)
            || intent.creator_device_id() != &self.device_id
            || intent.creator_endpoint()
                != &(arkret_wire::EndpointId::Device {
                    device_id: self.device_id.clone(),
                })
            || self.projection.device_status != arkret_models_crypto::DeviceStatus::Active
            || self.projection.authorized_device_generation
                != self.generation.current_device_generation
            || self.projection.attested_at > self.verified_at
            || self.verified_at >= self.projection.expires_at
            || self.verified_at < window.not_before
            || window.expires_at.is_some_and(|at| self.verified_at >= at)
        {
            return Err(WireError::Protocol("creator Device evidence does not bind the exact current endpoint at the verified cut".into()));
        }
        Ok(())
    }

    pub fn projection(&self) -> &arkret_models_crypto::VerifiedDeviceProjection {
        &self.projection
    }
}

/// One immutable epoch-zero recovery unit. The private bytes are an opaque
/// device-secret envelope; the host decrypts and restores them to verify the
/// MLS engine output against both exact public byte strings before use.
#[derive(Clone, Debug, PartialEq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct MlsCreatorBootstrapEpochZero {
    pub(super) encrypted_private_state: Vec<u8>,
    pub(super) group_info_bytes: Vec<u8>,
    pub(super) ratchet_tree_bytes: Vec<u8>,
    pub(super) signed_genesis: arkret_wire::AuthoredEvent,
}

impl MlsCreatorBootstrapEpochZero {
    pub fn new(
        intent: &MlsCreatorBootstrapIntent,
        evidence: &MlsCreatorBootstrapDeviceAuthority,
        encrypted_private_state: Vec<u8>,
        group_info_bytes: Vec<u8>,
        ratchet_tree_bytes: Vec<u8>,
        signed_genesis: arkret_wire::AuthoredEvent,
    ) -> Result<Self> {
        let value = Self {
            encrypted_private_state,
            group_info_bytes,
            ratchet_tree_bytes,
            signed_genesis,
        };
        value.validate_binding(intent, evidence)?;
        Ok(value)
    }

    pub fn validate_binding(
        &self,
        intent: &MlsCreatorBootstrapIntent,
        evidence: &MlsCreatorBootstrapDeviceAuthority,
    ) -> Result<()> {
        evidence.validate_binding(intent)?;
        let event = self.signed_genesis.event();
        self.signed_genesis.verify_identity()?;
        let payload = self.payload()?;
        payload.validate()?;
        let blob_ref = |bytes: &[u8]| {
            format!(
                "ak:blob:{}",
                arkret_canonical::canonical::digest(arkret_canonical::DigestSuite::Sha256, bytes)
            )
        };
        if self.encrypted_private_state.is_empty()
            || self.group_info_bytes.is_empty()
            || self.ratchet_tree_bytes.is_empty()
            || event
                .producer_proof
                .as_ref()
                .is_none_or(|proof| &proof.verification_method != intent.creator_signer_method())
            || event.kind != EventKind::MlsGenesis
            || &event.actor_id != intent.owner_actor_id()
            || &event.scope_ref != intent.effective_scope()
            || event.realm_id().as_ref() != intent.effective_scope().realm_id()
            || payload.governance_binding != intent.binding()?
            || !arkret_wire::generated::security_strings::MLS_CIPHERSUITES
                .iter()
                .any(|suite| {
                    suite.canonical_id == payload.cipher_suite.as_str()
                        && suite.status == "active"
                        && suite.profile_gate.is_none()
                })
            || &payload.creator_leaf_authority.endpoint != intent.creator_endpoint()
            || payload.creator_leaf_authority.authorization_event_ref
                != evidence.projection.device_authorize_event_id
            || payload.group_info_ref.as_str() != blob_ref(&self.group_info_bytes)
            || payload.ratchet_tree_ref.as_str() != blob_ref(&self.ratchet_tree_bytes)
        {
            return Err(WireError::Protocol("creator epoch-zero unit changed its scope, author, binding, public material or signed original".into()));
        }
        Ok(())
    }

    pub fn payload(&self) -> Result<arkret_models_kernel::events_payloads::mls::MlsGenesisPayload> {
        serde_json::from_value(serde_json::Value::Object(
            self.signed_genesis.payload.clone().into_iter().collect(),
        ))
        .map_err(|error| {
            WireError::Protocol(format!("invalid creator signed Genesis payload: {error}"))
        })
    }
    pub fn encrypted_private_state(&self) -> &[u8] {
        &self.encrypted_private_state
    }
    pub fn group_info_bytes(&self) -> &[u8] {
        &self.group_info_bytes
    }
    pub fn ratchet_tree_bytes(&self) -> &[u8] {
        &self.ratchet_tree_bytes
    }
    pub fn signed_genesis(&self) -> &arkret_wire::AuthoredEvent {
        &self.signed_genesis
    }
}
