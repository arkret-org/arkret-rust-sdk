//! Original results from an accepted Station using a real managed Device.
//!
//! These local capabilities preserve the host's Device lifetime and exact
//! transport identity. They are not sessions or portable authorization facts.

use std::sync::Arc;

use arkret_canonical::Timestamp;
use arkret_models_applet::AppletManagedDeviceMetadata;
use arkret_models_applet::exact_current_state::{
    ExactCurrentStateReadRequestBody, ExactCurrentStateReadResponseBody,
};
use arkret_models_crypto::{KeyPackagesClaimQueryRequestBody, KeyPackagesClaimResponseBody};
use arkret_models_discovery::{ServiceDescribe, TransportBinding};
use arkret_models_identity::signer_key_operations::{
    SignerKeyQueryResponseBody, SignerKeysQueryRequestBody,
};
use arkret_models_kernel::device_messages::DeviceMessagesGetResponseBody;
use arkret_models_kernel::mls_group_state_material::{
    MlsGroupStateMaterialResponseBody, MlsMemberGroupStateMaterialReadRequestBody,
};
use arkret_models_kernel::mls_roster_authority::{
    MlsMemberRosterAuthorityReadRequestBody, MlsSelfRosterAuthorityReadResponseBody,
};
use arkret_wire::{
    ActorId, AppletId, CommittedEventView, CurrentState, DeviceId, EventId, RealmSnapshotId,
    RealmStateSnapshot, ScopeRef, ServiceOperationId as Operation, StreamRef,
    StreamScanRequestBody, StreamScanResponseBody,
};

use crate::request::bind;
use crate::{Client, Error, Result};

/// Shape/data-scope check only. Authorization still comes from the bound
/// native response and the accepted Station's current delivery barriers.
pub fn validate_device_snapshot_scope(
    snapshot: &RealmStateSnapshot,
    scope: &ScopeRef,
) -> Result<()> {
    if !matches!(scope, ScopeRef::Realm { .. }) {
        return Err(protocol("native snapshot requires a Realm scope"));
    }
    let expected = StreamRef::from_scope(scope, None)?;
    if Some(&snapshot.realm_id) != expected.realm_id()
        || snapshot.visible_stream_heads.len() != 1
        || snapshot.visible_stream_heads[0].stream_ref != expected
        || snapshot.retention_and_history_floor.stream_floors.len() != 1
        || snapshot.retention_and_history_floor.stream_floors[0].stream_ref != expected
        || snapshot.current_state_entries.iter().any(|row| match row {
            CurrentState::Value { selector, .. } => matches!(
                selector, arkret_wire::CurrentSelector::MlsGroup { scope_ref } if scope_ref != scope
            ),
        })
    {
        return Err(protocol(
            "native snapshot differs from its exact authorized scope",
        ));
    }
    Ok(())
}

/// Local Station identity for an already accepted Device. Login and Gate
/// enrollment metadata are outside this native transport capability.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct OwnStationDeviceBinding {
    service_id: arkret_wire::DidCoreId,
    base_url: String,
    trust_domain: arkret_wire::TrustDomainId,
}

impl OwnStationDeviceBinding {
    pub fn from_description(
        selected_base: &url::Url,
        description: &ServiceDescribe,
    ) -> Result<Self> {
        arkret_models_discovery::validate_connection_url(selected_base, false)?;
        description.validate()?;
        if description.service_kind != arkret_wire::ServiceKind::Station
            || !selected_base.as_str().ends_with('/')
        {
            return Err(protocol(
                "native connection requires the exact Station base",
            ));
        }
        let bases = description
            .transport_bindings
            .iter()
            .filter_map(|binding| match binding {
                TransportBinding::HttpJson { base_url, .. } => Some(base_url.as_str()),
                _ => None,
            })
            .collect::<Vec<_>>();
        if bases != [selected_base.as_str()] {
            return Err(protocol(
                "Station describe does not confirm the selected native base",
            ));
        }
        Ok(Self {
            service_id: description.service_id.clone(),
            base_url: selected_base.as_str().to_owned(),
            trust_domain: description.trust_domain.clone(),
        })
    }
    pub fn service_id(&self) -> &arkret_wire::DidCoreId {
        &self.service_id
    }
    pub fn base_url(&self) -> &str {
        &self.base_url
    }
    pub fn trust_domain(&self) -> &arkret_wire::TrustDomainId {
        &self.trust_domain
    }
}

/// Host incarnation, retained across clones but never recreated by replaying
/// serialized metadata. A replacement provider must use a new identity.
#[derive(Clone, Debug)]
pub struct OwnStationDeviceInstance(Arc<()>);

impl Default for OwnStationDeviceInstance {
    fn default() -> Self {
        Self(Arc::new(()))
    }
}

impl PartialEq for OwnStationDeviceInstance {
    fn eq(&self, other: &Self) -> bool {
        Arc::ptr_eq(&self.0, &other.0)
    }
}
impl Eq for OwnStationDeviceInstance {}

/// A host-confirmed accepted Device instance. The host must derive these
/// coordinates from its durable authorization, never from an inbound row.
#[derive(Clone, PartialEq, Eq)]
pub struct OwnStationDeviceSnapshot {
    binding: OwnStationDeviceBinding,
    actor_id: ActorId,
    governance_generation: u64,
    device_id: DeviceId,
    authorization_event_id: EventId,
    applet_id: AppletId,
    effective_scope: ScopeRef,
    public_key: [u8; 32],
    not_before: Timestamp,
    expires_at: Timestamp,
    epoch: u64,
    instance: OwnStationDeviceInstance,
}

impl std::fmt::Debug for OwnStationDeviceSnapshot {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("OwnStationDeviceSnapshot")
            .field("epoch", &self.epoch)
            .finish_non_exhaustive()
    }
}

impl OwnStationDeviceSnapshot {
    #[allow(clippy::too_many_arguments)]
    pub fn new(
        binding: OwnStationDeviceBinding,
        governance: &arkret_identity::VerifiedRealmAuthority,
        metadata: &AppletManagedDeviceMetadata,
        public_key: [u8; 32],
        not_before: Timestamp,
        expires_at: Timestamp,
        epoch: u64,
        instance: OwnStationDeviceInstance,
    ) -> Result<Self> {
        metadata.validate()?;
        if &binding.service_id != governance.current_service_id()
            || metadata
                .actor_id
                .as_realm_actor_id()
                .is_none_or(|actor| &actor.realm_id != governance.realm_id())
            || expires_at <= not_before
        {
            return Err(protocol("own Station Device binding or window is invalid"));
        }
        let snapshot = Self {
            binding,
            actor_id: metadata.actor_id.clone(),
            governance_generation: governance.current_generation(),
            device_id: metadata.device_id.clone(),
            authorization_event_id: metadata.authorization_event_id.clone(),
            applet_id: metadata.applet_id.clone(),
            effective_scope: metadata.effective_scope.clone(),
            public_key,
            not_before,
            expires_at,
            epoch,
            instance,
        };
        snapshot.check_window()?;
        Ok(snapshot)
    }

    pub fn actor_id(&self) -> &ActorId {
        &self.actor_id
    }
    pub fn device_id(&self) -> &DeviceId {
        &self.device_id
    }
    pub fn authorization_event_id(&self) -> &EventId {
        &self.authorization_event_id
    }
    pub fn effective_scope(&self) -> &ScopeRef {
        &self.effective_scope
    }
    pub fn binding(&self) -> &OwnStationDeviceBinding {
        &self.binding
    }
    fn check_window(&self) -> Result<()> {
        let now = Timestamp::now();
        if now < self.not_before || now >= self.expires_at {
            return Err(protocol(
                "own Station Device authorization window is closed",
            ));
        }
        Ok(())
    }
    fn matches_metadata(&self, metadata: &AppletManagedDeviceMetadata) -> bool {
        self.actor_id == metadata.actor_id
            && self.device_id == metadata.device_id
            && self.authorization_event_id == metadata.authorization_event_id
            && self.applet_id == metadata.applet_id
            && self.effective_scope == metadata.effective_scope
    }
}

#[cfg(not(target_arch = "wasm32"))]
pub trait OwnStationDeviceSource: Send + Sync {
    fn snapshot(&self) -> Result<OwnStationDeviceSnapshot>;
    /// Hosts retaining endpoint history must load the owner's independent
    /// high-water mark here. Storage failures must propagate, never reset.
    fn endpoint_auth_pins(
        &self,
        _owner: &arkret_wire::AccountId,
    ) -> Result<arkret_wire::EndpointAuthPins> {
        Ok(arkret_wire::EndpointAuthPins::default())
    }
}

#[cfg(target_arch = "wasm32")]
pub trait OwnStationDeviceSource {
    fn snapshot(&self) -> Result<OwnStationDeviceSnapshot>;
    /// Hosts retaining endpoint history must load the owner's independent
    /// high-water mark here. Storage failures must propagate, never reset.
    fn endpoint_auth_pins(
        &self,
        _owner: &arkret_wire::AccountId,
    ) -> Result<arkret_wire::EndpointAuthPins> {
        Ok(arkret_wire::EndpointAuthPins::default())
    }
}

/// A successful request from one captured native endpoint. No public
/// constructor, deserializer, mutable value or conversion from a wire flag.
#[derive(Clone)]
pub struct BoundOwnStationDeviceResponse<Q, T> {
    request: Q,
    value: T,
    context: OwnStationDeviceSnapshot,
    source: Arc<dyn OwnStationDeviceSource>,
}

impl<Q, T> BoundOwnStationDeviceResponse<Q, T> {
    pub fn request(&self) -> &Q {
        &self.request
    }
    pub fn context(&self) -> &OwnStationDeviceSnapshot {
        &self.context
    }
    pub fn value(&self) -> Result<&T> {
        self.context.check_window()?;
        if self.source.snapshot()? != self.context {
            return Err(protocol("late result belongs to a retired Device context"));
        }
        Ok(&self.value)
    }
    pub fn into_value(self) -> Result<T> {
        self.value()?;
        Ok(self.value)
    }
}

#[derive(Clone)]
pub struct OwnStationDeviceClient {
    client: Client,
    context: OwnStationDeviceSnapshot,
    source: Arc<dyn OwnStationDeviceSource>,
}

impl OwnStationDeviceClient {
    /// Load the historical verification fence from this same live session.
    pub fn endpoint_auth_pins(
        &self,
        owner: &arkret_wire::AccountId,
    ) -> Result<arkret_wire::EndpointAuthPins> {
        self.check_context()?;
        let pins = self.source.endpoint_auth_pins(owner)?;
        self.check_context()?;
        Ok(pins)
    }

    pub fn new(client: Client, source: Arc<dyn OwnStationDeviceSource>) -> Result<Self> {
        let context = source.snapshot()?;
        context.check_window()?;
        let (metadata, destination) = client
            .managed_device_signature_identity
            .as_ref()
            .ok_or_else(|| protocol("own Station reader requires actual Device transport"))?;
        let signer = client
            .http_message_signer
            .as_ref()
            .ok_or_else(|| protocol("own Station Device transport has no signing key"))?;
        let fingerprint =
            arkret_canonical::ed25519_pubkey_to_did_key_multibase(&context.public_key);
        let expected_key_id = format!("did:key:{fingerprint}#{fingerprint}");
        if client.auth.is_some()
            || client.own_station_context.is_some()
            || client.service_signature_identity.is_some()
            || client.base_url.as_str() != context.binding.base_url
            || destination != &context.binding.service_id
            || !context.matches_metadata(metadata)
            || signer.key_id() != expected_key_id
            || signer.provider.public_key() != context.public_key
        {
            return Err(protocol(
                "own Station reader differs from its accepted Device",
            ));
        }
        Ok(Self {
            client,
            context,
            source,
        })
    }

    pub fn context(&self) -> Result<&OwnStationDeviceSnapshot> {
        self.check_context()?;
        Ok(&self.context)
    }
    pub fn check_context(&self) -> Result<()> {
        self.context.check_window()?;
        if self.source.snapshot()? != self.context {
            return Err(protocol("own Station Device context changed"));
        }
        Ok(())
    }
    fn bind<Q, T>(&self, request: Q, value: T) -> Result<BoundOwnStationDeviceResponse<Q, T>> {
        self.check_context()?;
        Ok(BoundOwnStationDeviceResponse {
            request,
            value,
            context: self.context.clone(),
            source: self.source.clone(),
        })
    }

    pub async fn scan_commit_stream(
        &self,
        request: &StreamScanRequestBody,
    ) -> Result<BoundOwnStationDeviceResponse<StreamScanRequestBody, StreamScanResponseBody>> {
        self.check_context()?;
        let expected = StreamRef::from_scope(&self.context.effective_scope, None)?;
        if request.stream_ref != expected {
            return Err(protocol(
                "native stream read differs from its exact authorized scope",
            ));
        }
        let value = self.client.scan_commit_stream(request).await?;
        value.validate_for_request(request)?;
        self.bind(request.clone(), value)
    }

    pub async fn exact_current_state(
        &self,
        request: &ExactCurrentStateReadRequestBody,
        generation: u64,
    ) -> Result<
        BoundOwnStationDeviceResponse<
            (ExactCurrentStateReadRequestBody, u64),
            ExactCurrentStateReadResponseBody,
        >,
    > {
        self.check_context()?;
        request.validate()?;
        if self.context.effective_scope != request.stream_ref.scope_ref() {
            return Err(protocol("native current request belongs to another Realm"));
        }
        let value = self.client.exact_current_state(request, generation).await?;
        value.validate_for_request(request, generation)?;
        let stream = match &value {
            ExactCurrentStateReadResponseBody::MemberCleanupBasis { .. } => {
                return Err(protocol("membership cleanup requires an Account session"));
            }
            ExactCurrentStateReadResponseBody::AppletPublicBotSurface { .. } => {
                return Err(protocol(
                    "public Bot surface reads require an Account session",
                ));
            }
            ExactCurrentStateReadResponseBody::Present {
                effective_stream_head,
                ..
            }
            | ExactCurrentStateReadResponseBody::NeverWritten {
                effective_stream_head,
                ..
            } => &effective_stream_head.stream_ref,
        };
        if stream != &StreamRef::from_scope(&self.context.effective_scope, None)? {
            return Err(protocol(
                "native current result belongs to another exact scope",
            ));
        }
        self.bind((request.clone(), generation), value)
    }

    fn check_snapshot_scope(
        &self,
        stream_ref: &StreamRef,
        snapshot: &RealmStateSnapshot,
    ) -> Result<()> {
        if !snapshot
            .visible_stream_heads
            .iter()
            .any(|head| head.stream_ref == *stream_ref)
        {
            return Err(protocol("native snapshot request differs from its Realm"));
        }
        validate_device_snapshot_scope(snapshot, &self.context.effective_scope)
    }

    pub async fn snapshot_head(
        &self,
        stream_ref: &StreamRef,
    ) -> Result<BoundOwnStationDeviceResponse<StreamRef, RealmStateSnapshot>> {
        self.check_context()?;
        if self.context.effective_scope != stream_ref.scope_ref() {
            return Err(protocol(
                "native snapshot request belongs to another stream",
            ));
        }
        let value = self.client.realm_state_snapshot_head(stream_ref).await?;
        self.check_snapshot_scope(stream_ref, &value)?;
        self.bind(stream_ref.clone(), value)
    }

    pub async fn snapshot_by_ref(
        &self,
        stream_ref: &StreamRef,
        reference: &RealmSnapshotId,
    ) -> Result<BoundOwnStationDeviceResponse<(StreamRef, RealmSnapshotId), RealmStateSnapshot>>
    {
        self.check_context()?;
        if self.context.effective_scope != stream_ref.scope_ref() {
            return Err(protocol(
                "native snapshot reference belongs to another stream",
            ));
        }
        let value = self
            .client
            .realm_state_snapshot_by_ref(stream_ref, reference)
            .await?;
        self.check_snapshot_scope(stream_ref, &value)?;
        if &value.snapshot_id != reference {
            return Err(protocol(
                "native snapshot response differs from its exact reference",
            ));
        }
        self.bind((stream_ref.clone(), reference.clone()), value)
    }

    pub async fn committed_event_get(
        &self,
        event_id: &EventId,
    ) -> Result<BoundOwnStationDeviceResponse<EventId, CommittedEventView>> {
        self.check_context()?;
        let value = self.client.committed_event_get(event_id).await?;
        self.bind(event_id.clone(), value)
    }

    pub async fn signer_keys_query(
        &self,
        request: &SignerKeysQueryRequestBody,
    ) -> Result<BoundOwnStationDeviceResponse<SignerKeysQueryRequestBody, SignerKeyQueryResponseBody>>
    {
        self.check_context()?;
        if request.recipient_actor_id.as_ref() != Some(&self.context.actor_id)
            || request.recipient_account_id.is_some()
        {
            return Err(protocol("signer request belongs to another Device actor"));
        }
        let frozen = request.clone();
        let wire = self.client.fetch_signer_keys(&frozen).await?;
        self.check_context()?;
        let value = wire.bind(&frozen)?;
        self.bind(frozen, value)
    }

    pub async fn keypackages_claim_query(
        &self,
        request: &KeyPackagesClaimQueryRequestBody,
    ) -> Result<
        BoundOwnStationDeviceResponse<
            KeyPackagesClaimQueryRequestBody,
            KeyPackagesClaimResponseBody,
        >,
    > {
        self.check_context()?;
        let value = self.client.keypackages_claim_query(request).await?;
        value.validate_shape().map_err(protocol)?;
        if !value
            .claims
            .iter()
            .any(|claim| claim.claim_id == request.claim_id.as_str())
        {
            return Err(protocol("Device claim read answered for another claim"));
        }
        self.bind(request.clone(), value)
    }

    pub async fn self_mls_group_state_material(
        &self,
        request: &MlsMemberGroupStateMaterialReadRequestBody,
    ) -> Result<
        BoundOwnStationDeviceResponse<
            MlsMemberGroupStateMaterialReadRequestBody,
            MlsGroupStateMaterialResponseBody,
        >,
    > {
        self.check_context()?;
        request.validate()?;
        if request.effective_scope != self.context.effective_scope
            || request.caller_actor_id != self.context.actor_id
        {
            return Err(protocol(
                "MLS material request differs from its native reader",
            ));
        }
        let value = self.client.self_mls_group_state_material(request).await?;
        self.bind(request.clone(), value)
    }

    pub async fn self_mls_roster_authority(
        &self,
        request: &MlsMemberRosterAuthorityReadRequestBody,
    ) -> Result<
        BoundOwnStationDeviceResponse<
            MlsMemberRosterAuthorityReadRequestBody,
            MlsSelfRosterAuthorityReadResponseBody,
        >,
    > {
        self.check_context()?;
        request.validate()?;
        if request.effective_scope != self.context.effective_scope
            || request.caller_actor_id != self.context.actor_id
        {
            return Err(protocol(
                "MLS roster request differs from its native reader",
            ));
        }
        let value = self.client.self_mls_roster_authority(request).await?;
        self.bind(request.clone(), value)
    }

    pub async fn receive_device_messages(
        &self,
        after: Option<&str>,
        limit: Option<u32>,
    ) -> Result<
        BoundOwnStationDeviceResponse<(Option<String>, Option<u32>), DeviceMessagesGetResponseBody>,
    > {
        self.check_context()?;
        let value = self.client.receive_device_messages(after, limit).await?;
        value.validate_realm_device_recipient(
            &self.context.actor_id,
            &self.context.device_id,
            &self.context.effective_scope,
        )?;
        self.bind((after.map(str::to_owned), limit), value)
    }
}

fn protocol(message: impl std::fmt::Display) -> Error {
    Error::Protocol(message.to_string())
}

#[cfg(test)]
mod tests;
