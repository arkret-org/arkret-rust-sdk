//! Ordinary-client consumption of original results from its accepted Station.
//!
//! These non-wire carriers bind an authenticated request to a live local
//! session. They are not portable governance proofs or Station audit evidence.

use std::sync::Arc;

use arkret_identity::VerifiedSubmission;
use arkret_models_applet::exact_current_state::{
    ExactCurrentStateReadRequestBody, ExactCurrentStateReadResponseBody,
};
use arkret_models_crypto::{KeyPackagesClaimQueryRequestBody, KeyPackagesClaimResponseBody};
use arkret_models_discovery::StationConnectionBinding;
use arkret_models_identity::CurrentPrincipalResponseBody;
use arkret_models_identity::signer_key_operations::{
    SignerKeyQueryResponseBody, SignerKeysQueryRequestBody,
};
use arkret_models_kernel::authority_commit::{
    SelfAuthoritySubmitRequestBody, SelfAuthoritySubmitResponseBody,
};
use arkret_models_kernel::mls_group_state_material::{
    MlsGroupStateMaterialResponseBody, MlsMemberGroupStateMaterialReadRequestBody,
};
use arkret_models_kernel::mls_roster_authority::{
    MlsMemberRosterAuthorityReadRequestBody, MlsRemovalTargetsReadRequestBody,
    MlsRemovalTargetsReadResponseBody, MlsSelfRosterAuthorityReadResponseBody,
};
use arkret_wire::{
    AccountId, CommittedEventView, DidCoreId, EventId, RealmId, RealmSnapshotId,
    RealmStateSnapshot, RealmStreamPage, ServiceOperationId as Operation, SessionGrantRef,
    StreamScanRequestBody, StreamScanResponseBody,
};

use crate::{Auth, Client, ClientRequestOptions, Error, Result};

mod consent_current;
pub use consent_current::ConsentCurrentReadAuthority;

/// A host session provider implements this using its live, atomically captured
/// session state. The epoch changes on every replacement, including ABA login.
#[cfg(not(target_arch = "wasm32"))]
pub trait OwnStationSessionSource: Send + Sync {
    fn snapshot(&self) -> Result<OwnStationSessionSnapshot>;
    /// Hosts retaining endpoint history must load the owner's independent
    /// high-water mark here. Storage failures must propagate, never reset.
    fn endpoint_auth_pins(&self, _owner: &AccountId) -> Result<arkret_wire::EndpointAuthPins> {
        Ok(arkret_wire::EndpointAuthPins::default())
    }
}

#[cfg(target_arch = "wasm32")]
pub trait OwnStationSessionSource {
    fn snapshot(&self) -> Result<OwnStationSessionSnapshot>;
    /// Hosts retaining endpoint history must load the owner's independent
    /// high-water mark here. Storage failures must propagate, never reset.
    fn endpoint_auth_pins(&self, _owner: &AccountId) -> Result<arkret_wire::EndpointAuthPins> {
        Ok(arkret_wire::EndpointAuthPins::default())
    }
}

#[derive(Clone, PartialEq, Eq)]
pub struct OwnStationSessionSnapshot {
    binding: StationConnectionBinding,
    account_id: AccountId,
    grant_ref: SessionGrantRef,
    epoch: u64,
    credential: String,
    instance: Option<OwnStationSessionIdentity>,
}

/// Local provider lifetime identity. Clones retain identity; constructing a
/// new provider produces a different identity even for byte-identical grants.
#[derive(Clone, Debug)]
pub struct OwnStationSessionIdentity(Arc<()>);
impl Default for OwnStationSessionIdentity {
    fn default() -> Self {
        Self(Arc::new(()))
    }
}
impl PartialEq for OwnStationSessionIdentity {
    fn eq(&self, other: &Self) -> bool {
        Arc::ptr_eq(&self.0, &other.0)
    }
}
impl Eq for OwnStationSessionIdentity {}

impl std::fmt::Debug for OwnStationSessionSnapshot {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("OwnStationSessionSnapshot")
            .field("epoch", &self.epoch)
            .finish_non_exhaustive()
    }
}

impl OwnStationSessionSnapshot {
    /// Convert an already accepted connection and a formally validated live
    /// grant. This does not accept a wire `verified` assertion.
    pub fn new(
        binding: StationConnectionBinding,
        account_id: AccountId,
        audience_id: DidCoreId,
        grant_ref: SessionGrantRef,
        epoch: u64,
        credential: String,
    ) -> Result<Self> {
        if binding.service_id != account_id.station_id
            || audience_id != binding.service_id
            || credential.is_empty()
        {
            return Err(protocol(
                "own Station session account, audience or credential mismatch",
            ));
        }
        Ok(Self {
            binding,
            account_id,
            grant_ref,
            epoch,
            credential,
            instance: None,
        })
    }

    pub fn with_provider_identity(mut self, identity: OwnStationSessionIdentity) -> Self {
        self.instance = Some(identity);
        self
    }

    pub fn account_id(&self) -> &AccountId {
        &self.account_id
    }
    pub fn grant_ref(&self) -> &SessionGrantRef {
        &self.grant_ref
    }
    pub fn epoch(&self) -> u64 {
        self.epoch
    }
    pub fn binding(&self) -> &StationConnectionBinding {
        &self.binding
    }
}

/// Only successful authenticated operations below can construct this carrier.
/// It deliberately has no deserializer, public constructor or mutable value.
#[derive(Clone)]
pub struct BoundOwnStationResponse<Q, T> {
    request: Q,
    value: T,
    session: OwnStationSessionSnapshot,
    source: Arc<dyn OwnStationSessionSource>,
    valid_until: Option<arkret_canonical::Timestamp>,
    monotonic_deadline: Option<web_time::Instant>,
}

impl<Q: std::fmt::Debug, T: std::fmt::Debug> std::fmt::Debug for BoundOwnStationResponse<Q, T> {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("BoundOwnStationResponse")
            .field("session", &self.session)
            .finish_non_exhaustive()
    }
}

impl<Q, T> BoundOwnStationResponse<Q, T> {
    pub fn request(&self) -> &Q {
        &self.request
    }
    pub fn value(&self) -> Result<&T> {
        if self.source.snapshot()? != self.session {
            return Err(Error::OwnStationSessionChanged);
        }
        if self
            .valid_until
            .is_some_and(|deadline| deadline <= arkret_canonical::Timestamp::now())
            || self
                .monotonic_deadline
                .is_some_and(|deadline| web_time::Instant::now() >= deadline)
        {
            return Err(protocol("own Station result authority lease expired"));
        }
        Ok(&self.value)
    }
    pub fn into_value(self) -> Result<T> {
        self.value()?;
        Ok(self.value)
    }
    pub fn session(&self) -> &OwnStationSessionSnapshot {
        &self.session
    }
}

#[derive(Clone)]
pub struct OwnStationStateClient {
    client: Client,
    binding: StationConnectionBinding,
    session: OwnStationSessionSnapshot,
    source: Arc<dyn OwnStationSessionSource>,
}

#[derive(Clone)]
pub(crate) struct OwnStationContext {
    session: OwnStationSessionSnapshot,
    source: Arc<dyn OwnStationSessionSource>,
}

impl std::fmt::Debug for OwnStationContext {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("OwnStationContext")
            .field("session", &self.session)
            .finish_non_exhaustive()
    }
}

impl Client {
    /// Recover the host capability carried by this exact transport. An invalid
    /// carried capability is an error, never permission to use another host.
    pub fn own_station_result_client(&self) -> Result<Option<OwnStationStateClient>> {
        let Some(context) = &self.own_station_context else {
            return Ok(None);
        };
        let result = OwnStationStateClient::new(
            self.clone(),
            context.session.binding.clone(),
            context.source.clone(),
        )?;
        if result.session != context.session {
            return Err(Error::OwnStationSessionChanged);
        }
        Ok(Some(result))
    }
}

impl OwnStationStateClient {
    /// Load the historical verification fence from this same live session.
    pub fn endpoint_auth_pins(&self, owner: &AccountId) -> Result<arkret_wire::EndpointAuthPins> {
        self.check_session()?;
        let pins = self.source.endpoint_auth_pins(owner)?;
        self.check_session()?;
        Ok(pins)
    }

    /// Preserve this captured host/session fence through ordinary transport
    /// adapters. Cloning must not re-capture a replacement or ABA session.
    pub fn http_client(&self) -> Result<Client> {
        self.check_session()?;
        let mut client = self.client.clone();
        client.own_station_context = Some(Arc::new(OwnStationContext {
            session: self.session.clone(),
            source: self.source.clone(),
        }));
        Ok(client)
    }

    pub fn new(
        client: Client,
        accepted_binding: StationConnectionBinding,
        source: Arc<dyn OwnStationSessionSource>,
    ) -> Result<Self> {
        let session = source.snapshot()?;
        if session.binding != accepted_binding
            || client.base_url.as_str() != accepted_binding.base_url
        {
            return Err(protocol(
                "own Station client is not at the accepted session origin",
            ));
        }
        let credential = match &client.auth {
            Some(Auth::Bearer(value)) => Some(value.as_str()),
            Some(Auth::Dpop(value)) => value.access_token(),
            _ => None,
        };
        if credential != Some(session.credential.as_str()) {
            return Err(protocol(
                "own Station client credential differs from live session",
            ));
        }
        let mut client = client;
        client.retry_identity = Some((
            arkret_wire::ActorId::account(session.account_id().clone()),
            accepted_binding.service_id.clone(),
        ));
        Ok(Self {
            client,
            binding: accepted_binding,
            session,
            source,
        })
    }

    pub fn session(&self) -> Result<&OwnStationSessionSnapshot> {
        self.check_session()?;
        Ok(&self.session)
    }
    pub fn binding(&self) -> &StationConnectionBinding {
        &self.binding
    }
    pub fn check_session(&self) -> Result<()> {
        if self.source.snapshot()? != self.session {
            return Err(Error::OwnStationSessionChanged);
        }
        Ok(())
    }
    fn bind<Q, T>(&self, request: Q, value: T) -> Result<BoundOwnStationResponse<Q, T>> {
        self.check_session()?;
        Ok(BoundOwnStationResponse {
            request,
            value,
            valid_until: None,
            monotonic_deadline: None,
            session: self.session.clone(),
            source: self.source.clone(),
        })
    }
    /// Bind the registered PCR lookup to this exact authenticated Account and
    /// live session. The result is not historical producer or read authority.
    pub async fn current_principal(
        &self,
        request: &AccountId,
    ) -> Result<BoundOwnStationResponse<AccountId, CurrentPrincipalResponseBody>> {
        self.check_session()?;
        request.validate()?;
        if request != self.session.account_id() {
            return Err(protocol(
                "current principal request belongs to another complete Account",
            ));
        }
        let value = self.client.current_principal(request).await?;
        self.bind(request.clone(), value)
    }

    /// Fetch the recipient and predecessor for a first Sidecar root, bound to
    /// this exact host session across the network call.
    pub async fn prepare_sidecar_backup(
        &self,
        query: &arkret_models_crypto::SidecarBackupPrepareQuery,
    ) -> Result<
        BoundOwnStationResponse<
            arkret_models_crypto::SidecarBackupPrepareQuery,
            arkret_models_crypto::SidecarBackupSeriesContextResponseBody,
        >,
    > {
        self.check_session()?;
        let pairs = arkret_models_crypto::KeysBackupsListParameters::Sidecar(query.clone())
            .to_query_pairs()?;
        let result: arkret_models_crypto::SidecarBackupSeriesContextResponseBody = self
            .client
            .send_json(
                self.client
                    .operation_request(Operation::SelfKeysBackupReadListV1)?
                    .query(&pairs),
            )
            .await?;
        result.validate_for_request(query, arkret_canonical::Timestamp::now())?;
        self.bind(query.clone(), result)
    }

    /// Fetch the recipient and predecessor for a single capture segment, bound to
    /// this exact host session across the network call.
    pub async fn sidecar_capture_series_context(
        &self,
        query: &arkret_models_crypto::SidecarCapturePrepareQuery,
    ) -> Result<
        BoundOwnStationResponse<
            arkret_models_crypto::SidecarCapturePrepareQuery,
            arkret_models_crypto::SidecarCaptureSeriesContextResponseBody,
        >,
    > {
        self.check_session()?;
        let pairs = arkret_models_crypto::KeysBackupsListParameters::SidecarCapture(query.clone())
            .to_query_pairs()?;
        let result: arkret_models_crypto::SidecarCaptureSeriesContextResponseBody = self
            .client
            .send_json(
                self.client
                    .operation_request(Operation::SelfKeysBackupReadListV1)?
                    .query(&pairs),
            )
            .await?;
        result.validate_for_request(query, arkret_canonical::Timestamp::now())?;
        self.bind(query.clone(), result)
    }

    /// Publish one frozen Account packet and retain the exact session binding on
    /// its acknowledgement. A retry uses the same content-derived idempotency key.
    pub async fn put_own_key_backup(
        &self,
        backup: &arkret_models_crypto::KeyBackup,
    ) -> Result<
        BoundOwnStationResponse<
            arkret_models_crypto::KeyBackup,
            arkret_models_crypto::KeysBackupsReplaceResponseBody,
        >,
    > {
        let current = self.session()?.account_id();
        if backup.is_sidecar_deposit() {
            backup.validate_deposit_author(current)?;
        } else if backup.actor_id.as_account_id() != Some(current) {
            return Err(protocol(
                "key backup subject differs from the active Account",
            ));
        }
        let result = crate::KeyBackupClient::new(self.http_client()?)
            .put_key_backup(backup)
            .await?;
        if result.backup_id != backup.backup_id
            || result.ciphertext_digest != backup.ciphertext_digest
        {
            return Err(protocol(
                "key backup receipt differs from the frozen packet",
            ));
        }
        self.bind(backup.clone(), result)
    }

    pub async fn scan_commit_stream(
        &self,
        request: &StreamScanRequestBody,
    ) -> Result<BoundOwnStationResponse<StreamScanRequestBody, StreamScanResponseBody>> {
        self.check_session()?;
        let value = self.client.scan_commit_stream(request).await?;
        self.bind(request.clone(), value)
    }

    /// Discovery retains the same accepted Station and live session fence as
    /// the independent scans; the page is no governance or history proof.
    pub async fn realm_streams_page(
        &self,
        realm: &RealmId,
        cursor: Option<&str>,
        limit: u16,
    ) -> Result<BoundOwnStationResponse<(RealmId, Option<String>, u16), RealmStreamPage>> {
        self.check_session()?;
        let page = self.client.realm_streams_page(realm, cursor, limit).await?;
        self.bind((realm.clone(), cursor.map(str::to_owned), limit), page)
    }
    pub async fn committed_event_get(
        &self,
        event_id: &EventId,
    ) -> Result<BoundOwnStationResponse<EventId, CommittedEventView>> {
        self.check_session()?;
        let value = self.client.committed_event_get(event_id).await?;
        self.bind(event_id.clone(), value)
    }
    pub async fn snapshot_head(
        &self,
        stream_ref: &arkret_wire::StreamRef,
    ) -> Result<BoundOwnStationResponse<arkret_wire::StreamRef, RealmStateSnapshot>> {
        self.check_session()?;
        let value = self.client.realm_state_snapshot_head(stream_ref).await?;
        self.bind(stream_ref.clone(), value)
    }
    pub async fn media_service_binding(
        &self,
        request: &arkret_models_identity::MediaServiceBindingRequestBody,
        accepted_service_id: &DidCoreId,
    ) -> Result<
        BoundOwnStationResponse<
            (
                arkret_models_identity::MediaServiceBindingRequestBody,
                DidCoreId,
            ),
            arkret_models_identity::MediaServiceBindingResponseBody,
        >,
    > {
        self.check_session()?;
        let value = self
            .client
            .media_service_binding(request, accepted_service_id)
            .await?;
        self.bind((request.clone(), accepted_service_id.clone()), value)
    }
    pub async fn snapshot_by_ref(
        &self,
        stream_ref: &arkret_wire::StreamRef,
        snapshot_id: &RealmSnapshotId,
    ) -> Result<
        BoundOwnStationResponse<(arkret_wire::StreamRef, RealmSnapshotId), RealmStateSnapshot>,
    > {
        self.check_session()?;
        let value = self
            .client
            .realm_state_snapshot_by_ref(stream_ref, snapshot_id)
            .await?;
        self.bind((stream_ref.clone(), snapshot_id.clone()), value)
    }
    pub async fn signer_keys_query(
        &self,
        request: &SignerKeysQueryRequestBody,
    ) -> Result<BoundOwnStationResponse<SignerKeysQueryRequestBody, SignerKeyQueryResponseBody>>
    {
        self.check_session()?;
        if request.recipient_account_id.as_ref() != Some(self.session.account_id())
            || request.recipient_actor_id.is_some()
        {
            return Err(protocol(
                "historical signer request uses another full Account",
            ));
        }
        let frozen = request.clone();
        let wire = self.client.fetch_signer_keys(&frozen).await?;
        self.check_session()?;
        let value = wire.bind(&frozen)?;
        self.bind(frozen, value)
    }
    pub async fn keypackages_claim_query(
        &self,
        request: &KeyPackagesClaimQueryRequestBody,
    ) -> Result<
        BoundOwnStationResponse<KeyPackagesClaimQueryRequestBody, KeyPackagesClaimResponseBody>,
    > {
        self.check_session()?;
        let value = self.client.keypackages_claim_query(request).await?;
        value
            .validate_shape()
            .map_err(|error| protocol(&error.to_string()))?;
        if !value
            .claims
            .iter()
            .any(|claim| claim.claim_id == request.claim_id.as_str())
        {
            return Err(protocol(
                "own Station claim query answered for another claim",
            ));
        }
        self.bind(request.clone(), value)
    }
    pub async fn self_mls_group_state_material(
        &self,
        request: &MlsMemberGroupStateMaterialReadRequestBody,
    ) -> Result<
        BoundOwnStationResponse<
            MlsMemberGroupStateMaterialReadRequestBody,
            MlsGroupStateMaterialResponseBody,
        >,
    > {
        self.check_session()?;
        let value = self.client.self_mls_group_state_material(request).await?;
        self.bind(request.clone(), value)
    }
    pub async fn self_mls_roster_authority(
        &self,
        request: &MlsMemberRosterAuthorityReadRequestBody,
    ) -> Result<
        BoundOwnStationResponse<
            MlsMemberRosterAuthorityReadRequestBody,
            MlsSelfRosterAuthorityReadResponseBody,
        >,
    > {
        self.check_session()?;
        let value = self.client.self_mls_roster_authority(request).await?;
        self.bind(request.clone(), value)
    }
    pub async fn self_mls_removal_targets(
        &self,
        request: &MlsRemovalTargetsReadRequestBody,
    ) -> Result<
        BoundOwnStationResponse<
            MlsRemovalTargetsReadRequestBody,
            MlsRemovalTargetsReadResponseBody,
        >,
    > {
        self.check_session()?;
        let value = self.client.self_mls_removal_targets(request).await?;
        self.bind(request.clone(), value)
    }
    pub async fn exact_current_state(
        &self,
        request: &ExactCurrentStateReadRequestBody,
        generation: u64,
    ) -> Result<
        BoundOwnStationResponse<
            (ExactCurrentStateReadRequestBody, u64),
            ExactCurrentStateReadResponseBody,
        >,
    > {
        self.check_session()?;
        let value = self.client.exact_current_state(request, generation).await?;
        self.bind((request.clone(), generation), value)
    }
    pub async fn submit_to_realm_authority(
        &self,
        request: &VerifiedSubmission<SelfAuthoritySubmitRequestBody>,
        options: &ClientRequestOptions,
    ) -> Result<
        BoundOwnStationResponse<SelfAuthoritySubmitRequestBody, SelfAuthoritySubmitResponseBody>,
    > {
        self.check_session()?;
        let value = self
            .client
            .submit_to_realm_authority(request, options)
            .await?;
        self.bind(request.wire().clone(), value)
    }
}

fn protocol(message: &str) -> Error {
    Error::Protocol(message.into())
}

#[cfg(all(test, not(target_arch = "wasm32")))]
mod tests {
    use std::sync::Mutex;

    use tokio::io::{AsyncReadExt, AsyncWriteExt};

    use super::*;

    struct Source(Mutex<OwnStationSessionSnapshot>);
    impl OwnStationSessionSource for Source {
        fn snapshot(&self) -> Result<OwnStationSessionSnapshot> {
            Ok(self.0.lock().unwrap().clone())
        }
    }
    fn session(base: String) -> OwnStationSessionSnapshot {
        let station = DidCoreId::new("ak:did_core:web:station.example").unwrap();
        let binding = StationConnectionBinding {
            service_id: station.clone(),
            base_url: base,
            trust_domain: arkret_wire::TrustDomainId::new("ak:trust_domain:station.example")
                .unwrap(),
            authentication_metadata: arkret_models_discovery::AuthenticationMetadata::minimal(),
        };
        OwnStationSessionSnapshot::new(
            binding,
            AccountId::new(
                DidCoreId::new("ak:did_core:web:alice.example").unwrap(),
                station.clone(),
            ),
            station.clone(),
            SessionGrantRef::new(
                station,
                arkret_wire::SessionGrantId::new(
                    "ak:session_grant:0190c6aa-1234-7000-8000-000000000001",
                )
                .unwrap(),
            ),
            0,
            "session-token".into(),
        )
        .unwrap()
        .with_provider_identity(Default::default())
    }

    #[test]
    fn carried_transport_preserves_session_and_rejects_aba_origin_and_credential_changes() {
        let source = Arc::new(Source(Mutex::new(session("http://localhost:1234/".into()))));
        let captured = source.snapshot().unwrap();
        let raw = crate::ClientBuilder::new(url::Url::parse(&captured.binding.base_url).unwrap())
            .allow_insecure_localhost()
            .auth(Auth::Bearer("session-token".into()))
            .build()
            .unwrap();
        assert!(raw.own_station_result_client().unwrap().is_none());
        let own =
            OwnStationStateClient::new(raw, captured.binding.clone(), source.clone()).unwrap();
        let carried = own.http_client().unwrap();
        assert_eq!(
            carried
                .own_station_result_client()
                .unwrap()
                .unwrap()
                .session()
                .unwrap(),
            &captured
        );
        let mut wrong = carried.clone();
        wrong.auth = Some(Auth::Bearer("other-token".into()));
        assert!(wrong.own_station_result_client().is_err());
        wrong = carried.clone();
        wrong.base_url = url::Url::parse("http://localhost:1235/").unwrap();
        assert!(wrong.own_station_result_client().is_err());
        source.0.lock().unwrap().epoch += 1;
        assert!(carried.own_station_result_client().is_err());
        assert!(own.http_client().is_err());
    }

    #[tokio::test]
    async fn signer_query_requires_original_session_during_io_and_consumption() {
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let source = Arc::new(Source(Mutex::new(session(format!(
            "http://{}/",
            listener.local_addr().unwrap()
        )))));
        let captured = source.snapshot().unwrap();
        let raw = crate::ClientBuilder::new(url::Url::parse(&captured.binding.base_url).unwrap())
            .allow_insecure_localhost()
            .auth(Auth::Bearer("session-token".into()))
            .build()
            .unwrap();
        let own = OwnStationStateClient::new(raw.clone(), captured.binding.clone(), source.clone())
            .unwrap();
        let carried = own.http_client().unwrap();
        let mut query = SignerKeysQueryRequestBody {
            known_endpoint_bundle_refs: vec![],
            request_id: arkret_wire::RequestId::new(
                "ak:request:d8764019-0000-7000-8000-000000000000",
            )
            .unwrap(),
            stream_ref: arkret_wire::StreamRef::Realm {
                realm_id: RealmId::new("ak:realm:AfF-hFqRoMbajXkPapH-xaq0xwK-UKt2ph2zTs9JZRAO")
                    .unwrap(),
            },
            recipient_account_id: Some(captured.account_id().clone()),
            recipient_actor_id: None,
            queries: vec![
                arkret_models_identity::SignerKeyQuerySelector::CurrentAdmission {
                    sender: arkret_models_identity::CurrentSignerKeyQuerySender::AccountDevice {
                        actor: arkret_wire::ActorId::account(captured.account_id().clone()),
                        device_id: arkret_wire::DeviceId::new(
                            "ak:device:01964137-0000-7000-8000-000000000001",
                        )
                        .unwrap(),
                        verification_method: arkret_wire::DidUrl::new(
                            "did:web:alice.example#device-1",
                        )
                        .unwrap(),
                    },
                },
            ],
        };
        assert!(raw.signer_keys_query(&query).await.is_err());
        let mut wrong = query.clone();
        wrong.recipient_account_id.as_mut().unwrap().principal_id =
            DidCoreId::new("ak:did_core:web:bob.example").unwrap();
        assert!(carried.signer_keys_query(&wrong).await.is_err());
        let server_source = source.clone();
        let body=serde_json::json!({"request_id":query.request_id,"stream_ref":query.stream_ref,"resolutions":[{"status":"unavailable"}]}).to_string();
        let server = tokio::spawn(async move {
            for ordinal in 0..2 {
                let (mut socket, _) = listener.accept().await.unwrap();
                let mut buf = [0; 8192];
                let n = socket.read(&mut buf).await.unwrap();
                let sent = String::from_utf8_lossy(&buf[..n]);
                assert!(
                    sent.to_ascii_lowercase()
                        .contains("authorization: bearer session-token")
                );
                if ordinal == 1 {
                    server_source.0.lock().unwrap().instance = Some(Default::default());
                }
                socket.write_all(format!("HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{}",body.len(),body).as_bytes()).await.unwrap();
            }
        });
        let bound = own.signer_keys_query(&query).await.unwrap();
        let original = query.clone();
        query.queries.clear();
        assert_eq!(bound.request(), &original);
        assert!(matches!(
            carried.signer_keys_query(&original).await,
            Err(Error::OwnStationSessionChanged)
        ));
        server.await.unwrap();
        assert!(matches!(
            bound.value(),
            Err(Error::OwnStationSessionChanged)
        ));
    }

    #[tokio::test]
    async fn own_station_actual_http_rejects_late_session_and_preserves_original() {
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let source = Arc::new(Source(Mutex::new(session(format!(
            "http://{}/",
            listener.local_addr().unwrap()
        )))));
        let captured = source.snapshot().unwrap();
        let raw = crate::ClientBuilder::new(url::Url::parse(&captured.binding.base_url).unwrap())
            .allow_insecure_localhost()
            .auth(Auth::Bearer("session-token".into()))
            .build()
            .unwrap();
        let client =
            OwnStationStateClient::new(raw.clone(), captured.binding.clone(), source.clone())
                .unwrap();
        let server_source = source.clone();
        let server = tokio::spawn(async move {
            for ordinal in 0..2 {
                let (mut stream, _) = listener.accept().await.unwrap();
                let mut bytes = vec![0; 8192];
                let count = stream.read(&mut bytes).await.unwrap();
                let request = String::from_utf8_lossy(&bytes[..count]);
                assert!(request.contains("/_arkret/self/streams/scan"));
                assert!(
                    request
                        .to_ascii_lowercase()
                        .contains("authorization: bearer session-token")
                );
                if ordinal == 1 {
                    server_source.0.lock().unwrap().epoch += 1;
                }
                let body = r#"{"committed_events":[],"truncated":false}"#;
                stream.write_all(format!("HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{}", body.len(), body).as_bytes()).await.unwrap();
            }
        });
        let realm = RealmId::new("ak:realm:AfF-hFqRoMbajXkPapH-xaq0xwK-UKt2ph2zTs9JZRAO").unwrap();
        let request = StreamScanRequestBody {
            stream_ref: arkret_wire::StreamRef::Realm { realm_id: realm },
            direction: arkret_wire::StreamScanDirection::After(None),
            limit: 1,
        };
        let response = client.scan_commit_stream(&request).await.unwrap();
        assert_eq!(response.request(), &request);
        assert!(response.value().unwrap().committed_events.is_empty());
        assert!(
            matches!(
                client.scan_commit_stream(&request).await,
                Err(Error::OwnStationSessionChanged)
            ),
            "session replaced while HTTP response was in flight"
        );
        server.await.unwrap();
        assert!(matches!(
            response.value(),
            Err(Error::OwnStationSessionChanged)
        ));
        assert!(matches!(
            client.check_session(),
            Err(Error::OwnStationSessionChanged)
        ));
        assert!(
            OwnStationStateClient::new(
                raw.with_base_url(url::Url::parse("http://localhost:1/").unwrap())
                    .unwrap(),
                captured.binding.clone(),
                source.clone()
            )
            .is_err()
        );
        assert!(
            OwnStationStateClient::new(
                crate::ClientBuilder::new(url::Url::parse(&captured.binding.base_url).unwrap())
                    .allow_insecure_localhost()
                    .auth(Auth::Bearer("another-token".into()))
                    .build()
                    .unwrap(),
                captured.binding,
                source
            )
            .is_err()
        );
    }

    #[test]
    fn own_station_full_account_audience_and_provider_instance_are_exact() {
        let original = session("https://station.example/".into());
        let another_instance = session("https://station.example/".into());
        assert_ne!(original, another_instance);
        let wrong_station = DidCoreId::new("ak:did_core:web:other.example").unwrap();
        assert!(
            OwnStationSessionSnapshot::new(
                original.binding.clone(),
                AccountId::new(original.account_id.principal_id.clone(), wrong_station),
                original.binding.service_id.clone(),
                original.grant_ref,
                0,
                "session-token".into()
            )
            .is_err()
        );
    }

    #[tokio::test]
    async fn current_principal_binds_exact_request_and_rejects_cross_account_or_late_results() {
        // Real HTTP transport binding only; this does not model native identity
        // admission, PCR history disclosure or producer-key verification.
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let source = Arc::new(Source(Mutex::new(session(format!(
            "http://{}/",
            listener.local_addr().unwrap()
        )))));
        let captured = source.snapshot().unwrap();
        let raw = crate::ClientBuilder::new(url::Url::parse(&captured.binding.base_url).unwrap())
            .allow_insecure_localhost()
            .auth(Auth::Bearer("session-token".into()))
            .build()
            .unwrap();
        let client =
            OwnStationStateClient::new(raw, captured.binding.clone(), source.clone()).unwrap();
        let request = captured.account_id().clone();
        let mut foreign_request = request.clone();
        foreign_request.station_id =
            DidCoreId::new("ak:did_core:web:other-station.example").unwrap();
        assert!(
            client
                .current_principal(&foreign_request)
                .await
                .unwrap_err()
                .to_string()
                .contains("another complete Account")
        );
        let root = RealmId::from_event_id(&EventId::from_digest(
            arkret_canonical::DigestSuite::Sha256,
            [71; 32],
        ));
        let outcome = serde_json::json!({
            "principal_control_realm_id":root,
            "resolution_projection": {
                "did":"did:web:alice.example", "method_history_head":format!("sha256:{}", "11".repeat(32)),
                "version_id":"1-native", "resolution_event_ref": EventId::from_digest(arkret_canonical::DigestSuite::Sha256, [72; 32]),
                "updated_at":"2026-08-11T02:00:00.000Z",
            },
        });
        let server_source = source.clone();
        let server = tokio::spawn(async move {
            for variant in ["original", "other_account", "other_request", "late_session"] {
                let (mut stream, _) = listener.accept().await.unwrap();
                let mut bytes = vec![0; 8192];
                let count = stream.read(&mut bytes).await.unwrap();
                let wire = String::from_utf8_lossy(&bytes[..count]);
                assert!(wire.starts_with("GET /_arkret/self/account/current-principal HTTP/"));
                assert!(
                    wire.to_ascii_lowercase()
                        .contains("authorization: bearer session-token")
                );
                let mut reply = outcome.clone();
                match variant {
                    "other_account" => {
                        reply["resolution_projection"]["did"] =
                            serde_json::json!("did:web:other.example")
                    }
                    "other_request" => {
                        reply["request_id"] = serde_json::to_value(
                            arkret_wire::RequestId::new_v7_at(1_790_000_000_002),
                        )
                        .unwrap()
                    }
                    "late_session" => server_source.0.lock().unwrap().epoch += 1,
                    _ => {}
                }
                let body = serde_json::to_vec(&reply).unwrap();
                stream.write_all(format!("HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n", body.len()).as_bytes()).await.unwrap();
                stream.write_all(&body).await.unwrap();
            }
        });
        let original = client.current_principal(&request).await.unwrap();
        assert_eq!(original.request(), &request);
        assert_eq!(original.session(), &captured);
        assert_eq!(original.value().unwrap().principal_control_realm_id, root);
        assert!(client.current_principal(&request).await.is_err());
        assert!(client.current_principal(&request).await.is_err());
        assert!(client.current_principal(&request).await.is_err());
        server.await.unwrap();
        assert!(original.value().is_err());
    }
}
