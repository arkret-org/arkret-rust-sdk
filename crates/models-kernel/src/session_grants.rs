//! Session-grant request DTOs used by the authentication builder, plus domain
//! values used by deployment-private grant validation and Auth-session
//! termination adapters.

mod builders;
mod issuer_time;
use arkret_canonical::Timestamp;
use arkret_models_identity::{SessionGrantAdminIntrospectionStatus, SessionGrantMetadata};
pub use arkret_models_identity::{SessionGrantResponseBody, SessionGrantValidationMetadata};
pub use arkret_wire::{AcceptedDeviceIssuePossessionProof, AcceptedDeviceRefreshPossessionProof};
use arkret_wire::{
    AcceptedDevicePossessionProof, AccountId, DeviceId, DidCoreId, DidUrl, EventId, Hash,
    NonEmptyString, RealmId, RequestId, Result, SessionGrantId, SessionGrantRef,
    SessionGrantSecret, StrandId, WireError, canonical,
};
pub use builders::{
    agent_key_proof_session_grant_request, human_session_grant_refresh_request,
    human_session_grant_request,
};
pub use issuer_time::{IssuerTimeInterval, IssuerTimeSample};
use serde::{Deserialize, Serialize};
use serde_json::Value;

pub use crate::session_grant_bodies::{
    AgentSessionGrantRefreshRequestBody, RecoverySessionGrantRequestBody,
};

#[derive(Serialize)]
struct HumanSessionGrantIntent<'a> {
    operation: &'static str,
    request_id: &'a RequestId,
    principal_id: &'a DidCoreId,
    device_id: &'a DeviceId,
    audience_id: &'a DidCoreId,
    holder_jkt: &'a str,
}

pub fn human_session_grant_intent_digest(
    request_id: &RequestId,
    principal_id: &DidCoreId,
    device_id: &DeviceId,
    audience_id: &DidCoreId,
    holder_jkt: &str,
) -> Result<Hash> {
    Hash::new(canonical::canonical_sha256(&HumanSessionGrantIntent {
        operation: "issue_session_grant",
        request_id,
        principal_id,
        device_id,
        audience_id,
        holder_jkt,
    })?)
    .map_err(Into::into)
}

/// Closed returning-human, Agent runtime or fresh-device recovery issuance union
/// (`service-operation-dtos.schema.json#/$defs/SessionGrantRequestBody`).
/// OIDC authorization codes are consumed only by the account-handoff body.
///
/// `Recovery` is declared before `Human` because an untagged union takes the
/// first matching branch and the recovery body is the one pinned by its
/// `credential_class` const.
#[derive(Clone, Debug, Serialize, Deserialize)]
#[serde(untagged)]
#[allow(clippy::large_enum_variant)]
pub enum SessionGrantRequestBody {
    Recovery(RecoverySessionGrantRequestBody),
    Human(HumanSessionGrantRequestBody),
    Agent(AgentSessionGrantRequestBody),
}

impl SessionGrantRequestBody {
    pub fn validate(&self) -> Result<()> {
        match self {
            Self::Recovery(request) => request.validate(),
            Self::Human(request) => request.validate(),
            Self::Agent(request) => request.validate(),
        }
    }
}

impl HumanSessionGrantRequestBody {
    pub fn validate(&self) -> Result<()> {
        let proof = &self.accepted_device_possession_proof;
        proof.validate_purpose(
            arkret_wire::AcceptedDeviceIssuePossessionPurpose::SessionGrantIssue,
        )?;
        let expected = human_session_grant_intent_digest(
            &proof.request_id,
            &proof.account_id.principal_id,
            &proof.device_id,
            &proof.audience_id,
            &proof.holder_jkt,
        )?;
        if proof.session_intent_digest != expected {
            return Err(WireError::Protocol(
                "accepted-device issue proof has the wrong session intent digest".into(),
            ));
        }
        Ok(())
    }
}

pub(crate) fn validate_agent_account(
    account: &arkret_wire::AccountId,
    audience: &DidCoreId,
    method: &DidUrl,
) -> Result<()> {
    let principal = method
        .as_str()
        .split_once('#')
        .and_then(|(did, _)| arkret_identifiers::Did::new(did.to_owned()).ok())
        .and_then(|did| arkret_identifiers::project_did_to_core_id(&did).ok());
    if &account.station_id != audience || principal.as_ref() != Some(&account.principal_id) {
        return Err(WireError::Protocol(
            "Agent account does not match audience and signing method".into(),
        ));
    }
    Ok(())
}

impl AgentSessionGrantRequestBody {
    pub fn validate(&self) -> Result<()> {
        self.proof.validate_structure()?;
        validate_agent_account(
            &self.agent_account_id,
            &self.proof.audience_id,
            &self.proof.verification_method,
        )?;
        validate_agent_session_approval_evidence_refs(self.approval_evidence_refs.as_deref())?;
        if self.requested_scope.is_empty()
            || self
                .requested_scope
                .iter()
                .any(|scope| scope.trim().is_empty())
        {
            return Err(WireError::Protocol(
                "agent session grant requested_scope must be non-empty".into(),
            ));
        }
        if self.proof.request_canonical_digest != self.canonical_request_digest()? {
            return Err(WireError::Protocol(
                "agent session grant proof does not bind this request".into(),
            ));
        }
        Ok(())
    }

    /// The immutable request intent the runtime key signs: JCS-SHA256 of this
    /// body with the proof's own `signature` and `request_canonical_digest`
    /// omitted, so the digest never covers itself.
    pub fn canonical_request_digest(&self) -> Result<Hash> {
        let mut value = serde_json::to_value(self)?;
        let proof = value
            .get_mut("proof")
            .and_then(Value::as_object_mut)
            .ok_or_else(|| {
                WireError::Protocol("agent session grant request carries no proof".into())
            })?;
        proof.remove("signature");
        proof.remove("request_canonical_digest");
        Hash::new(canonical::canonical_sha256(&value)?).map_err(Into::into)
    }
}

fn validate_agent_session_approval_evidence_refs(refs: Option<&[EventId]>) -> Result<()> {
    if refs.is_some_and(|refs| {
        refs.is_empty()
            || refs.len() > 32
            || refs
                .windows(2)
                .any(|pair| pair[0].as_str() >= pair[1].as_str())
    }) {
        return Err(WireError::Protocol(
            "approval_evidence_refs must contain 1..32 unique EventIds in canonical order".into(),
        ));
    }
    Ok(())
}

#[derive(Clone, Debug, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct AgentSessionGrantTarget {
    pub holder_jkt: String,
    pub issuer_id: DidCoreId,
    pub canonical_target_uri: String,
}

#[derive(Clone, Debug, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct RequestedAgentSessionGrantScope {
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub realm_ids: Vec<RealmId>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub strand_ids: Vec<StrandId>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub track_names: Vec<NonEmptyString>,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub enum AgentSessionGrantProofKind {
    #[serde(rename = "agent_key_proof")]
    AgentKeyProof,
}

/// Longest validity window an initial Agent session proof may claim.
pub const AGENT_SESSION_PROOF_MAX_LIFETIME_SECONDS: i64 =
    arkret_wire::ProtocolTimeToleranceScenario::AgentSessionProof
        .rule()
        .max_lifetime_ms
        .expect("registered Agent proof lifetime")
        / 1000;

impl AgentSessionGrantProof {
    pub fn validate_structure(&self) -> Result<()> {
        if self.operation
            != arkret_wire::ServiceOperationId::GATE_ACCOUNT_SESSION_GRANT_COMMAND_ISSUE_V1
            || self.http_method != "POST"
            || !self.canonical_target_uri.starts_with("https://")
            || !self.canonical_target_uri.ends_with("/session-grants")
            || self.canonical_target_uri.contains(['?', '#'])
            || !arkret_wire::base64url::base64url_decode(&self.holder_jkt).is_ok_and(|b| {
                b.len() == 32 && arkret_wire::base64url::base64url_encode(&b) == self.holder_jkt
            })
            || !valid_agent_session_challenge(&self.challenge)
            || self.expires_at <= self.issued_at
            || self.expires_at - self.issued_at
                > jiff::SignedDuration::from_secs(AGENT_SESSION_PROOF_MAX_LIFETIME_SECONDS)
        {
            return Err(WireError::Protocol(
                "invalid Agent session proof challenge or time window".into(),
            ));
        }
        Ok(())
    }

    /// First validation at the verifier's clock: the structural window plus
    /// `issued_at <= now + 30s` and `now < expires_at`. There is no additional
    /// nonce; an exact completed issuer-ledger replay reuses the durable
    /// one-shot verification instead of re-running this check.
    pub fn validate_at(&self, now: Timestamp) -> Result<()> {
        self.validate_structure()?;
        if !arkret_wire::ProtocolTimeToleranceScenario::AgentSessionProof.accepts_window(
            self.issued_at,
            self.expires_at,
            now,
        ) {
            return Err(WireError::Protocol(
                "Agent session proof is outside its validity window".into(),
            ));
        }
        Ok(())
    }

    /// RFC 8785/JCS bytes of the whole proof with `signature` omitted. Every
    /// other closed member, `proof_kind` included, stays covered; there is no
    /// Event JWS wrapper and one registered request domain prefix.
    pub fn canonical_signing_bytes(&self) -> Result<Vec<u8>> {
        self.validate_structure()?;
        let value = canonical::unsigned_value(self, &["signature"])?;
        Ok(arkret_canonical::canonical::signature_transcript(arkret_canonical::generated::binding_prefixes::DomainPrefix::AK_AGENT_SESSION_GRANT_REQUEST_SIGNATURE_V1, &value)?)
    }
}

#[derive(Clone, Debug)]
pub struct AgentSessionGrantProofInput {
    pub challenge: String,
    pub audience_id: DidCoreId,
    pub issued_at: Timestamp,
    pub expires_at: Timestamp,
    pub verification_method: DidUrl,
}

#[derive(Clone, Debug)]
pub struct AgentSessionGrantSigningInput {
    pub agent_account_id: arkret_wire::AccountId,
    pub requested_scope: Vec<String>,
    /// Event id of the accepted `ak.agent.key.authorize` that authorized the
    /// runtime key. The Spec pins it to the `ak:event:` form, and
    /// `SessionGrantHolderBinding::AgentRuntime` names the same id, so the two
    /// surfaces meet without a boundary reparse.
    pub agent_key_authorization_ref: EventId,
    pub agent_scope_request: RequestedAgentSessionGrantScope,
    pub approval_evidence_refs: Option<Vec<EventId>>,
    pub target: AgentSessionGrantTarget,
    pub proof: AgentSessionGrantProofInput,
}

impl AgentSessionGrantSigningInput {
    #[allow(clippy::too_many_arguments)]
    pub fn new(
        agent_account_id: arkret_wire::AccountId,
        requested_scope: Vec<String>,
        agent_key_authorization_ref: EventId,
        agent_scope_request: RequestedAgentSessionGrantScope,
        target: AgentSessionGrantTarget,
        proof: AgentSessionGrantProofInput,
    ) -> Result<Self> {
        validate_agent_account(
            &agent_account_id,
            &proof.audience_id,
            &proof.verification_method,
        )?;
        if !valid_agent_session_challenge(&proof.challenge) {
            return Err(WireError::Protocol("agent session grant proof challenge must be canonical Base64URL with at least 128 bits".into()));
        }
        if requested_scope.is_empty() || requested_scope.iter().any(|scope| scope.trim().is_empty())
        {
            return Err(WireError::Protocol(
                "agent session grant requested_scope must be non-empty".into(),
            ));
        }
        Ok(Self {
            agent_account_id,
            requested_scope,
            agent_key_authorization_ref,
            agent_scope_request,
            approval_evidence_refs: None,
            target,
            proof,
        })
    }

    pub fn canonical_request_digest(&self) -> Result<Hash> {
        validate_agent_session_approval_evidence_refs(self.approval_evidence_refs.as_deref())?;
        Hash::new(canonical::canonical_sha256(&self.unsigned_request_value())?).map_err(Into::into)
    }

    pub fn with_approval_evidence_refs(mut self, refs: Vec<EventId>) -> Result<Self> {
        validate_agent_session_approval_evidence_refs(Some(&refs))?;
        self.approval_evidence_refs = Some(refs);
        Ok(self)
    }

    pub fn attach_signature(self, signature: NonEmptyString) -> Result<SessionGrantRequestBody> {
        let request_canonical_digest = self.canonical_request_digest()?;
        Ok(SessionGrantRequestBody::Agent(
            AgentSessionGrantRequestBody {
                agent_account_id: self.agent_account_id,
                requested_scope: self.requested_scope,
                agent_key_authorization_ref: self.agent_key_authorization_ref,
                agent_scope_request: self.agent_scope_request,
                approval_evidence_refs: self.approval_evidence_refs,
                proof: AgentSessionGrantProof {
                    proof_kind: AgentSessionGrantProofKind::AgentKeyProof,
                    holder_jkt: self.target.holder_jkt,
                    issuer_id: self.target.issuer_id,
                    operation:
                        arkret_wire::ServiceOperationId::GATE_ACCOUNT_SESSION_GRANT_COMMAND_ISSUE_V1
                            .to_owned(),
                    http_method: "POST".to_owned(),
                    canonical_target_uri: self.target.canonical_target_uri,
                    challenge: self.proof.challenge,
                    request_canonical_digest,
                    audience_id: self.proof.audience_id,
                    issued_at: self.proof.issued_at,
                    expires_at: self.proof.expires_at,
                    verification_method: self.proof.verification_method,
                    signature: signature.into_string(),
                },
            },
        ))
    }

    fn unsigned_request_value(&self) -> Value {
        let mut value = serde_json::json!({
            "agent_account_id": &self.agent_account_id,
            "requested_scope": &self.requested_scope,
            "agent_key_authorization_event_id": &self.agent_key_authorization_ref,
            "agent_scope_request": &self.agent_scope_request,
            "approval_evidence_event_ids": &self.approval_evidence_refs,
            "proof": {
                "holder_jkt": &self.target.holder_jkt,
                "issuer_id": &self.target.issuer_id,
                "operation": arkret_wire::ServiceOperationId::GATE_ACCOUNT_SESSION_GRANT_COMMAND_ISSUE_V1,
                "http_method": "POST",
                "canonical_target_uri": &self.target.canonical_target_uri,
                "proof_kind": AgentSessionGrantProofKind::AgentKeyProof,
                "challenge": &self.proof.challenge,
                "audience_id": &self.proof.audience_id,
                "issued_at": canonical::format_timestamp_canonical(self.proof.issued_at),
                "expires_at": canonical::format_timestamp_canonical(self.proof.expires_at),
                "verification_method": &self.proof.verification_method,
            },
        });
        let object = value.as_object_mut().expect("session request is an object");
        if self.approval_evidence_refs.is_none() {
            object.remove("approval_evidence_event_ids");
        }
        value
    }
}

fn valid_agent_session_challenge(challenge: &str) -> bool {
    arkret_wire::base64url::base64url_decode(challenge).is_ok_and(|bytes| {
        bytes.len() >= 16 && arkret_wire::base64url::base64url_encode(&bytes) == challenge
    })
}

/// Closed human-versus-Agent SessionGrant rotation union
/// (`service-operation-dtos.schema.json#/$defs/SessionGrantRefreshRequestBody`,
/// `key-management.md` §6.5). Neither branch accepts a client-generated
/// challenge or a generic `proof_kind`: the human branch presents an
/// accepted-device possession proof, the Agent branch its runtime-key refresh
/// proof. A minimal-metadata pairwise holder satisfies neither and therefore
/// cannot be refreshed at all.
#[derive(Clone, Debug, Serialize, Deserialize)]
#[serde(untagged)]
pub enum SessionGrantRefreshRequestBody {
    Human(HumanSessionGrantRefreshRequestBody),
    Agent(AgentSessionGrantRefreshRequestBody),
}

impl SessionGrantRefreshRequestBody {
    /// Replay identity of the entire signed request, excluding HTTP credentials and DPoP.
    pub fn refresh_request_digest(&self) -> Result<Hash> {
        Ok(Hash::new(canonical::domain_prefixed_canonical_sha256(
            arkret_wire::DomainSeparationId::SESSION_GRANT_REFRESH_REQUEST_V1,
            self,
        )?)?)
    }

    pub fn validate(&self, predecessor_session_grant: &SessionGrantSecret) -> Result<()> {
        match self {
            Self::Human(request) => request.validate(predecessor_session_grant),
            Self::Agent(request) => request.validate(predecessor_session_grant),
        }
    }
}

impl HumanSessionGrantRefreshRequestBody {
    pub fn validate(&self, predecessor_session_grant: &SessionGrantSecret) -> Result<()> {
        let proof = &self.accepted_device_possession_proof;
        AcceptedDevicePossessionProof::Refresh(proof.clone()).validate()?;
        if proof.device_id != self.device_id
            || self
                .audience_id
                .as_ref()
                .is_some_and(|audience| audience != &proof.audience_id)
        {
            return Err(WireError::Protocol(
                "accepted-device refresh proof does not bind the refresh request".into(),
            ));
        }
        let expected = crate::session_grant_bodies::session_grant_refresh_request_digest(
            predecessor_session_grant,
            &proof.predecessor_session_grant_ref,
            &proof.account_id.principal_id,
            &self.device_id,
            &proof.audience_id,
            &proof.holder_jkt,
        )?;
        if proof.session_intent_digest != expected {
            return Err(WireError::Protocol(
                "accepted-device refresh proof has the wrong exact credential intent".into(),
            ));
        }
        Ok(())
    }
}

// --- Deployment-private grant validation and Auth-session termination -----
//
// These domain values deliberately carry no Arkret operation identity. The
// issuer/resource-server and Account-Authority/Auth-Server boundaries are
// deployment-private adapters. The validation status vocabulary is the closed
// enum already carried by
// `arkret_models_identity::SessionGrantAdminIntrospectionStatus`, which is
// member-for-member the schema's `status` enum, so it is reused here.

pub const SESSION_GRANT_HOLDER_PROOF_CONTEXT: &str = "ak.session_grant.introspection_proof.v1";

#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub enum SessionGrantHolderProofContext {
    #[serde(rename = "ak.session_grant.introspection_proof.v1")]
    V1,
}

/// Optional server-to-server holder confirmation signed by the session key
/// bound into the grant. Stations validating `/_arkret/self/*` grant+DPoP
/// requests do not carry this proof; they verify the request DPoP locally
/// against the returned `cnf_jkt`.
#[derive(Clone, Debug, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct SessionGrantHolderProof {
    pub challenge: String,
    pub proof_jwt: String,
}

/// Closed optional S2S proof payload. Signature verification remains with the issuer adapter.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct SessionGrantHolderProofClaims {
    pub context: SessionGrantHolderProofContext,
    pub session_grant_ref: SessionGrantRef,
    pub session_grant_digest: Hash,
    pub audience_id: DidCoreId,
    pub challenge: String,
    #[serde(with = "arkret_canonical::serde_helpers::canonical_timestamp")]
    pub issued_at: Timestamp,
    #[serde(with = "arkret_canonical::serde_helpers::canonical_timestamp")]
    pub expires_at: Timestamp,
}

impl SessionGrantHolderProofClaims {
    pub fn validate_binding(
        &self,
        grant_ref: &SessionGrantRef,
        secret: &SessionGrantSecret,
        audience: &DidCoreId,
        challenge: &str,
        now: Timestamp,
    ) -> Result<()> {
        let digest = Hash::new(canonical::sha256_digest(secret.as_str().as_bytes()))?;
        if &self.session_grant_ref != grant_ref
            || self.session_grant_digest != digest
            || &self.audience_id != audience
            || self.challenge != challenge
            || challenge.is_empty()
            || self.expires_at <= self.issued_at
            || !arkret_wire::ProtocolTimeToleranceScenario::ScheduledAuthorization.accepts_window(
                self.issued_at,
                self.expires_at,
                now,
            )
        {
            return Err(WireError::Protocol(
                "S2S holder proof does not bind the exact credential/ref/request".into(),
            ));
        }
        Ok(())
    }
}

/// Issuer-local management lookup and exact-secret authorization remain distinct branches.
#[derive(Clone, Debug, Serialize, Deserialize)]
#[serde(untagged)]
pub enum SessionGrantValidationInput {
    ById(SessionGrantValidationById),
    BySecret(SessionGrantValidationBySecret),
}

#[derive(Clone, Debug, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct SessionGrantValidationById {
    pub id: SessionGrantId,
    #[serde(
        default,
        skip_serializing_if = "Option::is_none",
        deserialize_with = "arkret_canonical::serde_helpers::deserialize_non_null_optional"
    )]
    pub audience_id: Option<DidCoreId>,
    #[serde(
        default,
        skip_serializing_if = "Option::is_none",
        deserialize_with = "arkret_canonical::serde_helpers::deserialize_non_null_optional"
    )]
    pub proof: Option<SessionGrantHolderProof>,
}

#[derive(Clone, Debug, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct SessionGrantValidationBySecret {
    pub session_grant: SessionGrantSecret,
    pub audience_id: DidCoreId,
    #[serde(
        default,
        skip_serializing_if = "Option::is_none",
        deserialize_with = "arkret_canonical::serde_helpers::deserialize_non_null_optional"
    )]
    pub proof: Option<SessionGrantHolderProof>,
}

/// Read-only deployment-private result, authenticated and request-bound by its transport adapter.
#[derive(Clone, Debug, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct SessionGrantValidationResponseBody {
    pub active: bool,
    pub status: SessionGrantAdminIntrospectionStatus,
    /// Active exact-token responses only. Covered by the authenticated response.
    #[serde(
        default,
        skip_serializing_if = "Option::is_none",
        deserialize_with = "arkret_canonical::serde_helpers::deserialize_non_null_optional"
    )]
    pub evaluated_at: Option<Timestamp>,
    pub proof_required: bool,
    pub one_time_use_consumed: bool,
    #[serde(
        default,
        skip_serializing_if = "Option::is_none",
        deserialize_with = "arkret_canonical::serde_helpers::deserialize_non_null_optional"
    )]
    pub grant: Option<SessionGrantValidationMetadata>,
}

impl SessionGrantValidationResponseBody {
    pub fn validate_for(&self, request: &SessionGrantValidationInput) -> Result<()> {
        self.validate()?;
        let exact = matches!(request, SessionGrantValidationInput::BySecret(_));
        if self.evaluated_at.is_some() != (self.active && exact) {
            return Err(WireError::Protocol(
                "issuer time sample does not match validation branch".into(),
            ));
        }
        Ok(())
    }

    pub fn validate(&self) -> Result<()> {
        if self.evaluated_at.is_some_and(|sample| {
            !self.active
                || self
                    .grant
                    .as_ref()
                    .is_none_or(|grant| sample < grant.not_before || sample >= grant.expires_at)
        }) || self.one_time_use_consumed
            || self.active != (self.status == SessionGrantAdminIntrospectionStatus::Active)
            || (self.active
                && (self.proof_required
                    || self
                        .grant
                        .as_ref()
                        .is_none_or(|grant| grant.revoked_at.is_some())))
        {
            return Err(WireError::Protocol(
                "inconsistent read-only SessionGrant issuer status".into(),
            ));
        }
        if let Some(grant) = &self.grant {
            grant.validate()?;
        }
        Ok(())
    }
}

/// Local request/result association. It adds no issuer authority, cache freshness or current
/// permission.
#[derive(Debug)]
pub struct SessionGrantValidationBinding {
    session_grant: SessionGrantSecret,
    issuer_id: DidCoreId,
    audience_id: DidCoreId,
    response: SessionGrantValidationResponseBody,
}

impl SessionGrantValidationBinding {
    /// Called by the transport adapter immediately after authenticating and matching the issuer
    /// response. Parsing JSON or constructing a Metadata value alone does not satisfy that
    /// prerequisite.
    pub fn from_authenticated_response(
        request: &SessionGrantValidationInput,
        authenticated_issuer: &DidCoreId,
        response: SessionGrantValidationResponseBody,
    ) -> Result<Self> {
        response.validate_for(request)?;
        let SessionGrantValidationInput::BySecret(request) = request else {
            return Err(WireError::Protocol(
                "management ID lookup cannot authorize an exact credential".into(),
            ));
        };
        if response.grant.as_ref().is_some_and(|grant| {
            &grant.metadata.issuer_id != authenticated_issuer
                || grant.metadata.audience_id != request.audience_id
        }) {
            return Err(WireError::Protocol(
                "issuer response belongs to another channel or audience".into(),
            ));
        }
        Ok(Self {
            session_grant: request.session_grant.clone(),
            issuer_id: authenticated_issuer.clone(),
            audience_id: request.audience_id.clone(),
            response,
        })
    }

    pub fn response(&self) -> &SessionGrantValidationResponseBody {
        &self.response
    }

    /// Reuse within the same request only after the host checks current authority and permitted
    /// freshness.
    pub fn validate_request_binding(
        &self,
        presented_secret: &SessionGrantSecret,
        expected_issuer: &DidCoreId,
        expected_account: &AccountId,
        expected_audience: &DidCoreId,
        now: Timestamp,
    ) -> Result<&SessionGrantMetadata> {
        self.response.validate()?;
        if &self.session_grant != presented_secret
            || &self.issuer_id != expected_issuer
            || &self.audience_id != expected_audience
        {
            return Err(WireError::Protocol(
                "exact issuer result is bound to another credential or request context".into(),
            ));
        }
        if !self.response.active {
            return Err(WireError::Protocol(
                "issuer exact credential result is inactive".into(),
            ));
        }
        let grant = &self
            .response
            .grant
            .as_ref()
            .expect("active issuer result has metadata")
            .metadata;
        let expected_ref = SessionGrantRef::new(expected_issuer.clone(), grant.id.clone());
        grant.validate_active_issuance(&expected_ref, expected_account, expected_audience, now)?;
        Ok(grant)
    }
}

/// Reason a deployment-private adapter terminates an Auth-side session.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum AuthenticationSessionTerminationReason {
    AccountLogout,
}

/// Deployment-private input for terminating the Auth-side session that owns an
/// `ak.session.grant` rotation chain.
#[derive(Clone, Debug, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct AuthenticationSessionTerminationInput {
    /// Session grant used to locate the Auth-side session and its rotation
    /// chain.
    pub session_grant: SessionGrantSecret,
    /// Digest of the validated client-visible account `/logout` request that
    /// caused this sub-operation.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub logout_request_digest: Option<Hash>,
    /// When the Account Authority validated the client-visible account
    /// `/logout` request.
    #[serde(
        default,
        skip_serializing_if = "Option::is_none",
        with = "arkret_canonical::serde_helpers::optional_canonical_timestamp"
    )]
    pub validated_at: Option<Timestamp>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub reason_code: Option<AuthenticationSessionTerminationReason>,
}

/// Deployment-private Auth-session termination result.
#[derive(Clone, Debug, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct AuthenticationSessionTerminationResponseBody {
    /// Whether the grant rotation chain is now unable to refresh, including
    /// the already-terminated idempotent case.
    pub grant_chain_terminated: bool,
    /// Whether the underlying Auth-side browser/auth session is now logged
    /// out, including the already-logged-out idempotent case.
    pub authentication_session_logged_out: bool,
}

#[cfg(test)]
mod session_grant_private_adapter_tests;

#[cfg(test)]
mod tests;

include!("generated/session_grants_contracts.rs");
