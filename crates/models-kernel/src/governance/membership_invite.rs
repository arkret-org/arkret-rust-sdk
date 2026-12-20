use arkret_wire::serde_helpers::canonical_timestamp;
use arkret_wire::{
    AccountId, ActorId, DidCoreId, EventId, Hash, InviteId, NonEmptyString, PayloadProof, RealmId,
    ReasonCode, Result, StrandId, WireError, XExtensionMap, canonical,
};
use serde::{Deserialize, Serialize};
use serde_json::Value;

use crate::governance::agent_membership_cascade::{
    AgentControllerMembershipBinding, MembershipLifecycleCause,
};

/// Canonical membership state for `ak.member.state` payloads
/// (`event-payload.schema.json#/$defs/membership_state`).
///
/// Distinct from `MembershipState` (the `arkret` umbrella roster projection enum, which
/// only models the live `join`/`knock` states): the FSM transition
/// payload additionally carries the terminal `leave`/`ban` states.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum MembershipPayloadState {
    Join,
    Knock,
    Leave,
    Ban,
}

/// The two join-policy gate kinds that take an applicant-supplied proof.
///
/// `principal_admission` and `cooldown` are replayed from target-Realm accepted
/// state. `parent_membership` is resolved only from authoritative current
/// membership behind active `join_gate_from` links when source and target share
/// the current governing Station; that Station performs the reads in the same
/// durable final-admission transaction. None accepts a caller proof, cached
/// authority, or SDK-synthesized basis (`join-policy.md` §4 rules 4–6).
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum JoinGateProofKind {
    ChallengeResponse,
    ClaimRequired,
}

impl JoinGateProof {
    /// `payload_digest` for this proof: `sha256` over its canonical JSON with
    /// `proofs` removed (`proof-context-registry.json`, context
    /// `ak.join_gate_proof.v1`).
    ///
    /// Derived from the typed body rather than from received JSON, so a
    /// verifier cannot be handed a digest over some other object.
    pub fn payload_digest(&self) -> Result<Hash> {
        let body = canonical::unsigned_value(self, &["proofs"])?;
        Hash::new(canonical::canonical_sha256(&body)?).map_err(Into::into)
    }

    /// The canonical binding object one detached proof signs.
    ///
    /// Members are exactly the registered `binding_fields` for this context and
    /// in that order, so a signature made under another object family's context
    /// cannot verify against this one.
    pub fn proof_binding_object(&self, detached: &PayloadProof) -> Result<Value> {
        let payload_digest = self.payload_digest()?;
        let mut binding = serde_json::Map::new();
        binding.insert(
            "context".to_owned(),
            Value::String(arkret_wire::ProofContextId::JOIN_GATE_PROOF_V1.to_owned()),
        );
        binding.insert(
            "payload_digest".to_owned(),
            serde_json::to_value(&payload_digest)?,
        );
        binding.insert("gate_id".to_owned(), Value::String(self.gate_id.clone()));
        binding.insert("realm_id".to_owned(), serde_json::to_value(&self.realm_id)?);
        binding.insert(
            "applicant_actor_id".to_owned(),
            serde_json::to_value(&self.applicant_actor_id)?,
        );
        binding.insert(
            "policy_digest".to_owned(),
            serde_json::to_value(&self.policy_digest)?,
        );
        binding.insert(
            "verification_method".to_owned(),
            serde_json::to_value(&detached.verification_method)?,
        );
        binding.insert(
            "created_at".to_owned(),
            Value::String(canonical::format_timestamp_canonical(detached.created_at)),
        );
        Ok(Value::Object(binding))
    }
}

/// Challenge families a `challenge_response` gate may accept
/// (`join-policy.md` §3.1).
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum JoinPolicyChallengeKind {
    Captcha,
    Pow,
    AttestedHuman,
    IdpOidc,
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(untagged)]
pub enum MembershipInviteRef {
    Event(EventId),
    Invite(InviteId),
}

impl Serialize for MembershipPayload {
    fn serialize<S: serde::Serializer>(
        &self,
        serializer: S,
    ) -> std::result::Result<S::Ok, S::Error> {
        self.validate().map_err(serde::ser::Error::custom)?;
        Self::serialize(self, serializer)
    }
}

impl<'de> Deserialize<'de> for MembershipPayload {
    fn deserialize<D: serde::Deserializer<'de>>(
        deserializer: D,
    ) -> std::result::Result<Self, D::Error> {
        let payload = Self::deserialize(deserializer)?;
        payload.validate().map_err(serde::de::Error::custom)?;
        Ok(payload)
    }
}

impl MembershipPayload {
    /// Build a membership transition payload.
    pub fn transition(
        membership: MembershipPayloadState,
        member_id: ActorId,
        reason: impl Into<String>,
    ) -> Self {
        Self {
            membership,
            strand_id: None,
            realm_id: None,
            member_id,
            gate_proofs: Default::default(),
            reason: (membership != MembershipPayloadState::Knock).then(|| reason.into()),
            membership_cause: None,
            agent_controller_binding: None,
            invite_ref: None,
            cleanup: None,
        }
    }

    /// Build a `join` transition payload with the schema-required `realm_id`
    /// and complete `member_id` fields, without an audit reason.
    pub fn join_realm(realm_id: RealmId, member_id: ActorId) -> Self {
        Self {
            membership: MembershipPayloadState::Join,
            strand_id: None,
            realm_id: Some(realm_id),
            member_id,
            gate_proofs: Default::default(),
            reason: None,
            membership_cause: None,
            agent_controller_binding: None,
            invite_ref: None,
            cleanup: None,
        }
    }

    /// Build a `join` transition payload with the schema-required
    /// `realm_id` + complete `member_id` fields.
    pub fn join(realm_id: RealmId, member_id: ActorId, reason: impl Into<String>) -> Self {
        Self {
            membership: MembershipPayloadState::Join,
            strand_id: None,
            realm_id: Some(realm_id),
            member_id,
            gate_proofs: Default::default(),
            reason: Some(reason.into()),
            membership_cause: None,
            agent_controller_binding: None,
            invite_ref: None,
            cleanup: None,
        }
    }

    pub fn with_realm_id(mut self, realm_id: RealmId) -> Self {
        self.realm_id = Some(realm_id);
        self
    }

    /// Validate all schema-level conditional invariants on `MembershipPayload`.
    pub fn validate(&self) -> Result<()> {
        self.member_id.validate()?;
        if self.membership == MembershipPayloadState::Join && self.realm_id.is_none() {
            return Err(WireError::Protocol(
                "a join membership payload requires realm_id".to_owned(),
            ));
        }
        if let (Some(realm_id), Some(realm_actor_id)) =
            (&self.realm_id, self.member_id.as_realm_actor_id())
            && &realm_actor_id.realm_id != realm_id
        {
            return Err(WireError::Protocol(
                "a Realm actor membership payload cannot target another Realm".to_owned(),
            ));
        }
        if self.gate_proofs.len() > 16 {
            return Err(WireError::Protocol(
                "membership payload gate_proofs exceeds 16 items".to_owned(),
            ));
        }
        let mut seen_gate_ids = std::collections::BTreeSet::new();
        for proof in &self.gate_proofs {
            if !seen_gate_ids.insert(proof.gate_id.as_str()) {
                return Err(WireError::Protocol(format!(
                    "membership payload contains duplicate gate_id `{}`",
                    proof.gate_id
                )));
            }
        }
        if self.membership == MembershipPayloadState::Knock && self.reason.is_some() {
            return Err(WireError::Protocol(
                "a knock cannot carry free text".to_owned(),
            ));
        }
        if self
            .reason
            .as_ref()
            .is_some_and(|reason| reason.chars().count() > 256)
        {
            return Err(WireError::Protocol(
                "membership payload reason exceeds 256 characters".to_owned(),
            ));
        }
        if self.membership_cause.is_some() {
            let binding = self.agent_controller_binding.as_ref().ok_or_else(|| {
                WireError::Protocol(
                    "membership lifecycle cause requires the Agent controller binding".to_owned(),
                )
            })?;
            if self.membership != MembershipPayloadState::Leave
                || binding.controller_terminal_event_ref.is_none()
            {
                return Err(WireError::Protocol(
                    "controller-membership-ended cleanup must be a leave bound to the terminal controller Event"
                        .to_owned(),
                ));
            }
        }
        if let Some(binding) = self.agent_controller_binding.as_ref() {
            if self.member_id.as_account_id().is_none() {
                return Err(WireError::Protocol(
                    "agent_controller_binding requires an account member_id".to_owned(),
                ));
            }
            if self.membership == MembershipPayloadState::Join
                && binding.controller_terminal_event_ref.is_some()
            {
                return Err(WireError::Protocol(
                    "an Agent join binding must not carry a terminal controller Event".to_owned(),
                ));
            }
            binding.validate()?;
        }
        if self.cleanup.is_some() {
            if self.membership != MembershipPayloadState::Leave
                || self.member_id.as_account_id().is_none()
            {
                return Err(WireError::Protocol(
                    "membership cleanup requires an account member_id with membership=leave"
                        .to_owned(),
                ));
            }
            if self.strand_id.is_some()
                || self.realm_id.is_some()
                || !self.gate_proofs.is_absent()
                || self.reason.is_some()
                || self.membership_cause.is_some()
                || self.agent_controller_binding.is_some()
                || self.invite_ref.is_some()
            {
                return Err(WireError::Protocol(
                    "membership cleanup payload cannot carry other optional fields".to_owned(),
                ));
            }
        }
        Ok(())
    }

    /// Validate the payload together with the outer Event `scope_ref`.
    pub fn validate_for_scope(&self, scope_ref: &arkret_wire::ScopeRef) -> Result<()> {
        self.validate()?;
        let arkret_wire::ScopeRef::Realm {
            realm_id: scope_realm_id,
        } = scope_ref
        else {
            return Err(WireError::Protocol(
                "ak.member.state requires a Realm event scope".to_owned(),
            ));
        };
        if let Some(payload_realm_id) = &self.realm_id
            && payload_realm_id != scope_realm_id
        {
            return Err(WireError::Protocol(
                "membership payload realm_id must match event scope realm_id".to_owned(),
            ));
        }
        if let Some(realm_actor_id) = self.member_id.as_realm_actor_id()
            && &realm_actor_id.realm_id != scope_realm_id
        {
            return Err(WireError::Protocol(
                "a Realm actor membership transition cannot target another Realm".to_owned(),
            ));
        }
        Ok(())
    }

    /// Validate the schema-level conditional required fields, then serialize.
    pub fn to_value(&self) -> Result<Value> {
        serde_json::to_value(self)
            .map_err(|err| WireError::Protocol(format!("membership payload serialize: {err}")))
    }
}

/// Directed-create form of `invite_create_payload`. The Invite id is derived
/// from the create Event and therefore cannot be represented in this payload.
///
/// The schema allows `x_*` extension properties (patternProperties
/// `^x_[a-z][a-z0-9_]{0,63}$`) but is otherwise `additionalProperties:false`;
/// the typed `x_*` extensions (e.g. `x_role`) are carried in [`Self::extensions`]
/// and re-prefixed on serialize.
#[derive(Clone, Debug, PartialEq, Serialize, Deserialize)]
pub struct InviteCreatePayload {
    pub invitee_account_id: AccountId,
    pub introduction_evidence_digest: Hash,
    #[serde(with = "canonical_timestamp")]
    pub expires_at: arkret_canonical::Timestamp,
    /// `x_*` extension properties.
    #[serde(flatten, default)]
    pub extensions: XExtensionMap,
}

impl InviteCreatePayload {
    pub fn new(
        invitee_account_id: AccountId,
        introduction_evidence_digest: Hash,
        expires_at: arkret_canonical::Timestamp,
    ) -> Self {
        Self {
            invitee_account_id,
            introduction_evidence_digest,
            expires_at,
            extensions: XExtensionMap::default(),
        }
    }

    pub fn with_extension(mut self, key: impl Into<String>, value: Value) -> Result<Self> {
        let key = key.into();
        let wire_key = if key.starts_with("x_") {
            key
        } else {
            format!("x_{key}")
        };
        self.extensions
            .insert(wire_key, value)
            .map_err(|error| WireError::Protocol(error.to_owned()))?;
        Ok(self)
    }

    pub fn to_value(&self) -> Result<Value> {
        self.invitee_account_id.validate()?;
        serde_json::to_value(self)
            .map_err(|err| WireError::Protocol(format!("invite create payload serialize: {err}")))
    }
}

/// Enforce the `invite_create_payload` closed-key set (typed fields + `x_*`
/// extensions) before deserializing an inbound payload. Callers that also
/// require schema-catalog validation run the `arkret-schema` payload gate at
/// their ingress boundary before decoding this model.
pub fn validate_invite_create_wire_keys(value: &Value) -> Result<()> {
    let Some(object) = value.as_object() else {
        return Err(WireError::Protocol(
            "invite create payload must be an object".to_owned(),
        ));
    };
    for key in object.keys() {
        if matches!(
            key.as_str(),
            "invitee_account_id" | "introduction_evidence_digest" | "expires_at"
        ) || valid_invite_create_extension_key(key)
        {
            continue;
        }
        return Err(WireError::Protocol(format!(
            "invite create payload unknown field `{key}`"
        )));
    }
    Ok(())
}

fn valid_invite_create_extension_key(key: &str) -> bool {
    let Some(suffix) = key.strip_prefix("x_") else {
        return false;
    };
    if suffix.is_empty() || suffix.len() > 64 {
        return false;
    }
    let mut chars = suffix.chars();
    let Some(first) = chars.next() else {
        return false;
    };
    first.is_ascii_lowercase()
        && chars.all(|ch| ch.is_ascii_lowercase() || ch.is_ascii_digit() || ch == '_')
}

#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum InviteCancelTargetState {
    Rejected,
    Revoked,
}

/// Closed source states for accept and cancel transitions.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum InviteExpectedState {
    Pending,
}

/// Directed-invite cancel/reject payload
/// (`event-payload.schema.json#/$defs/invite_cancel_payload`). It deliberately
/// carries the stored invitee so the Invite lifecycle transition and the
/// live-target slot release are atomic.
///
/// The schema allows `x_*` extension properties but is otherwise closed; the
/// flattened [`XExtensionMap`] rejects every other unknown member.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct InviteCancelPayload {
    pub invite_id: InviteId,
    pub expected_state: InviteExpectedState,
    pub invitee_account_id: AccountId,
    pub target_state: InviteCancelTargetState,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    #[serde(deserialize_with = "arkret_canonical::serde_helpers::deserialize_non_null_optional")]
    pub reason_code: Option<ReasonCode>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    #[serde(deserialize_with = "arkret_canonical::serde_helpers::deserialize_non_null_optional")]
    pub reason: Option<String>,
    /// `x_*` extension properties.
    #[serde(flatten, default)]
    pub extensions: XExtensionMap,
}

impl InviteCancelPayload {
    pub fn new(
        invite_id: InviteId,
        expected_state: InviteExpectedState,
        invitee_account_id: AccountId,
        target_state: InviteCancelTargetState,
    ) -> Self {
        Self {
            invite_id,
            expected_state,
            invitee_account_id,
            target_state,
            reason_code: None,
            reason: None,
            extensions: XExtensionMap::default(),
        }
    }

    pub fn with_reason(mut self, reason: impl Into<String>) -> Self {
        self.reason = Some(reason.into());
        self
    }

    pub fn with_reason_code(mut self, reason_code: ReasonCode) -> Self {
        self.reason_code = Some(reason_code);
        self
    }

    pub fn to_value(&self) -> Result<Value> {
        serde_json::to_value(self)
            .map_err(|err| WireError::Protocol(format!("invite cancel payload serialize: {err}")))
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum InviteRevokeTargetState {
    Revoked,
    Expired,
}

/// Capability-authorized directed Invite revocation payload
/// (`event-payload.schema.json#/$defs/invite_revoke_payload`).
///
/// The schema allows `x_*` extension properties but is otherwise closed; the
/// flattened [`XExtensionMap`] rejects every other unknown member.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct InviteRevokePayload {
    pub invite_id: InviteId,
    pub expected_state: InviteExpectedState,
    /// Exact stored target, used to derive the live-target slot release.
    pub invitee_account_id: AccountId,
    pub target_state: InviteRevokeTargetState,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    #[serde(deserialize_with = "arkret_canonical::serde_helpers::deserialize_non_null_optional")]
    pub reason_code: Option<ReasonCode>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    #[serde(deserialize_with = "arkret_canonical::serde_helpers::deserialize_non_null_optional")]
    pub reason: Option<String>,
    /// `x_*` extension properties.
    #[serde(flatten, default)]
    pub extensions: XExtensionMap,
}

impl InviteRevokePayload {
    pub fn new(
        invite_id: InviteId,
        expected_state: InviteExpectedState,
        invitee_account_id: AccountId,
        target_state: InviteRevokeTargetState,
    ) -> Self {
        Self {
            invite_id,
            expected_state,
            invitee_account_id,
            target_state,
            reason_code: None,
            reason: None,
            extensions: XExtensionMap::default(),
        }
    }

    pub fn with_reason(mut self, reason: impl Into<String>) -> Self {
        self.reason = Some(reason.into());
        self
    }

    pub fn with_reason_code(mut self, reason_code: ReasonCode) -> Self {
        self.reason_code = Some(reason_code);
        self
    }

    /// Validate the signed target identity. Both terminal targets release only
    /// the stored directed Invite's own live-target slot.
    pub fn validate(&self) -> Result<()> {
        self.invitee_account_id.validate()?;
        Ok(())
    }

    pub fn to_value(&self) -> Result<Value> {
        self.validate()?;
        serde_json::to_value(self)
            .map_err(|err| WireError::Protocol(format!("invite revoke payload serialize: {err}")))
    }
}

/// `ak.invite.accept` payload. The accepting subject is the Event actor.
#[derive(Clone, Debug, PartialEq, Serialize, Deserialize)]
pub struct InviteAcceptPayload {
    pub invite_id: InviteId,
    /// Exact invite_lifecycle state observed before this transition.
    pub expected_state: InviteExpectedState,
    #[serde(
        default,
        skip_serializing_if = "Option::is_none",
        deserialize_with = "arkret_canonical::serde_helpers::deserialize_non_null_optional"
    )]
    pub gate_proofs: Option<Vec<JoinGateProof>>,
    #[serde(flatten, default)]
    pub extensions: XExtensionMap,
}

impl InviteAcceptPayload {
    /// The envelope Account accepts its own invitation.
    pub fn directed(invite_id: InviteId, expected_state: InviteExpectedState) -> Self {
        Self {
            invite_id,
            expected_state,
            gate_proofs: None,
            extensions: XExtensionMap::default(),
        }
    }

    pub fn validate(&self) -> Result<()> {
        if self.gate_proofs.as_ref().is_some_and(|v| v.len() > 16) {
            return Err(WireError::Protocol("gate_proofs exceeds 16 entries".into()));
        }
        Ok(())
    }

    /// Admission also checks the authenticated Account against the stored invitation.
    pub fn validate_actor(&self, actor_id: &ActorId) -> Result<()> {
        self.validate()?;
        actor_id
            .as_account_id()
            .ok_or_else(|| {
                WireError::Protocol("invite acceptance requires an Account actor".into())
            })?
            .validate()
    }

    pub fn to_value(&self) -> Result<Value> {
        self.validate()?;
        serde_json::to_value(self)
            .map_err(|err| WireError::Protocol(format!("invite accept payload serialize: {err}")))
    }
}

/// Closed `invite_live_target` slot value: an occupant or the empty slot.
pub type InviteLiveTargetValue = Option<InviteLiveTargetOccupant>;

#[cfg(test)]
mod invite_accept_payload_tests {
    use super::*;

    #[test]
    fn knock_does_not_publish_a_reason() {
        let account = AccountId::new(
            DidCoreId::new("ak:did_core:web:bob.example").unwrap(),
            DidCoreId::new("ak:did_core:web:station.example").unwrap(),
        );
        let mut knock = MembershipPayload::transition(
            MembershipPayloadState::Knock,
            ActorId::account(account),
            "local UI label",
        );
        assert!(knock.to_value().unwrap().get("reason").is_none());
        knock.reason = Some("free text".into());
        assert!(knock.to_value().is_err());
    }

    #[test]
    fn cleanup_requires_exactly_three_fields_and_an_account_leave() {
        let account = AccountId::new(
            DidCoreId::new("ak:did_core:web:bob.example").unwrap(),
            DidCoreId::new("ak:did_core:web:station.example").unwrap(),
        );
        let mut leave = MembershipPayload::transition(
            MembershipPayloadState::Leave,
            ActorId::account(account),
            "local",
        );
        leave.reason = None;
        leave.cleanup = Some(MembershipCleanup {
            expected_commit_id: arkret_wire::StreamCommitId::from_digest([4; 32]),
        });
        let wire = leave.to_value().unwrap();
        assert_eq!(wire.as_object().unwrap().len(), 3);
        let mut extra = wire;
        extra["gate_proofs"] = serde_json::json!([]);
        assert!(serde_json::from_value::<MembershipPayload>(extra).is_err());
        let mut explicit = leave.clone();
        explicit.gate_proofs = Vec::new().into();
        assert!(serde_json::to_value(&explicit).is_err());
        assert!(explicit.to_value().is_err());
        let mut knock = leave.clone();
        knock.membership = MembershipPayloadState::Knock;
        assert!(knock.to_value().is_err());
        leave.member_id = ActorId::realm(
            arkret_wire::RealmActorId::new(
                RealmId::new("ak:realm:AU9PT09PT09PT09PT09PT09PT09PT09PT09PT09PT09P").unwrap(),
                DidCoreId::new("ak:did_core:webvh:z6mkfixturegateway").unwrap(),
            )
            .unwrap(),
        );
        assert!(leave.to_value().is_err());
    }

    #[test]
    fn join_requires_matching_realm_id_and_scope() {
        let realm_a =
            RealmId::new("ak:realm:AU9PT09PT09PT09PT09PT09PT09PT09PT09PT09PT09P").unwrap();
        let realm_b =
            RealmId::new("ak:realm:AVFRUVFRUVFRUVFRUVFRUVFRUVFRUVFRUVFRUVFRUVFR").unwrap();
        let realm_actor_a = ActorId::realm(
            arkret_wire::RealmActorId::new(
                realm_a.clone(),
                DidCoreId::new("ak:did_core:webvh:z6mkfixturegateway").unwrap(),
            )
            .unwrap(),
        );
        let valid = MembershipPayload::join_realm(realm_a.clone(), realm_actor_a.clone());
        valid
            .validate_for_scope(&arkret_wire::ScopeRef::realm(realm_a.clone()))
            .unwrap();
        assert_eq!(
            valid.to_value().unwrap()["realm_id"],
            serde_json::json!(realm_a)
        );

        let missing_realm = MembershipPayload::transition(
            MembershipPayloadState::Join,
            realm_actor_a.clone(),
            "self-join",
        );
        assert!(missing_realm.validate().is_err());
        assert!(missing_realm.to_value().is_err());
        assert!(serde_json::to_value(&missing_realm).is_err());
        let mut wire = valid.to_value().unwrap();
        assert_eq!(
            serde_json::from_value::<MembershipPayload>(wire.clone()).unwrap(),
            valid
        );
        wire.as_object_mut().unwrap().remove("realm_id");
        assert!(serde_json::from_value::<MembershipPayload>(wire).is_err());

        assert!(
            valid
                .validate_for_scope(&arkret_wire::ScopeRef::realm(realm_b.clone()))
                .is_err()
        );
        assert!(
            valid
                .validate_for_scope(&arkret_wire::ScopeRef::RealmControl { realm_id: realm_a })
                .is_err()
        );

        let cross_realm = MembershipPayload::join_realm(realm_b, realm_actor_a);
        assert!(cross_realm.validate().is_err());
    }

    #[test]
    fn previous_state_is_required_and_closed_on_the_wire() {
        let invite_id =
            InviteId::new("ak:invite:AY6DJbBwavsGTQuBZZiqqw9MVcqPZ8QX8invQ3i2kpi7").unwrap();
        {
            let (state, wire) = (InviteExpectedState::Pending, "pending");
            let payload = InviteAcceptPayload::directed(invite_id.clone(), state);
            let value = payload.to_value().unwrap();
            let mut extra = value.clone();
            extra["invitee_account_id"] = serde_json::json!({"principal_id":"ak:did_core:web:alice.example","station_id":"ak:did_core:web:station.example"});
            assert!(serde_json::from_value::<InviteAcceptPayload>(extra).is_err());
            assert_eq!(value["expected_state"], wire);
            assert_eq!(
                serde_json::from_value::<InviteAcceptPayload>(value).unwrap(),
                payload
            );
        }
        for invalid in [None, Some("accepted"), Some("send_failed")] {
            let mut value = serde_json::json!({"invite_id": invite_id});
            if let Some(state) = invalid {
                value["expected_state"] = serde_json::json!(state);
            }
            assert!(serde_json::from_value::<InviteAcceptPayload>(value).is_err());
        }
    }

    #[test]
    fn cancel_and_revoke_previous_states_match_registered_branches() {
        let invite_id =
            InviteId::new("ak:invite:AY6DJbBwavsGTQuBZZiqqw9MVcqPZ8QX8invQ3i2kpi7").unwrap();
        let invitee = AccountId::new(
            DidCoreId::new("ak:did_core:web:bob.example").unwrap(),
            DidCoreId::new("ak:did_core:web:station.example").unwrap(),
        );
        {
            let state = InviteExpectedState::Pending;
            let payload = InviteCancelPayload::new(
                invite_id.clone(),
                state,
                invitee.clone(),
                InviteCancelTargetState::Revoked,
            );
            let value = payload.to_value().unwrap();
            assert_eq!(
                serde_json::from_value::<InviteCancelPayload>(value).unwrap(),
                payload
            );
        }
        let mut missing = serde_json::json!({
            "invite_id": invite_id,
            "invitee_account_id": invitee,
            "target_state": "revoked"
        });
        assert!(serde_json::from_value::<InviteCancelPayload>(missing.clone()).is_err());
        missing["expected_state"] = serde_json::json!("send_failed");
        assert!(serde_json::from_value::<InviteCancelPayload>(missing).is_err());

        {
            let state = InviteExpectedState::Pending;
            let payload = InviteRevokePayload::new(
                invite_id.clone(),
                state,
                invitee,
                InviteRevokeTargetState::Revoked,
            );
            let value = payload.to_value().unwrap();
            assert_eq!(
                serde_json::from_value::<InviteRevokePayload>(value).unwrap(),
                payload
            );
        }
        let mut missing = serde_json::json!({
            "invite_id": invite_id,
            "target_state": "revoked"
        });
        assert!(serde_json::from_value::<InviteRevokePayload>(missing.clone()).is_err());
        missing["expected_state"] = serde_json::json!("accepted");
        assert!(serde_json::from_value::<InviteRevokePayload>(missing).is_err());

        for retired in [
            "send_failed",
            "revoked_by_capability_loss",
            "revoked_by_inviter_left",
            "invalidated_by_rate_limit",
        ] {
            assert!(
                serde_json::from_value::<InviteRevokePayload>(serde_json::json!({
                    "invite_id": invite_id, "expected_state": "pending", "target_state": retired
                }))
                .is_err()
            );
        }
    }

    #[test]
    fn cancel_and_revoke_accept_registered_reason_code_and_x_extensions_only() {
        let invite_id =
            InviteId::new("ak:invite:AY6DJbBwavsGTQuBZZiqqw9MVcqPZ8QX8invQ3i2kpi7").unwrap();
        let invitee = AccountId::new(
            DidCoreId::new("ak:did_core:web:bob.example").unwrap(),
            DidCoreId::new("ak:did_core:web:station.example").unwrap(),
        );
        let cancel = serde_json::json!({
            "invite_id": invite_id,
            "expected_state": "pending",
            "invitee_account_id": invitee,
            "target_state": "revoked",
            "reason_code": "invite_already_terminal",
            "x_client": true
        });
        let decoded = serde_json::from_value::<InviteCancelPayload>(cancel.clone()).unwrap();
        assert_eq!(serde_json::to_value(&decoded).unwrap(), cancel);
        let mut unknown = cancel;
        unknown["state"] = serde_json::json!("revoked");
        assert!(serde_json::from_value::<InviteCancelPayload>(unknown).is_err());

        let revoke = serde_json::json!({
            "invite_id": invite_id,
            "expected_state": "pending",
            "invitee_account_id": invitee,
            "target_state": "expired",
            "reason_code": "delivery_target_unreachable"
        });
        let decoded = serde_json::from_value::<InviteRevokePayload>(revoke.clone()).unwrap();
        decoded.validate().unwrap();
        assert_eq!(serde_json::to_value(&decoded).unwrap(), revoke);
        let mut unknown = revoke;
        unknown["expected_revision"] = serde_json::json!(null);
        assert!(serde_json::from_value::<InviteRevokePayload>(unknown).is_err());
    }

    #[test]
    fn invite_typed_current_values_are_closed() {
        let invitee = AccountId::new(
            DidCoreId::new("ak:did_core:web:bob.example").unwrap(),
            DidCoreId::new("ak:did_core:web:station.example").unwrap(),
        );
        let directed = serde_json::json!({"invitee_account_id": invitee});
        assert_eq!(
            serde_json::to_value(
                serde_json::from_value::<InviteDirectedInviteeValue>(directed.clone()).unwrap()
            )
            .unwrap(),
            directed
        );
        assert!(
            serde_json::from_value::<InviteDirectedInviteeValue>(
                serde_json::json!({"invitee_account_id": invitee, "state": "pending"})
            )
            .is_err()
        );
        let occupied = serde_json::json!({
            "create_event_id": "ak:event:AY6DJbBwavsGTQuBZZiqqw9MVcqPZ8QX8invQ3i2kpi7"
        });
        let slot = serde_json::from_value::<InviteLiveTargetValue>(occupied.clone()).unwrap();
        assert!(slot.is_some());
        assert_eq!(serde_json::to_value(&slot).unwrap(), occupied);
        let empty = serde_json::from_value::<InviteLiveTargetValue>(Value::Null).unwrap();
        assert!(empty.is_none());
        assert!(
            serde_json::from_value::<InviteLiveTargetValue>(serde_json::json!({
                "create_event_id": "ak:invite:AY6DJbBwavsGTQuBZZiqqw9MVcqPZ8QX8invQ3i2kpi7"
            }))
            .is_err()
        );
    }
}

include!("generated/membership_invite_contracts.rs");
