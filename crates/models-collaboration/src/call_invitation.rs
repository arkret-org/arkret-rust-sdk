//! Exact encrypted call invitation and holder-private Consent admission.

use arkret_wire::DomainSeparationId;

#[path = "generated/call_invitation_contracts.rs"]
mod contracts;
pub use contracts::*;

impl CallInvitationMedia {
    pub fn consent_scope(&self) -> arkret_wire::ConsentScope {
        if self.video || self.screen {
            arkret_wire::ConsentScope::VideoCall
        } else {
            arkret_wire::ConsentScope::VoiceCall
        }
    }

    pub fn is_subset_of(&self, other: &Self) -> bool {
        (!self.audio || other.audio)
            && (!self.video || other.video)
            && (!self.screen || other.screen)
    }

    pub fn is_nonempty(&self) -> bool {
        self.audio || self.video || self.screen
    }
}

fn invalid(message: &str) -> arkret_wire::WireError {
    arkret_wire::WireError::Protocol(message.to_owned())
}

pub fn canonical_request_digest<T: serde::Serialize>(value: &T) -> arkret_wire::Result<String> {
    let bytes = arkret_canonical::canonical_json_bytes(value)
        .map_err(|error| invalid(&error.to_string()))?;
    Ok(arkret_canonical::sha256_digest(bytes))
}

pub fn domain_signing_input<T: serde::Serialize>(
    domain: &str,
    value: &T,
    omitted: &str,
) -> arkret_wire::Result<Vec<u8>> {
    let mut value = serde_json::to_value(value).map_err(|error| invalid(&error.to_string()))?;
    value
        .as_object_mut()
        .ok_or_else(|| invalid("signed carrier must be an object"))?
        .remove(omitted);
    use arkret_canonical::generated::binding_prefixes::DomainPrefix;
    let prefix = match domain {
        DomainSeparationId::CALL_INVITATION_V1 => DomainPrefix::AK_CALL_INVITATION_V1,
        DomainSeparationId::CALL_INVITATION_ADMISSION_V1 => {
            DomainPrefix::AK_CALL_INVITATION_ADMISSION_V1
        }
        DomainSeparationId::CONSENT_CURRENT_READ_V1 => DomainPrefix::AK_CONSENT_CURRENT_READ_V1,
        _ => return Err(invalid("unregistered call or Consent signing domain")),
    };
    let mut bytes = prefix.to_vec();
    bytes.extend(
        arkret_canonical::canonical_json_bytes(&value)
            .map_err(|error| invalid(&error.to_string()))?,
    );
    Ok(bytes)
}

impl CallInvitationEnvelope {
    pub fn validate_for_envelope(
        &self,
        envelope: &arkret_wire::SignalEnvelope,
    ) -> arkret_wire::Result<()> {
        if self.inviter_actor_id != envelope.sender_actor_id
            || self.scope_ref != envelope.scope_ref
            || !matches!(self.scope_ref, arkret_wire::ScopeRef::Realm { .. })
            || (self.inviter_admission_generation.is_some()
                && matches!(
                    envelope.sender_endpoint,
                    arkret_wire::EndpointId::Device { .. }
                ))
            || self.envelope_digest != canonical_request_digest(envelope)?
            || self.proof.verification_method != envelope.proof.verification_method.as_str()
            || self.expires_at > envelope.expires_at
            || !self.media.is_nonempty()
        {
            return Err(invalid(
                "call invitation does not bind its exact producer envelope",
            ));
        }
        Ok(())
    }

    pub fn signature_input(&self) -> arkret_wire::Result<Vec<u8>> {
        domain_signing_input(DomainSeparationId::CALL_INVITATION_V1, self, "proof")
    }
}

impl CallInvitationAdmissionRequestBody {
    pub fn validate(&self) -> arkret_wire::Result<()> {
        self.invitation.validate_for_envelope(&self.envelope)?;
        if let Some(focus_handle) = &self.focus_handle {
            arkret_wire::validate_bounded_non_typed_identifier(focus_handle, 64)
                .map_err(invalid)?;
        }
        if self.subject_actor_id.as_account_id() != Some(&self.invitation.holder_account_id)
            || (self.invitation.holder_admission_generation.is_some()
                && !matches!(
                    self.subject_endpoint,
                    arkret_wire::EndpointId::AgentRuntime { .. }
                ))
            || !valid_nonce(&self.nonce)
        {
            return Err(invalid("call admission subject or nonce is invalid"));
        }
        match self.admission_phase {
            CallInvitationAdmissionPhase::ProductDelivery
                if self.focus_handle.is_none() && self.desired_media.is_none() => {}
            _ => return Err(invalid("call admission phase fields or media differ")),
        }
        Ok(())
    }
}

pub fn valid_nonce(nonce: &str) -> bool {
    (22..=64).contains(&nonce.len())
        && nonce
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || b == b'_' || b == b'-')
        && arkret_canonical::base64url_decode(nonce).is_ok_and(|bytes| bytes.len() >= 16)
}

pub fn voluntary_join_signing_input_from_value(
    value: &serde_json::Value,
) -> arkret_wire::Result<Vec<u8>> {
    let focus_handle = value
        .get("focus_handle")
        .and_then(serde_json::Value::as_str)
        .ok_or_else(|| invalid("voluntary join focus_handle is absent or not a string"))?;
    arkret_wire::validate_bounded_non_typed_identifier(focus_handle, 64).map_err(invalid)?;
    let mut unsigned = value.clone();
    unsigned
        .get_mut("join_context")
        .and_then(serde_json::Value::as_object_mut)
        .ok_or_else(|| invalid("voluntary join context is absent"))?
        .remove("proof");
    let mut bytes = b"ak.call.voluntary_join.v1\n".to_vec();
    bytes.extend(
        arkret_canonical::canonical_json_bytes(&unsigned).map_err(|e| invalid(&e.to_string()))?,
    );
    Ok(bytes)
}

impl CallInvitationAdmissionDecision {
    /// For the direct requester only. A forwarded delivery view cannot
    /// establish a new admission decision or restart the original timer.
    pub fn validate_release_time(
        &self,
        now: arkret_canonical::Timestamp,
        elapsed: std::time::Duration,
    ) -> arkret_wire::Result<()> {
        arkret_wire::ProtocolTimeToleranceScenario::CallInvitationAdmission
            .remaining_ms(self.evaluated_at, self.expires_at, now, elapsed)
            .ok_or_else(|| invalid("call invitation request budget expired"))?;
        Ok(())
    }

    pub fn signature_input(&self) -> arkret_wire::Result<Vec<u8>> {
        domain_signing_input(
            DomainSeparationId::CALL_INVITATION_ADMISSION_V1,
            self,
            "proof",
        )
    }

    pub fn validate_for_request(
        &self,
        request: &CallInvitationAdmissionRequestBody,
        generation: u64,
        now: arkret_canonical::Timestamp,
    ) -> arkret_wire::Result<()> {
        request.validate()?;
        if self.request_digest != canonical_request_digest(request)?
            || self.authority_generation != generation
            || !arkret_wire::ProtocolTimeToleranceScenario::CallInvitationAdmission.accepts_window(
                self.evaluated_at,
                self.expires_at,
                now,
            )
            || self.expires_at > request.invitation.expires_at
        {
            return Err(invalid(
                "call admission outcome is stale or does not bind this request",
            ));
        }
        Ok(())
    }
}

#[allow(clippy::too_many_arguments)]
fn validate_consent_current_cut(
    realm_id: &arkret_wire::RealmId,
    head: &arkret_wire::CommitStreamHead,
    current: &ConsentCurrentReadState,
    request: &ConsentCurrentReadRequestBody,
    scenario: arkret_wire::ProtocolTimeToleranceScenario,
    evaluated_at: arkret_canonical::Timestamp,
    expires_at: arkret_canonical::Timestamp,
    now: arkret_canonical::Timestamp,
) -> arkret_wire::Result<()> {
    if !scenario.accepts_window(evaluated_at, expires_at, now)
        || head.stream_ref
            != (arkret_wire::StreamRef::Realm {
                realm_id: realm_id.clone(),
            })
    {
        return Err(invalid(
            "Consent current read has an invalid authority cut or window",
        ));
    }
    if let ConsentCurrentReadState::Present { current_state } = current {
        let arkret_models_kernel::events_payloads::consent::ConsentPeer::Actor { actor_id } =
            &request.peer;
        let revision = &current_state.revision;
        if &current_state.selector.peer_id != actor_id
            || revision.stream_position == 0
            || revision.stream_position > head.stream_position
            || (revision.stream_position == head.stream_position
                && revision.commit_id != head.commit_id)
        {
            return Err(invalid(
                "Consent read contains an unrelated current subject or revision",
            ));
        }
        current_state.value.validate()?;
    }
    Ok(())
}

impl ConsentCurrentReadResponseBody {
    pub fn current_permissions(
        &self,
    ) -> Option<&[arkret_models_kernel::events_payloads::consent::ConsentPermission]> {
        match &self.current {
            ConsentCurrentReadState::Present { current_state } => {
                Some(&current_state.value.permissions)
            }
            ConsentCurrentReadState::NeverWritten => None,
        }
    }
    pub fn expected_commit_id(&self) -> Option<arkret_wire::StreamCommitId> {
        match &self.current {
            ConsentCurrentReadState::Present { current_state } => {
                Some(current_state.revision.commit_id.clone())
            }
            ConsentCurrentReadState::NeverWritten => None,
        }
    }

    pub fn signature_input(&self) -> arkret_wire::Result<Vec<u8>> {
        domain_signing_input(DomainSeparationId::CONSENT_CURRENT_READ_V1, self, "proof")
    }

    pub fn validate_for_request(
        &self,
        request: &ConsentCurrentReadRequestBody,
        generation: u64,
        now: arkret_canonical::Timestamp,
    ) -> arkret_wire::Result<()> {
        request.validate()?;
        if self.request_digest != canonical_request_digest(request)?
            || self.governance_generation != generation
        {
            return Err(invalid(
                "Consent current read is bound to a different request or generation",
            ));
        }
        validate_consent_current_cut(
            &self.realm_id,
            &self.effective_stream_head,
            &self.current,
            request,
            arkret_wire::ProtocolTimeToleranceScenario::ConsentSignedRead,
            self.evaluated_at,
            self.expires_at,
            now,
        )
    }

    pub fn permits(
        &self,
        request: &ConsentCurrentReadRequestBody,
        scope: arkret_wire::ConsentScope,
        now: arkret_canonical::Timestamp,
    ) -> bool {
        self.validate_for_request(request, self.governance_generation, now)
            .is_ok()
            && matches!(&self.current, ConsentCurrentReadState::Present { current_state } if current_state.value.permissions.iter().any(|p| permission_permits(p, scope, now)))
    }
}

impl HumanSelfConsentCurrentReadResponseBody {
    pub fn validate_for_request(
        &self,
        request: &ConsentCurrentReadRequestBody,
        now: arkret_canonical::Timestamp,
    ) -> arkret_wire::Result<()> {
        request.validate()?;
        if self.request_digest != canonical_request_digest(request)? {
            return Err(invalid(
                "Human self Consent current read is bound to a different request",
            ));
        }
        validate_consent_current_cut(
            &self.realm_id,
            &self.effective_stream_head,
            &self.current,
            request,
            arkret_wire::ProtocolTimeToleranceScenario::ConsentHumanRead,
            self.evaluated_at,
            self.expires_at,
            now,
        )
    }

    pub fn permits(
        &self,
        request: &ConsentCurrentReadRequestBody,
        scope: arkret_wire::ConsentScope,
        now: arkret_canonical::Timestamp,
    ) -> bool {
        self.validate_for_request(request, now).is_ok()
            && matches!(&self.current, ConsentCurrentReadState::Present { current_state } if current_state.value.permissions.iter().any(|p| permission_permits(p, scope, now)))
    }
}

/// Closed union for `ak.self.consent.read.current.v1` (`consent-model.md` §6.3.1).
/// Branch selection MUST come from the verified holder principal type before the
/// request, never from response-claimed `governance_generation == 0` or omitted `proof`.
#[derive(Clone, Debug, PartialEq, serde::Serialize, serde::Deserialize)]
#[serde(untagged)]
#[cfg_attr(feature = "openapi", derive(salvo_oapi::ToSchema))]
pub enum SelfConsentCurrentReadResponseBody {
    Signed(ConsentCurrentReadResponseBody),
    HumanSelf(HumanSelfConsentCurrentReadResponseBody),
}

impl SelfConsentCurrentReadResponseBody {
    pub fn request_digest(&self) -> &str {
        match self {
            Self::Signed(v) => &v.request_digest,
            Self::HumanSelf(v) => &v.request_digest,
        }
    }

    pub fn realm_id(&self) -> &arkret_wire::RealmId {
        match self {
            Self::Signed(v) => &v.realm_id,
            Self::HumanSelf(v) => &v.realm_id,
        }
    }

    pub fn governance_generation(&self) -> u64 {
        match self {
            Self::Signed(v) => v.governance_generation,
            Self::HumanSelf(_) => 0,
        }
    }

    pub fn effective_stream_head(&self) -> &arkret_wire::CommitStreamHead {
        match self {
            Self::Signed(v) => &v.effective_stream_head,
            Self::HumanSelf(v) => &v.effective_stream_head,
        }
    }

    pub fn current(&self) -> &ConsentCurrentReadState {
        match self {
            Self::Signed(v) => &v.current,
            Self::HumanSelf(v) => &v.current,
        }
    }

    pub fn evaluated_at(&self) -> arkret_canonical::Timestamp {
        match self {
            Self::Signed(v) => v.evaluated_at,
            Self::HumanSelf(v) => v.evaluated_at,
        }
    }

    pub fn expires_at(&self) -> arkret_canonical::Timestamp {
        match self {
            Self::Signed(v) => v.expires_at,
            Self::HumanSelf(v) => v.expires_at,
        }
    }
}

#[derive(Clone, Debug, PartialEq, serde::Serialize)]
#[serde(tag = "state", rename_all = "snake_case", deny_unknown_fields)]
#[cfg_attr(feature = "openapi", derive(salvo_oapi::ToSchema))]
pub enum ConsentCurrentReadState {
    Present { current_state: CurrentConsent },
    NeverWritten,
}

impl<'de> serde::Deserialize<'de> for ConsentCurrentReadState {
    fn deserialize<D: serde::Deserializer<'de>>(deserializer: D) -> Result<Self, D::Error> {
        #[derive(serde::Deserialize)]
        #[serde(deny_unknown_fields)]
        struct Wire {
            state: String,
            #[serde(
                default,
                deserialize_with = "arkret_canonical::serde_helpers::deserialize_non_null_optional"
            )]
            current_state: Option<CurrentConsent>,
        }
        let wire = <Wire as serde::Deserialize>::deserialize(deserializer)?;
        match (wire.state.as_str(), wire.current_state) {
            ("never_written", None) => Ok(Self::NeverWritten),
            ("present", Some(current_state)) => Ok(Self::Present { current_state }),
            _ => Err(serde::de::Error::custom(
                "Consent current requires an exact closed state branch",
            )),
        }
    }
}

fn permission_permits(
    permission: &arkret_models_kernel::events_payloads::consent::ConsentPermission,
    scope: arkret_wire::ConsentScope,
    now: arkret_canonical::Timestamp,
) -> bool {
    permission.consent_scope == scope
        && permission.not_before.is_none_or(|start| start <= now)
        && permission.expires_at.is_none_or(|end| now < end)
        && permission.constraints.as_ref().is_none_or(Vec::is_empty)
}

impl CallInvitationMedia {
    pub fn from_selection(media: &crate::call_signal::CallMediaSelection) -> Self {
        Self {
            audio: media.audio,
            video: media.video,
            screen: media.screen.unwrap_or(false),
        }
    }
    pub fn permits(&self, desired: &Self) -> bool {
        desired.is_nonempty() && desired.is_subset_of(self)
    }
}
impl CallInvitationEnvelope {
    pub fn validate_plaintext(
        &self,
        plaintext: &crate::call_signal::CallSignalPlaintext,
    ) -> arkret_wire::Result<()> {
        let crate::call_signal::CallSignalData::Invite(invite) = &plaintext.signal else {
            return Err(invalid("call invitation plaintext is not Invite"));
        };
        if self.call_id != plaintext.call_id
            || self.media != CallInvitationMedia::from_selection(&invite.media)
        {
            return Err(invalid(
                "call invitation plaintext differs from signed relation",
            ));
        }
        Ok(())
    }
}
pub fn call_invitation_envelope_digest(
    envelope: &arkret_wire::SignalEnvelope,
) -> arkret_wire::Result<String> {
    canonical_request_digest(envelope)
}
pub fn consent_value_permits_call(
    row: &CurrentConsent,
    inviter: &arkret_wire::ActorId,
    media: &CallInvitationMedia,
    now: arkret_canonical::Timestamp,
) -> bool {
    &row.selector.peer_id == inviter
        && row.value.validate().is_ok()
        && media.is_nonempty()
        && row
            .value
            .permissions
            .iter()
            .any(|permission| permission_permits(permission, media.consent_scope(), now))
}

impl ConsentCurrentReadRequestBody {
    pub fn validate(&self) -> arkret_wire::Result<()> {
        self.holder_account_id.validate()?;
        if self.audience_actor_id
            != arkret_wire::ActorId::service(self.holder_account_id.station_id.clone())
            || !valid_nonce(&self.nonce)
        {
            return Err(invalid(
                "Consent read does not bind its exact holder hosting Station and fresh nonce",
            ));
        }
        Ok(())
    }
    pub fn digest(&self) -> arkret_wire::Result<String> {
        canonical_request_digest(self)
    }
}
impl CallInvitationAdmissionRequestBody {
    pub fn digest(&self) -> arkret_wire::Result<String> {
        canonical_request_digest(self)
    }
}

#[cfg(test)]
mod generated_join_context_tests {
    #[test]
    fn untagged_join_context_selects_the_closed_refresh_variant() {
        use super::CallMediaJoinContext;
        let wire = serde_json::json!({
            "kind": "refresh",
            "participant_id": "ak:rtc_participant:01904100-0000-7000-8000-000000000001"
        });
        let value: CallMediaJoinContext = serde_json::from_value(wire.clone()).unwrap();
        assert!(matches!(value, CallMediaJoinContext::Refresh(_)));
        assert_eq!(serde_json::to_value(value).unwrap(), wire);
        for invalid in [
            serde_json::json!({"kind":"voluntary","participant_id":wire["participant_id"]}),
            serde_json::json!({"kind":"refresh"}),
            serde_json::json!({"kind":"refresh","participant_id":wire["participant_id"],"nonce":"wrong-branch"}),
        ] {
            assert!(serde_json::from_value::<CallMediaJoinContext>(invalid).is_err());
        }
    }
}
