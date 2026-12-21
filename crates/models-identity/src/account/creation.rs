use super::*;

#[cfg_attr(feature = "openapi", derive(salvo_oapi::ToSchema))]
#[derive(Clone, Copy, Debug, Eq, PartialEq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum IdentityCreationGoal {
    CompleteIdentity,
    AbandonProvisionalIdentity,
}

/// Server-authored goal for the currently authenticated onboarding flow.
#[cfg_attr(feature = "openapi", derive(salvo_oapi::ToSchema))]
#[derive(Clone, Debug, PartialEq, Serialize, Deserialize)]
#[serde(tag = "goal", rename_all = "snake_case", deny_unknown_fields)]
pub enum AccountOnboardingGoal {
    CompleteIdentity,
}

impl AccountOnboardingGoal {
    pub const fn kind(&self) -> IdentityCreationGoal {
        IdentityCreationGoal::CompleteIdentity
    }
}

#[cfg_attr(feature = "openapi", derive(salvo_oapi::ToSchema))]
#[derive(Clone, Copy, Debug, Eq, Ord, PartialEq, PartialOrd, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum IdentityCreationCommandKind {
    SubmitRegistration,
    ConfirmAbandonment,
}

#[cfg_attr(feature = "openapi", derive(salvo_oapi::ToSchema))]
#[derive(Clone, Copy, Debug, Eq, Ord, PartialEq, PartialOrd, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum IdentityCreationLocalArtifactKind {
    RegistrationCheckpoint,
    PreparedRegistrationRequest,
    FreshAccountHandoff,
}

/// Process-local availability of the recovery authority for identity creation.
///
/// This is deliberately separate from durable public checkpoints. A checkpoint
/// can prove which identity was reserved, but it never proves that this process
/// currently holds the secret that controls it. Likewise, `LocallyValidated`
/// only means that the words matched during the current interaction and were
/// durably retained by this device; it does not claim that the user memorized,
/// exported, or otherwise backed them up.
#[cfg_attr(feature = "openapi", derive(salvo_oapi::ToSchema))]
#[derive(Clone, Copy, Debug, Default, Eq, PartialEq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum IdentityCreationRecoveryKeyState {
    #[default]
    Unavailable,
    GeneratedPendingConfirmation,
    RecoveredPendingConfirmation,
    GeneratedLocallyValidatedDurable,
    ExistingValidatedDurable,
}

impl IdentityCreationRecoveryKeyState {
    pub const fn can_control_identity(self) -> bool {
        matches!(
            self,
            Self::GeneratedLocallyValidatedDurable | Self::ExistingValidatedDurable
        )
    }

    pub const fn needs_confirmation(self) -> bool {
        matches!(
            self,
            Self::GeneratedPendingConfirmation | Self::RecoveredPendingConfirmation
        )
    }
}

/// Server-authored identity-creation state carried by an account handoff.
///
/// The lease state is the only onboarding phase authority. Clients may use
/// local artifacts to satisfy the requirements derived from this value, but
/// MUST NOT infer a different phase from local checkpoint presence.
#[cfg_attr(feature = "openapi", derive(salvo_oapi::ToSchema))]
#[derive(Clone, Debug, PartialEq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct IdentityCreationLease {
    pub identity_creation_lease_id: String,
    pub fence: u64,

    pub state: IdentityCreationLeaseState,
    #[serde(with = "arkret_canonical::serde_helpers::canonical_timestamp")]
    pub expires_at: Timestamp,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    #[serde(deserialize_with = "arkret_canonical::serde_helpers::deserialize_non_null_optional")]
    pub reserved_identity: Option<ReservedIdentityCreation>,
}

impl IdentityCreationLease {
    pub fn validate(&self) -> Result<()> {
        if self.identity_creation_lease_id.is_empty() || self.fence == 0 {
            return Err(WireError::Protocol(
                "identity creation lease identity or fence is invalid".to_owned(),
            ));
        }
        if self.state.has_reserved_identity() != self.reserved_identity.is_some() {
            return Err(WireError::Protocol(
                "identity creation lease state contradicts its reserved identity".to_owned(),
            ));
        }
        if let Some(reserved) = &self.reserved_identity {
            if matches!(
                (self.state, reserved.binding_kind),
                (
                    IdentityCreationLeaseState::DidValidated,
                    AccountBindingKind::IdentityCreation
                ) | (
                    IdentityCreationLeaseState::DidPublished,
                    AccountBindingKind::PublishedDid
                )
            ) {
                return Err(WireError::Protocol(
                    "DID evidence does not match reserved binding kind".into(),
                ));
            }
        }
        Ok(())
    }

    pub fn allowed_goals(&self) -> &'static [IdentityCreationGoal] {
        use IdentityCreationGoal::{AbandonProvisionalIdentity, CompleteIdentity};
        match self.state {
            IdentityCreationLeaseState::Active => &[CompleteIdentity],
            IdentityCreationLeaseState::Reserved
                if self.reserved_identity.as_ref().is_some_and(|reserved| {
                    reserved.binding_kind == AccountBindingKind::PublishedDid
                }) =>
            {
                &[CompleteIdentity]
            }
            IdentityCreationLeaseState::Reserved | IdentityCreationLeaseState::DidPublished => {
                &[CompleteIdentity, AbandonProvisionalIdentity]
            }
            IdentityCreationLeaseState::DidValidated
            | IdentityCreationLeaseState::PcrAccepted
            | IdentityCreationLeaseState::AccountBound
            | IdentityCreationLeaseState::Completed => &[CompleteIdentity],
        }
    }

    pub fn required_local_artifacts(
        &self,
        goal: IdentityCreationGoal,
    ) -> Result<&'static [IdentityCreationLocalArtifactKind]> {
        use IdentityCreationGoal::{AbandonProvisionalIdentity, CompleteIdentity};
        use IdentityCreationLeaseState::{
            AccountBound, Active, Completed, DidPublished, DidValidated, PcrAccepted, Reserved,
        };
        use IdentityCreationLocalArtifactKind::{
            FreshAccountHandoff, PreparedRegistrationRequest, RegistrationCheckpoint,
        };
        if !self.allowed_goals().contains(&goal) {
            return Err(WireError::Protocol(
                "identity creation goal is not allowed by the server state".to_owned(),
            ));
        }
        Ok(match (self.state, goal) {
            (Active, CompleteIdentity) => &[RegistrationCheckpoint],
            (Reserved, CompleteIdentity) => &[RegistrationCheckpoint],
            (DidPublished | DidValidated | PcrAccepted | AccountBound, CompleteIdentity) => {
                &[RegistrationCheckpoint, PreparedRegistrationRequest]
            }
            (Completed, CompleteIdentity) => &[],
            (Reserved | DidPublished, AbandonProvisionalIdentity) => &[FreshAccountHandoff],
            _ => unreachable!("goal membership was checked above"),
        })
    }
}

#[cfg_attr(feature = "openapi", derive(salvo_oapi::ToSchema))]
#[derive(Clone, Debug, PartialEq, Serialize, Deserialize)]
#[serde(tag = "state", rename_all = "snake_case", deny_unknown_fields)]
#[expect(
    clippy::large_enum_variant,
    reason = "Keep schema-mapped wire variants inline; transport and runtime containers own allocation policy."
)]
pub enum AccountHandoffBinding {
    IdentityCreationActive {
        identity_creation_lease: IdentityCreationLease,
    },
    IdentityCreationBusy {
        retry_after_ms: u64,
        #[serde(with = "arkret_canonical::serde_helpers::canonical_timestamp")]
        expires_at: Timestamp,
    },
    Bound {
        principal_id: DidCoreId,
        did: Did,
    },
}

#[cfg_attr(feature = "openapi", derive(salvo_oapi::ToSchema))]
#[derive(Clone, Debug, PartialEq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct AccountHandoffResponseBody {
    pub request_id: RequestId,
    /// Canonical handle of the authenticated service account.
    ///
    /// This unsigned value is a UX hint for display and local artifact
    /// naming only. It is not principal identity evidence or authorization.
    #[cfg_attr(feature = "openapi", salvo(schema(value_type = serde_json::Value)))]
    pub account_handle: Handle,
    /// Deployment-local stable digest for the authenticated service account.
    pub account_subject: Hash,
    /// Authenticated account's private UI-language preference.
    ///
    /// This is returned only on the DPoP-bound account-handoff response. It is
    /// intentionally not part of the public actor profile: clients need it to
    /// continue the just-completed sign-in in the language the user selected,
    /// but other Realm members must never observe it.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    #[serde(deserialize_with = "arkret_canonical::serde_helpers::deserialize_non_null_optional")]
    pub preferred_locale: Option<arkret_locale::UiLocale>,
    pub account_handoff_grant: String,
    #[serde(with = "arkret_canonical::serde_helpers::canonical_timestamp")]
    pub expires_at: Timestamp,
    pub allowed_operations: [AccountHandoffAllowedOperation; 7],
    pub binding: AccountHandoffBinding,
}

impl AccountHandoffResponseBody {
    pub fn validate(&self) -> Result<()> {
        if self.allowed_operations != ACCOUNT_HANDOFF_ALLOWED_OPERATIONS {
            return Err(WireError::Protocol(
                "account handoff allowed_operations does not match the canonical closed set"
                    .to_owned(),
            ));
        }
        if let AccountHandoffBinding::IdentityCreationActive {
            identity_creation_lease,
        } = &self.binding
        {
            identity_creation_lease.validate()?;
        }
        Ok(())
    }
}

/// Fresh Account-Authority projection of the authenticated holder's current
/// onboarding state. This read model contains no credential and never accepts
/// client-authored phase fields.
#[cfg_attr(feature = "openapi", derive(salvo_oapi::ToSchema))]
#[derive(Clone, Debug, PartialEq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct AccountOnboardingState {
    pub handoff_request_id: RequestId,
    pub account_subject: Hash,
    #[serde(with = "arkret_canonical::serde_helpers::canonical_timestamp")]
    pub observed_at: Timestamp,
    pub binding: AccountHandoffBinding,
    pub goal: AccountOnboardingGoal,
    #[serde(
        default,
        skip_serializing_if = "Option::is_none",
        deserialize_with = "arkret_canonical::serde_helpers::deserialize_non_null_optional"
    )]
    pub current_endpoint_auth_bundle: Option<arkret_wire::EndpointAuthBundle>,
}

impl AccountOnboardingState {
    pub fn validate(&self) -> Result<()> {
        match &self.binding {
            AccountHandoffBinding::IdentityCreationActive {
                identity_creation_lease,
            } => {
                if self.current_endpoint_auth_bundle.is_some() {
                    return Err(WireError::Protocol(
                        "unbound account onboarding must omit current_endpoint_auth_bundle"
                            .to_owned(),
                    ));
                }
                identity_creation_lease.validate()?;
                if !identity_creation_lease
                    .allowed_goals()
                    .contains(&self.goal.kind())
                {
                    return Err(WireError::Protocol(
                        "account onboarding goal is not allowed by the server lease state"
                            .to_owned(),
                    ));
                }
            }
            AccountHandoffBinding::Bound { principal_id, did } => {
                if project_did_to_core_id(did)?.as_str() != principal_id.as_str() {
                    return Err(WireError::Protocol(
                        "bound account onboarding did does not project to principal_id".to_owned(),
                    ));
                }
                let Some(bundle) = &self.current_endpoint_auth_bundle else {
                    return Err(WireError::Protocol(
                        "bound account onboarding requires current_endpoint_auth_bundle".to_owned(),
                    ));
                };
                bundle.validate_shape()?;
                if &bundle.account_id.principal_id != principal_id
                    || !bundle.capability_certificates.is_empty()
                {
                    return Err(WireError::Protocol(
                        "bound account onboarding current_endpoint_auth_bundle must bind principal_id with empty capability_certificates".to_owned(),
                    ));
                }
            }
            AccountHandoffBinding::IdentityCreationBusy { .. } => {
                if self.current_endpoint_auth_bundle.is_some() {
                    return Err(WireError::Protocol(
                        "busy account onboarding must omit current_endpoint_auth_bundle".to_owned(),
                    ));
                }
            }
        }
        Ok(())
    }
}

#[cfg_attr(feature = "openapi", derive(salvo_oapi::ToSchema))]
#[derive(Clone, Debug, PartialEq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct IdentityAbandonmentRequestBody {
    pub request_id: RequestId,
    pub identity_creation_lease_id: String,
    pub lease_fence: u64,
    pub principal_id: DidCoreId,
    pub did_version_id: String,
}

impl IdentityAbandonmentRequestBody {
    pub fn validate(&self) -> Result<()> {
        if self.identity_creation_lease_id.is_empty()
            || self.lease_fence == 0
            || self.did_version_id.is_empty()
        {
            return Err(WireError::Protocol(
                "identity abandonment confirmation is incomplete".to_owned(),
            ));
        }
        Ok(())
    }

    pub fn canonical_request_digest(&self) -> Result<Hash> {
        self.validate()?;
        Hash::new(canonical::canonical_sha256(self)?).map_err(Into::into)
    }
}

#[cfg_attr(feature = "openapi", derive(salvo_oapi::ToSchema))]
#[derive(Clone, Debug, PartialEq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct IdentityAbandonmentResponseBody {
    pub request_id: RequestId,
    pub account_subject: Hash,
    pub binding_kind: AccountBindingKind,
    pub principal_id: DidCoreId,
    pub did_version_id: String,
    #[serde(with = "arkret_canonical::serde_helpers::canonical_timestamp")]
    pub abandoned_at: Timestamp,
}

/// Request body of `ak.gate.account.erasure_request.command.create.v1`
/// (`POST /_arkret/gate/account/erasure-requests`; account-lifecycle.md
/// section 8.1). Acceptance records the erasure intent only; it is neither
/// the signed `erasure_pending` AccountStatusRecord nor a completion receipt.
#[cfg_attr(feature = "openapi", derive(salvo_oapi::ToSchema))]
#[derive(Clone, Debug, PartialEq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct AccountRequestErasureRequestBody {
    /// Idempotency identity of the erasure request. Exact replay returns the
    /// recorded acceptance outcome; the same request_id with different
    /// canonical bytes is `duplicate_conflict`; a different request_id while
    /// a live unsigned-record intent exists is `failed_precondition` with
    /// reason code `erasure_request_already_pending`.
    pub request_id: RequestId,
}

impl AccountRequestErasureRequestBody {
    pub fn validate(&self) -> Result<()> {
        Ok(())
    }

    pub fn canonical_request_digest(&self) -> Result<Hash> {
        self.validate()?;
        Hash::new(canonical::canonical_sha256(self)?).map_err(Into::into)
    }
}

#[cfg_attr(feature = "openapi", derive(salvo_oapi::ToSchema))]
#[derive(Clone, Debug, PartialEq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ErasureApplication {
    pub account_id: arkret_wire::AccountId,
    pub request_id: RequestId,
    #[serde(with = "arkret_canonical::serde_helpers::canonical_timestamp")]
    pub recorded_at: Timestamp,
    /// Present only when the deployment grants a withdrawal window; the
    /// Account Authority MUST NOT sign the `erasure_pending` AccountStatusRecord
    /// before this time, and once the record is signed no withdrawal is
    /// possible.
    #[serde(default)]
    #[serde(skip_serializing_if = "Option::is_none")]
    #[serde(with = "arkret_canonical::serde_helpers::non_null_optional_canonical_timestamp")]
    pub withdrawal_window_ends_at: Option<Timestamp>,
    #[serde(with = "arkret_canonical::serde_helpers::canonical_timestamp")]
    pub retention_expires_at: Timestamp,
}

impl ErasureApplication {
    pub fn validate(&self) -> Result<()> {
        self.account_id.validate()?;
        if self.retention_expires_at <= self.recorded_at
            || self.withdrawal_window_ends_at.is_some_and(|ends_at| {
                ends_at <= self.recorded_at || ends_at > self.retention_expires_at
            })
        {
            return Err(WireError::Protocol(
                "erasure acceptance withdrawal window must end after recorded_at".to_owned(),
            ));
        }
        Ok(())
    }
}

#[cfg_attr(feature = "openapi", derive(salvo_oapi::ToSchema))]
#[derive(Clone, PartialEq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ErasureReadGrant {
    pub erasure_status_token: String,
    #[serde(with = "arkret_canonical::serde_helpers::canonical_timestamp")]
    pub expires_at: Timestamp,
}

impl std::fmt::Debug for ErasureReadGrant {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("ErasureReadGrant")
            .field("expires_at", &self.expires_at)
            .finish_non_exhaustive()
    }
}

#[cfg_attr(feature = "openapi", derive(salvo_oapi::ToSchema))]
#[derive(Clone, Debug, PartialEq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct AccountRequestErasureResponseBody {
    pub application: ErasureApplication,
    pub read_grant: ErasureReadGrant,
}

impl AccountRequestErasureResponseBody {
    pub fn validate(&self) -> Result<()> {
        self.application.validate()?;
        let token = &self.read_grant.erasure_status_token;
        if !(43..=256).contains(&token.len())
            || !token
                .bytes()
                .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'-' | b'_'))
            || self.read_grant.expires_at <= self.application.recorded_at
            || self.read_grant.expires_at > self.application.retention_expires_at
        {
            return Err(WireError::Protocol("invalid erasure read grant".into()));
        }
        Ok(())
    }
}

#[cfg_attr(feature = "openapi", derive(salvo_oapi::ToSchema))]
#[derive(Clone, Debug, PartialEq, Serialize, Deserialize)]
#[serde(try_from = "String")]
pub enum ErasureRecoveryPurpose {
    #[serde(rename = "erasure_request_recover")]
    Recover,
}

impl TryFrom<String> for ErasureRecoveryPurpose {
    type Error = &'static str;

    fn try_from(value: String) -> std::result::Result<Self, Self::Error> {
        match value.as_str() {
            "erasure_request_recover" => Ok(Self::Recover),
            _ => Err("invalid erasure recovery purpose"),
        }
    }
}

#[cfg(test)]
#[test]
fn erasure_purpose_is_one_literal_string() {
    let parse = serde_json::from_value::<ErasureRecoveryPurpose>;
    let purpose = parse(serde_json::json!("erasure_request_recover")).unwrap();
    assert_eq!(serde_json::json!(purpose), "erasure_request_recover");
    for value in [
        serde_json::json!({"erasure_request_recover": null}),
        serde_json::json!("recover"),
        serde_json::Value::Null,
    ] {
        assert!(parse(value).is_err());
    }
}

#[cfg_attr(feature = "openapi", derive(salvo_oapi::ToSchema))]
#[derive(Clone, Debug, PartialEq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct AccountErasureRecoverRequestBody {
    pub purpose: ErasureRecoveryPurpose,
    pub target_service_id: DidCoreId,
    pub account_id: arkret_wire::AccountId,
    pub request_id: RequestId,
    #[serde(with = "arkret_canonical::serde_helpers::canonical_timestamp")]
    pub issued_at: Timestamp,
    pub holder_public_key: String,
    pub signature: String,
}

impl AccountErasureRecoverRequestBody {
    pub fn signing_bytes(&self) -> Result<Vec<u8>> {
        self.account_id.validate()?;
        #[derive(Serialize)]
        struct Binding<'a> {
            purpose: &'a ErasureRecoveryPurpose,
            target_service_id: &'a DidCoreId,
            account_id: &'a arkret_wire::AccountId,
            request_id: &'a RequestId,
            #[serde(with = "arkret_canonical::serde_helpers::canonical_timestamp")]
            issued_at: Timestamp,
        }
        let mut bytes = b"ak.account_erasure_recover_proof.v1\n".to_vec();
        bytes.extend(arkret_canonical::canonical_json_bytes(&Binding {
            purpose: &self.purpose,
            target_service_id: &self.target_service_id,
            account_id: &self.account_id,
            request_id: &self.request_id,
            issued_at: self.issued_at,
        })?);
        Ok(bytes)
    }

    pub fn is_fresh(&self, now: Timestamp) -> bool {
        let delta = self.issued_at.as_millisecond() - now.as_millisecond();
        arkret_wire::protocol_time_tolerance_scenario_descriptor(
            arkret_wire::ProtocolTimeToleranceScenario::ErasureRecover,
        )
        .accepts_signed_offset_ms(delta)
            && delta > -60_000
    }
}

#[cfg_attr(feature = "openapi", derive(salvo_oapi::ToSchema))]
#[derive(Clone, Copy, Debug, Eq, PartialEq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum IdentityBindingPurpose {
    AccountBindingAndPcrGenesis,
}

#[cfg_attr(feature = "openapi", derive(salvo_oapi::ToSchema))]
#[derive(Clone, Copy, Debug, Eq, PartialEq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum AccountDidBindingPurpose {
    AccountBindingForPublishedDid,
}

#[cfg_attr(feature = "openapi", derive(salvo_oapi::ToSchema))]
#[derive(Clone, Copy, Debug, Eq, PartialEq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum AccountRegistrationControlProofKind {
    DidBoundSignature,
}

#[cfg_attr(feature = "openapi", derive(salvo_oapi::ToSchema))]
#[derive(Clone, Debug, PartialEq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct AccountRegistrationControlProof {
    pub proof_kind: AccountRegistrationControlProofKind,
    pub purpose: AccountDidBindingPurpose,
    pub request_canonical_digest: Hash,
    pub account_subject: Hash,
    pub principal_id: DidCoreId,
    pub did: Did,
    pub did_version_id: String,
    pub control_key_digest: Hash,
    pub registration_anchor_digest: Hash,
    pub pcr_realm_id: RealmId,
    pub realm_create_payload_digest: Hash,
    pub founding_authorize_payload_digest: Hash,
    pub initial_session_request_digest: Hash,
    pub genesis_unit_kinds: [PcrGenesisUnitKind; 2],
    pub identity_creation_lease_id: String,
    pub lease_fence: u64,
    pub dpop_jkt: String,
    pub audience_id: DidCoreId,
    pub origin: WebOrigin,
    pub trust_domain: TrustDomainId,
    pub verification_method: DidUrl,
    pub signature_algorithm: DetachedSignatureAlgorithm,
    pub signature: String,
}
