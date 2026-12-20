//! Current account registration, projection, and profile-write DTOs.

use arkret_models_identity::{
    AccountBindingReceipt, AccountDeviceSummary, AccountMaterializedProfile,
    AccountRegistrationAudit, AccountRegistrationControlProof, AccountRegistrationPolicyEvidence,
    HandleClaim, IdentityCreationRegistration, PublishedIdentityRegistration,
};
use arkret_wire::{
    Did, DidCoreId, EventAdmissionSubmission, EventKind, Hash, Result, StreamCommit, WireError,
    project_did_to_core_id,
};
use serde::{Deserialize, Serialize};

use crate::objects::account_status::AccountStatus;
use crate::session_grants::SessionGrantResponseBody;

#[derive(Clone, Debug, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct AccountView {
    pub principal_id: DidCoreId,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    #[serde(deserialize_with = "arkret_canonical::serde_helpers::deserialize_non_null_optional")]
    pub primary_handle_claim: Option<HandleClaim>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    #[serde(deserialize_with = "arkret_canonical::serde_helpers::deserialize_non_null_optional")]
    pub primary_handle_claim_ref: Option<String>,
    #[serde(
        default,
        skip_serializing_if = "arkret_canonical::OptionalField::is_absent"
    )]
    pub handle_claim_digests: arkret_canonical::OptionalField<Vec<Hash>>,
    pub state: AccountStatus,

    pub devices: Vec<AccountDeviceSummary>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    #[serde(deserialize_with = "arkret_canonical::serde_helpers::deserialize_non_null_optional")]
    pub profile: Option<AccountMaterializedProfile>,
    #[serde(
        default,
        deserialize_with = "arkret_canonical::serde_helpers::deserialize_non_null_optional",
        skip_serializing_if = "Option::is_none"
    )]
    #[serde(rename = "server_administrator_enabled")]
    pub is_server_admin: Option<bool>,
}

#[cfg_attr(feature = "openapi", derive(salvo_oapi::ToSchema))]
#[derive(Clone, Debug, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct AccountRegisterRequestBody {
    pub principal_id: DidCoreId,
    pub did: Did,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    #[serde(deserialize_with = "arkret_canonical::serde_helpers::deserialize_non_null_optional")]
    pub display_name: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    #[serde(deserialize_with = "arkret_canonical::serde_helpers::deserialize_non_null_optional")]
    pub published_identity: Option<PublishedIdentityRegistration>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    #[serde(deserialize_with = "arkret_canonical::serde_helpers::deserialize_non_null_optional")]
    pub identity_creation: Option<IdentityCreationRegistration>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    #[serde(deserialize_with = "arkret_canonical::serde_helpers::deserialize_non_null_optional")]
    pub policy_evidence: Option<AccountRegistrationPolicyEvidence>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    #[serde(deserialize_with = "arkret_canonical::serde_helpers::deserialize_non_null_optional")]
    pub proof: Option<AccountRegistrationControlProof>,
}

impl AccountRegisterRequestBody {
    pub fn validate(&self) -> Result<()> {
        match (
            &self.identity_creation,
            &self.published_identity,
            &self.proof,
        ) {
            (Some(creation), None, None) => {
                creation.validate()?;
                if creation.did != self.did {
                    return Err(WireError::Protocol(
                        "account registration identity creation DID differs".into(),
                    ));
                }
            }
            (None, Some(published), Some(proof)) => {
                published.validate_against(proof)?;
                if published.did != self.did {
                    return Err(WireError::Protocol(
                        "account registration published DID differs".into(),
                    ));
                }
            }
            _ => {
                return Err(WireError::Protocol(
                    "account register requires identity_creation or proof with published_identity"
                        .into(),
                ));
            }
        }
        if project_did_to_core_id(&self.did)? != self.principal_id {
            return Err(WireError::Protocol(
                "account register DID does not match principal_id".into(),
            ));
        }
        Ok(())
    }
}

#[cfg_attr(feature = "openapi", derive(salvo_oapi::ToSchema))]
#[derive(Clone, Debug, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct AccountRegisterResponseBody {
    pub principal_id: DidCoreId,
    pub state: AccountStatus,

    pub devices: Vec<AccountDeviceSummary>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    #[cfg_attr(feature = "openapi", salvo(schema(value_type = Option<Object>)))]
    #[serde(deserialize_with = "arkret_canonical::serde_helpers::deserialize_non_null_optional")]
    pub primary_handle_claim: Option<HandleClaim>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    #[serde(deserialize_with = "arkret_canonical::serde_helpers::deserialize_non_null_optional")]
    pub primary_handle_claim_ref: Option<String>,
    #[serde(
        default,
        skip_serializing_if = "arkret_canonical::OptionalField::is_absent"
    )]
    pub handle_claim_digests: arkret_canonical::OptionalField<Vec<Hash>>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    #[cfg_attr(feature = "openapi", salvo(schema(value_type = Option<Object>)))]
    #[serde(deserialize_with = "arkret_canonical::serde_helpers::deserialize_non_null_optional")]
    pub profile: Option<AccountMaterializedProfile>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    #[serde(deserialize_with = "arkret_canonical::serde_helpers::deserialize_non_null_optional")]
    pub registration_audit: Option<AccountRegistrationAudit>,
    pub binding_receipt: AccountBindingReceipt,
    pub issued_session: SessionGrantResponseBody,
    pub pcr_genesis_commits: [StreamCommit; 2],
}

impl AccountRegisterResponseBody {
    pub fn validate_against_request(&self, request: &AccountRegisterRequestBody) -> Result<()> {
        request.validate()?;
        if self.principal_id != request.principal_id
            || self.binding_receipt.principal_id != self.principal_id
            || self.binding_receipt.did != request.did
        {
            return Err(WireError::Protocol(
                "account register outcome does not match request".into(),
            ));
        }
        self.binding_receipt.validate_shape()?;
        let (unit, realm_id) = match (
            &request.identity_creation,
            &request.published_identity,
            &request.proof,
        ) {
            (Some(reg), None, None) => (&reg.pcr_genesis_unit, &reg.control_proof.pcr_realm_id),
            (None, Some(reg), Some(proof)) => (&reg.pcr_genesis_unit, &proof.pcr_realm_id),
            _ => return Err(WireError::Protocol("missing registration branch".into())),
        };
        crate::principal_operations::validate_genesis_commits(
            &self.pcr_genesis_commits,
            realm_id,
            unit,
        )
    }
}

/// Validate a Human holder's direct Profile Event before entering its PCR.
pub fn validate_account_profile_submission(submission: &EventAdmissionSubmission) -> Result<()> {
    let event = &submission.event;
    if submission.approval_signatures.is_some()
        || submission.mls_join_admission_receipt.is_some()
        || submission.mls_join_timeout_compensation.is_some()
        || submission.mls_group_state_material.is_some()
        || event.executed_by.is_some()
        || event.authorization_ref.is_some()
        || event.applet_id.is_some()
        || event.external_ref.is_some()
    {
        return Err(WireError::Protocol(
            "account profile Event must be a direct holder-authored Event".into(),
        ));
    }
    let account = event.actor_id.as_account_id().ok_or_else(|| {
        WireError::Protocol("account profile Event actor must be an account".into())
    })?;
    match event.kind {
        EventKind::ActorProfileCreate => {
            let payload: crate::events_payloads::actor_profile::ActorProfileCreatePayload =
                crate::events_payloads::event_wire::decode_payload_after_kind_validation(event)?;
            let object = &payload.object;
            object.validate()?;
            if object.handle.is_some()
                || object.agent_slug.is_some()
                || object
                    .accountable_principal_ids
                    .as_ref()
                    .is_some_and(|ids| !ids.is_empty())
            {
                return Err(WireError::Protocol(
                    "account profile create carries a member outside the self-service surface"
                        .into(),
                ));
            }
            if object.principal_id.as_ref() != Some(&account.principal_id)
                || object.actor_id.is_some()
            {
                return Err(WireError::Protocol(
                    "account profile create principal_id must equal the Event actor".into(),
                ));
            }
        }
        EventKind::ActorProfileUpdate => {
            let payload: crate::events_payloads::actor_profile::ActorProfileUpdatePayload =
                crate::events_payloads::event_wire::decode_payload_after_kind_validation(event)?;
            payload.validate_for_account_self_service()?;
        }
        _ => {
            return Err(WireError::Protocol(
                "account profile update requires a profile create/update Event".into(),
            ));
        }
    }
    event.validate_for_submit_structural()
}
