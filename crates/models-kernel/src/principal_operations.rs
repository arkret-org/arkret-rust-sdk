//! Principal Control Realm genesis admission semantics.
//!
//! This module defines the domain input and result used by a deployment-private
//! same-TCB admission path. It deliberately carries no canonical service
//! operation identity. Content authorization is exclusively the frozen
//! registration anchor, the identity-root control proof and the three Event
//! proofs carried by the atomic genesis unit.

use arkret_models_identity::{
    IdentityCreationControlProof, PCR_GENESIS_UNIT_KINDS, PrincipalRegistrationAnchor,
};
use arkret_wire::{
    DeviceId, Did, DidCoreId, Hash, IdempotencyKey, PcrGenesisUnit, RealmId,
    RegistrationDidEvidence, Result, StreamCommit, WireError, canonical, project_did_to_core_id,
};
use serde::{Deserialize, Serialize};

use crate::events_payloads::event_wire::decode_payload_after_kind_validation;
use crate::events_payloads::{
    DeviceAuthorizationBindingKind, DeviceAuthorizePayload, DeviceOrPrincipalRef,
    RealmCreatePayload, RealmPurpose, device_authorize_payload_digest,
    validate_root_anchored_authorize_payload_digest,
};

#[derive(Clone, Debug, PartialEq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct PcrGenesisAdmissionInput {
    pub account_authority_id: DidCoreId,
    pub principal_id: DidCoreId,
    pub did: Did,
    pub pcr_realm_id: RealmId,
    pub did_version_id: String,
    pub control_key_digest: Hash,
    pub idempotency_key: IdempotencyKey,
    pub registration_request_digest: Hash,
    pub account_subject: Hash,
    pub identity_creation_lease_handle: String,
    pub lease_fence: u64,
    pub initial_session: arkret_models_identity::InitialSessionGrantIntent,
    pub principal_registration_anchor: PrincipalRegistrationAnchor,
    pub registration_did_evidence: RegistrationDidEvidence,
    #[serde(
        default,
        skip_serializing_if = "Option::is_none",
        deserialize_with = "arkret_canonical::serde_helpers::deserialize_non_null_optional"
    )]
    pub identity_creation_control_proof: Option<IdentityCreationControlProof>,
    #[serde(
        default,
        skip_serializing_if = "Option::is_none",
        deserialize_with = "arkret_canonical::serde_helpers::deserialize_non_null_optional"
    )]
    pub account_registration_control_proof:
        Option<arkret_models_identity::AccountRegistrationControlProof>,
    pub genesis_unit: PcrGenesisUnit,
}

impl PcrGenesisAdmissionInput {
    pub fn validate(&self) -> Result<()> {
        self.initial_session.validate()?;
        if self.idempotency_key.as_str()
            != format!("pcr-genesis:{}", self.registration_request_digest)
            || self.initial_session.audience_id != self.account_authority_id
        {
            return Err(WireError::Protocol(
                "PCR frozen request or session audience differs".into(),
            ));
        }
        self.principal_registration_anchor.validate()?;
        self.registration_did_evidence.validate_shape()?;
        self.genesis_unit.validate_ordered_envelopes()?;
        if self
            .genesis_unit
            .create()
            .actor_id
            .as_account_id()
            .is_none_or(|account| {
                account.station_id != self.account_authority_id
                    || account.principal_id != self.principal_id
            })
        {
            return Err(WireError::Protocol(
                "Human genesis account differs from its owning Station".into(),
            ));
        }

        let create = self.genesis_unit.create();
        let authorize = self.genesis_unit.founding_authorize();
        create.validate_proof_bindings_with_digest_suite(canonical::DigestSuite::Sha256)?;
        authorize.validate_proof_bindings_with_digest_suite(canonical::DigestSuite::Sha256)?;
        let initial = self.genesis_unit.initial_policy();
        initial.validate_proof_bindings_with_digest_suite(canonical::DigestSuite::Sha256)?;
        let policy: arkret_models_crypto::RecoveryPolicySetPayload =
            serde_json::from_value(serde_json::to_value(&initial.payload)?)?;
        policy.validate_shape()?;
        let projection = policy.value.endpoint_projection()?;
        if policy.value.policy_revision != 1
            || policy.value.supersedes_id.is_some()
            || policy.value.methods.is_empty()
            || policy.recovery_policy_certificate.is_some()
            || Some(&policy.value.account_id) != create.actor_id.as_account_id()
            || initial.producer_proof.as_ref().is_none_or(|proof| {
                proof.verification_method != policy.value.signature_proof.verification_method
                    || Some(&proof.verification_method)
                        != authorize
                            .producer_proof
                            .as_ref()
                            .map(|p| &p.verification_method)
            })
        {
            return Err(WireError::Protocol(
                "invalid founding recovery policy".into(),
            ));
        }
        macro_rules! bind_registration {
            ($proof:ident) => {{
                $proof.validate_shape()?;
                if self.account_authority_id != $proof.audience_id
                    || self.account_subject != $proof.account_subject
                    || self.identity_creation_lease_handle != $proof.identity_creation_lease_handle
                    || self.lease_fence != $proof.lease_fence
                    || self.initial_session.canonical_request_digest()?
                        != $proof.initial_session_request_digest
                    || self
                        .initial_session
                        .session_public_key
                        .thumbprint_sha256()?
                        != $proof.dpop_jkt
                    || self.principal_id != $proof.principal_id
                    || self.did != $proof.did
                    || self.pcr_realm_id != $proof.pcr_realm_id
                    || self.did_version_id != $proof.did_version_id
                    || self.control_key_digest != $proof.control_key_digest
                    || self.principal_registration_anchor.canonical_digest()?
                        != $proof.registration_anchor_digest
                    || $proof.genesis_unit_kinds != PCR_GENESIS_UNIT_KINDS
                    || $proof.trust_domain != policy.value.trust_domain
                {
                    return Err(WireError::Protocol(
                        "PCR registration proof binding mismatch".into(),
                    ));
                }
                (
                    &$proof.realm_create_payload_digest,
                    &$proof.founding_authorize_payload_digest,
                )
            }};
        }
        let (expected_create, expected_authorize) = match (
            &self.identity_creation_control_proof,
            &self.account_registration_control_proof,
        ) {
            (Some(proof), None)
                if self.registration_did_evidence.accepted_at().is_some()
                    && proof.proof_kind.registration_anchor_kind()
                        == self.principal_registration_anchor.anchor_kind() =>
            {
                bind_registration!(proof)
            }
            (None, Some(proof)) if self.registration_did_evidence.validated_at().is_some() => {
                bind_registration!(proof)
            }
            _ => {
                return Err(WireError::Protocol(
                    "PCR registration proof and evidence branches differ".into(),
                ));
            }
        };
        if project_did_to_core_id(&self.did)? != self.principal_id
            || self.principal_registration_anchor.did() != &self.did
            || self.registration_did_evidence.principal_id != self.principal_id
            || self.registration_did_evidence.did != self.did
            || self.registration_did_evidence.version_id != self.did_version_id
            || self.registration_did_evidence.method_history_head
                != self
                    .principal_registration_anchor
                    .declared_method_history_head()?
                    .as_str()
            || self.registration_did_evidence.control_key_digest != self.control_key_digest
            || create.actor_id.signing_principal_id() != Some(&self.principal_id)
            || create.realm_id().as_ref() != Some(&self.pcr_realm_id)
            || authorize.actor_id.signing_principal_id() != Some(&self.principal_id)
            || authorize.realm_id().as_ref() != Some(&self.pcr_realm_id)
        {
            return Err(WireError::Protocol(
                "PCR genesis relay identity binding mismatch".to_owned(),
            ));
        }

        let create_payload_digest = Hash::new(canonical::canonical_sha256(&create.payload)?)?;
        let authorize_payload_value =
            serde_json::Value::Object(authorize.payload.clone().into_iter().collect());
        let authorize_payload_digest = device_authorize_payload_digest(
            &authorize_payload_value,
            canonical::DigestSuite::Sha256,
        )?;
        if &create_payload_digest != expected_create
            || &authorize_payload_digest != expected_authorize
        {
            return Err(WireError::Protocol(
                "PCR genesis relay payload digest does not match the registration proof".to_owned(),
            ));
        }

        let create_payload: RealmCreatePayload = decode_payload_after_kind_validation(create)?;
        let descriptor = create_payload
            .object
            .founding_device_descriptor
            .as_ref()
            .ok_or_else(|| {
                WireError::Protocol("PCR genesis omits founding device descriptor".to_owned())
            })?;
        if create_payload.object.purpose != RealmPurpose::PrincipalControl
            || descriptor.founding_authorize_payload_digest != authorize_payload_digest
        {
            return Err(WireError::Protocol(
                "PCR genesis descriptor does not commit to the founding authorize payload"
                    .to_owned(),
            ));
        }
        validate_root_anchored_authorize_payload_digest(
            &descriptor.founding_authorize_payload_digest,
            &authorize_payload_value,
            canonical::DigestSuite::Sha256,
        )?;
        let authorize_payload: DeviceAuthorizePayload =
            decode_payload_after_kind_validation(authorize)?;
        let expected_authorize_verification_method =
            format!("{}#{}", self.did, descriptor.device_id);
        let authorized_by_root = matches!(
            &authorize_payload.authorized_by,
            DeviceOrPrincipalRef::Principal(principal_id)
                if principal_id == &self.principal_id
        );
        let create_proof = create.producer_proof.as_ref();
        let authorize_proof = authorize.producer_proof.as_ref();
        if authorize_payload.authorization_binding_kind
            != DeviceAuthorizationBindingKind::RegistrationAnchor
            || !authorized_by_root
            || authorize.actor_id != create.actor_id
            || self.initial_session.device_id != descriptor.device_id
            || authorize_payload.authorized_device_generation != 1
            || authorize_payload
                .account_generation_certificate
                .as_ref()
                .is_none_or(|cert| {
                    cert.device_generation != 1
                        || cert.initial_recovery_policy != projection
                        || cert.anchor_device_id != descriptor.device_id
                        || create
                            .actor_id
                            .as_account_id()
                            .is_none_or(|id| id != &cert.account_id)
                        || cert.previous_generation_cert_digest.is_some()
                        || cert.previous_policy_digest.is_some()
                })
            || descriptor.device_id != authorize_payload.device_id
            || descriptor.device_public_key_did != authorize_payload.device_public_key_did
            || descriptor.hpke_key != authorize_payload.hpke_key
            || descriptor.algorithms != authorize_payload.algorithms
            || create_proof.is_none_or(|proof| !proof.verification_method.starts_with("did:key:"))
            || authorize_proof.is_none_or(|proof| {
                proof.verification_method.as_str() != expected_authorize_verification_method
            })
        {
            return Err(WireError::Protocol(
                "PCR genesis descriptor and founding device authorization disagree".to_owned(),
            ));
        }
        Ok(())
    }

    pub fn canonical_request_digest(&self) -> Result<Hash> {
        self.validate()?;
        Hash::new(canonical::canonical_sha256(self)?).map_err(Into::into)
    }
}

#[derive(Clone, Debug, PartialEq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct PcrGenesisAdmissionResponseBody {
    pub principal_id: DidCoreId,
    pub pcr_realm_id: RealmId,
    pub accepted_device_id: DeviceId,
    pub resolution: arkret_models_identity::PrincipalResolutionProjection,
    pub commits: [StreamCommit; 3],
}

/// Structural validation shared by the authenticated private admission and public
/// registration responses. The Account Authority must additionally verify all three
/// signatures against the pinned Station before accepting the private response.
pub(crate) fn validate_genesis_commits(
    commits: &[StreamCommit; 3],
    realm_id: &RealmId,
    unit: &PcrGenesisUnit,
) -> Result<()> {
    let [create_commit, authorize_commit, policy_commit] = commits;
    policy_commit.validate_successor_of(authorize_commit)?;
    policy_commit.validate_content_address()?;
    create_commit.validate_shape()?;
    authorize_commit.validate_successor_of(create_commit)?;
    create_commit.validate_content_address()?;
    authorize_commit.validate_content_address()?;
    if create_commit.stream_position != 0
        || authorize_commit.stream_position != 1
        || policy_commit.stream_position != 2
        || policy_commit.event_ref != unit.initial_policy().event_id
        || policy_commit.authority_ref != create_commit.authority_ref
        || policy_commit.governance_generation != 0
        || policy_commit.realm_id() != Some(realm_id)
        || !matches!(
            create_commit.stream_ref,
            arkret_wire::StreamRef::Realm { .. }
        )
        || create_commit.authority_ref
            != arkret_wire::StreamCommitAuthorityRef::GenesisOrChangeEvent(
                create_commit.event_ref.clone(),
            )
        || authorize_commit.authority_ref != create_commit.authority_ref
        || create_commit.governance_generation != 0
        || authorize_commit.governance_generation != 0
        || create_commit.realm_id() != Some(realm_id)
        || authorize_commit.realm_id() != Some(realm_id)
        || create_commit.event_ref != unit.create().event_id
        || authorize_commit.event_ref != unit.founding_authorize().event_id
    {
        return Err(WireError::Protocol(
            "PCR genesis commit chain does not match original events".into(),
        ));
    }
    Ok(())
}

impl PcrGenesisAdmissionResponseBody {
    pub fn validate_against(&self, request: &PcrGenesisAdmissionInput) -> Result<()> {
        request.validate()?;
        let create_payload: RealmCreatePayload =
            decode_payload_after_kind_validation(request.genesis_unit.create())?;
        let descriptor = create_payload
            .object
            .founding_device_descriptor
            .ok_or_else(|| {
                WireError::Protocol("PCR genesis omits founding device descriptor".to_owned())
            })?;
        validate_genesis_commits(&self.commits, &request.pcr_realm_id, &request.genesis_unit)?;
        if self.resolution.did != request.did
            || self.resolution.version_id != request.did_version_id
            || self.resolution.method_history_head
                != request.registration_did_evidence.method_history_head
            || self.resolution.resolution_event_ref
                != request.genesis_unit.create().event_id.as_str()
            || self.resolution.updated_at != request.genesis_unit.create().created_at
            || self.principal_id != request.principal_id
            || self.pcr_realm_id != request.pcr_realm_id
            || self.accepted_device_id != descriptor.device_id
        {
            return Err(WireError::Protocol(
                "PCR genesis commits do not match the submitted unit".to_owned(),
            ));
        }
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use serde_json::json;

    use super::*;

    #[test]
    fn pcr_genesis_admission_input_is_closed() {
        assert!(
            serde_json::from_value::<PcrGenesisAdmissionInput>(json!({})).is_err(),
            "every relay member is required"
        );
        assert!(
            serde_json::from_value::<PcrGenesisAdmissionInput>(json!({
                "account_authority_id": "ak:did_core:web:authority.example",
                "unexpected_member": true
            }))
            .is_err(),
            "the relay body is a closed object"
        );
    }

    #[test]
    fn pcr_genesis_admission_result_requires_the_resolution_projection() {
        assert!(
            serde_json::from_value::<PcrGenesisAdmissionResponseBody>(json!({
                "principal_id": "ak:did_core:webvh:z6mkfixture:alice.example",
                "pcr_realm_id": "ak:realm:ARQRpvtCGBgQfVQzTK4_Hgbg0D0HSnc3gPCvXOQUICir",
                "accepted_device_id": "ak:device:0198ff00-0000-7000-8000-000000000001",
                "commits": []
            }))
            .is_err(),
            "resolution must not become optional"
        );
    }

    #[test]
    fn pcr_genesis_unit_kinds_are_the_closed_ordered_triple() {
        assert_eq!(
            serde_json::to_value(PCR_GENESIS_UNIT_KINDS).unwrap(),
            json!(["ak.realm.create", "ak.device.authorize", "ak.policy.set"])
        );
    }
}
