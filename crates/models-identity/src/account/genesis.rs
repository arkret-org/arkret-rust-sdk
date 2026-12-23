use super::*;

impl AccountRegistrationControlProof {
    pub fn validate_shape(&self) -> Result<()> {
        if self.identity_creation_lease_id.is_empty()
            || self.lease_fence == 0
            || self.genesis_unit_kinds != PCR_GENESIS_UNIT_KINDS
            || self.signature_algorithm != DetachedSignatureAlgorithm::Ed25519
            || self.did_version_id.is_empty()
            || self.dpop_jkt.is_empty()
            || self.signature.is_empty()
            || project_did_to_core_id(&self.did)?.as_str() != self.principal_id.as_str()
            || !self.verification_method.as_str().starts_with("did:key:")
        {
            return Err(WireError::Protocol(
                "published DID registration control proof violates its closed transcript"
                    .to_owned(),
            ));
        }
        Ok(())
    }

    pub fn canonical_signing_bytes(&self) -> Result<Vec<u8>> {
        self.validate_shape()?;
        let value = canonical::unsigned_value(self, &["signature"])?;
        let mut bytes = ACCOUNT_REGISTRATION_CONTROL_PROOF_DOMAIN
            .as_bytes()
            .to_vec();
        bytes.extend(canonical::canonical_json_bytes(&value)?);
        Ok(bytes)
    }
}

#[cfg_attr(feature = "openapi", derive(salvo_oapi::ToSchema))]
#[derive(Clone, Copy, Debug, Eq, PartialEq, Serialize, Deserialize)]
pub enum PcrGenesisUnitKind {
    #[serde(rename = "ak.realm.create")]
    RealmCreate,
    #[serde(rename = "ak.device.authorize")]
    DeviceAuthorize,
    #[serde(rename = "ak.policy.set")]
    PolicySet,
}

pub const PCR_GENESIS_UNIT_KINDS: [PcrGenesisUnitKind; 3] = [
    PcrGenesisUnitKind::RealmCreate,
    PcrGenesisUnitKind::DeviceAuthorize,
    PcrGenesisUnitKind::PolicySet,
];

/// The first sender-constrained Standard grant requested atomically with
/// account binding and PCR genesis.
#[cfg_attr(feature = "openapi", derive(salvo_oapi::ToSchema))]
#[derive(Clone, Copy, Debug, Eq, Ord, PartialEq, PartialOrd, Serialize, Deserialize)]
pub enum InitialSessionGrantOperation {
    #[serde(rename = "ak.self.account.read.viewer.v1")]
    AccountReadViewer,
    #[serde(rename = "ak.self.committed_event.read.scan.v1")]
    CommittedEventReadScan,
}

impl InitialSessionGrantOperation {
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::AccountReadViewer => ServiceOperationId::SELF_ACCOUNT_READ_VIEWER_V1,
            Self::CommittedEventReadScan => ServiceOperationId::SELF_COMMITTED_EVENT_READ_SCAN_V1,
        }
    }
}

pub const STANDARD_INITIAL_SESSION_GRANT_OPERATIONS: [InitialSessionGrantOperation; 2] = [
    InitialSessionGrantOperation::AccountReadViewer,
    InitialSessionGrantOperation::CommittedEventReadScan,
];

pub fn standard_initial_session_grant_scope() -> Vec<String> {
    STANDARD_INITIAL_SESSION_GRANT_OPERATIONS
        .iter()
        .map(|operation| operation.as_str().to_owned())
        .collect()
}

pub const RECOVERY_SESSION_GRANT_OPERATIONS: [&str; 10] = [
    ServiceOperationId::SELF_RECOVERY_POLICY_RESOURCE_GET_V1,
    ServiceOperationId::SELF_RECOVERY_SESSION_COMMAND_CREATE_V1,
    ServiceOperationId::SELF_RECOVERY_SESSION_PROOF_COMMAND_SUBMIT_V1,
    ServiceOperationId::SELF_RECOVERY_SESSION_RESOURCE_GET_V1,
    ServiceOperationId::SELF_COMMITTED_EVENT_READ_SCAN_V1,
    ServiceOperationId::SELF_KEYS_BACKUP_COMMAND_UNLOCK_V1,
    ServiceOperationId::SELF_KEYS_BACKUP_READ_LIST_V1,
    ServiceOperationId::SELF_KEYS_READ_LOOKUP_V1,
    ServiceOperationId::SELF_SECURITY_TRANSACTION_COMMAND_CREATE_V1,
    ServiceOperationId::SELF_SECURITY_TRANSACTION_RESOURCE_GET_V1,
];

#[cfg_attr(feature = "openapi", derive(salvo_oapi::ToSchema))]
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct InitialSessionGrantIntent {
    pub device_id: DeviceId,
    pub session_public_key: CanonicalSessionPublicJwk,
    pub audience_id: DidCoreId,
}

impl InitialSessionGrantIntent {
    pub fn validate(&self) -> Result<()> {
        Ok(())
    }

    pub fn canonical_request_digest(&self) -> Result<Hash> {
        self.validate()?;
        Hash::new(canonical::canonical_sha256(self)?).map_err(Into::into)
    }
}

#[cfg_attr(feature = "openapi", derive(salvo_oapi::ToSchema))]
#[derive(Clone, Copy, Debug, Eq, PartialEq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum IdentityCreationControlProofKind {
    DidWebvhInceptionUpdateKey,
}

impl IdentityCreationControlProofKind {
    /// The registered `registration_anchor_kind` this derivation pairs with.
    /// A proof whose kind disagrees with its anchor fails closed rather than
    /// letting a caller choose which root-key derivation is checked.
    pub const fn registration_anchor_kind(self) -> &'static str {
        match self {
            Self::DidWebvhInceptionUpdateKey => crate::WEBVH_REGISTRATION_ANCHOR_KIND,
        }
    }
}

#[cfg_attr(feature = "openapi", derive(salvo_oapi::ToSchema))]
#[derive(Clone, Debug, PartialEq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct IdentityCreationControlProof {
    pub proof_kind: IdentityCreationControlProofKind,
    pub purpose: IdentityBindingPurpose,
    pub account_subject: Hash,
    pub principal_id: DidCoreId,
    pub did: Did,
    pub registration_anchor_digest: Hash,
    pub did_version_id: String,
    pub control_key_digest: Hash,
    pub pcr_realm_id: RealmId,
    pub realm_create_payload_digest: Hash,
    pub founding_authorize_payload_digest: Hash,
    pub initial_session_request_digest: Hash,
    pub genesis_unit_kinds: [PcrGenesisUnitKind; 3],
    pub identity_creation_lease_id: String,
    pub lease_fence: u64,
    pub dpop_jkt: String,
    pub audience_id: DidCoreId,
    pub origin: WebOrigin,
    pub trust_domain: TrustDomainId,
    pub verification_key_multibase: String,
    pub signature_algorithm: DetachedSignatureAlgorithm,
    pub signature: String,
}

impl IdentityCreationControlProof {
    pub fn validate_shape(&self) -> Result<()> {
        validate_identity_creation_control_proof_body(&self.unsigned_body())?;
        let signature = arkret_canonical::base64url_decode(&self.signature)
            .map_err(|error| WireError::Protocol(error.to_string()))?;
        if signature.len() != 64 {
            return Err(WireError::Protocol(
                "identity creation control proof signature must be 64-byte Ed25519".to_owned(),
            ));
        }
        Ok(())
    }

    pub fn canonical_signing_bytes(&self) -> Result<Vec<u8>> {
        identity_creation_control_proof_signing_bytes(&self.unsigned_body())
    }

    pub(super) fn unsigned_body(&self) -> UnsignedIdentityCreationControlProofBody {
        UnsignedIdentityCreationControlProofBody {
            proof_kind: self.proof_kind,
            purpose: self.purpose,
            account_subject: self.account_subject.clone(),
            principal_id: self.principal_id.clone(),
            did: self.did.clone(),
            registration_anchor_digest: self.registration_anchor_digest.clone(),
            did_version_id: self.did_version_id.clone(),
            control_key_digest: self.control_key_digest.clone(),
            pcr_realm_id: self.pcr_realm_id.clone(),
            realm_create_payload_digest: self.realm_create_payload_digest.clone(),
            founding_authorize_payload_digest: self.founding_authorize_payload_digest.clone(),
            initial_session_request_digest: self.initial_session_request_digest.clone(),
            genesis_unit_kinds: self.genesis_unit_kinds,
            identity_creation_lease_id: self.identity_creation_lease_id.clone(),
            lease_fence: self.lease_fence,
            dpop_jkt: self.dpop_jkt.clone(),
            audience_id: self.audience_id.clone(),
            origin: self.origin.clone(),
            trust_domain: self.trust_domain.clone(),
            verification_key_multibase: self.verification_key_multibase.clone(),
            signature_algorithm: self.signature_algorithm,
        }
    }
}

/// Identity-creation control members before the cold-root signature exists.
#[derive(Clone, Debug)]
pub struct UnsignedIdentityCreationControlProofBody {
    pub proof_kind: IdentityCreationControlProofKind,
    pub purpose: IdentityBindingPurpose,
    pub account_subject: Hash,
    pub principal_id: DidCoreId,
    pub did: Did,
    pub registration_anchor_digest: Hash,
    pub did_version_id: String,
    pub control_key_digest: Hash,
    pub pcr_realm_id: RealmId,
    pub realm_create_payload_digest: Hash,
    pub founding_authorize_payload_digest: Hash,
    pub initial_session_request_digest: Hash,
    pub genesis_unit_kinds: [PcrGenesisUnitKind; 3],
    pub identity_creation_lease_id: String,
    pub lease_fence: u64,
    pub dpop_jkt: String,
    pub audience_id: DidCoreId,
    pub origin: WebOrigin,
    pub trust_domain: TrustDomainId,
    pub verification_key_multibase: String,
    pub signature_algorithm: DetachedSignatureAlgorithm,
}

/// Non-serializable cold-root authoring state.
#[derive(Clone, Debug)]
pub struct UnsignedIdentityCreationControlProof {
    pub(super) body: UnsignedIdentityCreationControlProofBody,
}

impl UnsignedIdentityCreationControlProof {
    pub fn new(body: UnsignedIdentityCreationControlProofBody) -> Result<Self> {
        validate_identity_creation_control_proof_body(&body)?;
        Ok(Self { body })
    }

    pub fn canonical_signing_bytes(&self) -> Result<Vec<u8>> {
        identity_creation_control_proof_signing_bytes(&self.body)
    }

    pub fn attach_signature(
        self,
        signature: arkret_wire::Base64UrlString,
    ) -> Result<IdentityCreationControlProof> {
        let body = self.body;
        let proof = IdentityCreationControlProof {
            proof_kind: body.proof_kind,
            purpose: body.purpose,
            account_subject: body.account_subject,
            principal_id: body.principal_id,
            did: body.did,
            registration_anchor_digest: body.registration_anchor_digest,
            did_version_id: body.did_version_id,
            control_key_digest: body.control_key_digest,
            pcr_realm_id: body.pcr_realm_id,
            realm_create_payload_digest: body.realm_create_payload_digest,
            founding_authorize_payload_digest: body.founding_authorize_payload_digest,
            initial_session_request_digest: body.initial_session_request_digest,
            genesis_unit_kinds: body.genesis_unit_kinds,
            identity_creation_lease_id: body.identity_creation_lease_id,
            lease_fence: body.lease_fence,
            dpop_jkt: body.dpop_jkt,
            audience_id: body.audience_id,
            origin: body.origin,
            trust_domain: body.trust_domain,
            verification_key_multibase: body.verification_key_multibase,
            signature_algorithm: body.signature_algorithm,
            signature: signature.into_string(),
        };
        proof.validate_shape()?;
        Ok(proof)
    }
}

pub(super) fn validate_identity_creation_control_proof_body(
    body: &UnsignedIdentityCreationControlProofBody,
) -> Result<()> {
    if body.purpose != IdentityBindingPurpose::AccountBindingAndPcrGenesis
        || body.genesis_unit_kinds != PCR_GENESIS_UNIT_KINDS
        || body.lease_fence == 0
        || body.did_version_id.is_empty()
        || body.signature_algorithm != DetachedSignatureAlgorithm::Ed25519
        || project_did_to_core_id(&body.did)?.as_str() != body.principal_id.as_str()
    {
        return Err(WireError::Protocol(
            "identity creation control proof has an invalid PCR genesis binding".to_owned(),
        ));
    }
    Ok(())
}

pub(super) fn identity_creation_control_proof_signing_bytes(
    body: &UnsignedIdentityCreationControlProofBody,
) -> Result<Vec<u8>> {
    validate_identity_creation_control_proof_body(body)?;
    let value = serde_json::json!({
        "proof_kind": body.proof_kind,
        "purpose": body.purpose,
        "account_subject": &body.account_subject,
        "principal_id": &body.principal_id,
        "did": &body.did,
        "registration_anchor_digest": &body.registration_anchor_digest,
        "did_version_id": &body.did_version_id,
        "control_key_digest": &body.control_key_digest,
        "pcr_realm_id": &body.pcr_realm_id,
        "realm_create_payload_digest": &body.realm_create_payload_digest,
        "founding_authorize_payload_digest": &body.founding_authorize_payload_digest,
        "initial_session_request_digest": &body.initial_session_request_digest,
        "genesis_unit_kinds": body.genesis_unit_kinds,
        "identity_creation_lease_id": &body.identity_creation_lease_id,
        "lease_fence": body.lease_fence,
        "dpop_jkt": &body.dpop_jkt,
        "audience_id": &body.audience_id,
        "origin": &body.origin,
        "trust_domain": &body.trust_domain,
        "verification_key_multibase": &body.verification_key_multibase,
        "signature_algorithm": body.signature_algorithm,
    });
    let mut bytes = IDENTITY_CREATION_CONTROL_PROOF_DOMAIN.as_bytes().to_vec();
    bytes.extend(canonical::canonical_json_bytes(&value)?);
    Ok(bytes)
}

#[cfg_attr(feature = "openapi", derive(salvo_oapi::ToSchema))]
#[derive(Clone, Debug, PartialEq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct IdentityCreationRegistration {
    pub identity_creation_lease_id: String,
    pub lease_fence: u64,
    pub did: Did,
    pub principal_registration_anchor: PrincipalRegistrationAnchor,
    pub registration_did_evidence_draft: arkret_wire::RegistrationDidEvidenceDraft,
    pub control_proof: IdentityCreationControlProof,
    pub pcr_genesis_unit: PcrGenesisUnit,
    pub initial_session: InitialSessionGrantIntent,
}

impl IdentityCreationRegistration {
    pub fn validate(&self) -> Result<()> {
        self.control_proof.validate_shape()?;
        self.principal_registration_anchor.validate()?;
        self.registration_did_evidence_draft.validate_shape()?;
        self.pcr_genesis_unit.validate_ordered_envelopes()?;
        self.initial_session.validate()?;
        if self.initial_session.canonical_request_digest()?
            != self.control_proof.initial_session_request_digest
            || self
                .initial_session
                .session_public_key
                .thumbprint_sha256()?
                != self.control_proof.dpop_jkt
            || self.identity_creation_lease_id != self.control_proof.identity_creation_lease_id
            || self.lease_fence != self.control_proof.lease_fence
            || &self.did != self.principal_registration_anchor.did()
            || self.control_proof.proof_kind.registration_anchor_kind()
                != self.principal_registration_anchor.anchor_kind()
            || self.did != self.control_proof.did
            || self.registration_did_evidence_draft.principal_id != self.control_proof.principal_id
            || self.registration_did_evidence_draft.did != self.did
            || self.registration_did_evidence_draft.version_id != self.control_proof.did_version_id
            || self.registration_did_evidence_draft.method_history_head
                != self
                    .principal_registration_anchor
                    .declared_method_history_head()?
                    .as_str()
            || self.registration_did_evidence_draft.control_key_digest
                != self.control_proof.control_key_digest
            || project_did_to_core_id(&self.did)?.as_str()
                != self.control_proof.principal_id.as_str()
            || self.principal_registration_anchor.canonical_digest()?
                != self.control_proof.registration_anchor_digest
            || self
                .pcr_genesis_unit
                .create()
                .actor_id
                .signing_principal_id()
                != Some(&self.control_proof.principal_id)
            || self.pcr_genesis_unit.create().require_realm_id()? != self.control_proof.pcr_realm_id
            || Hash::new(canonical::canonical_sha256(
                &self.pcr_genesis_unit.create().payload,
            )?)? != self.control_proof.realm_create_payload_digest
            || Hash::new(canonical::canonical_sha256(
                &self.pcr_genesis_unit.founding_authorize().payload,
            )?)? != self.control_proof.founding_authorize_payload_digest
        {
            return Err(WireError::Protocol(
                "initial session does not match identity creation control proof".to_owned(),
            ));
        }
        let descriptor_device_id = self
            .pcr_genesis_unit
            .create()
            .payload
            .get("object")
            .and_then(Value::as_object)
            .and_then(|object| object.get("founding_device_descriptor"))
            .and_then(Value::as_object)
            .and_then(|descriptor| descriptor.get("device_id"))
            .and_then(Value::as_str);
        if descriptor_device_id != Some(self.initial_session.device_id.as_str()) {
            return Err(WireError::Protocol(
                "initial session device_id does not match founding device descriptor".to_owned(),
            ));
        }
        Ok(())
    }
}

/// Complete account initialization material for an already-published DID.
/// The outer control proof and the Account Authority's live lease checks remain
/// separate obligations; this object never publishes or hosts a DID operation.
#[cfg_attr(feature = "openapi", derive(salvo_oapi::ToSchema))]
#[derive(Clone, Debug, PartialEq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct PublishedIdentityRegistration {
    pub identity_creation_lease_id: String,
    pub lease_fence: u64,
    pub did: Did,
    pub principal_registration_anchor: PrincipalRegistrationAnchor,
    pub registration_did_evidence_draft: arkret_wire::RegistrationDidEvidenceDraft,
    pub pcr_genesis_unit: PcrGenesisUnit,
    pub initial_session: InitialSessionGrantIntent,
}

impl PublishedIdentityRegistration {
    pub fn validate_against(&self, proof: &AccountRegistrationControlProof) -> Result<()> {
        proof.validate_shape()?;
        self.principal_registration_anchor.validate()?;
        self.registration_did_evidence_draft.validate_shape()?;
        self.pcr_genesis_unit.validate_ordered_envelopes()?;
        self.initial_session.validate()?;
        if self.initial_session.canonical_request_digest()? != proof.initial_session_request_digest
            || self
                .initial_session
                .session_public_key
                .thumbprint_sha256()?
                != proof.dpop_jkt
            || self.identity_creation_lease_id != proof.identity_creation_lease_id
            || self.lease_fence != proof.lease_fence
            || &self.did != self.principal_registration_anchor.did()
            || self.did != proof.did
            || self.registration_did_evidence_draft.principal_id != proof.principal_id
            || self.registration_did_evidence_draft.did != self.did
            || self.registration_did_evidence_draft.version_id != proof.did_version_id
            || self.registration_did_evidence_draft.method_history_head
                != self
                    .principal_registration_anchor
                    .declared_method_history_head()?
                    .as_str()
            || self.registration_did_evidence_draft.control_key_digest != proof.control_key_digest
            || project_did_to_core_id(&self.did)?.as_str() != proof.principal_id.as_str()
            || self.principal_registration_anchor.canonical_digest()?
                != proof.registration_anchor_digest
            || self
                .pcr_genesis_unit
                .create()
                .actor_id
                .signing_principal_id()
                != Some(&proof.principal_id)
            || self.pcr_genesis_unit.create().require_realm_id()? != proof.pcr_realm_id
            || Hash::new(canonical::canonical_sha256(
                &self.pcr_genesis_unit.create().payload,
            )?)? != proof.realm_create_payload_digest
            || Hash::new(canonical::canonical_sha256(
                &self.pcr_genesis_unit.founding_authorize().payload,
            )?)? != proof.founding_authorize_payload_digest
        {
            return Err(WireError::Protocol(
                "published account initialization does not match its control proof".to_owned(),
            ));
        }
        let descriptor_device_id = self
            .pcr_genesis_unit
            .create()
            .payload
            .get("object")
            .and_then(Value::as_object)
            .and_then(|object| object.get("founding_device_descriptor"))
            .and_then(Value::as_object)
            .and_then(|descriptor| descriptor.get("device_id"))
            .and_then(Value::as_str);
        if descriptor_device_id != Some(self.initial_session.device_id.as_str()) {
            return Err(WireError::Protocol(
                "initial session device_id does not match founding device descriptor".to_owned(),
            ));
        }
        Ok(())
    }
}

#[cfg_attr(feature = "openapi", derive(salvo_oapi::ToSchema))]
#[derive(Clone, Copy, Debug, Eq, PartialEq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum AccountBindingState {
    Bound,
}

#[cfg_attr(feature = "openapi", derive(salvo_oapi::ToSchema))]
#[derive(Clone, Copy, Debug, Eq, PartialEq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum AccountBindingKind {
    PublishedDid,
    IdentityCreation,
}

#[cfg_attr(feature = "openapi", derive(salvo_oapi::ToSchema))]
#[derive(Clone, Copy, Debug, Eq, PartialEq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum IdentityCreationOperationStatus {
    Accepted,
    Duplicate,
}

#[cfg_attr(feature = "openapi", derive(salvo_oapi::ToSchema))]
#[derive(Clone, Debug, PartialEq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct AccountBindingReceipt {
    pub binding_state: AccountBindingState,
    pub binding_kind: AccountBindingKind,
    pub account_authority_id: DidCoreId,
    pub account_subject: Hash,
    pub principal_id: DidCoreId,
    pub did: Did,
    pub did_version_id: String,
    pub control_key_digest: Hash,

    pub identity_creation_lease_id: String,

    pub lease_fence: u64,
    pub operation_status: IdentityCreationOperationStatus,
    pub registration_anchor_digest: Hash,
    #[serde(with = "arkret_canonical::serde_helpers::canonical_timestamp")]
    pub issued_at: Timestamp,
}

impl AccountBindingReceipt {
    /// An authenticated registration response is local to the issuing connection.
    pub fn validate_shape(&self) -> Result<()> {
        if self.identity_creation_lease_id.is_empty()
            || self.lease_fence == 0
            || self.did_version_id.is_empty()
            || project_did_to_core_id(&self.did)? != self.principal_id
            || (self.binding_kind == AccountBindingKind::PublishedDid
                && self.operation_status != IdentityCreationOperationStatus::Accepted)
        {
            return Err(WireError::Protocol(
                "invalid registration binding metadata".into(),
            ));
        }
        Ok(())
    }
}
