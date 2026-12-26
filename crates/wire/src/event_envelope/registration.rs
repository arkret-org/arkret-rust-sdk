use super::*;

/// Client-authored registration evidence before the Account Authority assigns
/// the time of durable Station acceptance.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
#[cfg_attr(feature = "openapi", derive(salvo_oapi::ToSchema))]
pub struct RegistrationDidEvidenceDraft {
    pub principal_id: DidCoreId,
    pub did: Did,
    pub adapter_version: String,
    pub method_history_head: String,
    pub version_id: String,
    pub control_key_digest: Hash,
    pub method_evidence: DidBindingEvidenceReceipt,
    pub control_proof: crate::ProtocolSignature,
}

impl RegistrationDidEvidenceDraft {
    pub fn validate_shape(&self) -> Result<()> {
        validate_registration_did_evidence_fields(
            &self.principal_id,
            &self.did,
            &self.adapter_version,
            &self.method_history_head,
            &self.version_id,
            &self.method_evidence,
            &self.control_proof,
        )
    }

    pub fn method_evidence_digest(&self) -> Result<Hash> {
        self.validate_shape()?;
        Hash::new(canonical::canonical_sha256(&self.method_evidence)?).map_err(Into::into)
    }

    pub fn canonical_control_proof_signing_bytes(&self) -> Result<Vec<u8>> {
        self.validate_shape()?;
        let value = serde_json::json!({
            "context": crate::ProofContextId::REGISTRATION_DID_EVIDENCE_CONTROL_PROOF_V1,
            "principal_id": &self.principal_id,
            "did": &self.did,
            "adapter_version": &self.adapter_version,
            "method_history_head": &self.method_history_head,
            "version_id": &self.version_id,
            "control_key_digest": &self.control_key_digest,
            "method_evidence_digest": self.method_evidence_digest()?,
            "verification_method": &self.control_proof.verification_method,
            "created_at": canonical::format_timestamp_canonical(self.control_proof.created_at),
        });
        let mut bytes = crate::ProofContextId::REGISTRATION_DID_EVIDENCE_CONTROL_PROOF_V1
            .as_bytes()
            .to_vec();
        bytes.push(10);
        bytes.extend(canonical::canonical_json_bytes(&value)?);
        Ok(bytes)
    }

    /// Attach the original time of durable Station acceptance. That instant and
    /// `control_proof.created_at` come from independent Authority clocks, so
    /// their order is never compared.
    pub fn accept(self, accepted_at: Timestamp) -> Result<RegistrationDidEvidence> {
        self.validate_shape()?;
        let evidence = RegistrationDidEvidence {
            principal_id: self.principal_id,
            did: self.did,
            adapter_version: self.adapter_version,
            accepted_at,
            method_history_head: self.method_history_head,
            version_id: self.version_id,
            control_key_digest: self.control_key_digest,
            method_evidence: self.method_evidence,
            control_proof: self.control_proof,
        };
        evidence.validate_shape()?;
        Ok(evidence)
    }
}

/// Frozen DID evidence captured when this PCR registration was accepted.
/// It is historical input: verifiers must never replace it with a current DID
/// document or current method head.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(remote = "Self", deny_unknown_fields)]
#[cfg_attr(feature = "openapi", derive(salvo_oapi::ToSchema))]
pub struct RegistrationDidEvidence {
    pub principal_id: DidCoreId,
    pub did: Did,
    pub adapter_version: String,
    #[serde(with = "crate::serde_helpers::canonical_timestamp")]
    pub accepted_at: Timestamp,
    pub method_history_head: String,
    pub version_id: String,
    pub control_key_digest: Hash,
    pub method_evidence: DidBindingEvidenceReceipt,
    pub control_proof: crate::ProtocolSignature,
}

impl<'de> Deserialize<'de> for RegistrationDidEvidence {
    fn deserialize<D: serde::Deserializer<'de>>(
        deserializer: D,
    ) -> std::result::Result<Self, D::Error> {
        let evidence = Self::deserialize(deserializer)?;
        evidence
            .validate_shape()
            .map_err(serde::de::Error::custom)?;
        Ok(evidence)
    }
}
impl Serialize for RegistrationDidEvidence {
    fn serialize<S: serde::Serializer>(
        &self,
        serializer: S,
    ) -> std::result::Result<S::Ok, S::Error> {
        self.validate_shape().map_err(serde::ser::Error::custom)?;
        Self::serialize(self, serializer)
    }
}
impl RegistrationDidEvidence {
    pub fn validate_shape(&self) -> Result<()> {
        validate_registration_did_evidence_fields(
            &self.principal_id,
            &self.did,
            &self.adapter_version,
            &self.method_history_head,
            &self.version_id,
            &self.method_evidence,
            &self.control_proof,
        )
    }

    pub fn canonical_digest(&self) -> Result<Hash> {
        self.validate_shape()?;
        Hash::new(canonical::canonical_sha256(self)?).map_err(Into::into)
    }

    pub fn draft(&self) -> RegistrationDidEvidenceDraft {
        RegistrationDidEvidenceDraft {
            principal_id: self.principal_id.clone(),
            did: self.did.clone(),
            adapter_version: self.adapter_version.clone(),
            method_history_head: self.method_history_head.clone(),
            version_id: self.version_id.clone(),
            control_key_digest: self.control_key_digest.clone(),
            method_evidence: self.method_evidence.clone(),
            control_proof: self.control_proof.clone(),
        }
    }

    pub fn canonical_control_proof_signing_bytes(&self) -> Result<Vec<u8>> {
        self.draft().canonical_control_proof_signing_bytes()
    }
}

pub(super) fn validate_registration_did_evidence_fields(
    principal_id: &DidCoreId,
    did: &Did,
    adapter_version: &str,
    method_history_head: &str,
    version_id: &str,
    method_evidence: &DidBindingEvidenceReceipt,
    control_proof: &crate::ProtocolSignature,
) -> Result<()> {
    let controller = control_proof
        .verification_method
        .as_str()
        .split_once('#')
        .map(|(controller, _)| controller)
        .ok_or_else(|| {
            WireError::Protocol("registration control proof has no fragment".to_owned())
        })?;
    let mut witness_ids = BTreeSet::new();
    if did.method() != "webvh"
        || adapter_version != "did:webvh:1.0"
        || method_history_head.trim().is_empty()
        || version_id.trim().is_empty()
        || project_did_to_core_id(did)? != *principal_id
        || controller != did.as_str()
        || !crate::is_raw_ed25519_signature(&control_proof.signature)
        || method_evidence.method != did.method()
        || method_evidence.method_proofs.iter().any(|proof| {
            proof.history_head.is_empty()
                || proof
                    .witnesses
                    .windows(2)
                    .any(|pair| pair[0].witness_did.as_str() >= pair[1].witness_did.as_str())
                || proof
                    .witnesses
                    .iter()
                    .any(|witness| !witness_ids.insert(witness.witness_did.as_str().to_owned()))
        })
    {
        return Err(WireError::Protocol(
            "registration DID evidence shape or identity binding mismatch".to_owned(),
        ));
    }
    if method_evidence.method_proofs.len() != 1
        || method_evidence.method_proofs[0].history_head != method_history_head
    {
        return Err(WireError::Protocol(
            "registration DID evidence requires the exact WebVH method proof".to_owned(),
        ));
    }
    Ok(())
}
