//! Device identity receipt shapes.

use arkret_canonical::Timestamp;
use arkret_wire::{
    Audience, Did, DidCoreId, DidUrl, Hash, PayloadProof, ProofContextId, ReceiptId, Result,
    SchemaId, WireError, canonical, project_did_to_core_id,
};
use serde::{Deserialize, Serialize};
use serde_json::Value;

/// Counterpart for `spec/v1/artifacts/schemas/identity-receipt.schema.json`.
pub const IDENTITY_RECEIPT_PROOF_BINDING_CONTEXT: &str = ProofContextId::IDENTITY_RECEIPT_PROOF_V1;

fn verification_method_controller_core(verification_method: &DidUrl) -> Result<DidCoreId> {
    let controller = verification_method
        .as_str()
        .split_once('#')
        .map(|(controller, _)| controller)
        .ok_or_else(|| {
            WireError::Protocol("verification_method requires a DID URL fragment".to_owned())
        })?;
    project_did_to_core_id(&Did::new(controller)?).map_err(Into::into)
}

/// Issuer role in the DID registry consensus group.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
#[cfg_attr(feature = "openapi", derive(salvo_oapi::ToSchema))]
pub enum IdentityReceiptWitnessRole {
    Writer,
    Witness,
    Replica,
}

impl IdentityReceiptWitnessRole {
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Writer => "writer",
            Self::Witness => "witness",
            Self::Replica => "replica",
        }
    }
}

#[derive(Clone, Debug, PartialEq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct IdentityReceipt {
    pub schema: String,
    pub receipt_id: String,
    pub subject_did: Did,
    pub sequence: u64,
    pub accepted_entry_digest: Hash,
    pub registry_id: DidCoreId,
    pub witness_role: IdentityReceiptWitnessRole,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    #[serde(deserialize_with = "arkret_canonical::serde_helpers::deserialize_non_null_optional")]
    pub audience: Option<String>,
    #[serde(with = "arkret_wire::serde_helpers::canonical_timestamp")]
    pub created_at: Timestamp,
    pub signature: PayloadProof,
}

/// Shared signing input for the canonical registry receipt and its unsigned proof.
pub fn identity_receipt_proof_binding_bytes(
    registry_id: &DidCoreId,
    subject_did: &Did,
    proof: &arkret_wire::UnsignedPayloadProof,
) -> Result<Vec<u8>> {
    let mut object = serde_json::Map::new();
    object.insert(
        "context".to_owned(),
        Value::String(IDENTITY_RECEIPT_PROOF_BINDING_CONTEXT.to_owned()),
    );
    object.insert(
        "payload_digest".to_owned(),
        Value::String(proof.payload_digest.as_str().to_owned()),
    );
    object.insert(
        "registry_id".to_owned(),
        Value::String(registry_id.as_str().to_owned()),
    );
    object.insert(
        "subject_did".to_owned(),
        Value::String(subject_did.as_str().to_owned()),
    );
    object.insert(
        "verification_method".to_owned(),
        Value::String(proof.verification_method.as_str().to_owned()),
    );
    object.insert(
        "created_at".to_owned(),
        Value::String(canonical::format_timestamp_canonical(proof.created_at)),
    );
    if let Some(domain) = &proof.domain {
        object.insert("domain".to_owned(), Value::String(domain.clone()));
    }
    if let Some(audience) = &proof.audience {
        object.insert("audience".to_owned(), serde_json::to_value(audience)?);
    }
    arkret_wire::native_signing_bytes(
        IDENTITY_RECEIPT_PROOF_BINDING_CONTEXT,
        &Value::Object(object),
    )
}

impl IdentityReceipt {
    /// Check the byte-consensus commitment against a complete native entry.
    pub fn validate_accepted_entry(
        &self,
        did: &Did,
        sequence: u64,
        entry: &impl Serialize,
    ) -> Result<()> {
        if &self.subject_did != did
            || self.sequence != sequence
            || self.accepted_entry_digest.as_str() != canonical::canonical_sha256(entry)?
        {
            return Err(WireError::Protocol(
                "identity receipt does not commit to the exact accepted entry".to_owned(),
            ));
        }
        self.validate_proof_binding()
    }
    pub const SCHEMA: &'static str = SchemaId::IDENTITY_RECEIPT_V1;
    /// `sha256(canonical_json(receipt with signature omitted))`.
    pub fn payload_digest(&self) -> Result<Hash> {
        let value = canonical::unsigned_value(self, &["signature"])?;
        let bytes = canonical::canonical_json_value_bytes(&value)?;
        Ok(Hash::new(canonical::sha256_digest(&bytes))?)
    }

    /// Canonical domain-prefixed Ed25519 binding bytes defined by `identity-did.md`
    /// section 4.3.
    pub fn proof_binding_bytes(&self) -> Result<Vec<u8>> {
        identity_receipt_proof_binding_bytes(
            &self.registry_id,
            &self.subject_did,
            &self.signature.unsigned(),
        )
    }

    /// Validate the receipt body and the plaintext proof bindings before JWS
    /// verification with the registry service key.
    pub fn validate_proof_binding(&self) -> Result<()> {
        if !self.accepted_entry_digest.as_str().starts_with("sha256:") {
            return Err(WireError::Protocol(
                "accepted entry commitment requires SHA-256".to_owned(),
            ));
        }
        if self.schema != SchemaId::IDENTITY_RECEIPT_V1 {
            return Err(WireError::Protocol(format!(
                "identity receipt schema '{}' is not {schemaid_identity_receipt_v1}",
                self.schema,
                schemaid_identity_receipt_v1 = SchemaId::IDENTITY_RECEIPT_V1
            )));
        }
        ReceiptId::new(self.receipt_id.clone())?;
        if !matches!(self.witness_role.as_str(), "writer" | "witness" | "replica") {
            return Err(WireError::Protocol(
                "identity receipt witness_role is not registered".to_owned(),
            ));
        }
        self.signature.validate()?;
        if self.signature.created_at != self.created_at {
            return Err(WireError::Protocol(
                "identity receipt proof created_at must equal receipt created_at".to_owned(),
            ));
        }
        if verification_method_controller_core(&self.signature.verification_method)?
            != self.registry_id
        {
            return Err(WireError::Protocol(
                "identity receipt verification_method must be controlled by registry_id".to_owned(),
            ));
        }
        match (&self.audience, &self.signature.audience) {
            (None, None) => {}
            (Some(expected), Some(Audience::Single(actual))) if expected == actual => {}
            _ => {
                return Err(WireError::Protocol(
                    "identity receipt and proof audience must be the same single value".to_owned(),
                ));
            }
        }
        let expected_digest = self.payload_digest()?;
        if self
            .signature
            .payload_digest
            .as_ref()
            .is_some_and(|digest| digest != &expected_digest)
        {
            return Err(WireError::Protocol(
                "identity receipt payload_digest does not match canonical receipt bytes".to_owned(),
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
    fn identity_receipt_uses_non_event_payload_proof() {
        let receipt = json!({
            "schema": "ak.schema.identity_receipt.v1",
            "receipt_id": "ak:receipt:019a6aa0-0000-7000-8000-0000000000cc",
            "subject_did": "did:webvh:z6mkfixture:alice.example",
            "sequence": 1,
            "accepted_entry_digest":
                "sha256:aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa",
            "registry_id": "ak:did_core:webvh:z6mkfixture",
            "witness_role": "writer",
            "created_at": "2026-07-15T00:00:00.000Z",
            "signature": {
                "verification_method": "did:webvh:z6mkfixture:registry.example#service-key",
                "payload_digest":
                    "sha256:bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb",
                "created_at": "2026-07-15T00:00:00.000Z",
                "signature": "A".repeat(86)
            }
        });

        let parsed = serde_json::from_value::<IdentityReceipt>(receipt.clone())
            .expect("identity receipt must accept the generic non-Event proof shape");
        let serialized = serde_json::to_value(parsed).expect("identity receipt must serialize");
        assert_eq!(serialized, receipt);

        let mut event_proof = receipt;
        event_proof["signature"]["event_digest"] =
            event_proof["signature"]["payload_digest"].take();
        assert!(serde_json::from_value::<IdentityReceipt>(event_proof).is_err());
    }

    #[test]
    fn identity_receipt_binding_is_context_separated_and_closed() {
        let mut receipt: IdentityReceipt = serde_json::from_value(json!({
            "schema": "ak.schema.identity_receipt.v1",
            "receipt_id": "ak:receipt:019a6aa0-0000-7000-8000-0000000000cc",
            "subject_did": "did:webvh:z6mkfixture:alice.example",
            "sequence": 1,
            "accepted_entry_digest":
                "sha256:aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa",
            "registry_id": "ak:did_core:webvh:z6mkfixture",
            "witness_role": "writer",
            "created_at": "2026-07-15T00:00:00.000Z",
            "signature": {
                "verification_method": "did:webvh:z6mkfixture:registry.example#service-key",
                "payload_digest":
                    "sha256:bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb",
                "created_at": "2026-07-15T00:00:00.000Z",
                "signature": "A".repeat(86)
            }
        }))
        .unwrap();
        receipt.signature.payload_digest = Some(receipt.payload_digest().unwrap());
        receipt.validate_proof_binding().unwrap();
        let binding: Value = serde_json::from_slice(
            receipt
                .proof_binding_bytes()
                .unwrap()
                .strip_prefix(b"ak.identity_receipt_proof.v1\n")
                .unwrap(),
        )
        .unwrap();
        assert_eq!(binding["context"], IDENTITY_RECEIPT_PROOF_BINDING_CONTEXT);
        assert_eq!(binding["registry_id"], receipt.registry_id.as_str());
        assert_eq!(binding["subject_did"], receipt.subject_did.as_str());

        receipt.signature.created_at = "2026-07-15T00:00:01.000Z".parse().unwrap();
        assert!(receipt.validate_proof_binding().is_err());
    }
}
