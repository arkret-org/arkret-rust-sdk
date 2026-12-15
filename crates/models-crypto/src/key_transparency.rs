//! Key-transparency evidence wire shapes (`ak.schema.key_transparency.v1`):
//! log head, inclusion/consistency proofs, and witness signatures.

use arkret_canonical::{canonical_json_bytes, sha256_bytes_from_slices};
use arkret_wire::{AccountId, DidCoreId, DidUrl, Result, WireError};
use serde::{Deserialize, Serialize};

#[cfg_attr(feature = "openapi", derive(salvo_oapi::ToSchema))]
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct KeyTransparencyEvidence {
    pub schema: String,
    pub log_id: DidCoreId,
    pub subject: KeyTransparencySubject,
    pub key_material_digest: String,
    pub log_head: TransparencyLogHead,
    pub inclusion_proof: TransparencyInclusionProof,
    pub consistency_proof: TransparencyConsistencyProof,
    pub witness_signatures: Vec<TransparencyWitnessSignature>,
}

#[cfg_attr(feature = "openapi", derive(salvo_oapi::ToSchema))]
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "kind", rename_all = "snake_case", deny_unknown_fields)]
pub enum KeyTransparencySubject {
    Account { account_id: AccountId },
    DidHistory { principal_id: DidCoreId },
}

impl KeyTransparencyEvidence {
    /// Checks inclusion of the caller's exact subject and key material in this head.
    /// The caller separately authenticates the head and checks log consistency.
    pub fn verify_inclusion(
        &self,
        expected_subject: &KeyTransparencySubject,
        expected_key_material_digest: &str,
    ) -> Result<()> {
        if &self.subject != expected_subject
            || self.key_material_digest != expected_key_material_digest
        {
            return Err(WireError::Protocol(
                "key transparency subject or material differs".into(),
            ));
        }
        if matches!(expected_subject, KeyTransparencySubject::DidHistory { principal_id }
            if !principal_id.as_str().starts_with("ak:did_core:webvh:"))
        {
            return Err(WireError::Protocol(
                "key transparency DID history requires did:webvh".into(),
            ));
        }
        let proof = &self.inclusion_proof;
        if proof.leaf_count != self.log_head.leaf_count
            || proof.leaf_index >= proof.leaf_count
            || proof.audit_path.len() > 64
        {
            return Err(WireError::Protocol(
                "invalid key transparency inclusion coordinates".into(),
            ));
        }
        let leaf = canonical_json_bytes(&serde_json::json!({
            "subject": self.subject,
            "key_material_digest": self.key_material_digest,
        }))?;
        let mut hash = sha256_bytes_from_slices(&[&[0], b"ak.key_transparency_leaf.v1\n", &leaf]);
        let mut index = proof.leaf_index;
        let mut last = proof.leaf_count - 1;
        for sibling in &proof.audit_path {
            if last == 0 {
                return Err(WireError::Protocol(
                    "key transparency path has extra nodes".into(),
                ));
            }
            let sibling = decode_tree_digest(sibling)?;
            hash = if index % 2 == 1 || index == last {
                while index != 0 && index.is_multiple_of(2) {
                    index >>= 1;
                    last >>= 1;
                }
                sha256_bytes_from_slices(&[&[1], &sibling, &hash])
            } else {
                sha256_bytes_from_slices(&[&[1], &hash, &sibling])
            };
            index >>= 1;
            last >>= 1;
        }
        if last != 0 || hash != decode_tree_digest(&self.log_head.tree_root)? {
            return Err(WireError::Protocol(
                "key transparency inclusion does not reach the witnessed root".into(),
            ));
        }
        Ok(())
    }

    /// Returns the exact transcript verified with each authenticated witness key.
    pub fn log_head_signing_bytes(&self) -> Result<Vec<u8>> {
        let mut bytes = b"ak.key_transparency_log_head.v1\n".to_vec();
        bytes.extend(canonical_json_bytes(&serde_json::json!({
            "log_id": self.log_id,
            "log_head": self.log_head,
        }))?);
        Ok(bytes)
    }
}

fn decode_tree_digest(value: &str) -> Result<[u8; 32]> {
    let hex = value.strip_prefix("sha256:").filter(|part| {
        part.bytes()
            .all(|byte| byte.is_ascii_digit() || (b'a'..=b'f').contains(&byte))
    });
    let mut bytes = [0; 32];
    match hex {
        Some(hex) if hex::decode_to_slice(hex, &mut bytes).is_ok() => Ok(bytes),
        _ => Err(WireError::Protocol(
            "invalid key transparency tree digest".into(),
        )),
    }
}

#[cfg_attr(feature = "openapi", derive(salvo_oapi::ToSchema))]
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct TransparencyLogHead {
    pub leaf_count: u64,
    pub tree_root: String,
    pub issued_at: String,
}

#[cfg_attr(feature = "openapi", derive(salvo_oapi::ToSchema))]
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct TransparencyInclusionProof {
    pub leaf_index: u64,
    pub leaf_count: u64,
    pub audit_path: Vec<String>,
}

#[cfg_attr(feature = "openapi", derive(salvo_oapi::ToSchema))]
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct TransparencyConsistencyProof {
    pub from_leaf_count: u64,
    pub to_leaf_count: u64,
    pub audit_path: Vec<String>,
}

#[cfg_attr(feature = "openapi", derive(salvo_oapi::ToSchema))]
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct TransparencyWitnessSignature {
    pub witness_id: DidCoreId,
    pub verification_method: DidUrl,
    #[serde(deserialize_with = "deserialize_witness_signature")]
    pub signature: String,
}

fn deserialize_witness_signature<'de, D: serde::Deserializer<'de>>(
    deserializer: D,
) -> std::result::Result<String, D::Error> {
    let value = String::deserialize(deserializer)?;
    let valid = value.len() == 86
        && value
            .bytes()
            .take(85)
            .all(|byte| byte.is_ascii_alphanumeric() || byte == b'-' || byte == b'_')
        && value
            .as_bytes()
            .last()
            .is_some_and(|byte| b"AQgw".contains(byte));
    if !valid {
        return Err(serde::de::Error::custom(
            "expected a canonical unpadded Ed25519 witness signature",
        ));
    }
    Ok(value)
}
