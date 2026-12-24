//! Shared online authority proof family for high-risk material destruction.
//!
//! Exactly one closed branch — `recovery_unlock`, `device_quorum`, `did_root`
//! or `trusted_recovery_service` — discriminated by `kind`. Every branch reuses
//! the common detached proof leaf over the consuming operation's single
//! canonical intent transcript; an ordinary single current-device session proof
//! is deliberately not a branch of this family.

use arkret_wire::{Result, WireError};

/// The only registered consumer context in v1: active-series key backup tail
/// deletion.
pub const KEY_BACKUP_DELETE_PROOF_CONTEXT: &str =
    arkret_wire::ProofContextId::KEY_BACKUP_DELETE_PROOF_V1;

pub use crate::generated::high_risk_authority_proof::{
    HighRiskAuthorityProof, HighRiskDeviceQuorumProofBody, HighRiskDeviceQuorumSignature,
    HighRiskDidRootProofBody, HighRiskRecoveryUnlockProofBody,
    HighRiskTrustedRecoveryServiceProofBody,
};

impl HighRiskAuthorityProof {
    pub fn authority_branch(&self) -> &'static str {
        match self {
            Self::RecoveryUnlock(_) => "recovery_unlock",
            Self::DeviceQuorum(_) => "device_quorum",
            Self::DidRoot(_) => "did_root",
            Self::TrustedRecoveryService(_) => "trusted_recovery_service",
        }
    }

    pub fn validate_shape(&self) -> Result<()> {
        match self {
            Self::RecoveryUnlock(body) => body.proof.validate(),
            Self::DeviceQuorum(body) => {
                if body.min_device_count < 2 {
                    return Err(WireError::Protocol(
                        "high-risk device quorum min_device_count is at least two".to_owned(),
                    ));
                }
                if body.signatures.is_empty() {
                    return Err(WireError::Protocol(
                        "high-risk device quorum carries at least one signature".to_owned(),
                    ));
                }
                for signature in &body.signatures {
                    signature.proof.validate()?;
                }
                Ok(())
            }
            Self::DidRoot(body) => body.proof.validate(),
            Self::TrustedRecoveryService(body) => {
                body.initiating_device_proof.validate()?;
                body.recovery_service_proof.validate()
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use serde_json::json;

    use super::*;

    const SESSION_ID: &str = "ak:recovery_session:0198ff00-0000-7000-8000-00000000000c";
    const DEVICE_ID: &str = "ak:device:0198ff00-0000-7000-8000-00000000000a";

    fn payload_proof_value() -> serde_json::Value {
        json!({
            "verification_method": "did:webvh:z6mkfixture:alice.example#device-1",
            "payload_digest": format!("sha256:{}", "ab".repeat(32)),
            "created_at": "2026-08-01T00:00:00.000Z",
            "signature": "A".repeat(86)
        })
    }

    #[test]
    fn backup_delete_reuses_exact_shared_authority_family_without_legacy_branches() {
        let proof = payload_proof_value();
        let branches = [
            json!({"kind":"recovery_unlock","proof":proof}),
            json!({"kind":"device_quorum","min_device_count":2,"signatures":[{"device_id":DEVICE_ID,"proof":proof}]}),
            json!({"kind":"did_root","proof":proof}),
            json!({"kind":"trusted_recovery_service","recovery_service_id":"ak:did_core:web:recovery.example","initiating_device_proof":proof,"recovery_service_proof":proof}),
        ];
        for branch in branches {
            let value = json!({"request_id":"ak:request:01964137-0000-7000-8000-000000000001","backup_id":"ak:backup:0196419b-0000-7000-8000-000000000001","challenge_token":"BBBBBBBBBBBBBBBBBBBBBB","proof":branch});
            let request: crate::KeysBackupsEraseRequestBody =
                serde_json::from_value(value.clone()).unwrap();
            request.validate().unwrap();
            assert_eq!(serde_json::to_value(request).unwrap(), value);
        }
        for branch in [
            json!({"kind":"current_device","proof":proof}),
            json!({"kind":"recovery_session","recovery_session_id":SESSION_ID,"proof":proof}),
            json!({"kind":"recovery_unlock","recovery_session_id":SESSION_ID,"proof":proof}),
            json!({"kind":"trusted_recovery_service","recovery_service_id":"ak:did_core:web:recovery.example","recovery_session_id":SESSION_ID,"proof":proof}),
        ] {
            assert!(serde_json::from_value::<crate::KeysBackupsEraseRequestBody>(json!({"request_id":"ak:request:01964137-0000-7000-8000-000000000001","backup_id":"ak:backup:0196419b-0000-7000-8000-000000000001","challenge_token":"BBBBBBBBBBBBBBBBBBBBBB","proof":branch})).is_err());
        }
    }

    #[test]
    fn recovery_unlock_and_did_root_branches_round_trip_and_are_closed() {
        for kind in ["recovery_unlock", "did_root"] {
            let value = json!({
                "kind": kind,
                "proof": payload_proof_value()
            });
            let parsed: HighRiskAuthorityProof =
                serde_json::from_value(value.clone()).expect("closed branch");
            parsed.validate_shape().expect("valid proof");
            assert_eq!(parsed.authority_branch(), kind);
            assert_eq!(serde_json::to_value(&parsed).unwrap(), value);

            let mut missing = value;
            missing.as_object_mut().unwrap().remove("proof");
            assert!(serde_json::from_value::<HighRiskAuthorityProof>(missing).is_err());
        }
    }

    #[test]
    fn device_quorum_branch_enforces_its_threshold_floor() {
        let value = json!({
            "kind": "device_quorum",
            "min_device_count": 2,
            "signatures": [{"device_id": DEVICE_ID, "proof": payload_proof_value()}]
        });
        let parsed: HighRiskAuthorityProof =
            serde_json::from_value(value.clone()).expect("closed branch");
        parsed
            .validate_shape()
            .expect("schema floor is one signature");
        assert_eq!(serde_json::to_value(&parsed).unwrap(), value);

        let mut below_floor = value.clone();
        below_floor["min_device_count"] = json!(1);
        let parsed: HighRiskAuthorityProof =
            serde_json::from_value(below_floor).expect("shape parses");
        assert!(parsed.validate_shape().is_err());

        let mut missing = value;
        missing.as_object_mut().unwrap().remove("signatures");
        assert!(serde_json::from_value::<HighRiskAuthorityProof>(missing).is_err());
    }

    #[test]
    fn trusted_recovery_service_branch_requires_dual_proofs() {
        let value = json!({
            "kind": "trusted_recovery_service",
            "recovery_service_id": "ak:did_core:web:recovery.example",
            "initiating_device_proof": payload_proof_value(),
            "recovery_service_proof": payload_proof_value()
        });
        let parsed: HighRiskAuthorityProof =
            serde_json::from_value(value.clone()).expect("closed branch");
        parsed.validate_shape().expect("valid proof");
        assert_eq!(serde_json::to_value(&parsed).unwrap(), value);

        for field in [
            "recovery_service_id",
            "initiating_device_proof",
            "recovery_service_proof",
        ] {
            let mut missing = value.clone();
            missing.as_object_mut().unwrap().remove(field);
            assert!(serde_json::from_value::<HighRiskAuthorityProof>(missing).is_err());
        }
    }
}
