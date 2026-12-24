//! Closed account-device signer evidence used by `keys/query` and historical Event
//! producer verification. Authority forwarding uses a separately closed sibling.
//!
//! This is a sibling of the six-member `AuthenticatedSignerResolutionEvidence`,
//! never a fourth branch of that type. The origin retains this complete root;
//! client `keys/query` rows carry only its content address.

use arkret_canonical::canonical::{canonical_json_bytes, sha256_hex};
use arkret_models_crypto::RecoveredEndpointDeviceProjection;
use arkret_wire::{AccountId, DeviceId, EndpointAuthBundleEntry, SignerEvidenceRef, WireError};
use serde::{Deserialize, Serialize};

use crate::AuthenticatedServiceResolution;

impl AccountDeviceEventAuthorization {
    pub fn validate_for_attestation(
        &self,
        attestation: &arkret_models_crypto::EndpointLivenessAttestation,
    ) -> arkret_wire::Result<()> {
        if !self.forward_body_digest.as_str().starts_with("sha256:")
            || self.authorization_ref.event_id != attestation.device_authorize_event_id
            || !matches!(
                &self.authorization_ref.stream_ref,
                arkret_wire::StreamRef::Realm { .. }
            )
            || self.authorization_ref.stream_position > self.revision.stream_position
            || (self.authorization_ref.commit_id == self.revision.commit_id
                && self.authorization_ref.stream_position != self.revision.stream_position)
            || !arkret_wire::ProtocolTimeToleranceScenario::ContentFact
                .accepts_at(self.accepted_at, attestation.attested_at)
        {
            return Err(WireError::Protocol(
                "forward device event_authorization does not bind an exact covering original authorization source"
                    .into(),
            ));
        }
        Ok(())
    }
}

impl AccountDeviceSignerEvidence {
    /// Byte-local finite binding only. This is neither a verified C signature
    /// nor a current Device verdict; authority consumers must verify both.
    pub fn validate_owner_transfer_binding(
        &self,
        intent: &arkret_models_crypto::realm_owner_transfer::RealmOwnerTransferAcceptanceIntent,
        acceptance: &arkret_wire::DetachedObjectSignature,
    ) -> arkret_wire::Result<()> {
        intent.validate_acceptance(acceptance)?;
        let device = intent.successor_device(acceptance)?;
        self.validate_binding(intent.successor_account()?, &device)?;
        if canonical_json_bytes(self)?.len() > 65_536 {
            return Err(WireError::Protocol(
                "forwarded device evidence exceeds the canonical byte limit".into(),
            ));
        }
        if self
            .endpoint_liveness_attestation
            .owner_transfer_acceptance_intent_digest
            .as_ref()
            != Some(&intent.digest()?)
        {
            return Err(WireError::Protocol(
                "successor Device source is not bound to this owner-transfer intent".into(),
            ));
        }
        Ok(())
    }

    /// Check byte-local bindings that do not require the resolved [`EndpointAuthBundleEntry`].
    pub fn validate_binding(
        &self,
        account_id: &AccountId,
        _device_id: &DeviceId,
    ) -> arkret_wire::Result<()> {
        if self.service_resolution.service_id != account_id.station_id {
            return Err(WireError::Protocol(
                "account-device signer evidence has another origin Station".into(),
            ));
        }
        let method_did = self
            .endpoint_liveness_attestation
            .verification_method
            .as_str()
            .split_once('#')
            .and_then(|(did, fragment)| (!fragment.is_empty()).then_some(did))
            .ok_or_else(|| WireError::Protocol("attestation method has no fragment".into()))
            .and_then(|did| Ok(arkret_wire::Did::new(did.to_owned())?))?;
        if method_did != self.service_resolution.normalized_did_document.id
            || arkret_wire::project_did_to_core_id(&method_did)? != account_id.station_id
        {
            return Err(WireError::Protocol(
                "account-device signer evidence method has another controller".into(),
            ));
        }
        self.endpoint_liveness_attestation
            .validate_liveness_window(None)
    }

    /// Check byte-local bindings together with the resolved [`EndpointAuthBundleEntry`]
    /// and deterministically recover all 7 endpoint projection fields.
    pub fn validate_bundle_binding(
        &self,
        entry: &EndpointAuthBundleEntry,
        account_id: &AccountId,
        device_id: &DeviceId,
    ) -> arkret_wire::Result<RecoveredEndpointDeviceProjection> {
        self.validate_binding(account_id, device_id)?;
        let recovered = self
            .endpoint_liveness_attestation
            .recover_device_projection(entry)?;
        if &recovered.account_id != account_id || &recovered.device_id != device_id {
            return Err(WireError::Protocol(
                "account-device signer evidence bundle addresses another account or device".into(),
            ));
        }
        Ok(recovered)
    }

    /// Content address of the complete immutable root, including Service
    /// method-native evidence. The pruned `keys/query` projection is never a
    /// valid preimage.
    pub fn signer_evidence_ref(&self) -> arkret_wire::Result<SignerEvidenceRef> {
        let bytes = canonical_json_bytes(self)?;
        SignerEvidenceRef::new(format!("ak:signer_evidence:sha256:{}", sha256_hex(bytes)))
    }

    pub fn matches_ref(&self, reported: &SignerEvidenceRef) -> arkret_wire::Result<bool> {
        Ok(&self.signer_evidence_ref()? == reported)
    }
}

impl ForwardAccountDeviceSignerEvidence {
    /// Check byte-local bindings before consulting the resolved [`EndpointAuthBundleEntry`].
    pub fn validate_binding(
        &self,
        account_id: &AccountId,
        _device_id: &DeviceId,
        resolutions: &[AuthenticatedServiceResolution],
    ) -> arkret_wire::Result<()> {
        if self
            .endpoint_liveness_attestation
            .owner_transfer_acceptance_intent_digest
            .is_some()
        {
            return Err(WireError::Protocol(
                "forward_account_device_signer_evidence forbids owner_transfer_acceptance_intent_digest"
                    .into(),
            ));
        }
        self.event_authorization
            .validate_for_attestation(&self.endpoint_liveness_attestation)?;
        let resolution = resolutions
            .get(self.service_resolution_index as usize)
            .ok_or_else(|| WireError::Protocol("missing forwarded service resolution".into()))?;
        if resolution.service_id != account_id.station_id {
            return Err(WireError::Protocol(
                "account-device signer evidence has another origin Station".into(),
            ));
        }
        let method_did = self
            .endpoint_liveness_attestation
            .verification_method
            .as_str()
            .split_once('#')
            .and_then(|(did, fragment)| (!fragment.is_empty()).then_some(did))
            .ok_or_else(|| WireError::Protocol("attestation method has no fragment".into()))
            .and_then(|did| Ok(arkret_wire::Did::new(did.to_owned())?))?;
        if method_did != resolution.normalized_did_document.id
            || arkret_wire::project_did_to_core_id(&method_did)? != account_id.station_id
        {
            return Err(WireError::Protocol(
                "account-device signer evidence method has another controller".into(),
            ));
        }
        self.endpoint_liveness_attestation
            .validate_liveness_window(None)
    }

    /// Check byte-local bindings together with the resolved [`EndpointAuthBundleEntry`]
    /// and deterministically recover all 7 endpoint projection fields.
    pub fn validate_bundle_binding(
        &self,
        entry: &EndpointAuthBundleEntry,
        account_id: &AccountId,
        device_id: &DeviceId,
        resolutions: &[AuthenticatedServiceResolution],
    ) -> arkret_wire::Result<RecoveredEndpointDeviceProjection> {
        self.validate_binding(account_id, device_id, resolutions)?;
        let recovered = self
            .endpoint_liveness_attestation
            .recover_device_projection(entry)?;
        if &recovered.account_id != account_id || &recovered.device_id != device_id {
            return Err(WireError::Protocol(
                "forward account-device signer evidence bundle addresses another account or device"
                    .into(),
            ));
        }
        Ok(recovered)
    }
}

#[cfg(test)]
mod tests {
    use arkret_models_crypto::EndpointLivenessAttestation;
    use arkret_wire::{Base64UrlString, Did, DidCoreId, DidUrl, EventId};
    use serde_json::json;
    use sha2::{Digest as _, Sha256};

    use super::*;
    use crate::{
        DidBindingEvidenceKind, DidBindingEvidenceReceipt, ResolutionMethodEvidenceBoundary,
        ResolutionMethodHistoryEvidence, W3cDidDocument, normalized_did_document_digest,
    };

    fn evidence() -> (AccountId, DeviceId, AccountDeviceSignerEvidence) {
        let did = Did::new("did:web:station.example").unwrap();
        let document: W3cDidDocument = serde_json::from_value(json!({
            "id": did,
            "verificationMethod": [],
            "service": [{
                "id": "did:web:station.example#service",
                "type": "ArkretService",
                "service_kind": "station",
                "serviceEndpoint": "https://station.example/"
            }]
        }))
        .unwrap();
        let digest = normalized_did_document_digest(&document).unwrap();
        let version = format!(
            "synthetic-jcs-sha256:{}",
            digest.as_str().trim_start_matches("sha256:")
        );
        let at = arkret_canonical::Timestamp::from_utc_calendar(2026, 9, 24, 0, 0, 0).unwrap();
        let account_id = AccountId::new(
            DidCoreId::new("ak:did_core:webvh:z6mkfixture").unwrap(),
            arkret_wire::project_did_to_core_id(&did).unwrap(),
        );
        let device_id = DeviceId::new("ak:device:0196419b-0000-7000-8000-000000000001").unwrap();
        let root = AccountDeviceSignerEvidence {
            endpoint_liveness_attestation: EndpointLivenessAttestation {
                endpoint_bundle_id: arkret_wire::EndpointAuthBundleId::new(format!(
                    "ak:endpoint_bundle:sha256:{}",
                    "b".repeat(64)
                ))
                .unwrap(),
                device_authorize_event_id: EventId::new(
                    "ak:event:AfAnsJqSlM9bHVI7P1QBMOEW3p5P1PNQu7BBMpiSnD_e",
                )
                .unwrap(),
                attested_at: at,
                expires_at: at + jiff::SignedDuration::from_secs(30),
                owner_transfer_acceptance_intent_digest: None,
                verification_method: DidUrl::new("did:web:station.example#signing-1").unwrap(),
                signature: Base64UrlString::new("A".repeat(86)).unwrap(),
            },
            service_resolution: AuthenticatedServiceResolution {
                service_id: arkret_wire::project_did_to_core_id(&did).unwrap(),
                service_kind: "station".to_owned(),
                method_history_evidence: ResolutionMethodHistoryEvidence::DidWebDocument {
                    boundary: ResolutionMethodEvidenceBoundary {
                        from_method_history_head: digest.to_string(),
                        to_method_history_head: digest.to_string(),
                        from_version_id: version.clone(),
                        to_version_id: version,
                    },
                    evidence: DidBindingEvidenceReceipt {
                        kind: DidBindingEvidenceKind::AkDidBindingEvidenceV1,
                        method: "web".to_owned(),
                        document_digest: digest,
                        method_proofs: vec![],
                    },
                },
                normalized_did_document: document.try_into().unwrap(),
            },
        };
        (account_id, device_id, root)
    }

    #[test]
    fn complete_root_is_content_addressed_and_byte_local_bindings_fail_closed() {
        let (account_id, device_id, root) = evidence();
        root.validate_binding(&account_id, &device_id).unwrap();
        let reference = root.signer_evidence_ref().unwrap();
        let bytes = canonical_json_bytes(&root).unwrap();
        let digest = Sha256::digest(bytes);
        let lowercase_hex: String = digest.iter().map(|byte| format!("{byte:02x}")).collect();
        let expected = format!("ak:signer_evidence:sha256:{lowercase_hex}");
        assert_eq!(serde_json::to_value(&reference).unwrap(), json!(expected));
        assert!(root.matches_ref(&reference).unwrap());

        let mut changed = root.clone();
        changed.service_resolution.service_kind = "media".into();
        assert!(!changed.matches_ref(&reference).unwrap());

        changed = root.clone();
        changed.service_resolution.service_id =
            DidCoreId::new("ak:did_core:web:other.example").unwrap();
        assert!(changed.validate_binding(&account_id, &device_id).is_err());

        changed = root;
        changed.endpoint_liveness_attestation.expires_at += jiff::SignedDuration::from_secs(1);
        assert!(changed.validate_binding(&account_id, &device_id).is_err());
    }

    #[test]
    fn evidence_wire_is_closed_and_does_not_extend_asre() {
        let (_, _, root) = evidence();
        let mut value = serde_json::to_value(root).unwrap();
        let keys = value
            .as_object()
            .unwrap()
            .keys()
            .cloned()
            .collect::<Vec<_>>();
        assert_eq!(
            keys,
            ["endpoint_liveness_attestation", "service_resolution"]
        );
        value["authority_commit_id"] = json!("extra");
        assert!(serde_json::from_value::<AccountDeviceSignerEvidence>(value).is_err());
    }
}

include!("generated/account_device_signer_evidence_contracts.rs");
