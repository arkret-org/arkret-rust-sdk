//! Verification for private import of a pre-signed membership compensation delegation.
use arkret_signatures::{Ed25519DetachedJwsVerifier, PublicKeyMaterial};
use arkret_wire::{EventAdmissionSubmission, WireError};
use chrono::{DateTime, Utc};

/// Check the original author before a custodian first acknowledges the private original.
/// The custodian authenticates C’s receipt, binds its own role, and durably compares the slot.
pub fn verify_mls_join_delegation_author(
    submission: &EventAdmissionSubmission,
    author_key: &[u8; 32],
    now: DateTime<Utc>,
) -> Result<(), WireError> {
    submission.validate()?;
    let required = || {
        WireError::Protocol(
            "private import needs the original one-use membership submission".into(),
        )
    };
    let receipt = submission
        .mls_join_admission_receipt
        .as_deref()
        .ok_or_else(required)?;
    let delegation = submission
        .membership_compensation_delegation
        .as_deref()
        .ok_or_else(required)?;
    let event = &submission.event;
    let producer = event.account_device_producer()?.ok_or_else(required)?;
    let proof = event.producer_proof.as_ref().ok_or_else(required)?;
    if !proof
        .verification_method
        .binds_device(&producer.account_id.principal_id, &producer.device_id)
        || event.actor_id.as_account_id() != Some(&producer.account_id)
        || now < receipt.issued_at
        || now >= delegation.core.expires_at
    {
        return Err(WireError::Protocol(
            "private import differs from the original author or reservation window".into(),
        ));
    }
    // Verify the already frozen producer proof with the same key used for this delegation.
    // The governance admission transaction checks the author's actual authorization.
    let key = PublicKeyMaterial::Ed25519Raw {
        bytes: author_key.to_vec(),
    };
    arkret_identity::VerifiedProducerEvent::verify(
        event.clone(),
        &arkret_identity::ProducerVerificationContext {
            actor: event.actor_id.clone(),
            verification_method: proof.verification_method.clone(),
            public_key: key.clone(),
            digest_suite: event.event_id.digest_suite_code().digest_suite(),
        },
    )
    .map_err(|e| WireError::Protocol(e.to_string()))?;
    Ed25519DetachedJwsVerifier::new()
        .verify_detached_jws(&delegation.proof.jws, &delegation.signing_bytes()?, &key)
        .map_err(|e| WireError::Protocol(e.to_string()))
}

/// Local custody acknowledgement exchanged over the original authenticated channel.
#[derive(Clone, Debug, Eq, PartialEq, serde::Deserialize, serde::Serialize)]
#[serde(deny_unknown_fields)]
pub struct JoinDelegationAcknowledgement {
    pub admission_id: String,
    pub signed_original_digest: arkret_wire::Hash,
}

impl JoinDelegationAcknowledgement {
    pub fn for_original(
        delegation: &arkret_wire::MembershipCompensationDelegation,
    ) -> Result<Self, WireError> {
        Ok(Self {
            admission_id: delegation.core.admission_id.to_string(),
            signed_original_digest: arkret_wire::Hash::new(arkret_canonical::canonical_sha256(
                delegation,
            )?)?,
        })
    }
}

/// The executor identity is taken from its own authenticated runtime.
pub struct JoinDelegationExecutor<'a> {
    pub actor: &'a arkret_wire::ActorId,
    pub station: &'a arkret_wire::DidCoreId,
    pub method: &'a arkret_wire::DidUrl,
}

impl JoinDelegationExecutor<'_> {
    fn is_designated(&self, core: &arkret_wire::MembershipCompensationDelegationCore) -> bool {
        &core.executor_id == self.actor
            && &core.executor_service_id == self.station
            && &core.verification_method == self.method
    }

    fn slot(&self, issuer: &arkret_wire::DidCoreId, admission: &str) -> Result<String, WireError> {
        let key = arkret_canonical::canonical_sha256(&(
            self.actor,
            self.station,
            self.method,
            issuer,
            admission,
        ))?;
        Ok(format!("arkret:mls:join-delegation:{key}"))
    }

    pub fn recover(
        &self,
        store: &dyn arkret_keystore::KeyStore,
        issuer: &arkret_wire::DidCoreId,
        admission: &str,
    ) -> Result<Option<EventAdmissionSubmission>, WireError> {
        match store.load(&self.slot(issuer, admission)?) {
            Ok(bytes) => {
                let saved: EventAdmissionSubmission = serde_json::from_slice(bytes.as_slice())?;
                saved.validate()?;
                let same_slot =
                    saved
                        .mls_join_admission_receipt
                        .as_deref()
                        .is_some_and(|receipt| {
                            let slot = &receipt.commitment.reservation;
                            &slot.issuer_station_id == issuer && slot.admission_id == admission
                        });
                if !same_slot
                    || !saved
                        .membership_compensation_delegation
                        .as_deref()
                        .is_some_and(|delegation| self.is_designated(&delegation.core))
                {
                    return Err(WireError::Protocol(
                        "durable delegation belongs to another executor or admission".into(),
                    ));
                }
                Ok(Some(saved))
            }
            Err(arkret_keystore::KeyStoreError::NotFound { .. }) => Ok(None),
            Err(e) => Err(WireError::Protocol(e.to_string())),
        }
    }

    /// Remember a single private original across process loss. Exact recovery is possible
    /// after the receipt expires and never authorizes executing the compensation by itself.
    pub fn import(
        &self,
        store: &dyn arkret_keystore::KeyStore,
        submission: &EventAdmissionSubmission,
        issuer_history: &arkret_models_identity::AuthenticatedServiceResolution,
        author_key: &[u8; 32],
        now: DateTime<Utc>,
    ) -> Result<JoinDelegationAcknowledgement, WireError> {
        submission.validate()?;
        let missing = || {
            WireError::Protocol(
                "executor import requires the original conditional delegation and receipt".into(),
            )
        };
        let receipt = submission
            .mls_join_admission_receipt
            .as_deref()
            .ok_or_else(missing)?;
        let delegation = submission
            .membership_compensation_delegation
            .as_deref()
            .ok_or_else(missing)?;
        let core = &delegation.core;
        if !self.is_designated(core) {
            return Err(WireError::Protocol(
                "private import addressed to a different executor".into(),
            ));
        }
        let ack = JoinDelegationAcknowledgement::for_original(delegation)?;
        // Approval tickets are independent of custody and remain with the author.
        let mut custody = submission.clone();
        custody.approval_signatures = None;
        let bytes = arkret_canonical::canonical_json_bytes(&custody)?;
        let issuer = &receipt.commitment.reservation.issuer_station_id;
        let slot = self.slot(issuer, &ack.admission_id)?;
        let compare = |saved: arkret_keystore::KeyBytes| {
            if saved.as_slice() == bytes.as_slice() {
                Ok(ack.clone())
            } else {
                Err(WireError::Protocol(
                    "another original occupies this executor reservation".into(),
                ))
            }
        };
        match store.load(&slot) {
            Ok(saved) => return compare(saved),
            Err(arkret_keystore::KeyStoreError::NotFound { .. }) => {}
            Err(e) => return Err(WireError::Protocol(e.to_string())),
        }
        crate::verify_mls_join_receipt_signature(receipt, issuer_history)?;
        verify_mls_join_delegation_author(submission, author_key, now)?;
        if store
            .compare_exchange(&slot, None, &bytes)
            .map_err(|e| WireError::Protocol(e.to_string()))?
        {
            return Ok(ack);
        }
        compare(
            store
                .load(&slot)
                .map_err(|e| WireError::Protocol(e.to_string()))?,
        )
    }
}

/// Call after obtaining each acknowledgement from its designated authenticated recipient.
pub fn confirm_join_delegation_custody(
    submission: &EventAdmissionSubmission,
    station: &JoinDelegationAcknowledgement,
    executor: &JoinDelegationAcknowledgement,
) -> Result<(), WireError> {
    submission.validate()?;
    let delegation = submission
        .membership_compensation_delegation
        .as_deref()
        .ok_or_else(|| WireError::Protocol("missing conditional delegation".into()))?;
    let expected = JoinDelegationAcknowledgement::for_original(delegation)?;
    if station != &expected || executor != &expected {
        return Err(WireError::Protocol(
            "both custodians must acknowledge the original delegation".into(),
        ));
    }
    Ok(())
}

/// First publication from the author after the two independent private deliveries.
#[cfg(feature = "client")]
pub async fn submit_reserved_membership(
    client: &arkret_http_client::Client,
    submission: &arkret_identity::VerifiedSubmission<EventAdmissionSubmission>,
    station: &JoinDelegationAcknowledgement,
    executor: &JoinDelegationAcknowledgement,
) -> arkret_http_client::Result<arkret_wire::AuthoritySubmitResponseBody> {
    confirm_join_delegation_custody(submission.wire(), station, executor)?;
    client.submit_event(submission).await
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn private_custody_authenticates_the_signed_original_and_both_acknowledgements() {
        let data = arkret_schema_conformance::spec_json_artifact(
            "fixtures/mls-roster-authority-fixture.json",
        )
        .unwrap();
        let ordinary = &data["post_join_allocation"];
        let delegation = serde_json::from_value(ordinary["delegation"].clone()).unwrap();
        let mut receipt: arkret_wire::MlsJoinAdmissionReceipt =
            serde_json::from_value(ordinary["claim"]["mls_join_admission_receipt"].clone())
                .unwrap();
        let now = receipt.issued_at;
        let end = receipt.commitment.reservation.expires_at;
        let mut submit = EventAdmissionSubmission::new(
            serde_json::from_value(data["reserved_member_event"].clone()).unwrap(),
        );
        let ack = JoinDelegationAcknowledgement::for_original(&delegation).unwrap();
        assert_eq!(
            ack.signed_original_digest.as_str(),
            ordinary["private_delegation_delivery"]["signed_original_digest"]
                .as_str()
                .unwrap()
        );
        let author: [u8; 32] = arkret_canonical::base64url_decode(
            data["reservation_lookup"]["response"]["reservation_check"]["public_key_base64url"]
                .as_str()
                .unwrap(),
        )
        .unwrap()
        .try_into()
        .unwrap();
        // The formal vector is signed by a published test key. Check its actual
        // signature, then require the production import to refuse that key.
        Ed25519DetachedJwsVerifier::new()
            .verify_detached_jws(
                &delegation.proof.jws,
                &delegation.signing_bytes().unwrap(),
                &PublicKeyMaterial::Ed25519Raw {
                    bytes: author.to_vec(),
                },
            )
            .unwrap();
        receipt.commitment.reservation.join_event_envelope_digest =
            arkret_wire::Hash::new(arkret_canonical::canonical_sha256(&submit.event).unwrap())
                .unwrap();
        let mut delegation = delegation;
        delegation.core.reservation_digest = Some(
            arkret_wire::Hash::new(
                arkret_canonical::canonical_sha256(&receipt.commitment.reservation).unwrap(),
            )
            .unwrap(),
        );
        delegation.delegation_id = arkret_wire::MembershipCompensationDelegationRef::new(format!(
            "ak:membership_compensation_delegation:{}",
            arkret_canonical::canonical_sha256(&delegation.core).unwrap()
        ))
        .unwrap();
        let ack = JoinDelegationAcknowledgement::for_original(&delegation).unwrap();
        submit.mls_join_admission_receipt = Some(Box::new(receipt));
        submit.membership_compensation_delegation = Some(Box::new(delegation));
        assert!(
            verify_mls_join_delegation_author(&submit, &author, now)
                .unwrap_err()
                .to_string()
                .contains("test_signing_material_denied")
        );
        assert!(verify_mls_join_delegation_author(&submit, &[0; 32], now).is_err());
        assert!(verify_mls_join_delegation_author(&submit, &author, end).is_err());
        confirm_join_delegation_custody(&submit, &ack, &ack).unwrap();
        let mut other = ack.clone();
        other.admission_id.push('0');
        assert!(confirm_join_delegation_custody(&submit, &ack, &other).is_err());
        assert!(confirm_join_delegation_custody(&submit, &other, &ack).is_err());
    }
}
