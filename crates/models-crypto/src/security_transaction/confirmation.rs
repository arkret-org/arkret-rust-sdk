use super::*;

#[cfg_attr(feature = "openapi", derive(salvo_oapi::ToSchema))]
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum RecoveryAuthorityKind {
    PcrPolicy,
    DidRoot,
}

#[cfg_attr(feature = "openapi", derive(salvo_oapi::ToSchema))]
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum RecoveryProofKind {
    DidRoot,
    RecoveryUnlock,
    DeviceQuorum,
    TrustedRecoveryService,
}

#[cfg_attr(feature = "openapi", derive(salvo_oapi::ToSchema))]
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct RecoveryBackupUnlocked {
    pub backup_kind: crate::BackupKind,
    pub backup_id: BackupId,
    pub series_id: BackupSeriesId,
    pub ciphertext_digest: Hash,
}

#[cfg_attr(feature = "openapi", derive(salvo_oapi::ToSchema))]
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct RecoveryWelcomeRealmSummary {
    pub realm_id: RealmId,
    pub mls_group_id: MlsGroupId,
    #[serde(with = "arkret_canonical::serde_helpers::uint64_decimal")]
    #[cfg_attr(feature = "openapi", salvo(schema(value_type = String)))]
    pub epoch: u64,
}

#[cfg_attr(feature = "openapi", derive(salvo_oapi::ToSchema))]
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum RecoveryReceiptOutcome {
    Completed,
    Partial,
    AbortedByUser,
    PolicyDenied,
    EvidenceInsufficient,
    ServiceDefined,
}

#[cfg_attr(feature = "openapi", derive(salvo_oapi::ToSchema))]
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct RecoveryReceiptSignatureProof {
    pub verification_method: DidUrl,
    pub signature_algorithm: String,
    #[serde(with = "arkret_canonical::serde_helpers::signature_64")]
    pub signature: Base64UrlString,
}

#[cfg_attr(feature = "openapi", derive(salvo_oapi::ToSchema))]
#[derive(Clone, Debug, PartialEq, Serialize, Deserialize)]
pub struct RecoveryReceipt {
    pub schema: String,
    pub receipt_id: ReceiptId,
    pub transaction_id: TransactionId,
    pub account_id: AccountId,
    #[serde(with = "arkret_canonical::serde_helpers::canonical_timestamp")]
    pub expires_at: Timestamp,
    pub recovery_session_id: RecoverySessionId,
    pub session_grant_ref: SessionGrantRef,
    pub session_grant_cnf_jkt: Base64UrlString,
    pub policy_id: PolicyId,
    pub policy_revision: u64,
    pub trust_domain: TrustDomainId,
    pub new_device_id: DeviceId,
    pub identity_model: RecoveryIdentityModel,
    pub recovery_authority_kind: RecoveryAuthorityKind,
    pub previous_device_generation: u64,
    pub new_device_generation: u64,
    pub proof_summary: RecoveryProofSummary,
    pub recovery_unit: RecoveryUnit,
    pub unlocked_backups: Vec<RecoveryBackupUnlocked>,
    pub welcome_count: u64,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    #[serde(deserialize_with = "arkret_canonical::serde_helpers::deserialize_non_null_optional")]
    pub welcome_realm_summaries: Option<Vec<RecoveryWelcomeRealmSummary>>,
    pub outcome: RecoveryReceiptOutcome,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    #[serde(deserialize_with = "arkret_canonical::serde_helpers::deserialize_non_null_optional")]
    pub outcome_reason_code: Option<String>,
    #[serde(with = "arkret_canonical::serde_helpers::canonical_timestamp")]
    pub started_at: Timestamp,
    #[serde(with = "arkret_canonical::serde_helpers::canonical_timestamp")]
    pub completed_at: Timestamp,
    pub signature_proof: RecoveryReceiptSignatureProof,
    #[serde(default, flatten)]
    pub extensions: arkret_wire::XExtensionMap,
}

impl RecoveryReceipt {
    pub fn validate(&self) -> Result<()> {
        self.account_id.validate()?;
        if self.schema != SchemaId::RECOVERY_RECEIPT_V1
            || self.identity_model != RecoveryIdentityModel::PcrPolicy
            || self.recovery_authority_kind != RecoveryAuthorityKind::PcrPolicy
            || self.policy_revision == 0
            || self.completed_at < self.started_at
            || self.expires_at <= self.completed_at
            || self.signature_proof.signature_algorithm != "Ed25519"
            || !self
                .signature_proof
                .verification_method
                .as_str()
                .ends_with(&format!("#{}", self.new_device_id))
        {
            return protocol("recovery receipt has invalid closed binding, time or signer fields");
        }
        validate_generation_advance(self.previous_device_generation, self.new_device_generation)?;
        if (self.outcome == RecoveryReceiptOutcome::Completed) == self.outcome_reason_code.is_some()
        {
            return protocol("recovery receipt outcome summary is inconsistent");
        }
        for submission in &self.recovery_unit.events {
            submission.validate()?;
            if submission.approval_signatures.is_some() {
                return protocol("native PCR Recovery has no generic approval carrier");
            }
        }
        let [reanchor, authorize] = &self.recovery_unit.events;
        let (reanchor, authorize) = (&reanchor.event, &authorize.event);
        let actor = ActorId::account(self.account_id.clone());
        if reanchor.kind != EventKind::DeviceReanchor
            || authorize.kind != EventKind::DeviceAuthorize
            || reanchor.event_id == authorize.event_id
        {
            return protocol("Recovery unit requires its reanchor/authorize Event pair");
        }
        if reanchor.actor_id != actor
            || authorize.actor_id != actor
            || reanchor.scope_ref.as_realm_scope().is_none()
            || authorize.scope_ref != reanchor.scope_ref
        {
            return Err(reanchor_authority_mismatch(
                "Recovery Events select a different Account or PCR",
            ));
        }
        for event in [reanchor, authorize] {
            event.validate_for_submit_structural()?;
            event.verify_producer_proof_self_consistency(arkret_canonical::DigestSuite::Sha256)?;
            if unique_producer_signer(event)? != &self.signature_proof.verification_method {
                return protocol("Recovery producer proofs differ from the receipt candidate");
            }
        }
        let r = serde_json::to_value(&reanchor.payload)?;
        let a = serde_json::to_value(&authorize.payload)?;
        // Account identity is authenticated by both event actors above.
        if r["account_generation_certificate"].is_null()
            || r["account_generation_certificate"] != a["account_generation_certificate"]
            || r["recovery_authority_kind"] != "pcr_policy"
            || r["recovery_policy_id"] != serde_json::to_value(&self.policy_id)?
            || r["recovery_policy_revision"] != self.policy_revision
            || r["recovery_session_id"] != serde_json::to_value(&self.recovery_session_id)?
            || r["previous_device_generation"] != self.previous_device_generation
            || r["new_device_generation"] != self.new_device_generation
        {
            return Err(reanchor_authority_mismatch(
                "Re-anchor payload differs from receipt authority or generation",
            ));
        }
        if r["replacement_authorize_payload_digest"]
            != serde_json::to_value(digest_value(arkret_canonical::DigestSuite::Sha256, &a)?)?
            || a["device_id"] != serde_json::to_value(&self.new_device_id)?
            || a["authorized_by"] != serde_json::to_value(&self.account_id.principal_id)?
            || a["authorization_binding_kind"] != "pcr_recovery"
            || a["authorized_device_generation"] != self.new_device_generation
            || a["recovery_session_id"] != serde_json::to_value(&self.recovery_session_id)?
        {
            return protocol("Recovery native payloads do not bind the exact receipt intent");
        }
        validate_unique_recovery_artifacts(self)
    }

    /// Check a first submission against independently verified, frozen Session
    /// source. It does not manufacture current grant/policy authorization.
    pub fn validate_for_session(
        &self,
        session: &crate::RecoverySession,
        now: Timestamp,
    ) -> Result<()> {
        self.validate()?;
        session.validate_shape()?;
        if self.previous_device_generation != session.current_device_generation
            || session.realm_stream_head.stream_ref
                != (StreamRef::Realm {
                    realm_id: self.recovery_unit.events[0].event.require_realm_id()?,
                })
        {
            return Err(reanchor_authority_mismatch(
                "Re-anchor does not target the verified PCR or Device generation",
            ));
        }
        if session.state != crate::RecoverySessionState::Verified
            || session.transaction_id.is_some()
            || self.account_id != session.account_id
            || self.recovery_session_id != session.recovery_session_id
            || self.session_grant_ref != session.session_grant_ref
            || self.session_grant_cnf_jkt != session.session_grant_cnf_jkt
            || self.policy_id != session.policy_id
            || self.policy_revision != session.policy_revision
            || self.trust_domain != session.trust_domain
            || self.new_device_id != session.requesting_device_id
            || self.identity_model != session.identity_model
            || self.expires_at > session.expires_at
            || now >= self.expires_at
            || self.completed_at > now
            || session.proof_summary.as_ref().is_none_or(|proof| {
                proof.kind != self.proof_summary.kind
                    || proof.proof_digest != self.proof_summary.proof_digest
            })
            || self.recovery_unit.predecessor_ref != session.realm_stream_head.commit_id
            || serde_json::to_value(&self.recovery_unit.events[1].event.payload)?["device_public_key_did"]
                != serde_json::to_value(&session.requesting_device_public_key_did)?
        {
            return protocol(
                "Recovery receipt differs from the verified Session source or first-admission window",
            );
        }
        Ok(())
    }

    pub fn signature_transcript_bytes(&self) -> Result<Vec<u8>> {
        self.validate()?;
        let mut value = serde_json::to_value(self)?;
        value
            .as_object_mut()
            .ok_or_else(|| WireError::Protocol("receipt must be an object".into()))?
            .remove("signature_proof");
        let mut bytes = b"ak.identity.recovery_receipt.signature.v1\n".to_vec();
        bytes.extend(arkret_canonical::canonical_json_bytes(&value)?);
        Ok(bytes)
    }
    pub fn receipt_digest(&self) -> Result<Hash> {
        self.validate()?;
        digest_value(arkret_canonical::DigestSuite::Sha256, self)
    }
}

pub(super) fn reanchor_authority_mismatch(message: &str) -> WireError {
    WireError::ProtocolReason {
        code: arkret_wire::ErrorCode::FailedPrecondition,
        reason: arkret_wire::ReasonCode::DeviceReanchorAuthorityMismatch,
        message: message.to_owned(),
    }
}

pub(super) fn unique_producer_signer(event: &Event) -> Result<&DidUrl> {
    Ok(&event
        .producer_proof
        .as_ref()
        .ok_or_else(|| WireError::Protocol("Recovery Event requires producer_proof".into()))?
        .verification_method)
}

pub(super) fn validate_unique_recovery_artifacts(receipt: &RecoveryReceipt) -> Result<()> {
    let mut backups = HashSet::with_capacity(receipt.unlocked_backups.len());
    if !receipt
        .unlocked_backups
        .iter()
        .all(|backup| backups.insert((&backup.backup_kind, &backup.backup_id)))
    {
        return protocol("recovery receipt unlocked_backups must be unique");
    }
    if let Some(summaries) = &receipt.welcome_realm_summaries {
        let mut groups = HashSet::with_capacity(summaries.len());
        if !summaries
            .iter()
            .all(|summary| groups.insert((&summary.realm_id, &summary.mls_group_id, summary.epoch)))
        {
            return protocol("recovery receipt Welcome summaries must be unique");
        }
    }
    Ok(())
}

pub(super) fn validate_generation_advance(previous: u64, outcome: u64) -> Result<()> {
    if previous == 0
        || previous >= 9_007_199_254_740_991
        || previous.checked_add(1) != Some(outcome)
    {
        return protocol("PCR generation refs require a positive monotonic advance");
    }
    Ok(())
}

pub(super) fn valid_reason_code(value: &str) -> bool {
    let mut chars = value.chars();
    matches!(chars.next(), Some(first) if first.is_ascii_lowercase())
        && value.len() <= 64
        && chars.all(|ch| ch.is_ascii_lowercase() || ch.is_ascii_digit() || ch == '_')
}

pub(super) fn require_sha256(name: &str, digest: &Hash) -> Result<()> {
    if !matches!(
        digest.digest_suite(),
        Ok(arkret_canonical::DigestSuite::Sha256)
    ) {
        return protocol(format!("{name} must use SHA-256"));
    }
    Ok(())
}

pub(super) fn digest_value<T: Serialize + ?Sized>(
    suite: arkret_canonical::DigestSuite,
    value: &T,
) -> Result<Hash> {
    let bytes = arkret_canonical::canonical_json_bytes(value)?;
    Ok(Hash::new(arkret_canonical::canonical::digest(
        suite, &bytes,
    ))?)
}

pub(super) fn validate_digest_of<T: Serialize + ?Sized>(
    name: &str,
    value: &T,
    digest: &Hash,
) -> Result<()> {
    let expected = digest_value(digest.digest_suite()?, value)?;
    if &expected != digest {
        return protocol(format!("{name} digest does not match canonical bytes"));
    }
    Ok(())
}

pub(super) fn canonical_equal<A: Serialize + ?Sized, B: Serialize + ?Sized>(
    left: &A,
    right: &B,
) -> Result<bool> {
    Ok(arkret_canonical::canonical_json_bytes(left)?
        == arkret_canonical::canonical_json_bytes(right)?)
}

pub(super) fn protocol<T>(message: impl Into<String>) -> Result<T> {
    Err(WireError::Protocol(message.into()))
}
