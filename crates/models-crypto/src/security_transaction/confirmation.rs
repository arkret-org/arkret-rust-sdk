use super::*;

/// Author-scoped continuation basis derived by the owning Station when a
/// `SecurityRotationTransaction` pauses at an irreversible prefix.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
#[cfg_attr(feature = "openapi", derive(salvo_oapi::ToSchema))]
pub struct SecurityRotationContinuationBasis {
    pub transaction_request_digest: Hash,
    pub prepared_plan_digest: Hash,
    pub accepted_steps_digest: Hash,
    pub accepted_step_count: u8,
    #[serde(with = "arkret_canonical::serde_helpers::canonical_timestamp")]
    pub previous_window_expires_at: Timestamp,
    pub remaining_work_commitment: Hash,
}

impl SecurityRotationContinuationBasis {
    pub fn validate(&self, prepared_plan_digest: &Hash) -> std::result::Result<(), &'static str> {
        if !(1..=3).contains(&self.accepted_step_count) {
            return Err("continuation_basis.accepted_step_count must be in 1..=3");
        }
        if &self.prepared_plan_digest != prepared_plan_digest {
            return Err("continuation_basis.prepared_plan_digest must match prepared_plan_digest");
        }
        if !self.prepared_plan_digest.as_str().starts_with("sha256:")
            || !self.accepted_steps_digest.as_str().starts_with("sha256:")
            || !self
                .remaining_work_commitment
                .as_str()
                .starts_with("sha256:")
        {
            return Err("continuation_basis digests must use sha256");
        }
        Ok(())
    }
}

/// Strict two-branch request body for
/// `ak.gate.account.security_rotation_approval.command.issue.v1`.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "rotation_kind", deny_unknown_fields)]
pub enum SecurityRotationApprovalRequestBody {
    #[serde(rename = "security_rotation_create")]
    Create {
        account_id: AccountId,
        authorizing_device_id: DeviceId,
        #[serde(with = "arkret_canonical::serde_helpers::uint64_decimal")]
        device_generation: u64,
        transaction_id: TransactionId,
        prepared_plan_digest: Hash,
        request_intent_digest: Hash,
    },
    #[serde(rename = "security_rotation_continue_irreversible_prefix")]
    ContinueIrreversiblePrefix {
        account_id: AccountId,
        authorizing_device_id: DeviceId,
        #[serde(with = "arkret_canonical::serde_helpers::uint64_decimal")]
        device_generation: u64,
        transaction_id: TransactionId,
        prepared_plan_digest: Hash,
        continuation_basis: SecurityRotationContinuationBasis,
        #[serde(with = "arkret_canonical::serde_helpers::canonical_timestamp")]
        execution_window_expires_at: Timestamp,
    },
}

impl SecurityRotationApprovalRequestBody {
    pub fn account_id(&self) -> &AccountId {
        match self {
            Self::Create { account_id, .. }
            | Self::ContinueIrreversiblePrefix { account_id, .. } => account_id,
        }
    }

    pub fn authorizing_device_id(&self) -> &DeviceId {
        match self {
            Self::Create {
                authorizing_device_id,
                ..
            }
            | Self::ContinueIrreversiblePrefix {
                authorizing_device_id,
                ..
            } => authorizing_device_id,
        }
    }

    pub fn device_generation(&self) -> u64 {
        match self {
            Self::Create {
                device_generation, ..
            }
            | Self::ContinueIrreversiblePrefix {
                device_generation, ..
            } => *device_generation,
        }
    }

    pub fn transaction_id(&self) -> &TransactionId {
        match self {
            Self::Create { transaction_id, .. }
            | Self::ContinueIrreversiblePrefix { transaction_id, .. } => transaction_id,
        }
    }

    pub fn prepared_plan_digest(&self) -> &Hash {
        match self {
            Self::Create {
                prepared_plan_digest,
                ..
            }
            | Self::ContinueIrreversiblePrefix {
                prepared_plan_digest,
                ..
            } => prepared_plan_digest,
        }
    }

    pub fn purpose(&self) -> SecurityRotationAaApprovalPurpose {
        match self {
            Self::Create { .. } => SecurityRotationAaApprovalPurpose::SecurityRotationCreate,
            Self::ContinueIrreversiblePrefix { .. } => {
                SecurityRotationAaApprovalPurpose::SecurityRotationContinueIrreversiblePrefix
            }
        }
    }

    pub fn validate(&self, now: Timestamp) -> std::result::Result<(), String> {
        self.account_id()
            .validate()
            .map_err(|error| error.to_string())?;
        if !self.prepared_plan_digest().as_str().starts_with("sha256:") {
            return Err("prepared_plan_digest must use sha256".to_owned());
        }
        match self {
            Self::Create {
                request_intent_digest,
                ..
            } => {
                if !request_intent_digest.as_str().starts_with("sha256:") {
                    return Err("request_intent_digest must use sha256".to_owned());
                }
            }
            Self::ContinueIrreversiblePrefix {
                prepared_plan_digest,
                continuation_basis,
                execution_window_expires_at,
                ..
            } => {
                continuation_basis
                    .validate(prepared_plan_digest)
                    .map_err(str::to_owned)?;
                if continuation_basis.previous_window_expires_at > now
                    || *execution_window_expires_at - now > MAX_SECURITY_TRANSACTION_TTL
                    || *execution_window_expires_at <= now
                    || *execution_window_expires_at <= continuation_basis.previous_window_expires_at
                {
                    return Err(
                        "execution_window_expires_at must be strictly after now and previous_window_expires_at"
                            .to_owned(),
                    );
                }
            }
        }
        Ok(())
    }

    pub fn derive_request_intent_digest(
        &self,
        issuer_id: &DidCoreId,
    ) -> std::result::Result<Hash, String> {
        match self {
            Self::Create {
                request_intent_digest,
                ..
            } => Ok(request_intent_digest.clone()),
            Self::ContinueIrreversiblePrefix {
                account_id,
                authorizing_device_id,
                device_generation,
                transaction_id,
                prepared_plan_digest,
                continuation_basis,
                execution_window_expires_at,
            } => {
                #[derive(Serialize)]
                struct ContinuationIntent<'a> {
                    rotation_kind: SecurityRotationAaApprovalPurpose,
                    issuer_id: &'a DidCoreId,
                    station_id: &'a DidCoreId,
                    account_id: &'a AccountId,
                    authorizing_device_id: &'a DeviceId,
                    #[serde(with = "arkret_canonical::serde_helpers::uint64_decimal")]
                    device_generation: u64,
                    transaction_id: &'a TransactionId,
                    prepared_plan_digest: &'a Hash,
                    continuation_basis: &'a SecurityRotationContinuationBasis,
                    #[serde(with = "arkret_canonical::serde_helpers::canonical_timestamp")]
                    execution_window_expires_at: Timestamp,
                }
                let intent = ContinuationIntent {
                    rotation_kind: self.purpose(),
                    issuer_id,
                    station_id: &account_id.station_id,
                    account_id,
                    authorizing_device_id,
                    device_generation: *device_generation,
                    transaction_id,
                    prepared_plan_digest,
                    continuation_basis,
                    execution_window_expires_at: *execution_window_expires_at,
                };
                Hash::new(
                    arkret_canonical::canonical_sha256(&intent)
                        .map_err(|error| error.to_string())?,
                )
                .map_err(|error| error.to_string())
            }
        }
    }
}

impl SecurityRotationApprovalRequestBody {
    pub fn execution_window_expires_at(&self) -> Option<Timestamp> {
        match self {
            Self::Create { .. } => None,
            Self::ContinueIrreversiblePrefix {
                execution_window_expires_at,
                ..
            } => Some(*execution_window_expires_at),
        }
    }
    pub fn validate_response(&self, approval: &SecurityRotationAaApproval) -> Result<()> {
        approval.validate_structural()?;
        if self.account_id() != &approval.account_id
            || self.authorizing_device_id() != &approval.authorizing_device_id
            || self.device_generation() != approval.device_generation
            || self.transaction_id() != &approval.transaction_id
            || self.prepared_plan_digest() != &approval.prepared_plan_digest
            || self.purpose() != approval.purpose
            || self.execution_window_expires_at() != approval.execution_window_expires_at
            || self
                .derive_request_intent_digest(&approval.issuer_id)
                .map_err(WireError::Protocol)?
                != approval.request_intent_digest
        {
            return protocol(
                "rotation approval differs from requested subject, intent or execution window",
            );
        }
        Ok(())
    }
}

impl SecurityRotationContinuationBasis {
    pub fn request_intent_digest(&self, approval: &SecurityRotationAaApproval) -> Result<Hash> {
        self.validate(&approval.prepared_plan_digest)
            .map_err(|e| WireError::Protocol(e.into()))?;
        let request = SecurityRotationApprovalRequestBody::ContinueIrreversiblePrefix {
            account_id: approval.account_id.clone(),
            authorizing_device_id: approval.authorizing_device_id.clone(),
            device_generation: approval.device_generation,
            transaction_id: approval.transaction_id.clone(),
            prepared_plan_digest: approval.prepared_plan_digest.clone(),
            continuation_basis: self.clone(),
            execution_window_expires_at: approval
                .execution_window_expires_at
                .ok_or_else(|| WireError::Protocol("missing execution window".into()))?,
        };
        request
            .derive_request_intent_digest(&approval.issuer_id)
            .map_err(WireError::Protocol)
    }
}

impl SecurityRotationTransaction {
    pub fn approval_request(
        &self,
        device_generation: u64,
        execution_window_expires_at: Timestamp,
    ) -> Result<SecurityRotationApprovalRequestBody> {
        self.validate_structural()?;
        let continuation_basis = self
            .continuation_basis
            .clone()
            .ok_or_else(|| WireError::Protocol("not paused at an irreversible prefix".into()))?;
        if execution_window_expires_at <= continuation_basis.previous_window_expires_at {
            return protocol("new execution window must extend beyond the preceding window");
        }
        Ok(
            SecurityRotationApprovalRequestBody::ContinueIrreversiblePrefix {
                account_id: self.account_id.clone(),
                authorizing_device_id: self.authorizing_device_id.clone(),
                device_generation,
                transaction_id: self.transaction_id.clone(),
                prepared_plan_digest: self.prepared_plan_digest.clone(),
                continuation_basis,
                execution_window_expires_at,
            },
        )
    }
}

#[cfg_attr(feature = "openapi", derive(salvo_oapi::ToSchema))]
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct SecurityTransactionContinueRequestBody {
    pub aa_rotation_approval: SecurityRotationAaApproval,
}

impl SecurityTransactionContinueRequestBody {
    pub fn validate_for_transaction(&self, transaction: &SecurityTransaction) -> Result<()> {
        let SecurityTransaction::SecurityRotation(transaction) = transaction else {
            return protocol("Recovery has no continue route");
        };
        let approval = &self.aa_rotation_approval;
        let deadline = approval.execution_window_expires_at.ok_or_else(|| {
            WireError::Protocol("continuation requires a new execution window".into())
        })?;
        let request = transaction.approval_request(approval.device_generation, deadline)?;
        request
            .validate(approval.issued_at)
            .map_err(WireError::Protocol)?;
        request.validate_response(approval)
    }
}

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
    pub backup_kind: BackupRotationKind,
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
#[serde(deny_unknown_fields)]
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
    WireError::ProtocolCode {
        code: arkret_wire::ErrorCode::DeviceReanchorAuthorityMismatch,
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

/// `SHA-256(JCS({schema: "ak.backup_series_erase_confirmation_preimage.v1",
/// transaction_id, series}))` over the plan's backup rotation bindings
/// (security-transactions.md §3). The preimage discriminator member is
/// `schema`; the final request/plan digests are deliberately excluded.
pub fn security_rotation_erase_confirmation_digest(
    transaction_id: &TransactionId,
    backup_rotations: &[BackupRotationBinding],
) -> Result<Hash> {
    digest_value(
        arkret_canonical::DigestSuite::Sha256,
        &serde_json::json!({
            "schema": "ak.backup_series_erase_confirmation_preimage.v1",
            "transaction_id": transaction_id,
            "series": backup_rotations,
        }),
    )
}

pub(super) fn validate_native_control_unit(unit: &PreparedEventUnit) -> Result<()> {
    unit.validate()?;
    let req = &unit.request;
    if req.approval_signatures.is_some()
        || req.mls_join_admission_receipt.is_some()
        || req.membership_compensation_delegation.is_some()
        || req.mls_group_state_material.is_some()
        || req.recovery_policy_approval.is_some()
        || req.agent_runtime_key_claim.is_some()
    {
        return protocol("native PCR control unit allows only the event field");
    }
    Ok(())
}

pub(super) fn validate_security_rotation_plan(
    transaction_id: &TransactionId,
    account_id: &AccountId,
    plan: &SecurityRotationPlan,
) -> Result<()> {
    validate_native_control_unit(&plan.revoke_unit)?;
    let revoke = &plan.revoke_unit.request.event;
    if revoke.kind != EventKind::DeviceRevoke
        || revoke.actor_id != ActorId::account(account_id.clone())
    {
        return protocol("security rotation revoke unit is not account-owned ak.device.revoke");
    }
    if plan.backup_rotations.len() != 1 {
        return protocol("security rotation requires one secret_storage rotation");
    }
    let expected_kinds = [BackupRotationKind::SecretStorage];
    for (rotation, expected_kind) in plan.backup_rotations.iter().zip(expected_kinds) {
        let binding = &rotation.binding;
        if binding.backup_kind != expected_kind
            || binding.previous_series_id == binding.new_series_id
            || !(1..=512).contains(&binding.new_backups.len())
            || !(1..=512).contains(&binding.old_backups.len())
            || !unique_backup_refs(&binding.new_backups)
            || !unique_backup_refs(&binding.old_backups)
        {
            return protocol("security rotation backup binding has invalid fixed shape");
        }
        if rotation.new_backup_envelopes.len() != binding.new_backups.len() {
            return protocol("security rotation backup envelope count differs from binding");
        }
        for (index, (envelope, reference)) in rotation
            .new_backup_envelopes
            .iter()
            .zip(&binding.new_backups)
            .enumerate()
        {
            envelope.validate()?;
            if envelope.backup_id != reference.backup_id
                || envelope.ciphertext_digest != reference.ciphertext_digest
                || envelope.series_id != binding.new_series_id
                || envelope.backup_kind != crate::BackupKind::SecretStorage
                || (index > 0
                    && rotation.new_backup_envelopes[index - 1].backup_id.as_str()
                        >= envelope.backup_id.as_str())
            {
                return protocol(
                    "security rotation backup envelopes differ from canonical binding",
                );
            }
        }
        validate_native_control_unit(&rotation.active_series_unit)?;
        let active_series = &rotation.active_series_unit.request.event;
        if active_series.kind != EventKind::KeyBackupActiveSeries
            || active_series.event_id != binding.active_series_event_id
            || active_series.actor_id != ActorId::account(account_id.clone())
        {
            return protocol("backup rotation active-series Event disagrees with its binding");
        }
    }
    let bindings = plan
        .backup_rotations
        .iter()
        .map(|rotation| rotation.binding.clone())
        .collect::<Vec<_>>();
    if plan.erase_confirmation_digest
        != security_rotation_erase_confirmation_digest(transaction_id, &bindings)?
    {
        return protocol("security rotation reserved digests do not match their projections");
    }
    Ok(())
}

pub(super) fn unique_backup_refs(refs: &[BackupObjectRef]) -> bool {
    let mut ids = HashSet::with_capacity(refs.len());
    refs.iter()
        .all(|reference| ids.insert(&reference.backup_id))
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
