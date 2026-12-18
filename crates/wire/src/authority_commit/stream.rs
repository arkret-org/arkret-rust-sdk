//! Stream contracts within the authority commit wire domain.

use super::*;

#[derive(Clone, Debug, PartialEq, Eq, PartialOrd, Ord, Serialize, Deserialize)]
#[cfg_attr(feature = "openapi", derive(salvo_oapi::ToSchema))]
#[serde(tag = "kind", rename_all = "snake_case", deny_unknown_fields)]
#[non_exhaustive]
#[cfg_attr(
    feature = "openapi",
    salvo(schema(name = "arkret_wire.authority_commit.StreamRef"))
)]
pub enum StreamRef {
    Realm { realm_id: RealmId },
    RealmControl { realm_id: RealmId },
}

impl StreamRef {
    pub fn realm_id(&self) -> Option<&RealmId> {
        match self {
            Self::Realm { realm_id } | Self::RealmControl { realm_id } => Some(realm_id),
        }
    }

    pub fn require_realm_id(&self) -> Result<&RealmId> {
        self.realm_id()
            .ok_or_else(|| WireError::Protocol("expected a Realm stream".into()))
    }

    /// The resource scope of this independent stream. Authenticate the
    /// accepted stream source before using this structural projection.
    pub fn scope_ref(&self) -> ScopeRef {
        match self {
            Self::Realm { realm_id } => ScopeRef::Realm {
                realm_id: realm_id.clone(),
            },
            Self::RealmControl { realm_id } => ScopeRef::RealmControl {
                realm_id: realm_id.clone(),
            },
        }
    }

    pub fn from_scope(scope: &ScopeRef, genesis_realm_id: Option<RealmId>) -> Result<Self> {
        match scope {
            ScopeRef::RealmGenesis => genesis_realm_id
                .map(|realm_id| Self::Realm { realm_id })
                .ok_or_else(|| {
                    WireError::Protocol(
                        "realm genesis stream derivation requires the derived realm_id".to_owned(),
                    )
                }),
            ScopeRef::Realm { realm_id } => Ok(Self::Realm {
                realm_id: realm_id.clone(),
            }),
            ScopeRef::RealmControl { realm_id } => Ok(Self::RealmControl {
                realm_id: realm_id.clone(),
            }),
            ScopeRef::Call { parent_scope, .. } => {
                parent_scope.validate_chat()?;
                Self::from_scope(parent_scope, None)
            }
        }
    }
}

#[cfg_attr(feature = "openapi", derive(salvo_oapi::ToSchema))]
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[cfg_attr(
    feature = "openapi",
    salvo(schema(name = "arkret_wire.authority_commit.DetachedSignatureContext"))
)]
pub enum DetachedSignatureContext {
    #[serde(rename = "ak.project_head_freshness_signature.v1")]
    ProjectHeadFreshness,
    #[serde(rename = "ak.stream_commit_signature.v1")]
    StreamCommit,
    #[serde(rename = "ak.realm_authority_handoff_old_signature.v1")]
    RealmAuthorityHandoffOld,
    #[serde(rename = "ak.realm_authority_handoff_new_acceptance_signature.v1")]
    RealmAuthorityHandoffNewAcceptance,
    #[serde(rename = "ak.realm_authority_current_assertion_signature.v1")]
    RealmAuthorityCurrentAssertion,
    #[serde(rename = "ak.realm_snapshot_signature.v1")]
    RealmSnapshot,
    #[serde(rename = "ak.realm_owner_transfer_acceptance_signature.v1")]
    RealmOwnerTransferAcceptance,
    #[serde(rename = "ak.mls_welcome_delivery_signature.v1")]
    MlsWelcomeDelivery,
    #[serde(rename = "ak.realm_actor_creation_signature.v1")]
    RealmActorCreation,
    #[serde(rename = "ak.realm_actor_control_acceptance_signature.v1")]
    RealmActorControlAcceptance,
    #[serde(rename = "ak.realm_actor_manager_acceptance_signature.v1")]
    RealmActorManagerAcceptance,
    #[serde(rename = "ak.realm_actor_recovery_acceptance_signature.v1")]
    RealmActorRecoveryAcceptance,
    #[serde(rename = "ak.realm_actor_material_signature.v1")]
    RealmActorMaterial,
    #[serde(rename = "ak.realm_actor_content_backup_admission_signature.v1")]
    RealmActorContentBackupAdmission,
    #[serde(rename = "ak.realm_actor_content_backup_offer_signature.v1")]
    RealmActorContentBackupOffer,
    #[serde(rename = "ak.realm_actor_content_backup_confirmation_signature.v1")]
    RealmActorContentBackupConfirmation,
}

impl DetachedSignatureContext {
    /// The wire string this context serializes to. It is also the domain
    /// separation label of the signature transcript, so a signature made for
    /// one context can never verify under another.
    pub fn as_wire_str(self) -> &'static str {
        match self {
            Self::ProjectHeadFreshness => {
                crate::DomainSeparationId::PROJECT_HEAD_FRESHNESS_SIGNATURE_V1
            }
            Self::RealmOwnerTransferAcceptance => {
                crate::DomainSeparationId::REALM_OWNER_TRANSFER_ACCEPTANCE_SIGNATURE_V1
            }
            Self::RealmActorContentBackupAdmission => {
                "ak.realm_actor_content_backup_admission_signature.v1"
            }
            Self::RealmActorContentBackupOffer => {
                "ak.realm_actor_content_backup_offer_signature.v1"
            }
            Self::RealmActorContentBackupConfirmation => {
                "ak.realm_actor_content_backup_confirmation_signature.v1"
            }
            Self::RealmActorCreation => {
                crate::DomainSeparationId::REALM_ACTOR_CREATION_SIGNATURE_V1
            }
            Self::RealmActorControlAcceptance => {
                crate::DomainSeparationId::REALM_ACTOR_CONTROL_ACCEPTANCE_SIGNATURE_V1
            }
            Self::RealmActorManagerAcceptance => {
                crate::DomainSeparationId::REALM_ACTOR_MANAGER_ACCEPTANCE_SIGNATURE_V1
            }
            Self::RealmActorRecoveryAcceptance => {
                crate::DomainSeparationId::REALM_ACTOR_RECOVERY_ACCEPTANCE_SIGNATURE_V1
            }
            Self::RealmActorMaterial => {
                crate::DomainSeparationId::REALM_ACTOR_MATERIAL_SIGNATURE_V1
            }
            Self::StreamCommit => crate::DomainSeparationId::STREAM_COMMIT_SIGNATURE_V1,
            Self::RealmAuthorityHandoffOld => {
                crate::DomainSeparationId::REALM_AUTHORITY_HANDOFF_OLD_SIGNATURE_V1
            }
            Self::RealmAuthorityHandoffNewAcceptance => {
                crate::DomainSeparationId::REALM_AUTHORITY_HANDOFF_NEW_ACCEPTANCE_SIGNATURE_V1
            }
            Self::RealmAuthorityCurrentAssertion => {
                crate::DomainSeparationId::REALM_AUTHORITY_CURRENT_ASSERTION_SIGNATURE_V1
            }
            Self::RealmSnapshot => crate::DomainSeparationId::REALM_SNAPSHOT_SIGNATURE_V1,
            Self::MlsWelcomeDelivery => {
                crate::DomainSeparationId::MLS_WELCOME_DELIVERY_SIGNATURE_V1
            }
        }
    }

    /// Every context the closed enum admits, in declaration order.
    pub const ALL: [Self; 15] = [
        Self::StreamCommit,
        Self::RealmAuthorityHandoffOld,
        Self::RealmAuthorityHandoffNewAcceptance,
        Self::RealmAuthorityCurrentAssertion,
        Self::RealmSnapshot,
        Self::RealmOwnerTransferAcceptance,
        Self::MlsWelcomeDelivery,
        Self::RealmActorCreation,
        Self::RealmActorControlAcceptance,
        Self::RealmActorManagerAcceptance,
        Self::RealmActorRecoveryAcceptance,
        Self::RealmActorMaterial,
        Self::RealmActorContentBackupAdmission,
        Self::RealmActorContentBackupOffer,
        Self::RealmActorContentBackupConfirmation,
    ];
}

#[cfg_attr(feature = "openapi", derive(salvo_oapi::ToSchema))]
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
#[cfg_attr(
    feature = "openapi",
    salvo(schema(name = "arkret_wire.authority_commit.DetachedObjectSignature"))
)]
pub struct DetachedObjectSignature {
    pub verification_method: DidUrl,
    #[serde(with = "crate::serde_helpers::canonical_timestamp")]
    pub created_at: DateTime<Utc>,
    pub signature: Base64UrlString,
}

#[cfg_attr(feature = "openapi", derive(salvo_oapi::ToSchema))]
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[cfg_attr(
    feature = "openapi",
    salvo(schema(name = "arkret_wire.authority_commit.DetachedSignatureAlgorithm"))
)]
pub enum DetachedSignatureAlgorithm {
    Ed25519,
}

#[cfg_attr(feature = "openapi", derive(salvo_oapi::ToSchema))]
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(untagged)]
#[cfg_attr(
    feature = "openapi",
    salvo(schema(name = "arkret_wire.authority_commit.StreamCommitAuthorityRef"))
)]
pub enum StreamCommitAuthorityRef {
    GenesisOrChangeEvent(EventId),
    Handoff(RealmAuthorityHandoffId),
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct CalendarMetadataContext {
    pub source: CommittedEventRef,
    pub event_kind: crate::EventKind,
    #[serde(rename = "signer_actor_id")]
    pub signer_id: ActorId,
    pub payload_digest: Hash,
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct CalendarScheduleSourceValue {
    pub effective_scope: ScopeRef,
    #[serde(deserialize_with = "deserialize_required_calendar_nullable")]
    pub source: Option<CommittedEventRef>,
    pub strand_revision: CurrentRevision,
    #[serde(deserialize_with = "deserialize_required_calendar_nullable")]
    pub metadata_context: Option<CalendarMetadataContext>,
}

fn deserialize_required_calendar_nullable<'de, D, T>(
    deserializer: D,
) -> std::result::Result<Option<T>, D::Error>
where
    D: Deserializer<'de>,
    T: Deserialize<'de>,
{
    Option::<T>::deserialize(deserializer)
}

impl CalendarScheduleSourceValue {
    pub fn validate_for_current(
        &self,
        realm: &RealmId,
        stream: &StreamRef,
        revision: &CurrentRevision,
    ) -> Result<()> {
        if self.strand_revision != *revision
            || self.effective_scope.realm_id() != Some(realm)
            || StreamRef::from_scope(&self.effective_scope, None)? != *stream
        {
            return Err(WireError::Protocol(
                "Calendar source differs from its paired Strand cut".into(),
            ));
        }
        for source in self
            .source
            .iter()
            .chain(self.metadata_context.iter().map(|context| &context.source))
        {
            if source.stream_ref != *stream
                || source.stream_position > revision.stream_position
                || (source.stream_position == revision.stream_position
                    && source.commit_id != revision.commit_id)
            {
                return Err(WireError::Protocol(
                    "Calendar source is outside its current stream cut".into(),
                ));
            }
        }
        if revision.stream_position > 9_007_199_254_740_991 {
            return Err(WireError::Protocol(
                "Calendar revision exceeds the v1 integer range".into(),
            ));
        }
        if let Some(context) = &self.metadata_context {
            context.signer_id.validate()?;
        }
        if let Some(context) = &self.metadata_context
            && (!matches!(
                context.event_kind,
                crate::EventKind::StrandCreate | crate::EventKind::StrandUpdate
            ) || self.source.as_ref() != Some(&context.source))
        {
            return Err(WireError::Protocol(
                "Calendar metadata context does not name the eligible encryption source".into(),
            ));
        }
        Ok(())
    }
}

impl RealmAuthorityRootValue {
    pub fn validate(&self) -> Result<()> {
        const MAX_SAFE_INTEGER: u64 = 9_007_199_254_740_991;
        if self.controller_epoch > MAX_SAFE_INTEGER {
            return Err(WireError::Protocol(
                "authority root counter exceeds the v1 integer range".into(),
            ));
        }
        Ok(())
    }
}

impl StreamCommit {
    pub fn realm_id(&self) -> Option<&RealmId> {
        self.stream_ref.realm_id()
    }
    pub fn require_realm_id(&self) -> Result<&RealmId> {
        self.stream_ref.require_realm_id()
    }

    /// Re-derive the original content address without resolving its signer.
    /// This is required by both native auditors and own-Station consumers;
    /// it does not authenticate the governing signature or establish authority.
    pub fn validate_content_address(&self) -> Result<()> {
        self.validate_shape()?;
        let bytes = self.canonical_id_bytes()?;
        if self.commit_id != StreamCommitId::from_digest(crate::canonical::sha256_bytes(&bytes)) {
            return Err(WireError::Protocol(
                "StreamCommit ID differs from its canonical content".to_owned(),
            ));
        }
        Ok(())
    }

    /// The one canonical body used to derive a StreamCommit content address.
    pub fn canonical_id_bytes(&self) -> Result<Vec<u8>> {
        let mut body = serde_json::to_value(self)?;
        let object = body.as_object_mut().ok_or_else(|| {
            WireError::Protocol("StreamCommit identity is not an object".to_owned())
        })?;
        object.remove("commit_id");
        object.remove("signature");
        Ok(crate::canonical::canonical_json_bytes(&body)?)
    }

    pub fn validate_shape(&self) -> Result<()> {
        if self.stream_position > 9_007_199_254_740_991 {
            return Err(WireError::Protocol(
                "StreamCommit stream_position exceeds JSON safe integer upper bound 9007199254740991"
                    .to_owned(),
            ));
        }
        if self
            .producer_signer_fact_digest
            .as_ref()
            .is_some_and(|digest| !digest.as_str().starts_with("sha256:"))
        {
            return Err(WireError::Protocol(
                "Human signer fact digest requires fixed SHA256".into(),
            ));
        }
        if self.stream_position == 0 && self.previous_commit_ref.is_some() {
            return Err(WireError::Protocol(
                "stream position 0 must have a null previous_commit_ref".to_owned(),
            ));
        }
        if self.stream_position > 0 && self.previous_commit_ref.is_none() {
            return Err(WireError::Protocol(
                "non-genesis stream position requires previous_commit_ref".to_owned(),
            ));
        }
        Ok(())
    }

    pub fn validate_successor_of(&self, previous: &Self) -> Result<()> {
        self.validate_shape()?;
        previous.validate_shape()?;
        if self.stream_ref != previous.stream_ref {
            return Err(WireError::Protocol(
                "StreamCommit predecessor must be in the same independent stream".to_owned(),
            ));
        }
        let expected = previous.stream_position.checked_add(1).ok_or_else(|| {
            WireError::Protocol("StreamCommit predecessor position overflows".to_owned())
        })?;
        if self.stream_position > expected {
            return Err(WireError::StreamPositionGap {
                stream_ref: self.stream_ref.clone(),
                expected,
                actual: self.stream_position,
            });
        }
        if self.stream_position != expected {
            return Err(WireError::Protocol(
                "StreamCommit stream_position must increase by exactly one".to_owned(),
            ));
        }
        if self.previous_commit_ref.as_ref() != Some(&previous.commit_id) {
            return Err(WireError::Protocol(
                "StreamCommit previous_commit_ref does not name the previous stream head"
                    .to_owned(),
            ));
        }
        if self.committed_at < previous.committed_at {
            return Err(WireError::Protocol(
                "StreamCommit committed_at must be monotonic non-decreasing within a stream"
                    .to_owned(),
            ));
        }
        Ok(())
    }
}

#[cfg_attr(feature = "openapi", derive(salvo_oapi::ToSchema))]
#[derive(Clone, Debug, PartialEq, Eq, PartialOrd, Ord, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
#[cfg_attr(
    feature = "openapi",
    salvo(schema(name = "arkret_wire.authority_commit.CommitStreamHead"))
)]
pub struct CommitStreamHead {
    pub stream_ref: StreamRef,
    #[serde(with = "arkret_canonical::serde_helpers::json_safe_u64")]
    pub stream_position: u64,
    pub commit_id: StreamCommitId,
}
