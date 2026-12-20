use super::*;

/// Fixed-SHA256 inventory digest. Callers must independently prove the exact imported target set.
pub fn historical_signer_facts_digest(
    entries: &[HistoricalProducerSignerFactEntry],
) -> Result<Hash> {
    let sort_key = |entry: &HistoricalProducerSignerFactEntry| -> Result<_> {
        Ok((
            arkret_canonical::canonical_json_bytes(&entry.target.stream_ref)?,
            entry.target.stream_position,
            entry.target.event_id.as_str().as_bytes().to_vec(),
            entry.target.commit_id.as_str().as_bytes().to_vec(),
        ))
    };
    let mut previous = None;
    for entry in entries {
        entry.producer_signer_fact.digest()?;
        if &entry.target.event_id != entry.producer_signer_fact.event_id() {
            return Err(WireError::Protocol(
                "handoff signer inventory Event binding mismatch".into(),
            ));
        }
        let next = sort_key(entry)?;
        if previous.as_ref().is_some_and(|previous| previous >= &next) {
            return Err(WireError::Protocol(
                "handoff signer inventory must use canonical unique target order".into(),
            ));
        }
        previous = Some(next);
    }
    Ok(Hash::new(arkret_canonical::canonical_sha256(&entries)?)?)
}

impl AuthorityRealmAuthorityHandoffRequestBody {
    /// Compare the inventory against all imported digest-bearing Full originals, not a member
    /// floor.
    pub fn validate_imported_signer_facts(
        &self,
        entries: &[HistoricalProducerSignerFactEntry],
        imported: &[arkret_wire::CommittedEventFullView],
    ) -> Result<()> {
        self.validate_shape()?;
        for full in imported {
            full.validate_shape()?;
            let head = self
                .final_stream_heads
                .iter()
                .find(|head| head.stream_ref == full.commit.stream_ref)
                .ok_or_else(|| {
                    WireError::Protocol(
                        "imported original is outside the frozen handoff streams".into(),
                    )
                })?;
            if full.commit.realm_id() != Some(&self.handoff.realm_id)
                || full.commit.governance_generation > self.handoff.from_generation
                || full.commit.stream_position > head.stream_position
                || (full.commit.stream_position == head.stream_position
                    && full.commit.commit_id != head.commit_id)
            {
                return Err(WireError::Protocol(
                    "imported original is outside the exact frozen handoff cut".into(),
                ));
            }
        }
        validate_historical_signer_fact_inventory(entries, imported)
    }
}

/// The canonical peer body excludes only the evidence that signs this digest.
pub fn authority_forward_body_digest<T: Serialize>(body: &T) -> Result<Hash> {
    Ok(Hash::new(arkret_canonical::sha256_digest(
        authority_forward_business_bytes(body)?,
    ))?)
}

/// Business bytes signed by the forwarding producer evidence.
pub fn authority_forward_business_bytes<T: Serialize>(body: &T) -> Result<Vec<u8>> {
    forward_business_bytes(body, false)
}

/// Frozen transport identity. On an ordinary MLS retry either producer evidence
/// family can be refreshed or omitted in an authenticated original-result probe.
pub fn authority_forward_retry_bytes<T: Serialize>(body: &T) -> Result<Vec<u8>> {
    forward_business_bytes(body, true)
}

pub(super) fn forward_business_bytes<T: Serialize>(body: &T, for_retry: bool) -> Result<Vec<u8>> {
    let value = forward_business_value(body, for_retry)?;
    Ok(arkret_canonical::canonical_json_bytes(&value)?)
}

pub(super) fn deserialize_service_resolutions<'de, D: serde::Deserializer<'de>>(
    de: D,
) -> std::result::Result<Vec<arkret_models_identity::AuthenticatedServiceResolution>, D::Error> {
    let rows = Vec::deserialize(de)?;
    if !(1..=3).contains(&rows.len()) {
        return Err(serde::de::Error::custom(
            "invalid service resolution table length",
        ));
    }
    Ok(rows)
}

/// Bind a single authenticated service table to the evidence in first-use order.
pub fn validate_resolution_order(
    sources: &[crate::content_history::ContentBackupSource],
    device: Option<&ForwardAccountDeviceSignerEvidence>,
    rows: &[arkret_models_identity::AuthenticatedServiceResolution],
) -> Result<()> {
    if sources.len() > 2 {
        return Err(WireError::Protocol("too many backup sources".into()));
    }
    validate_forward_resolution_order(
        sources
            .iter()
            .map(|source| source.service_resolution_index)
            .chain(device.map(|e| e.service_resolution_index)),
        rows,
    )
}

/// Verify a request-level dictionary against its exact sequence of first uses.
pub fn validate_forward_resolution_order(
    indices: impl IntoIterator<Item = u32>,
    rows: &[arkret_models_identity::AuthenticatedServiceResolution],
) -> Result<()> {
    let mut next = 0;
    for index in indices {
        if index > next || index as usize >= rows.len() {
            return Err(WireError::Protocol(
                "invalid service resolution first-use order".into(),
            ));
        }
        if index == next {
            next += 1;
        }
    }
    // A method-native verifier authenticates each boundary before acceptance.
    // Distinct carriers cannot occupy two rows for the same claimed version.
    for row in rows {
        row.method_history_evidence.validate_shape()?;
    }
    if rows.len() != next as usize
        || rows.iter().enumerate().any(|(i, row)| {
            rows[..i].iter().any(|previous| {
                previous.service_id == row.service_id
                    && previous.method_history_evidence.boundary().to_version_id
                        == row.method_history_evidence.boundary().to_version_id
            })
        })
    {
        return Err(WireError::Protocol(
            "unused or duplicate service resolution".into(),
        ));
    }
    Ok(())
}

pub(super) fn forward_business_value<T: Serialize>(
    body: &T,
    for_retry: bool,
) -> Result<serde_json::Value> {
    let mut value = serde_json::to_value(body)?;
    let fields = value
        .as_object_mut()
        .ok_or_else(|| WireError::Protocol("authority forward body must be an object".into()))?;
    if let Some(forward) = fields.get_mut("direct_conversation_founding_forward") {
        let carrier = forward
            .as_object_mut()
            .ok_or_else(|| WireError::Protocol("invalid direct founding carrier".into()))?;
        // The transport key belongs only to the local journal. Retry identity
        // covers the complete HTTP entity, including all four attestations.
        if let Some(unit) = carrier
            .get_mut("unit")
            .and_then(serde_json::Value::as_object_mut)
        {
            unit.remove("idempotency_key");
        }
        if !for_retry {
            carrier.remove("producer_device_evidences");
        }
        return Ok(value);
    }
    if let Some(submission) = fields
        .get_mut("mls_submission")
        .and_then(serde_json::Value::as_object_mut)
    {
        submission.remove("idempotency_key");
    }
    if let Some(table) = fields.remove("service_resolutions") {
        let rows = table
            .as_array()
            .ok_or_else(|| WireError::Protocol("expected service resolutions".into()))?;
        if let Some(sources) = fields
            .get_mut("content_backup_sources")
            .and_then(serde_json::Value::as_array_mut)
        {
            for source in sources {
                let index = source
                    .get("service_resolution_index")
                    .and_then(serde_json::Value::as_u64)
                    .and_then(|v| usize::try_from(v).ok())
                    .ok_or_else(|| WireError::Protocol("missing backup resolution index".into()))?;
                let resolution = rows.get(index).ok_or_else(|| {
                    WireError::Protocol("out-of-range backup resolution index".into())
                })?;
                let fields = source
                    .as_object_mut()
                    .ok_or_else(|| WireError::Protocol("invalid backup source".into()))?;
                fields.remove("service_resolution_index");
                fields.insert("origin_resolution".into(), resolution.clone());
            }
        }
    }
    fields.remove("producer_device_evidence");
    fields.remove("successor_device_evidence");
    if for_retry && fields.contains_key("mls_submission") {
        fields.remove("producer_agent_evidence");
    }
    Ok(value)
}

pub(super) fn omit_approval_attempt(value: &mut serde_json::Value) -> Result<()> {
    let fields = value
        .as_object_mut()
        .ok_or_else(|| WireError::Protocol("MLS submission must be an object".into()))?;
    fields.remove("idempotency_key");
    fields.remove("approval_signatures");
    Ok(())
}

/// Compared only after the governing station has verified a lack of quorum.
pub fn mls_approval_comparison_digest(submission: &MlsCommitSubmission) -> Result<String> {
    let mut value = serde_json::to_value(submission)?;
    omit_approval_attempt(&mut value)?;
    Ok(arkret_canonical::canonical_sha256(&value)?)
}

impl PeerAuthorityForwardMlsRequestBody {
    /// All frozen peer material remains bound across approval supplements.
    pub fn approval_comparison_digest(&self) -> Result<String> {
        let mut value = forward_business_value(self, true)?;
        omit_approval_attempt(&mut value["mls_submission"])?;
        Ok(arkret_canonical::canonical_sha256(&value)?)
    }
}

/// New admission is distinct from decoding an exact legacy accepted original.
pub fn validate_new_account_device_admission_fact(
    event: &Event,
    fact: Option<&AccountDeviceHistoricalSignerFact>,
    suite: arkret_canonical::DigestSuite,
) -> Result<()> {
    let source = fact
        .cloned()
        .map(HistoricalProducerSignerFact::AccountDevice);
    validate_new_producer_admission_fact(event, source.as_ref(), suite)
}

pub fn validate_new_producer_admission_fact(
    event: &Event,
    fact: Option<&HistoricalProducerSignerFact>,
    suite: arkret_canonical::DigestSuite,
) -> Result<()> {
    if event.actor_id.as_realm_actor_id().is_some() || event.actor_id.as_realm_ghost_id().is_some()
    {
        return match fact {
            Some(
                fact @ (HistoricalProducerSignerFact::RealmDevice(_)
                | HistoricalProducerSignerFact::RealmControl(_)),
            ) => fact.validate_event_binding(event, suite),
            _ => Err(WireError::Protocol(
                "Realm actor requires its original Realm producer signer fact".into(),
            )),
        };
    }
    if matches!(
        event.kind,
        EventKind::RealmActorRecoveryBegin | EventKind::RealmActorControlReset
    ) || (event.kind == EventKind::KeyBackupActiveSeries
        && event
            .payload
            .get("actor_id")
            .and_then(|v| v.get("kind"))
            .and_then(serde_json::Value::as_str)
            == Some("realm"))
    {
        return match fact {
            Some(HistoricalProducerSignerFact::RealmRecoveryService(f)) => {
                f.validate_event_binding(event, suite)
            }
            _ => Err(WireError::Protocol(
                "recovery Service requires its private original signer fact".into(),
            )),
        };
    }
    match (event.account_device_producer()?, fact) {
        (Some(_), Some(HistoricalProducerSignerFact::AccountDevice(fact))) => {
            fact.validate_event_binding(event, suite)
        }
        (None, Some(HistoricalProducerSignerFact::Service(fact))) => {
            fact.validate_event_binding(event, suite)
        }
        (None, Some(HistoricalProducerSignerFact::CallService(fact))) => {
            fact.validate_event_binding(event, suite)
        }
        (None, None) if event.applet_id.is_none() || !matches!(event.actual_signer(), ActorId::Service { .. }) => Ok(()),
        _ => Err(WireError::Protocol(
            "new ordinary admission requires the immutable fact of its actual Account Device or Applet Service producer"
                .into(),
        )),
    }
}

/// Complete equality against all imported digest-bearing Full originals.
pub fn validate_historical_signer_fact_inventory(
    entries: &[HistoricalProducerSignerFactEntry],
    imported: &[arkret_wire::CommittedEventFullView],
) -> Result<()> {
    historical_signer_facts_digest(entries)?;
    let mut expected = imported
        .iter()
        .filter(|full| full.commit.producer_signer_fact_digest.is_some())
        .collect::<Vec<_>>();
    let mut keyed = expected
        .drain(..)
        .map(|full| {
            Ok((
                (
                    arkret_canonical::canonical_json_bytes(&full.commit.stream_ref)?,
                    full.commit.stream_position,
                    full.event.event_id.to_string(),
                    full.commit.commit_id.to_string(),
                ),
                full,
            ))
        })
        .collect::<Result<Vec<_>>>()?;
    keyed.sort_by(|left, right| left.0.cmp(&right.0));
    expected = keyed.into_iter().map(|(_, full)| full).collect();
    if expected.len() != entries.len() {
        return Err(WireError::Protocol(
            "handoff signer inventory is not the complete imported Full target set".into(),
        ));
    }
    for (entry, full) in entries.iter().zip(expected) {
        entry.validate_target(full)?;
    }
    Ok(())
}

/// Native control Realms retain their own admission proof family even when a controller device
/// signs.
pub fn validate_new_account_device_admission_fact_for_purpose(
    event: &Event,
    purpose: crate::events_payloads::realm::RealmPurpose,
    fact: Option<&HistoricalProducerSignerFact>,
    suite: arkret_canonical::DigestSuite,
) -> Result<()> {
    match purpose {
        crate::events_payloads::realm::RealmPurpose::Sidecar
        | crate::events_payloads::realm::RealmPurpose::Collaboration
        | crate::events_payloads::realm::RealmPurpose::DirectConversation => {
            validate_new_producer_admission_fact(event, fact, suite)
        }
        crate::events_payloads::realm::RealmPurpose::PrincipalControl
            if event.kind == EventKind::MlsCommit
                && event.payload.contains_key("recovery_binding") =>
        {
            // Byte binding only. Native acceptance independently proves the
            // current holder, the completed recovery unit and prepared inventory.
            let payload: arkret_models_crypto::MlsCommitPayload =
                serde_json::from_value(serde_json::to_value(&event.payload)?)?;
            payload.validate()?;
            let replacement = &payload
                .recovery_binding()
                .ok_or_else(|| WireError::Protocol("missing recovery binding".into()))?
                .replacement;
            let Some(HistoricalProducerSignerFact::AccountDevice(device)) = fact else {
                return Err(WireError::Protocol(
                    "PCR recovery requires its original Human Device fact".into(),
                ));
            };
            if event.executed_by.is_some()
                || event.actor_id != replacement.actor_id
                || event.scope_ref != arkret_wire::ScopeRef::realm(event.require_realm_id()?)
                || replacement.endpoint
                    != (arkret_wire::EndpointId::Device {
                        device_id: device.device_id.clone(),
                    })
                || replacement.authorization_event_ref != device.key.authorization_ref.event_id
                || device.key.authorization_ref.stream_ref
                    != (StreamRef::Realm {
                        realm_id: event.require_realm_id()?,
                    })
            {
                return Err(WireError::Protocol(
                    "PCR recovery differs from its native replacement".into(),
                ));
            }
            device.validate_event_binding(event, suite)
        }
        crate::events_payloads::realm::RealmPurpose::PrincipalControl
        | crate::events_payloads::realm::RealmPurpose::AgentControl => {
            if fact.is_some() {
                return Err(WireError::Protocol(
                    "native control Realm admission must not use ordinary Account Device signer facts"
                        .into(),
                ));
            }
            Ok(())
        }
    }
}
