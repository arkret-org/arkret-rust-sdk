use super::*;

/// Accepted-at authority history only. It provides no online current or route verdict.
pub struct VerifiedAcceptedRealmAuthority(pub(super) VerifiedRealmAuthority);

impl VerifiedAcceptedRealmAuthority {
    pub fn verify_commit(
        &self,
        commit: &StreamCommit,
        keys: &dyn RealmAuthorityKeyDirectory,
    ) -> ChainResult<()> {
        commit
            .validate_content_address()
            .map_err(|e| E::ChainBroken(e.to_string()))?;
        self.0.verify_commit(commit, keys)
    }
    pub fn authority_service_at(&self, generation: u64) -> Option<&DidCoreId> {
        self.0.authority_service_at(generation)
    }
}

pub fn verify_accepted_agent_authority_bundle(
    bundle: &arkret_models_identity::AgentAcceptedAuthorityBundle,
    genesis_event: &Event,
    genesis_commit: &StreamCommit,
    keys: &dyn RealmAuthorityKeyDirectory,
) -> ChainResult<VerifiedAcceptedRealmAuthority> {
    if !matches!(
        arkret_wire::GenesisGovernance::from_genesis(genesis_event)
            .map_err(|error| E::ChainBroken(error.to_string()))?,
        arkret_wire::GenesisGovernance::Agent(_)
    ) {
        return Err(E::ChainBroken(
            "accepted Agent authority requires its original agent_control genesis".into(),
        ));
    }
    let generations = walk_history_parts(&bundle.realm_id, genesis_event, genesis_commit, &[])?;
    genesis_commit
        .validate_content_address()
        .map_err(|e| E::ChainBroken(e.to_string()))?;
    if genesis_commit.stream_position != 0 || genesis_commit.previous_commit_ref.is_some() {
        return Err(E::ChainBroken(
            "accepted genesis is not position zero".into(),
        ));
    }
    verify_history_signatures(genesis_event, genesis_commit, &[], keys)?;
    let (generation, last) = generations
        .last_key_value()
        .ok_or_else(|| E::ChainBroken("empty authority history".into()))?;
    let verified = VerifiedRealmAuthority {
        realm_id: bundle.realm_id.clone(),
        current_generation: *generation,
        current_service_id: last.service_id.clone(),
        generations,
        chain_and_cut_identity: Vec::new(),
        current_assertion_expires_at: None,
        current_realm_stream_head: None,
    };
    Ok(VerifiedAcceptedRealmAuthority(verified))
}

/// Converge authority results obtained through one or more untrusted
/// locators.
///
/// Every input has already passed genesis verification, continuous handoff
/// verification, current-route binding, and the caller-supplied nonce and
/// freshness checks because [`VerifiedRealmAuthority`] has no public
/// constructor. The results are accepted only when their exact verified
/// authority history and current Realm-stream cut agree. Empty input and any
/// disagreement fail closed.
///
/// `RealmJoinCandidate` deliberately cannot be passed here: reachability,
/// source, endpoint metadata, and a locator's own signature never establish
/// authority.
pub fn converge_verified_realm_authorities(
    authorities: &[VerifiedRealmAuthority],
) -> Result<&VerifiedRealmAuthority, RealmAuthorityConvergenceError> {
    let first = authorities
        .first()
        .ok_or(RealmAuthorityConvergenceError::NoVerifiedAuthority)?;
    if authorities.iter().skip(1).any(|candidate| {
        candidate.realm_id != first.realm_id
            || candidate.current_generation != first.current_generation
            || candidate.current_service_id != first.current_service_id
            || candidate.chain_and_cut_identity != first.chain_and_cut_identity
    }) {
        return Err(RealmAuthorityConvergenceError::ConflictingVerifiedAuthorities);
    }
    Ok(first)
}

/// Verify a [`RealmAuthorityBundle`] end to end and return the authority it
/// establishes.
///
/// Order is a security property, and it is: freshness, then every shape check,
/// then every cryptographic check. A signature is never computed over a body
/// whose coordinates have not already been agreed, and no shape agreement is
/// ever reported as acceptance.
pub fn verify_realm_authority_bundle(
    bundle: &RealmAuthorityBundle,
    freshness: &RealmAuthorityFreshness,
    keys: &dyn RealmAuthorityKeyDirectory,
) -> ChainResult<VerifiedRealmAuthority> {
    verify_freshness(bundle, freshness)?;
    let generations = walk_chain_shape(bundle)?;
    // Closed wire-shape backstop. Everything it can refuse has been refused
    // above with a classified error; it is here so a future member added to
    // the wire type cannot slip past this verifier unchecked.
    bundle
        .validate_shape()
        .map_err(|error| E::ChainBroken(error.to_string()))?;
    // Org intent and the real Service producer must establish G independently.
    // The certificate is an original accepted-cut source, not today's permission.
    if let Some(fact) =
        arkret_models_kernel::authority_commit::organization_genesis_signer_fact(bundle)
            .map_err(|error| E::ChainBroken(error.to_string()))?
    {
        crate::organization_pcr_genesis::verify_organization_genesis_signer_fact(
            &CommittedEventFullView {
                event: bundle.genesis_event.clone(),
                commit: bundle.genesis_commit.clone(),
            },
            &fact,
        )
        .map_err(|error| E::SignatureInvalid(error.to_string()))?;
    }
    let resolution = verify_route_record(bundle, freshness.now)?;
    verify_chain_signatures(bundle, keys, &resolution)?;
    // Deliberately excludes the online assertion, route material, nonce, and
    // bundle issue time: two fetches of the same chain and cut may carry
    // different fresh assertion envelopes. Everything that installs
    // authority, plus the current cut whose equivocation must freeze the
    // Realm, remains in the comparison identity.
    let chain_and_cut_identity = canonical::canonical_json_bytes(&(
        &bundle.genesis_event,
        &bundle.genesis_commit,
        &bundle.authority_transitions,
        &bundle.current_assertion.realm_stream_head,
    ))
    .map_err(|error| E::ChainBroken(format!("cannot encode verified authority chain: {error}")))?;
    Ok(VerifiedRealmAuthority {
        realm_id: bundle.realm_id.clone(),
        current_generation: bundle.current_assertion.current_generation,
        current_service_id: bundle.current_assertion.current_service_id.clone(),
        generations,
        chain_and_cut_identity,
        current_assertion_expires_at: Some(bundle.current_assertion.expires_at),
        current_realm_stream_head: Some(bundle.current_assertion.realm_stream_head.clone()),
    })
}

pub(super) fn verify_freshness(
    bundle: &RealmAuthorityBundle,
    freshness: &RealmAuthorityFreshness,
) -> ChainResult<()> {
    // The nonce-bound, unexpired current assertion is the only freshness
    // signal (`join-policy.md`, `service-surface.md` section 2.6). The caller
    // adds no bundle age limit and no clock-skew window of its own.
    if bundle.current_assertion.nonce != freshness.expected_nonce {
        return Err(E::NotFresh(
            "current assertion answers a nonce this verifier did not issue".to_owned(),
        ));
    }
    if bundle.current_assertion.expires_at <= freshness.now {
        return Err(E::NotFresh(format!(
            "current assertion expired at {}",
            bundle.current_assertion.expires_at
        )));
    }
    Ok(())
}

/// Walk genesis → transitions → current with classified errors, and build the
/// per-generation authority table the commit verifier consumes.
pub(super) fn walk_chain_shape(
    bundle: &RealmAuthorityBundle,
) -> ChainResult<BTreeMap<u64, GenerationAuthority>> {
    let generations = walk_history_parts(
        &bundle.realm_id,
        &bundle.genesis_event,
        &bundle.genesis_commit,
        &bundle.authority_transitions,
    )?;
    let (expected_generation, last) = generations
        .last_key_value()
        .ok_or_else(|| E::ChainBroken("empty authority history".into()))?;
    let expected_generation = *expected_generation;
    let expected_service = &last.service_id;
    let last_handoff = last.installing_handoff.clone();
    if expected_generation != bundle.current_assertion.current_generation {
        return Err(E::ChainBroken(format!(
            "the handoff chain reaches generation {expected_generation} but the bundle claims \
             generation {}",
            bundle.current_assertion.current_generation
        )));
    }
    if expected_service != &bundle.current_assertion.current_service_id {
        return Err(E::ChainBroken(format!(
            "the handoff chain ends at {expected_service} but the bundle claims {}",
            bundle.current_assertion.current_service_id
        )));
    }
    if bundle.current_assertion.last_handoff_ref != last_handoff {
        return Err(E::ChainBroken(
            "current assertion does not name the last handoff of its own chain".to_owned(),
        ));
    }
    if signature_service_id(&bundle.current_assertion.signature)?
        != bundle.current_assertion.current_service_id
    {
        return Err(E::StationMismatch(
            "current assertion is not signed by current_service_id".to_owned(),
        ));
    }
    Ok(generations)
}

pub(super) fn walk_history_parts(
    realm_id: &RealmId,
    genesis_event: &Event,
    genesis_commit: &StreamCommit,
    transitions: &[arkret_wire::RealmAuthorityTransition],
) -> ChainResult<BTreeMap<u64, GenerationAuthority>> {
    if genesis_event.scope_ref != arkret_wire::ScopeRef::RealmGenesis
        || RealmId::from_event_id(&genesis_event.event_id) != *realm_id
    {
        return Err(E::ChainBroken(
            "genesis original does not derive this Realm".into(),
        ));
    }
    let governance = arkret_wire::GenesisGovernance::from_genesis(genesis_event)
        .map_err(|error| E::ChainBroken(error.to_string()))?;
    if !transitions.is_empty() {
        governance
            .require_transferable()
            .map_err(|error| E::ChainBroken(error.to_string()))?;
    }
    governance
        .validate_current(&signature_service_id(&genesis_commit.signature)?, 0)
        .map_err(|error| E::StationMismatch(error.to_string()))?;
    if genesis_commit.governance_generation != 0 {
        return Err(E::GenerationMismatch(
            "the genesis commit must carry authority generation 0".to_owned(),
        ));
    }
    if genesis_event.realm_id().as_ref() != Some(realm_id)
        || genesis_commit.realm_id() != Some(realm_id)
    {
        return Err(E::ChainBroken(
            "genesis Event and commit must belong to the bundle's Realm".to_owned(),
        ));
    }
    if genesis_commit.event_ref != genesis_event.event_id {
        return Err(E::ChainBroken(
            "genesis commit does not address the carried genesis Event".to_owned(),
        ));
    }
    if genesis_commit.authority_ref
        != StreamCommitAuthorityRef::GenesisOrChangeEvent(genesis_event.event_id.clone())
    {
        return Err(E::ChainBroken(
            "genesis commit authority_ref does not name the genesis Event".to_owned(),
        ));
    }

    let genesis_service = signature_service_id(&genesis_commit.signature)?;
    let mut generations = BTreeMap::new();
    generations.insert(
        0,
        GenerationAuthority {
            service_id: genesis_service.clone(),
            effective_from: genesis_commit.committed_at,
            frozen_at: None,
            installing_event: genesis_event.event_id.clone(),
            installing_handoff: None,
            final_realm_head: None,
        },
    );

    let mut expected_generation = 0_u64;
    let mut expected_service = genesis_service;

    for transition in transitions {
        let handoff = &transition.handoff;
        let payload: arkret_models_kernel::events_payloads::RealmGovernanceStationChangePayload =
            serde_json::from_value(
                serde_json::to_value(&transition.change_event.payload)
                    .map_err(|error| E::ChainBroken(error.to_string()))?,
            )
            .map_err(|error| E::ChainBroken(error.to_string()))?;
        if transition.change_event.kind != EventKind::RealmGovernanceStationChange
            || payload.expected_governance_generation != handoff.from_generation
            || payload.new_governance_station_id != handoff.to_service_id
            || Some(&payload.expected_realm_stream_commit_id)
                != transition.change_commit.previous_commit_ref.as_ref()
        {
            return Err(E::ChainBroken(
                "handoff must bind the accepted governance Station change and its exact CAS".into(),
            ));
        }
        if handoff.realm_id != *realm_id {
            return Err(E::ChainBroken(
                "authority handoff belongs to another Realm".to_owned(),
            ));
        }
        if handoff.from_generation != expected_generation {
            return Err(E::GenerationMismatch(format!(
                "handoff starts at generation {} where {expected_generation} is required",
                handoff.from_generation
            )));
        }
        if handoff.to_generation != handoff.from_generation.saturating_add(1) {
            return Err(E::GenerationMismatch(format!(
                "handoff jumps from generation {} to {}; generations advance by exactly one",
                handoff.from_generation, handoff.to_generation
            )));
        }
        if handoff.from_service_id != expected_service {
            return Err(E::ChainBroken(format!(
                "handoff hands over from {} but generation {} is held by {expected_service}",
                handoff.from_service_id, handoff.from_generation
            )));
        }
        if handoff.from_service_id == handoff.to_service_id {
            return Err(E::ChainBroken(
                "a handoff must transfer authority to a different Station".to_owned(),
            ));
        }
        if signature_service_id(&handoff.old_authority_signature)? != handoff.from_service_id {
            return Err(E::StationMismatch(
                "outgoing handoff signature does not belong to from_service_id".to_owned(),
            ));
        }
        if signature_service_id(&handoff.new_authority_acceptance_signature)?
            != handoff.to_service_id
        {
            return Err(E::StationMismatch(
                "incoming handoff acceptance signature does not belong to to_service_id".to_owned(),
            ));
        }
        if transition.change_commit.governance_generation != handoff.from_generation {
            return Err(E::GenerationMismatch(format!(
                "the change commit is at generation {} but its handoff leaves generation {}",
                transition.change_commit.governance_generation, handoff.from_generation
            )));
        }
        if transition.change_commit.event_ref != transition.change_event.event_id
            || handoff.change_event_ref != transition.change_event.event_id
            || handoff.change_commit_id != transition.change_commit.commit_id
        {
            return Err(E::ChainBroken(
                "authority change Event, its commit, and the handoff do not address one another"
                    .to_owned(),
            ));
        }
        if signature_service_id(&transition.change_commit.signature)? != handoff.from_service_id {
            return Err(E::StationMismatch(
                "the change commit is not signed by the outgoing governance Station".to_owned(),
            ));
        }
        if !generations
            .get(&handoff.from_generation)
            .expect("the outgoing generation was validated")
            .admits(&transition.change_commit.authority_ref)
        {
            return Err(E::GenerationMismatch(
                "the change Commit does not name its outgoing authority record".into(),
            ));
        }
        if generations.contains_key(&handoff.to_generation) {
            return Err(E::ChainBroken(format!(
                "generation {} is installed twice; the chain forks",
                handoff.to_generation
            )));
        }
        let outgoing = generations
            .get_mut(&handoff.from_generation)
            .expect("the outgoing generation was validated");
        if transition.change_commit.committed_at < outgoing.effective_from
            || handoff.new_authority_acceptance_signature.created_at
                < transition.change_commit.committed_at
        {
            return Err(E::ChainBroken(
                "governance tenure timestamps run backwards".into(),
            ));
        }
        outgoing.frozen_at = Some(transition.change_commit.committed_at);
        outgoing.final_realm_head = Some(arkret_wire::CommitStreamHead {
            stream_ref: transition.change_commit.stream_ref.clone(),
            stream_position: transition.change_commit.stream_position,
            commit_id: transition.change_commit.commit_id.clone(),
        });
        generations.insert(
            handoff.to_generation,
            GenerationAuthority {
                service_id: handoff.to_service_id.clone(),
                effective_from: handoff.new_authority_acceptance_signature.created_at,
                frozen_at: None,
                installing_event: transition.change_event.event_id.clone(),
                installing_handoff: Some(handoff.handoff_id.clone()),
                final_realm_head: None,
            },
        );
        expected_generation = handoff.to_generation;
        expected_service = handoff.to_service_id.clone();
    }

    Ok(generations)
}

/// The DID-route dimension: `current_route_record` must be a method-native
/// authenticated resolution of `current_service_id`, and the online assertion
/// must be signed by a verification method that same document carries.
pub(super) fn verify_route_record(
    bundle: &RealmAuthorityBundle,
    now: Timestamp,
) -> ChainResult<AuthenticatedServiceResolution> {
    let resolution = bundle.current_route_record.clone();
    resolution
        .validate_shape(&bundle.current_assertion.current_service_id, now)
        .map_err(|error| E::RouteMismatch(error.to_string()))?;
    // WebVH carries its own verifiable history; verify it offline rather than
    // trusting the carrier. did:key is reconstructed from the identifier.
    // Mutable did:web has no history to verify, and `validate_shape` already
    // bound project(did) == current_service_id and the document digest.
    if !matches!(
        resolution.method_history_evidence,
        ResolutionMethodHistoryEvidence::DidWebDocument { .. }
    ) {
        crate::verify_authenticated_service_resolution_history(
            &resolution,
            &bundle.current_assertion.current_service_id,
            now,
        )
        .map_err(|error| E::RouteMismatch(error.to_string()))?;
    }
    // The unique `ArkretService` entry and its canonical https endpoint.
    resolution
        .projection()
        .map_err(|error| E::RouteMismatch(error.to_string()))?;
    let assertion_controller =
        signature_controller_did(&bundle.current_assertion.signature.verification_method)?;
    if assertion_controller != resolution.normalized_did_document.id {
        return Err(E::RouteMismatch(format!(
            "current assertion is signed under {assertion_controller} but the route record \
             resolves {}",
            resolution.normalized_did_document.id
        )));
    }
    Ok(resolution)
}

pub(super) fn verify_chain_signatures(
    bundle: &RealmAuthorityBundle,
    keys: &dyn RealmAuthorityKeyDirectory,
    resolution: &AuthenticatedServiceResolution,
) -> ChainResult<()> {
    verify_history_signatures(
        &bundle.genesis_event,
        &bundle.genesis_commit,
        &bundle.authority_transitions,
        keys,
    )?;

    // The current assertion's key comes from the route document itself, not
    // from the caller's directory: the route record is precisely the
    // authenticated statement of what the current Station's keys are, so
    // consulting anything else here would weaken the binding.
    let assertion = &bundle.current_assertion;
    let verifying_key = crate::jws::resolve_ed25519_pubkey_from_document(
        &resolution.normalized_did_document,
        assertion.signature.verification_method.as_str(),
    )
    .map_err(|error| {
        E::RouteMismatch(format!(
            "current assertion verification method is not in the route document: {error}"
        ))
    })?;
    let unsigned = canonical::unsigned_value(assertion, &["signature"])
        .map_err(|error| E::ChainBroken(error.to_string()))?;
    verify_detached_object_signature(
        &assertion.signature,
        &unsigned,
        DetachedSignatureContext::RealmAuthorityCurrentAssertion,
        &PublicKeyMaterial::Ed25519Raw {
            bytes: verifying_key.to_bytes().to_vec(),
        },
    )
    .map_err(|error| E::SignatureInvalid(error.to_string()))
}

pub(super) fn verify_history_signatures(
    genesis_event: &Event,
    genesis_commit: &StreamCommit,
    transitions: &[arkret_wire::RealmAuthorityTransition],
    keys: &dyn RealmAuthorityKeyDirectory,
) -> ChainResult<()> {
    verify_event_content_binding(genesis_event)?;
    verify_commit_signature(genesis_commit, keys)?;

    for transition in transitions {
        verify_event_content_binding(&transition.change_event)?;
        verify_commit_signature(&transition.change_commit, keys)?;
        // Both signatures seal the same unsigned handoff body; only the domain
        // separates them.
        let unsigned = canonical::unsigned_value(
            &transition.handoff,
            &[
                "old_authority_signature",
                "new_authority_acceptance_signature",
            ],
        )
        .map_err(|error| E::ChainBroken(error.to_string()))?;
        verify_detached(
            &transition.handoff.old_authority_signature,
            &unsigned,
            DetachedSignatureContext::RealmAuthorityHandoffOld,
            keys,
        )?;
        verify_detached(
            &transition.handoff.new_authority_acceptance_signature,
            &unsigned,
            DetachedSignatureContext::RealmAuthorityHandoffNewAcceptance,
            keys,
        )?;
    }

    Ok(())
}

pub(super) fn verify_commit_signature(
    commit: &StreamCommit,
    keys: &dyn RealmAuthorityKeyDirectory,
) -> ChainResult<()> {
    commit
        .validate_content_address()
        .map_err(|error| E::ChainBroken(error.to_string()))?;
    let unsigned = canonical::unsigned_value(commit, &["signature"])
        .map_err(|error| E::ChainBroken(error.to_string()))?;
    verify_detached(
        &commit.signature,
        &unsigned,
        DetachedSignatureContext::StreamCommit,
        keys,
    )
}

pub(super) fn verify_detached(
    signature: &DetachedObjectSignature,
    unsigned_body: &serde_json::Value,
    expected_context: DetachedSignatureContext,
    keys: &dyn RealmAuthorityKeyDirectory,
) -> ChainResult<()> {
    let key = keys
        .public_key_at(&signature.verification_method, signature.created_at)
        .ok_or_else(|| {
            E::MaterialIncomplete(format!(
                "no public key for verification method {}",
                signature.verification_method
            ))
        })?;
    verify_detached_object_signature(signature, unsigned_body, expected_context, &key)
        .map_err(|error| E::SignatureInvalid(error.to_string()))
}

/// An Event id is a digest of the Event's own canonical content. Re-deriving
/// it is what stops a bundle from pairing a real commit with a substituted
/// body.
pub(super) fn verify_event_content_binding(event: &Event) -> ChainResult<()> {
    let suite =
        canonical::digest_suite(event.event_id.digest_suite_code().as_str()).map_err(|error| {
            E::ChainBroken(format!(
                "Event id carries an unusable digest suite: {error}"
            ))
        })?;
    event
        .verify_event_id_matches_content_with_digest_suite(suite)
        .map_err(|error| E::ChainBroken(error.to_string()))
}

pub(super) fn signature_controller_did(verification_method: &DidUrl) -> ChainResult<Did> {
    let (controller, _) = verification_method
        .as_str()
        .split_once('#')
        .ok_or_else(|| {
            E::MaterialIncomplete(format!(
                "verification method {verification_method} has no fragment"
            ))
        })?;
    Did::new(controller.to_owned()).map_err(|error| {
        E::MaterialIncomplete(format!(
            "verification method {verification_method} does not name a DID: {error}"
        ))
    })
}

pub(super) fn signature_service_id(signature: &DetachedObjectSignature) -> ChainResult<DidCoreId> {
    let did = signature_controller_did(&signature.verification_method)?;
    project_did_to_core_id(&did).map_err(|error| {
        E::MaterialIncomplete(format!(
            "verification method {} does not project to a stable service id: {error}",
            signature.verification_method
        ))
    })
}
