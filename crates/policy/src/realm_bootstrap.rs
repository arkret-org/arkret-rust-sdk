//! Realm genesis and governance-Station change helpers.
//!
//! Realm creation is one producer-signed `ak.realm.create` Event. Its
//! immutable genesis payload names the initial governance Station and initial
//! policy. Stream position, predecessor binding, and admission are supplied
//! only by the governance Station's [`arkret_wire::StreamCommit`].

use arkret_canonical::Timestamp;
use arkret_event_draft::{EventIntent, EventPayloadExt, TypedEventDraft};
use arkret_models_kernel::events_payloads::{
    RealmCreatePayload, RealmGovernanceStationChangePayload, RealmOwnerTransferPayload,
};
use arkret_wire::{ActorId, Event, EventKind, RealmId, Result, ScopeRef, WireError, event_spec};

/// Validated immutable facts extracted from the Realm genesis Event.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct ValidatedRealmGenesis {
    pub realm_id: RealmId,
    pub creator_actor_id: ActorId,
    pub governance_station_id: arkret_wire::DidCoreId,
}

/// Validate the sole Event accepted at position zero of a Realm stream.
///
/// The caller still verifies the producer proof and the enclosing
/// [`arkret_wire::StreamCommit`]. This function deliberately performs no
/// ordering or predecessor work: those are properties of the commit stream,
/// not of the producer Event.
pub fn validate_realm_genesis_event(
    event: &Event,
) -> std::result::Result<ValidatedRealmGenesis, WireError> {
    if event.kind != EventKind::RealmCreate || event.scope_ref != ScopeRef::RealmGenesis {
        return Err(WireError::Protocol(
            "realm genesis must be an ak.realm.create with realm_genesis scope and event-derived Realm identity".to_owned(),
        ));
    }

    let payload: RealmCreatePayload = event.typed_payload::<event_spec::RealmCreate>()?;
    payload.object.validate()?;
    if payload.object.purpose == arkret_models_kernel::events_payloads::RealmPurpose::Sidecar {
        arkret_wire::GenesisGovernance::from_genesis(event)?;
        if payload.object.source_realm_id.as_ref() == Some(&RealmId::from_event_id(&event.event_id))
        {
            return Err(WireError::Protocol(
                "a Sidecar cannot be its own source".into(),
            ));
        }
    }
    Ok(ValidatedRealmGenesis {
        realm_id: RealmId::from_event_id(&event.event_id),
        creator_actor_id: event.actor_id.clone(),
        governance_station_id: payload.object.governance_station_id,
    })
}

/// Construct the second member of the private bootstrap transaction. Only the
/// signed first Event supplies the RealmId, owner and governing Station.
#[cfg(feature = "extension-agent")]
pub fn sidecar_main_strand_payload(
    create: &Event,
    created_at: Timestamp,
) -> Result<arkret_models_collaboration::events_payloads::StrandCreatePayload> {
    use arkret_models_collaboration::objects::profiles::StrandTrack;
    use arkret_models_collaboration::objects::strand::Strand;
    let validated = validate_realm_genesis_event(create)?;
    if !matches!(
        arkret_wire::GenesisGovernance::from_genesis(create)?,
        arkret_wire::GenesisGovernance::Sidecar(_)
    ) {
        return Err(WireError::Protocol(
            "main private discussion requires Sidecar genesis".into(),
        ));
    }
    let mut object = Strand::new_create(validated.realm_id, "", validated.creator_actor_id);
    object.metadata = None;
    object.state = None;
    object.created_at = created_at;
    object.tracks.clear();
    object
        .tracks
        .insert("discussion".into(), StrandTrack::default().primary());
    Ok(
        arkret_models_collaboration::events_payloads::StrandCreatePayload {
            initial_placement: None,
            object,
            participant_authority_digest: None,
            audience_revision: None,
        },
    )
}

/// Verify the pair after native signature and EventId verification. The caller
/// must still check source eligibility, protection floor and uniqueness under lock.
#[cfg(feature = "extension-agent")]
pub fn validate_sidecar_creation_pair(
    create: &Event,
    main: &Event,
) -> Result<(RealmId, arkret_wire::StrandId)> {
    let expected = sidecar_main_strand_payload(create, main.created_at)?;
    let realm = expected.object.realm_id.clone();
    let device = create
        .account_device_producer()?
        .ok_or_else(|| WireError::Protocol("missing owner device".into()))?;
    if main.kind != EventKind::StrandCreate
        || main.event_id == create.event_id
        || main.scope_ref
            != (ScopeRef::Realm {
                realm_id: realm.clone(),
            })
        || main.actor_id != create.actor_id
        || main.executed_by.is_some()
        || main.authorization_ref.is_some()
        || main
            .account_device_producer()?
            .as_ref()
            .is_none_or(|other| other.device_id != device.device_id)
    {
        return Err(WireError::Protocol(
            "Sidecar founding pair differs in scope, author or device".into(),
        ));
    }
    let mut actual = serde_json::to_value(&main.payload)?;
    if let Some(track) = actual
        .pointer_mut("/object/tracks/discussion")
        .and_then(serde_json::Value::as_object_mut)
        && track.get("enabled") == Some(&serde_json::Value::Bool(true))
    {
        track.remove("enabled");
    }
    if actual != serde_json::to_value(expected)? {
        return Err(WireError::Protocol(
            "invalid main private discussion".into(),
        ));
    }
    Ok((realm, arkret_wire::StrandId::from_event_id(&main.event_id)))
}

/// Draft a Realm owner transfer Event.
///
/// Authorization is evaluated by the current governance Station against the
/// current committed Realm projection; the producer Event carries no state
/// predecessor or embedded projection authorization reference.
pub fn build_realm_owner_transfer_intent(
    scope_ref: ScopeRef,
    actor_id: ActorId,
    created_at: Timestamp,
    payload: RealmOwnerTransferPayload,
) -> Result<EventIntent> {
    if scope_ref.realm_id().is_none()
        || !payload
            .expected_state_digest
            .as_str()
            .starts_with("sha256:")
    {
        return Err(WireError::Protocol(
            "schema_violation: invalid Realm owner transfer payload".to_owned(),
        ));
    }
    payload
        .acceptance_intent(&scope_ref, &actor_id)?
        .validate_acceptance(&payload.successor_acceptance)?;
    TypedEventDraft::<event_spec::RealmOwnerTransfer>::new(scope_ref, actor_id, payload)
        .map_err(|error| WireError::Protocol(error.to_string()))?
        .into_intent(created_at)
        .map_err(|error| WireError::Protocol(error.to_string()))
}

/// Draft the Realm-stream Event that authorizes a planned governance-Station
/// handoff. The expected generation and Realm-stream head prevent a stale
/// administrator decision from changing the authority route.
pub fn build_governance_station_change_intent(
    scope_ref: ScopeRef,
    actor_id: ActorId,
    created_at: Timestamp,
    payload: RealmGovernanceStationChangePayload,
) -> Result<EventIntent> {
    if !matches!(scope_ref, ScopeRef::Realm { .. })
        || payload.expected_governance_generation == u64::MAX
    {
        return Err(WireError::Protocol(
            "schema_violation: invalid governance Station change payload".to_owned(),
        ));
    }
    TypedEventDraft::<event_spec::RealmGovernanceStationChange>::new(scope_ref, actor_id, payload)
        .map_err(|error| WireError::Protocol(error.to_string()))?
        .into_intent(created_at)
        .map_err(|error| WireError::Protocol(error.to_string()))
}

#[cfg(test)]
mod tests {
    use arkret_models_kernel::events_payloads::{RealmGenesis, RealmPurpose};
    use arkret_wire::{
        AccountId, DidCoreId, Discoverability, GenesisSalt, HistoryAccess, JoinRule, SecurityClass,
        TrustDomainId,
    };

    use super::*;

    #[cfg(feature = "extension-agent")]
    #[test]
    fn private_genesis_fixes_home_and_derives_the_main_discussion() {
        use arkret_models_kernel::sidecar_types::SidecarEncryptionMode;
        let home = DidCoreId::new("ak:did_core:web:station.example").unwrap();
        let owner = AccountId::new(
            DidCoreId::new("ak:did_core:web:alice.example").unwrap(),
            home.clone(),
        );
        let source = RealmId::from_event_id(&arkret_wire::EventId::from_digest(
            arkret_canonical::DigestSuite::Sha256,
            [7; 32],
        ));
        let at = "2026-09-27T00:00:00.000Z".parse().unwrap();
        for mode in [
            SidecarEncryptionMode::MlsRequired,
            SidecarEncryptionMode::PlaintextAllowed,
        ] {
            let genesis = RealmGenesis::sidecar(
                GenesisSalt::new("A".repeat(43)).unwrap(),
                TrustDomainId::new("ak:trust_domain:example").unwrap(),
                SecurityClass::Standard,
                &owner,
                source.clone(),
                mode,
            )
            .unwrap();
            let mut invalid = genesis.clone();
            invalid.initial_join_rule = JoinRule::Invite;
            assert!(invalid.validate().is_err());
            invalid = genesis.clone();
            invalid.purpose = RealmPurpose::Collaboration;
            assert!(invalid.validate().is_err());
            let draft = TypedEventDraft::<event_spec::RealmCreate>::new(
                ScopeRef::RealmGenesis,
                ActorId::account(owner.clone()),
                RealmCreatePayload::new(genesis),
            )
            .unwrap()
            .author_with_digest_suite(at, arkret_canonical::DigestSuite::Sha256)
            .unwrap();
            let event = draft.event();
            let governor = arkret_wire::GenesisGovernance::from_genesis(event).unwrap();
            governor.validate_current(&home, 0).unwrap();
            assert!(governor.validate_current(&home, 1).is_err());
            assert!(governor.require_transferable().is_err());
            let main = sidecar_main_strand_payload(event, at).unwrap();
            assert_ne!(main.object.realm_id, source);
            assert_eq!(
                main.object.realm_id,
                RealmId::from_event_id(&event.event_id)
            );
            let object = serde_json::to_value(main.object).unwrap();
            assert_eq!(object.as_object().unwrap().len(), 5);
            assert_eq!(
                object["tracks"],
                serde_json::json!({"discussion":{"primary":true}})
            );
        }
    }

    #[test]
    fn authored_genesis_accepts_only_the_create_scope_and_derived_identity() {
        let station = DidCoreId::new("ak:did_core:web:station.example").unwrap();
        let actor = ActorId::account(AccountId::new(
            DidCoreId::new("ak:did_core:web:alice.example").unwrap(),
            station.clone(),
        ));
        let payload = RealmCreatePayload::new(
            RealmGenesis::new(
                RealmPurpose::Collaboration,
                GenesisSalt::new("A".repeat(43)).unwrap(),
                TrustDomainId::new("ak:trust_domain:example").unwrap(),
                SecurityClass::Standard,
                station.clone(),
                JoinRule::Invite,
                HistoryAccess::SinceJoin,
                Discoverability::Unlisted,
                None,
                None,
            )
            .unwrap(),
        );
        let authored = TypedEventDraft::<event_spec::RealmCreate>::new(
            ScopeRef::RealmGenesis,
            actor.clone(),
            payload,
        )
        .unwrap()
        .author_with_digest_suite(
            "2026-09-27T00:00:00.000Z".parse().unwrap(),
            arkret_canonical::DigestSuite::Sha256,
        )
        .unwrap();
        let event = authored.event().clone();
        let valid = validate_realm_genesis_event(&event).unwrap();
        assert_eq!(valid.realm_id, RealmId::from_event_id(&event.event_id));
        assert_eq!(valid.creator_actor_id, actor);
        assert_eq!(valid.governance_station_id, station);
        let mut carried_scope = event.clone();
        carried_scope.scope_ref = ScopeRef::Realm {
            realm_id: RealmId::from_event_id(&event.event_id),
        };
        assert!(validate_realm_genesis_event(&carried_scope).is_err());
        let mut wrong_kind = event;
        wrong_kind.kind = EventKind::ActorProfileCreate;
        assert!(validate_realm_genesis_event(&wrong_kind).is_err());
    }
}
