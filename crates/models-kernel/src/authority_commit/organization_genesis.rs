//! Organization Genesis checks that depend on the typed Realm genesis payload.
pub use arkret_wire::OrganizationGenesisSignerFact;
use arkret_wire::{
    CommittedEventFullView, GenesisGovernance, RealmAuthorityBundle, Result, WireError,
};

pub trait OrganizationGenesisSignerFactExt {
    fn validate_commit_binding(
        &self,
        full: &CommittedEventFullView,
        suite: arkret_canonical::DigestSuite,
    ) -> Result<()>;
}

fn invalid(message: &str) -> WireError {
    WireError::Protocol(message.to_owned())
}

impl OrganizationGenesisSignerFactExt for OrganizationGenesisSignerFact {
    fn validate_commit_binding(
        &self,
        full: &CommittedEventFullView,
        suite: arkret_canonical::DigestSuite,
    ) -> Result<()> {
        full.validate_shape()?;
        full.commit.validate_content_address()?;
        self.validate_event_binding(&full.event, suite)?;
        let genesis: crate::events_payloads::realm::RealmCreatePayload =
            serde_json::from_value(serde_json::to_value(&full.event.payload)?)?;
        if genesis.object.governance_station_id
            != arkret_wire::detached_signature_service_id(&full.commit.signature)?
        {
            return Err(invalid(
                "Org Genesis Commit signer differs from the governor selected by its signed Event",
            ));
        }

        if full.commit.stream_position != 0
            || full.commit.governance_generation != 0
            || full.commit.previous_commit_ref.is_some()
            || full.commit.producer_signer_fact_digest.as_ref() != Some(&self.digest()?)
        {
            return Err(invalid(
                "original Genesis Commit does not bind this exact Org source",
            ));
        }
        Ok(())
    }
}

/// Verify the closed typed source carried by an Organization authority bundle.
/// This checks original bindings; callers still verify Org intent before trusting G.
pub fn organization_genesis_signer_fact(
    bundle: &RealmAuthorityBundle,
) -> Result<Option<OrganizationGenesisSignerFact>> {
    let candidate = matches!(
        GenesisGovernance::from_genesis(&bundle.genesis_event)?,
        GenesisGovernance::Organization
    );
    if !candidate {
        if bundle.producer_signer_fact.is_some() {
            return Err(invalid(
                "non-Org public bundle must omit its producer signer fact",
            ));
        }
        return Ok(None);
    }
    let fact = bundle
        .producer_signer_fact
        .clone()
        .ok_or_else(|| invalid("Org public bundle lacks its original Genesis source"))?;
    let original = CommittedEventFullView {
        event: bundle.genesis_event.clone(),
        commit: bundle.genesis_commit.clone(),
    };
    fact.validate_commit_binding(
        &original,
        original.event.event_id.digest_suite_code().digest_suite(),
    )?;
    Ok(Some(fact))
}
