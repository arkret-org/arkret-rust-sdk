//! Materialized Realm projection for the authority-commit protocol.

use std::collections::BTreeMap;

use arkret_canonical::Timestamp;
use arkret_wire::{
    ActorId, BlobRef, DidCoreId, Discoverability, FederationPolicy, HistoryAccess, JoinRule,
    PolicyId, RealmId, SchemaId, SecurityClass, StrandId, TrustDomainId,
};
use serde::{Deserialize, Serialize};
use serde_json::Value;

fn deserialize_owner_ids<'de, D: serde::Deserializer<'de>>(
    d: D,
) -> Result<arkret_canonical::OptionalField<Vec<DidCoreId>>, D::Error> {
    let ids = Vec::<DidCoreId>::deserialize(d)?;
    if ids.is_empty() || ids.windows(2).any(|w| w[0].as_str() >= w[1].as_str()) {
        return Err(serde::de::Error::custom(
            "expected nonempty strictly ordered Realm owners",
        ));
    }
    Ok(ids.into())
}

pub const PRINCIPAL_CONTROL_PURPOSE: &str = "principal_control";

/// Current Realm business projection. Commit ordering, finality, and Station
/// replacement live in `StreamCommit` / `RealmAuthorityBundle`, not in mirrored
/// reducer, digest-suite, or encryption-profile fields here.
#[derive(Clone, Debug, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Realm {
    pub id: RealmId,
    pub schema: String,
    pub purpose: arkret_models_kernel::events_payloads::realm::RealmPurpose,
    pub title: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    #[serde(deserialize_with = "arkret_canonical::serde_helpers::deserialize_non_null_optional")]
    pub summary: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    #[serde(deserialize_with = "arkret_canonical::serde_helpers::deserialize_non_null_optional")]
    pub security_class: Option<SecurityClass>,
    pub trust_domain: TrustDomainId,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    #[serde(deserialize_with = "arkret_canonical::serde_helpers::deserialize_non_null_optional")]
    pub historical_predecessor_ref:
        Option<arkret_models_kernel::events_payloads::HistoricalPredecessorRef>,
    #[serde(
        default,
        skip_serializing_if = "arkret_canonical::OptionalField::is_absent"
    )]
    #[serde(deserialize_with = "deserialize_owner_ids")]
    pub owning_organization_ids: arkret_canonical::OptionalField<Vec<DidCoreId>>,

    #[serde(
        deserialize_with = "arkret_models_kernel::governance::realm_lifecycle::deserialize_realm_schema_refs"
    )]
    pub schema_refs: Vec<SchemaId>,
    #[serde(
        default,
        skip_serializing_if = "arkret_canonical::OptionalField::is_absent"
    )]
    pub fields: arkret_canonical::OptionalField<BTreeMap<String, Value>>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    #[serde(deserialize_with = "arkret_canonical::serde_helpers::deserialize_non_null_optional")]
    pub policy_id: Option<PolicyId>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    #[serde(deserialize_with = "arkret_canonical::serde_helpers::deserialize_non_null_optional")]
    pub preview_policy_id: Option<PolicyId>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    #[serde(deserialize_with = "arkret_canonical::serde_helpers::deserialize_non_null_optional")]
    pub default_strand_id: Option<StrandId>,
    pub default_discoverability: Discoverability,
    pub default_join_rule: JoinRule,
    pub history_access: HistoryAccess,
    #[serde(rename = "encryption_backup_policy")]
    pub encryption_backup_strategy: arkret_wire::EncryptionBackupStrategy,
    pub governance_station_id: DidCoreId,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    #[serde(deserialize_with = "arkret_canonical::serde_helpers::deserialize_non_null_optional")]
    pub agent_participation:
        Option<arkret_models_kernel::governance::agent_participation::AgentParticipationPolicy>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    #[serde(deserialize_with = "arkret_canonical::serde_helpers::deserialize_non_null_optional")]
    pub federation_policy: Option<FederationPolicy>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    #[serde(deserialize_with = "arkret_canonical::serde_helpers::deserialize_non_null_optional")]
    pub max_authority_lifetime_ms: Option<u64>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    #[serde(deserialize_with = "arkret_canonical::serde_helpers::deserialize_non_null_optional")]
    pub retention_policy_id: Option<PolicyId>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    #[serde(deserialize_with = "arkret_canonical::serde_helpers::deserialize_non_null_optional")]
    pub avatar_blob_ref: Option<BlobRef>,
    pub created_by: ActorId,
    #[serde(with = "arkret_canonical::serde_helpers::canonical_timestamp")]
    pub created_at: Timestamp,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    #[serde(deserialize_with = "arkret_canonical::serde_helpers::deserialize_non_null_optional")]
    pub updated_by: Option<ActorId>,
    #[serde(
        default,
        skip_serializing_if = "Option::is_none",
        with = "arkret_canonical::serde_helpers::non_null_optional_canonical_timestamp"
    )]
    pub updated_at: Option<Timestamp>,
}

impl Realm {
    pub const SCHEMA: &'static str = SchemaId::REALM_V1;

    /// Enforce the current Realm policy relationship after the effective
    /// federation policy has been projected from its authoritative source.
    pub fn validate_kind_invariants(&self) -> Result<(), &'static str> {
        if self.security_class == Some(SecurityClass::HighAssurance)
            && self.federation_policy == Some(FederationPolicy::Open)
        {
            return Err("high_assurance Realm forbids federation_policy=open");
        }
        if let Some(predecessor) = &self.historical_predecessor_ref {
            if self.purpose
                != arkret_models_kernel::events_payloads::realm::RealmPurpose::Collaboration
            {
                return Err("only collaboration Realms may declare historical_predecessor_ref");
            }
            if predecessor.predecessor_realm_id == self.id {
                return Err("historical_predecessor_ref cannot reference the Realm itself");
            }
        }
        Ok(())
    }

    pub fn new(
        id: RealmId,
        title: impl Into<String>,
        created_by: ActorId,
        trust_domain: TrustDomainId,
        governance_station_id: DidCoreId,
    ) -> Self {
        Self {
            purpose: arkret_models_kernel::events_payloads::realm::RealmPurpose::Collaboration,
            id,
            schema: Self::SCHEMA.to_owned(),
            title: title.into(),
            summary: None,
            security_class: None,
            trust_domain,
            historical_predecessor_ref: None,
            governance_station_id,
            agent_participation: None,
            max_authority_lifetime_ms: None,
            owning_organization_ids: Default::default(),
            schema_refs: vec![SchemaId::RealmV1],
            fields: Default::default(),
            policy_id: None,
            preview_policy_id: None,
            default_strand_id: None,
            default_discoverability: Discoverability::InviteOnly,
            default_join_rule: JoinRule::Invite,
            history_access: HistoryAccess::SinceJoin,
            encryption_backup_strategy: arkret_wire::EncryptionBackupStrategy::EpochContentRoots,
            federation_policy: None,
            retention_policy_id: None,
            avatar_blob_ref: None,
            created_by,
            created_at: Timestamp::now(),
            updated_by: None,
            updated_at: None,
        }
    }
}

#[cfg(test)]
mod tests {
    use arkret_wire::AccountId;

    use super::*;

    #[test]
    fn high_assurance_realm_rejects_open_federation() {
        let principal = DidCoreId::new("ak:did_core:web:alice.example").unwrap();
        let station = DidCoreId::new("ak:did_core:web:station.example").unwrap();
        let mut realm = Realm::new(
            RealmId::new("ak:realm:AWdkiR5jlnGgdx6sVlaEmGK5CATkDmi21Mn8gxnUmrZe").unwrap(),
            "Compliance Vault",
            ActorId::account(AccountId::new(principal, station.clone())),
            TrustDomainId::new("ak:trust_domain:example.net").unwrap(),
            station,
        );
        realm.security_class = Some(SecurityClass::HighAssurance);
        realm.federation_policy = Some(FederationPolicy::Open);
        assert!(realm.validate_kind_invariants().is_err());
        realm.federation_policy = Some(FederationPolicy::Restricted);
        assert!(realm.validate_kind_invariants().is_ok());
    }
}
