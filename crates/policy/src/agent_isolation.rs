//! Runtime content is partitioned by full actor coordinates. This module
//! does not mint permissions or infer routing from an Agent prompt.

use arkret_models_collaboration::sidecar::{
    Sidecar, SidecarCurrentPermission, SidecarEventExchangeBinding, SidecarExchangeRole,
    SidecarState,
};
use arkret_wire::{AccountId, RealmId, SidecarContextRef};

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct AgentContentPartition<'a> {
    pub controller: &'a AccountId,
    pub agent: &'a AccountId,
    pub realm: &'a RealmId,
}

pub struct SidecarTransfer<'a> {
    pub sidecar: &'a Sidecar,
    pub mounted_context: &'a SidecarContextRef,
    pub controls: &'a [arkret_models_collaboration::events_payloads::sidecar::SidecarExchangeControlPayload],
    pub binding: &'a SidecarEventExchangeBinding,
    pub permission: &'a SidecarCurrentPermission,
}

impl AgentContentPartition<'_> {
    /// The adapter supplies current native authorization and disclosure on
    /// every action, including retries. No external target has a partition.
    pub fn allows_transfer(
        &self,
        destination: Option<&AgentContentPartition<'_>>,
        both_paths_authorized: bool,
        exchange: Option<&SidecarTransfer<'_>>,
        verify_current_exchange: impl FnOnce(&SidecarTransfer<'_>) -> bool,
    ) -> bool {
        let Some(target) = destination else {
            return false;
        };
        if !both_paths_authorized
            || target.controller != self.controller
            || target.agent != self.agent
        {
            return false;
        }
        if target.realm == self.realm {
            return exchange.is_none();
        }
        let Some(route) = exchange else { return false };
        let private = route.sidecar;
        let binding = route.binding;
        if private.state != SidecarState::Active
            || &private.controller_account_id != self.controller
            || &route.permission.agent_account_id != self.agent
            || private.validate_shape().is_err()
            || binding.validate_shape().is_err()
            || route.controls.iter().any(|row| {
                row.validate().is_err() || &row.strand_context() != route.mounted_context
            })
        {
            return false;
        }
        let registered = match binding.role {
            SidecarExchangeRole::Request => {
                self.realm == &private.source_realm_id
                    && target.realm == &private.id
                    && binding.request_context.as_ref().is_some_and(|context| {
                        context
                            .addressed_agent_ids
                            .contains(&self.agent.principal_id)
                    })
            }
            SidecarExchangeRole::UserFacingResponse => {
                self.realm == &private.id
                    && target.realm == &private.source_realm_id
                    && route.permission.reply_allowed
            }
            SidecarExchangeRole::Internal => false,
        };
        registered && verify_current_exchange(route)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn one_session_does_not_combine_content_grants() {
        let account = |id: &str| {
            AccountId::new(
                id.parse().unwrap(),
                "ak:did_core:web:station.example".parse().unwrap(),
            )
        };
        let owner = account("ak:did_core:web:alice.example");
        let agent = account("ak:did_core:web:agent.example");
        let other = account("ak:did_core:web:other.example");
        let realm = |n| {
            RealmId::from_event_id(&arkret_wire::EventId::from_digest(
                arkret_canonical::DigestSuite::Sha256,
                [n; 32],
            ))
        };
        let a = realm(7);
        let b = realm(8);
        let source = AgentContentPartition {
            controller: &owner,
            agent: &agent,
            realm: &a,
        };
        let target = AgentContentPartition {
            realm: &b,
            ..source
        };
        for scope in [source, target] {
            assert!(scope.allows_transfer(Some(&scope), true, None, |_| false));
            assert!(!scope.allows_transfer(Some(&scope), false, None, |_| true));
            assert!(!scope.allows_transfer(None, true, None, |_| true));
        }
        for denied in [
            target,
            AgentContentPartition {
                controller: &other,
                ..source
            },
            AgentContentPartition {
                agent: &other,
                ..source
            },
        ] {
            assert!(!source.allows_transfer(Some(&denied), true, None, |_| true));
        }
    }
}
