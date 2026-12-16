//! Capability event payloads.

use arkret_wire::ActorId;

use crate::internal_prelude::*;

impl CapabilityGrantPayload {
    pub fn validate_identifiers(&self) -> Result<()> {
        self.grant.validate_action_constraints()?;
        for constraint in &self.grant.constraints {
            constraint.validate_identifiers()?;
        }
        Ok(())
    }
}

impl CapabilityGrantCreateBody {
    pub fn validate_action_constraints(&self) -> Result<()> {
        validate_ghost_lookup(&self.actions, &self.subject, &self.constraints)?;
        for constraint in &self.constraints {
            constraint.validate_approval_actions(&self.actions)?;
        }
        if self
            .actions
            .iter()
            .any(|action| action == CapabilityActionId::SIDECAR_WRITE)
            && self
                .constraints
                .iter()
                .any(|constraint| !constraint.allowed_strand_ids.is_empty())
        {
            return Err(WireError::Protocol(
                "Sidecar write authority does not admit allowed_strand_ids".into(),
            ));
        }
        Ok(())
    }

    /// Structural checks only. Ownership, current rights and management gates
    /// must still be decided by the accepting Station in its transaction.
    pub fn validate_owned_agent_shape(&self) -> Result<()> {
        use crate::governance::grant_constraint::GrantConstraintKind;
        self.validate_action_constraints()?;
        let owned = self.issuer_authority_refs.iter().find_map(|reference| {
            if let IssuerAuthorityRef::OwnedAgent {
                realm_id,
                controller_account_id,
                ..
            } = reference
            {
                Some((realm_id, controller_account_id))
            } else {
                None
            }
        });
        let Some((realm, controller)) = owned else {
            return Ok(());
        };
        let terminal = self.constraints.iter().any(|constraint| {
            constraint.constraint_kind == GrantConstraintKind::AuthorityControl
                && constraint.constraint_subkind.is_none()
                && constraint.max_authority_depth == Some(0)
                && constraint.authority_regrant_allowed == Some(false)
        });
        if self.issuer_authority_refs.len() != 1
            || self.realm_id.as_ref() != Some(realm)
            || self.issuer_id.as_account_id() != Some(controller)
            || !matches!(&self.subject, CapabilitySubject::Actor(actor) if actor.as_account_id().is_some())
            || !terminal
        {
            return Err(WireError::Protocol(
                "invalid terminal owned Agent authority source".into(),
            ));
        }
        Ok(())
    }
}

#[derive(Clone, Debug, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct CapabilityGrantPayload {
    /// Genesis body omits the id. The reducer retypes the accepted EventId
    /// into a GrantId and inserts it into the projected CapabilityGrant.
    pub grant: CapabilityGrantCreateBody,
}

include!("generated/capability_contracts.rs");
