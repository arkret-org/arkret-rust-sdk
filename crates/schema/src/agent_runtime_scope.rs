//! Typed consumer for the canonical Agent runtime scope registry.
//!
//! The operation sets are generated from
//! `spec/v1/artifacts/registry/agent-runtime-scope-registry.json`. Product code
//! consumes the static descriptors and never parses the registry at runtime.
//!
//! Each controller-signed key selects its own runtime capabilities. Initial
//! provisioning validates its independent authoring floor; its identity
//! commitment does not constrain a later key. Sessions inherit the accepted
//! key ceiling and must retain that key's selected capability floors.

use std::collections::BTreeSet;

use arkret_wire::error_codes::ReasonCode;
use thiserror::Error;

use crate::generated::{
    AGENT_RUNTIME_CAPABILITIES, agent_runtime_capability_descriptor,
    agent_runtime_scope_layer_descriptor,
};
pub use crate::generated::{
    AgentRuntimeCapability, AgentRuntimeCapabilitySelectionRule, AgentRuntimeScopeLayer,
};

/// The first layer that omits a mandatory operation of a selected capability.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct AgentRuntimeScopeDeficiency {
    pub layer: AgentRuntimeScopeLayer,
    pub missing_operations: Vec<String>,
    pub reason: ReasonCode,
    pub recovery: &'static str,
}

#[derive(Debug, Error)]
pub enum AgentRuntimeScopeError {
    #[error("generated agent runtime scope descriptor is inconsistent")]
    InconsistentDescriptor,
}

/// Capabilities the accepted authorizing key actions select.
///
/// Registry invariant: selection uses exact operation-token equality against
/// only the accepted authorizing key actions array.
pub fn selected_agent_runtime_capabilities(
    authorizing_key_actions: impl IntoIterator<Item = impl AsRef<str>>,
) -> Result<Vec<AgentRuntimeCapability>, AgentRuntimeScopeError> {
    let present = authorizing_key_actions
        .into_iter()
        .map(|operation| operation.as_ref().to_owned())
        .collect::<BTreeSet<_>>();
    let mut selected = Vec::new();
    for descriptor in AGENT_RUNTIME_CAPABILITIES {
        if descriptor
            .mandatory_operations
            .iter()
            .any(|operation| !descriptor.activation_operations.contains(operation))
        {
            return Err(AgentRuntimeScopeError::InconsistentDescriptor);
        }
        let is_selected = match descriptor.selection_rule {
            AgentRuntimeCapabilitySelectionRule::AnyActivationOperationPresentInAuthorizingKeyActions => descriptor
                .activation_operations
                .iter()
                .any(|operation| present.contains(operation.as_str())),
        };
        if is_selected {
            selected.push(descriptor.capability);
        }
    }
    Ok(selected)
}

fn required_agent_runtime_operations(
    capabilities: impl IntoIterator<Item = AgentRuntimeCapability>,
) -> Result<Vec<String>, AgentRuntimeScopeError> {
    let mut required = BTreeSet::new();
    for capability in capabilities {
        required.extend(
            agent_runtime_capability_descriptor(capability)
                .mandatory_operations
                .iter()
                .map(|operation| operation.as_str().to_owned()),
        );
    }
    Ok(required.into_iter().collect())
}

/// Expand a draft scope with the mandatory operations of every
/// capability the draft already activates. Authoring completion never adds a
/// capability the draft did not select.
pub fn complete_agent_runtime_scope(
    draft_actions: impl IntoIterator<Item = impl AsRef<str>>,
) -> Result<Vec<String>, AgentRuntimeScopeError> {
    let mut seen = BTreeSet::new();
    let draft = draft_actions
        .into_iter()
        .map(|operation| operation.as_ref().to_owned())
        .filter(|operation| seen.insert(operation.clone()))
        .collect::<Vec<_>>();
    let capabilities = selected_agent_runtime_capabilities(&draft)?;
    let mut completed = required_agent_runtime_operations(capabilities)?;
    for operation in draft {
        if !completed.contains(&operation) {
            completed.push(operation);
        }
    }
    Ok(completed)
}

/// Assess the accepted key and a session derived from that key.
pub fn assess_agent_runtime_scopes(
    key_authorization_scope: impl IntoIterator<Item = impl AsRef<str>>,
    session_scope: impl IntoIterator<Item = impl AsRef<str>>,
) -> Result<Option<AgentRuntimeScopeDeficiency>, AgentRuntimeScopeError> {
    let key = collect_scope(key_authorization_scope);
    assess_agent_runtime_scope_layers(
        &key,
        &[
            (AgentRuntimeScopeLayer::KeyAuthorization, key.clone()),
            (
                AgentRuntimeScopeLayer::Session,
                collect_scope(session_scope),
            ),
        ],
    )
}

/// Validate the initial provisioning floor without creating a lifetime ceiling.
pub fn assess_agent_runtime_provision_scope(
    provision_scope: impl IntoIterator<Item = impl AsRef<str>>,
) -> Result<Option<AgentRuntimeScopeDeficiency>, AgentRuntimeScopeError> {
    let scope = collect_scope(provision_scope);
    assess_agent_runtime_scope_layers(
        &scope,
        &[(AgentRuntimeScopeLayer::Provision, scope.clone())],
    )
}

/// Validate a newly controller-authorized key independently of the birth scope.
pub fn assess_agent_runtime_key_scope(
    key_authorization_scope: impl IntoIterator<Item = impl AsRef<str>>,
) -> Result<Option<AgentRuntimeScopeDeficiency>, AgentRuntimeScopeError> {
    let key = collect_scope(key_authorization_scope);
    assess_agent_runtime_scope_layers(
        &key,
        &[(AgentRuntimeScopeLayer::KeyAuthorization, key.clone())],
    )
}

fn collect_scope(scope: impl IntoIterator<Item = impl AsRef<str>>) -> BTreeSet<String> {
    scope
        .into_iter()
        .map(|value| value.as_ref().to_owned())
        .collect()
}

fn assess_agent_runtime_scope_layers(
    authorizing_actions: &BTreeSet<String>,
    supplied: &[(AgentRuntimeScopeLayer, BTreeSet<String>)],
) -> Result<Option<AgentRuntimeScopeDeficiency>, AgentRuntimeScopeError> {
    let capabilities = selected_agent_runtime_capabilities(authorizing_actions)?;
    let required = required_agent_runtime_operations(capabilities)?;

    for (layer, present) in supplied {
        let layer = *layer;
        let missing = required
            .iter()
            .filter(|operation| !present.contains(operation.as_str()))
            .cloned()
            .collect::<Vec<_>>();
        if missing.is_empty() {
            continue;
        }
        let rule = agent_runtime_scope_layer_descriptor(layer);
        if rule.layer != layer {
            return Err(AgentRuntimeScopeError::InconsistentDescriptor);
        }
        let reason = reason_for_layer(layer);
        if reason.as_str() != rule.missing_reason {
            return Err(AgentRuntimeScopeError::InconsistentDescriptor);
        }
        return Ok(Some(AgentRuntimeScopeDeficiency {
            layer,
            missing_operations: missing,
            reason,
            recovery: rule.recovery,
        }));
    }
    Ok(None)
}

fn reason_for_layer(layer: AgentRuntimeScopeLayer) -> ReasonCode {
    match layer {
        AgentRuntimeScopeLayer::Provision => ReasonCode::AgentKeyScopeReauthorizationRequired,
        AgentRuntimeScopeLayer::KeyAuthorization => {
            ReasonCode::AgentKeyScopeReauthorizationRequired
        }
        AgentRuntimeScopeLayer::Session => ReasonCode::AgentSessionScopeRefreshRequired,
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    const CHAT: [&str; 3] = [
        "ak.self.events.command.submit.v1",
        "ak.self.committed_event.read.scan.v1",
        "ak.self.committed_event.stream.subscribe.v1",
    ];

    #[test]
    fn a_new_key_selects_its_own_capabilities() {
        assert!(
            assess_agent_runtime_provision_scope(["ak.self.authz.read.check.v1"])
                .unwrap()
                .is_none()
        );
        assert!(assess_agent_runtime_key_scope(CHAT).unwrap().is_none());
        let missing = assess_agent_runtime_key_scope([CHAT[1]]).unwrap().unwrap();
        assert_eq!(missing.layer, AgentRuntimeScopeLayer::KeyAuthorization);
        assert_eq!(
            missing.reason,
            ReasonCode::AgentKeyScopeReauthorizationRequired
        );
        assert!(missing.missing_operations.contains(&CHAT[0].to_owned()));
    }

    #[test]
    fn a_session_cannot_suppress_the_key_capability_floor() {
        let missing = assess_agent_runtime_scopes(CHAT, ["ak.self.authz.read.check.v1"])
            .unwrap()
            .unwrap();
        assert_eq!(missing.layer, AgentRuntimeScopeLayer::Session);
        assert_eq!(missing.reason, ReasonCode::AgentSessionScopeRefreshRequired);
        assert_eq!(missing.missing_operations.len(), CHAT.len());
        assert!(assess_agent_runtime_scopes(CHAT, CHAT).unwrap().is_none());
    }

    #[test]
    fn initial_provisioning_validates_its_own_floor() {
        let missing = assess_agent_runtime_provision_scope([CHAT[0]])
            .unwrap()
            .unwrap();
        assert_eq!(missing.layer, AgentRuntimeScopeLayer::Provision);
        assert_eq!(
            missing.reason,
            ReasonCode::AgentKeyScopeReauthorizationRequired
        );
    }

    #[test]
    fn authoring_completion_only_expands_selected_capabilities() {
        let unrelated = "ak.self.authz.read.check.v1";
        assert_eq!(
            complete_agent_runtime_scope([unrelated]).unwrap(),
            [unrelated]
        );
        assert!(
            selected_agent_runtime_capabilities(["ak.self.events.command.submit.v1.extra"])
                .unwrap()
                .is_empty()
        );
        let completed = complete_agent_runtime_scope([CHAT[1]]).unwrap();
        assert_eq!(completed.len(), CHAT.len());
        assert!(
            CHAT.iter()
                .all(|op| completed.iter().any(|value| value == op))
        );
    }
}
