//! Validate service claims against handlers registered by the host.

use std::collections::BTreeSet;

use arkret_wire::{
    BindingKind, OperationBindingPair, ServiceKind, ServiceOperationId, WireError,
    operation_bundle_descriptor, requirements_for,
};

/// Register only installed providers. Consumed operations and runtime
/// eligibility checks are not capabilities of this router.
#[derive(Default)]
pub struct MountedOperationRegistry {
    installed: BTreeSet<OperationBindingPair>,
}

impl MountedOperationRegistry {
    pub fn register(&mut self, pair: OperationBindingPair) -> Result<(), WireError> {
        if !self.installed.insert(pair) {
            return Err(WireError::Protocol(format!(
                "duplicate operation binding: {pair:?}"
            )));
        }
        Ok(())
    }

    pub fn register_http_json(&mut self, method: &str, path: &str) -> Result<(), WireError> {
        let operation_id = ServiceOperationId::from_http_request(method, path)
            .filter(|op| op.descriptor().http_path == path)
            .ok_or_else(|| WireError::Protocol(format!("unknown HTTP binding: {method} {path}")))?;
        self.register(OperationBindingPair {
            operation_id,
            binding_kind: BindingKind::HttpJson,
        })
    }

    pub fn provides_bundle(&self, kind: ServiceKind, bundle_id: &str) -> bool {
        operation_bundle_descriptor(bundle_id).is_some_and(|bundle| {
            bundle.service_kind == kind
                && bundle
                    .members
                    .iter()
                    .all(|pair| self.installed.contains(pair))
        })
    }

    /// Check all inherited provide edges, including non-HTTP bindings.
    pub fn require_profile(&self, profile: &str) -> Result<(), WireError> {
        let mut pending = vec![profile];
        let mut seen = BTreeSet::new();
        while let Some(id) = pending.pop() {
            if !seen.insert(id) {
                continue;
            }
            let requirements = requirements_for(id)
                .ok_or_else(|| WireError::Protocol(format!("unknown profile: {id}")))?;
            pending.extend(requirements.inherits.iter().copied());
            for requirement in requirements.provide_requirements() {
                let pair = OperationBindingPair {
                    operation_id: requirement.operation_id,
                    binding_kind: requirement.binding_kind,
                };
                if !self.installed.contains(&pair) {
                    return Err(WireError::Protocol(format!(
                        "profile {id} requires provider {pair:?}"
                    )));
                }
            }
        }
        Ok(())
    }
}
