//! Deterministic projection of the verified recovery authority at one PCR cut.
use std::collections::{BTreeMap, BTreeSet};

use arkret_canonical::Timestamp;
use arkret_wire::{
    AuthoritySetId, AuthoritySetPolicyKind, DeviceId, DidUrl, Hash, RealmId, Result, SchemaId,
    ScopeRef, StreamCommitId, WireError,
};

use crate::{
    AuthoritySetAuthorizationIssuer, AuthoritySetAuthorizationRule, AuthoritySetIssuerRole,
    AuthoritySetPolicy, PublicationAuthorityContext, RecoveryPolicy,
};

impl PublicationAuthorityContext {
    /// Device methods must already be filtered by generation, revocation and
    /// authorization window. Root methods must come from verified DID history.
    pub fn at_recovery_cut(
        policy: &RecoveryPolicy,
        basis: &StreamCommitId,
        realm_id: &RealmId,
        evaluated_at: Timestamp,
        roots: &[DidUrl],
        devices: &BTreeMap<DeviceId, DidUrl>,
    ) -> Result<Option<Self>> {
        policy.validate_shape()?;
        if policy.not_before.is_some_and(|t| evaluated_at < t)
            || policy.expires_at.is_some_and(|t| evaluated_at >= t)
        {
            return Ok(None);
        }
        let rules = authorization_rules(policy, evaluated_at, roots, devices);
        if rules.is_empty() {
            return Ok(None);
        }
        let scope_ref = ScopeRef::Realm {
            realm_id: realm_id.clone(),
        };
        let context = Self {
            authority_commit_id: basis.clone(),
            scope_ref: scope_ref.clone(),
            authority_set_policy: AuthoritySetPolicy {
                schema: SchemaId::AUTHORITY_SET_POLICY_V1.to_owned(),
                authority_set: AuthoritySetId::RECOVERY_IDENTITY_REANCHOR_V1.to_owned(),
                policy_kind: AuthoritySetPolicyKind::PrincipalControl,
                scope_ref,
                source_commit_id: basis.clone(),
                authorization_rules: rules,
            },
            allowed_actions: vec![crate::RECOVERY_PUBLICATION_ALLOWED_ACTION.to_owned()],
        };
        context.validate_shape()?;
        Ok(Some(context))
    }

    pub fn checked_recovery_digest(&self, basis: &StreamCommitId) -> Result<Hash> {
        self.validate_shape()?;
        let policy = &self.authority_set_policy;
        if &self.authority_commit_id != basis
            || &policy.source_commit_id != basis
            || policy.authority_set != AuthoritySetId::RECOVERY_IDENTITY_REANCHOR_V1
            || policy.policy_kind != AuthoritySetPolicyKind::PrincipalControl
            || !matches!(self.scope_ref, ScopeRef::Realm { .. })
            || self.scope_ref != policy.scope_ref
            || policy
                .authorization_rules
                .windows(2)
                .any(|p| p[0].rule_key >= p[1].rule_key)
            || policy.authorization_rules.iter().any(|rule| {
                rule.allowed_actions != self.allowed_actions
                    || !matches!(
                        rule.rule_key.as_str(),
                        "did_root"
                            | "trusted_recovery_service"
                            | "device_quorum"
                            | "recovery_unlock"
                    )
                    || (rule.rule_key == "device_quorum"
                        && (rule.issuer_role != AuthoritySetIssuerRole::AcceptedDevice
                            || rule.min_signature_count < 2))
                    || (rule.rule_key != "device_quorum"
                        && (rule.issuer_role != AuthoritySetIssuerRole::IdentityRecovery
                            || rule.min_signature_count != 1))
                    || rule.issuers.windows(2).any(|p| {
                        p[0].verification_method.as_str() >= p[1].verification_method.as_str()
                    })
            })
        {
            return Err(WireError::Protocol(
                "invalid recovery authority snapshot".into(),
            ));
        }
        Hash::new(arkret_canonical::canonical_sha256(self)?)
            .map_err(|e| WireError::Protocol(e.to_string()))
    }
}

fn authorization_rules(
    policy: &RecoveryPolicy,
    now: Timestamp,
    root_methods: &[DidUrl],
    device_methods: &BTreeMap<DeviceId, DidUrl>,
) -> Vec<AuthoritySetAuthorizationRule> {
    let mut rules = Vec::new();
    for method in &policy.methods {
        let (role, methods, min_signature_count) = match method {
            crate::RecoveryMethod::DidRoot => (
                AuthoritySetIssuerRole::IdentityRecovery,
                root_methods.to_vec(),
                1,
            ),
            crate::RecoveryMethod::RecoveryUnlock { keys } => (
                AuthoritySetIssuerRole::IdentityRecovery,
                keys.iter()
                    .filter(|key| {
                        key.not_before <= now
                            && now < key.expires_at
                            && key.revoked_at.is_none_or(|revoked_at| now < revoked_at)
                    })
                    .map(|key| key.verification_method.clone())
                    .collect(),
                1,
            ),
            crate::RecoveryMethod::DeviceQuorum {
                min_device_count,
                member_ids,
            } => (
                AuthoritySetIssuerRole::AcceptedDevice,
                member_ids
                    .iter()
                    .filter_map(|id| device_methods.get(id).cloned())
                    .collect(),
                *min_device_count,
            ),
            crate::RecoveryMethod::TrustedRecoveryService { services } => (
                AuthoritySetIssuerRole::IdentityRecovery,
                services
                    .iter()
                    .map(|entry| entry.authorization_verification_method.clone())
                    .collect(),
                1,
            ),
        };
        let methods = methods.into_iter().collect::<BTreeSet<_>>();
        if methods.is_empty() || methods.len() < min_signature_count as usize {
            continue;
        }
        rules.push(AuthoritySetAuthorizationRule {
            rule_key: method.kind_str().to_owned(),
            issuer_role: role,
            allowed_actions: vec![arkret_wire::event_kind_str::DEVICE_REANCHOR.to_owned()],
            issuers: methods
                .into_iter()
                .map(|verification_method| AuthoritySetAuthorizationIssuer {
                    verification_method,
                })
                .collect(),
            min_signature_count,
        });
    }
    rules.sort_by(|a, b| a.rule_key.as_bytes().cmp(b.rule_key.as_bytes()));
    rules
}
