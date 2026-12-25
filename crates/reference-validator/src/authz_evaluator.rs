//! Reference authorization evaluator wrapping `arkret_policy::grant_evaluation`.

use std::collections::{BTreeMap, BTreeSet};
use std::sync::Arc;

use arkret_canonical::Timestamp;
use arkret_identifiers::{GrantId, MessageId, RealmId, StrandId};
use arkret_models_kernel::governance::grant_constraint::CapabilityGrant;
use arkret_policy::grant_evaluation::{
    AuthorizationOperation, GrantEvaluation, OperationFacts, QuotaReservation, ReadFieldSet,
    VerifiedGrantApproval, evaluate_controller_bounded_grants, evaluate_grants,
    evaluate_grants_with_verified_approvals,
};
use arkret_wire::{ActorId, CapabilityActionId, Facet, WireResourceSelector};
use serde::{Deserialize, Serialize};

use crate::error::{
    Result, ValidatorError, ensure_closed_object, parse_canonical_timestamp_str,
    parse_strict_json_document,
};

/// Optional contextual facts read by `arkret_policy::grant_evaluation` constraint matchers.
#[derive(Clone, Debug, Default, Serialize, Deserialize)]
pub struct AuthzFactsInput {
    #[serde(
        default,
        skip_serializing_if = "Option::is_none",
        with = "arkret_canonical::serde_helpers::non_null_optional_canonical_timestamp"
    )]
    pub session_anchor_at: Option<Timestamp>,
    #[serde(default, skip_serializing_if = "BTreeMap::is_empty")]
    pub grant_accepted_at: BTreeMap<GrantId, String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub applet_id: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub executed_by: Option<ActorId>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub registration_epoch: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub strand_id: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub space_id: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub from_container_id: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub to_container_id: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub track: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub object_kind: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub space_kind: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub facets: Option<Vec<Facet>>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub write_fields: Option<Vec<String>>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub read_fields: Option<Vec<String>>,
    #[serde(default)]
    pub read_fields_unknown: bool,
    #[serde(
        default,
        skip_serializing_if = "Option::is_none",
        with = "arkret_canonical::serde_helpers::non_null_optional_canonical_timestamp"
    )]
    pub target_created_at: Option<Timestamp>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub target_owner: Option<ActorId>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub realm_controller: Option<(RealmId, ActorId)>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub message_encrypted: Option<(RealmId, MessageId, bool)>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub strand_assignees: Option<(RealmId, StrandId, Vec<ActorId>)>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub blob_upload: Option<(RealmId, u64)>,
}

/// Verified approval input for constraints requiring detached approval evidence.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct AuthzApprovalInput {
    pub grant_id: GrantId,
    pub constraint_digest: String,
    pub action: CapabilityActionId,
}

/// Optional controller ceiling context for evaluating controller-bounded Agent grants.
#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct AuthzControllerContextInput {
    pub controller_actor: ActorId,
    pub controller_grants: Vec<CapabilityGrant>,
    #[serde(default)]
    pub controller_is_realm_owner: bool,
}

/// Input specification consumed by `evaluate-authz`.
#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct AuthzEvaluationInput {
    pub actor: ActorId,
    pub actions: Vec<String>,
    pub target: WireResourceSelector,
    #[serde(with = "arkret_canonical::serde_helpers::canonical_timestamp")]
    pub at: Timestamp,
    pub grants: Vec<CapabilityGrant>,
    #[serde(default)]
    pub facts: AuthzFactsInput,
    #[serde(default)]
    pub verified_approvals: Vec<AuthzApprovalInput>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub controller_context: Option<AuthzControllerContextInput>,
}

/// Serializable projection of [`QuotaReservation`].
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct AuthzQuotaReservationReport {
    pub grant_id: GrantId,
    pub constraint_key: String,
    pub counter_key: String,
    pub window_id: i64,
    pub max_operation_count: u64,
    pub period_ms: i64,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub burst_operation_count: Option<u64>,
    pub verification_ms: i64,
}

impl From<&QuotaReservation> for AuthzQuotaReservationReport {
    fn from(res: &QuotaReservation) -> Self {
        Self {
            grant_id: res.grant_id.clone(),
            constraint_key: res.constraint_key.clone(),
            counter_key: res.counter_key.clone(),
            window_id: res.window_id,
            max_operation_count: res.max_operation_count,
            period_ms: res.period_ms,
            burst_operation_count: res.burst_operation_count,
            verification_ms: res.verification_ms,
        }
    }
}

/// Deterministic verdict returned by `evaluate-authz`.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct AuthzEvaluationVerdict {
    pub allowed: bool,
    pub decision: String,
    pub is_refusal: bool,
    pub satisfied_grant_ids: Vec<GrantId>,
    pub unreserved_grant_ids: Vec<GrantId>,
    pub quota_reservations: Vec<AuthzQuotaReservationReport>,
    #[serde(
        default,
        skip_serializing_if = "Option::is_none",
        with = "arkret_canonical::serde_helpers::non_null_optional_canonical_timestamp"
    )]
    pub earliest_session_recompute_at: Option<Timestamp>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub denial_reason: Option<String>,
}

impl AuthzFactsInput {
    fn to_operation_facts(&self) -> Result<OperationFacts> {
        let mut accepted_map = BTreeMap::new();
        for (grant_id, ts_str) in &self.grant_accepted_at {
            let ts = parse_canonical_timestamp_str(ts_str)?;
            accepted_map.insert(grant_id.clone(), ts);
        }
        let read_fields = if self.read_fields_unknown {
            Some(ReadFieldSet::Unknown)
        } else {
            self.read_fields.clone().map(ReadFieldSet::Paths)
        };
        let strand_assignees = self
            .strand_assignees
            .as_ref()
            .map(|(realm, strand, actors)| {
                (
                    realm.clone(),
                    strand.clone(),
                    Arc::new(actors.iter().cloned().collect::<BTreeSet<_>>()),
                )
            });
        Ok(OperationFacts {
            blob_upload: self.blob_upload.clone(),
            session_anchor_at: self.session_anchor_at,
            issuer_time: None,
            issuance_budget: None,
            sessionless_operation: None,
            grant_accepted_at: Arc::new(accepted_map),
            applet_id: self.applet_id.clone(),
            executed_by: self.executed_by.clone(),
            registration_epoch: self.registration_epoch.clone(),
            ghost_channel: None,
            ghost_external_namespace: None,
            strand_id: self.strand_id.clone(),
            space_id: self.space_id.clone(),
            from_container_id: self.from_container_id.clone(),
            to_container_id: self.to_container_id.clone(),
            track: self.track.clone(),
            object_kind: self.object_kind.clone(),
            space_kind: self.space_kind.clone(),
            facets: self.facets.clone(),
            write_fields: self.write_fields.clone(),
            read_fields,
            target_created_at: self.target_created_at,
            realm_controller: self.realm_controller.clone(),
            message_encrypted: self.message_encrypted.clone(),
            strand_assignees,
            target_owner: self.target_owner.clone(),
        })
    }
}

/// Evaluate a typed [`AuthzEvaluationInput`] deterministically through `arkret_policy`.
pub fn evaluate_authorization(input: &AuthzEvaluationInput) -> Result<AuthzEvaluationVerdict> {
    input
        .actor
        .validate()
        .map_err(|err| ValidatorError::Protocol(format!("invalid actor: {err}")))?;
    input
        .target
        .validate()
        .map_err(|err| ValidatorError::Protocol(format!("invalid target selector: {err}")))?;
    if input.actions.is_empty() {
        return Err(ValidatorError::Protocol(
            "authorization evaluation requires at least one requested action".to_owned(),
        ));
    }

    let facts = input.facts.to_operation_facts()?;
    let action_refs: Vec<&str> = input.actions.iter().map(String::as_str).collect();
    let operation = AuthorizationOperation {
        actor: &input.actor,
        actions: &action_refs,
        target: &input.target,
        at: input.at,
        facts: &facts,
    };

    let approvals: Vec<VerifiedGrantApproval> = input
        .verified_approvals
        .iter()
        .map(|item| VerifiedGrantApproval {
            grant_id: item.grant_id.clone(),
            constraint_digest: item.constraint_digest.clone(),
            action: item.action.clone(),
        })
        .collect();

    let evaluation = if let Some(ctrl) = &input.controller_context {
        ctrl.controller_actor
            .validate()
            .map_err(|err| ValidatorError::Protocol(format!("invalid controller_actor: {err}")))?;
        let agent_refs: Vec<&CapabilityGrant> = input.grants.iter().collect();
        let ctrl_refs: Vec<&CapabilityGrant> = ctrl.controller_grants.iter().collect();
        evaluate_controller_bounded_grants(
            &operation,
            &agent_refs,
            &ctrl.controller_actor,
            &ctrl_refs,
            &approvals,
            ctrl.controller_is_realm_owner,
        )
    } else if approvals.is_empty() {
        evaluate_grants(&operation, &input.grants)
    } else {
        evaluate_grants_with_verified_approvals(&operation, &input.grants, &approvals)
    };

    let is_refusal = evaluation.is_refusal();
    let unreserved_ids: Vec<GrantId> = evaluation
        .unreserved()
        .into_iter()
        .map(|grant| grant.id.clone())
        .collect();

    let verdict = match evaluation {
        GrantEvaluation::Allowed(satisfied) => {
            let mut satisfied_ids = Vec::with_capacity(satisfied.len());
            let mut reservations = Vec::new();
            let mut earliest_recompute: Option<Timestamp> = None;
            for item in &satisfied {
                satisfied_ids.push(item.grant.id.clone());
                reservations.extend(
                    item.reservations
                        .iter()
                        .map(AuthzQuotaReservationReport::from),
                );
                if let Some(ts) = item.session_recompute_at {
                    earliest_recompute = Some(match earliest_recompute {
                        Some(prev) => prev.min(ts),
                        None => ts,
                    });
                }
            }
            AuthzEvaluationVerdict {
                allowed: true,
                decision: "allowed".to_owned(),
                is_refusal,
                satisfied_grant_ids: satisfied_ids,
                unreserved_grant_ids: unreserved_ids,
                quota_reservations: reservations,
                earliest_session_recompute_at: earliest_recompute,
                denial_reason: None,
            }
        }
        GrantEvaluation::Denied => AuthzEvaluationVerdict {
            allowed: false,
            decision: "denied".to_owned(),
            is_refusal,
            satisfied_grant_ids: Vec::new(),
            unreserved_grant_ids: Vec::new(),
            quota_reservations: Vec::new(),
            earliest_session_recompute_at: None,
            denial_reason: Some("explicit_deny_constraint_or_author_check_failed".to_owned()),
        },
        GrantEvaluation::Quarantined => AuthzEvaluationVerdict {
            allowed: false,
            decision: "quarantined".to_owned(),
            is_refusal,
            satisfied_grant_ids: Vec::new(),
            unreserved_grant_ids: Vec::new(),
            quota_reservations: Vec::new(),
            earliest_session_recompute_at: None,
            denial_reason: Some("quarantine_constraint_matched".to_owned()),
        },
        GrantEvaluation::RequiresReview => AuthzEvaluationVerdict {
            allowed: false,
            decision: "requires_review".to_owned(),
            is_refusal,
            satisfied_grant_ids: Vec::new(),
            unreserved_grant_ids: Vec::new(),
            quota_reservations: Vec::new(),
            earliest_session_recompute_at: None,
            denial_reason: Some("require_review_constraint_matched".to_owned()),
        },
        GrantEvaluation::Unsatisfied => AuthzEvaluationVerdict {
            allowed: false,
            decision: "unsatisfied".to_owned(),
            is_refusal,
            satisfied_grant_ids: Vec::new(),
            unreserved_grant_ids: Vec::new(),
            quota_reservations: Vec::new(),
            earliest_session_recompute_at: None,
            denial_reason: Some("covering_grant_allow_constraints_unsatisfied".to_owned()),
        },
        GrantEvaluation::Unnamed => AuthzEvaluationVerdict {
            allowed: false,
            decision: "unnamed".to_owned(),
            is_refusal,
            satisfied_grant_ids: Vec::new(),
            unreserved_grant_ids: Vec::new(),
            quota_reservations: Vec::new(),
            earliest_session_recompute_at: None,
            denial_reason: Some("no_covering_effective_grant_for_action_and_target".to_owned()),
        },
    };

    Ok(verdict)
}

/// Parse and evaluate a closed JSON `evaluate-authz` document.
pub fn evaluate_authorization_json(raw_bytes: &[u8]) -> Result<AuthzEvaluationVerdict> {
    let document = parse_strict_json_document(raw_bytes)?;
    ensure_closed_object(
        &document,
        "authz_evaluation_input",
        &[
            "actor",
            "actions",
            "target",
            "at",
            "grants",
            "facts",
            "verified_approvals",
            "controller_context",
        ],
    )?;
    if let Some(facts_doc) = document.get("facts") {
        ensure_closed_object(
            facts_doc,
            "authz_evaluation_input.facts",
            &[
                "session_anchor_at",
                "grant_accepted_at",
                "applet_id",
                "executed_by",
                "registration_epoch",
                "strand_id",
                "space_id",
                "from_container_id",
                "to_container_id",
                "track",
                "object_kind",
                "space_kind",
                "facets",
                "write_fields",
                "read_fields",
                "read_fields_unknown",
                "target_created_at",
                "target_owner",
                "realm_controller",
                "message_encrypted",
                "strand_assignees",
                "blob_upload",
            ],
        )?;
    }
    if let Some(ctrl_doc) = document.get("controller_context") {
        ensure_closed_object(
            ctrl_doc,
            "authz_evaluation_input.controller_context",
            &[
                "controller_actor",
                "controller_grants",
                "controller_is_realm_owner",
            ],
        )?;
    }
    let input: AuthzEvaluationInput = serde_json::from_value(document)?;
    evaluate_authorization(&input)
}
