//! Current Agent requested-scope disclosure and scope validation.

use arkret_canonical::Timestamp;
pub use arkret_models_identity::AgentRuntimePublicKey;
use arkret_wire::serde_helpers::canonical_timestamp;
use arkret_wire::{
    DidCoreId, DidUrl, DomainSeparationId, Hash, NonEmptyString, RequestId, Result,
    SchemaId, WireError, canonical,
};
use serde::{Deserialize, Serialize};

use crate::events_payloads::agent::AgentKeyScope;

/// A session may narrow its accepted key actions and selectors,
/// and must preserve every mandatory key constraint. Service-only
/// selection does not manufacture a content-resource ceiling.
pub fn agent_session_scope_within_key(ceiling: &AgentKeyScope, key_scope: &AgentKeyScope) -> bool {
    use crate::events_payloads::agent::AgentKeyScopeResourceKind;
    let content = |kind| {
        !matches!(
            kind,
            AgentKeyScopeResourceKind::Operation | AgentKeyScopeResourceKind::Service
        )
    };
    if key_scope.actions.is_empty()
        || key_scope.resources.is_empty()
        || ceiling
            .resources
            .iter()
            .chain(&key_scope.resources)
            .any(|resource| resource.validate_resource_ref().is_err())
        || key_scope
            .actions
            .iter()
            .any(|action| !ceiling.actions.contains(action))
        || ceiling
            .constraints
            .iter()
            .any(|required| !key_scope.constraints.contains(required))
    {
        return false;
    }
    let has_content = ceiling
        .resources
        .iter()
        .any(|resource| content(resource.kind));
    key_scope.resources.iter().all(|child| {
        (content(child.kind) && !has_content)
            || ceiling.resources.iter().any(|parent| {
                (parent.kind == child.kind
                    || (parent.kind == AgentKeyScopeResourceKind::Realm && content(child.kind)))
                    && parent
                        .realm_id
                        .as_ref()
                        .is_none_or(|id| child.realm_id.as_ref() == Some(id))
                    && parent
                        .operation
                        .as_ref()
                        .is_none_or(|op| child.operation.as_ref() == Some(op))
                    && parent
                        .service_id
                        .as_ref()
                        .is_none_or(|id| child.service_id.as_ref() == Some(id))
                    && parent
                        .schema_ref
                        .as_ref()
                        .is_none_or(|schema| child.schema_ref.as_ref() == Some(schema))
                    && parent
                        .resource_ref
                        .as_ref()
                        .is_none_or(|reference| child.resource_ref.as_ref() == Some(reference))
            })
    })
}

/// A durable grant may only narrow the accepted key actions/resources
/// and must preserve every key constraint. Service-only selectors do
/// not manufacture a content resource ceiling (capabilities.md section 9.1).
pub fn agent_grant_scope_within_key(
    ceiling: &AgentKeyScope,
    actions: &[String],
    resources: &[arkret_wire::WireResourceSelector],
    constraints: &[arkret_models_kernel::governance::grant_constraint::GrantConstraint],
) -> Result<bool> {
    if actions
        .iter()
        .any(|action| !ceiling.actions.contains(action))
        || ceiling
            .constraints
            .iter()
            .any(|required| !constraints.contains(required))
    {
        return Ok(false);
    }
    let content = |kind: &str| {
        matches!(
            kind,
            "realm"
                | "space"
                | "strand"
                | "message"
                | "object"
                | "relation"
                | "event"
                | "actor"
                | "schema"
                | "policy"
                | "invite"
                | "notification"
                | "read_cursor"
                | "blob"
        )
    };
    let ceilings = ceiling
        .resources
        .iter()
        .map(serde_json::to_value)
        .collect::<serde_json::Result<Vec<_>>>()
        .map_err(|error| WireError::Protocol(error.to_string()))?;
    let has_content = ceilings
        .iter()
        .any(|selector| selector["kind"].as_str().is_some_and(content));
    for resource in resources {
        if resource.kind == arkret_wire::ResourceSelectorKind::Actor && resource.validate().is_err()
        {
            return Ok(false);
        }
        let child = serde_json::to_value(resource)
            .map_err(|error| WireError::Protocol(error.to_string()))?;
        let Some(kind) = child["kind"].as_str() else {
            return Ok(false);
        };
        if !content(kind) {
            return Ok(false);
        }
        if content(kind) && !has_content {
            continue;
        }
        let covered = ceilings.iter().any(|parent| {
            let parent_kind = parent["kind"].as_str();
            if parent_kind != Some(kind) && !(parent_kind == Some("realm") && content(kind)) {
                return false;
            }
            if parent
                .get("realm_id")
                .is_some_and(|realm| child.get("realm_id") != Some(realm))
            {
                return false;
            }
            for field in ["operation", "service_id", "schema_ref"] {
                if parent
                    .get(field)
                    .is_some_and(|value| child.get(field) != Some(value))
                {
                    return false;
                }
            }
            let Some(reference) = parent.get("resource_ref") else {
                return true;
            };
            if kind == "actor" {
                return child.get("actor_id") == Some(reference);
            }
            [
                "resource_ref",
                "space_id",
                "strand_id",
                "message_id",
                "object_ref",
                "relation_id",
                "event_id",
                "policy_id",
                "invite_id",
                "blob_ref",
            ]
            .iter()
            .any(|field| child.get(*field) == Some(reference))
        });
        if !covered {
            return Ok(false);
        }
    }
    Ok(true)
}

#[cfg_attr(feature = "openapi", derive(salvo_oapi::ToSchema))]
#[derive(Clone, Debug, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct AgentRequestedScopeDisclosureProof {
    pub verification_method: DidUrl,
    #[serde(with = "canonical_timestamp")]
    pub created_at: Timestamp,
    #[serde(deserialize_with = "deserialize_disclosure_jws")]
    pub jws: String,
}

fn is_disclosure_jws(jws: &str) -> bool {
    jws.strip_prefix("eyJhbGciOiJFZDI1NTE5In0..")
        .is_some_and(|signature| {
            signature.len() == 86
                && arkret_canonical::base64url_decode(signature)
                    .is_ok_and(|bytes| bytes.len() == 64)
        })
}

fn deserialize_disclosure_jws<'de, D: serde::Deserializer<'de>>(
    d: D,
) -> std::result::Result<String, D::Error> {
    let jws = String::deserialize(d)?;
    if !is_disclosure_jws(&jws) {
        return Err(serde::de::Error::custom(
            "expected a detached Ed25519 controller JWS",
        ));
    }
    Ok(jws)
}

#[cfg_attr(feature = "openapi", derive(salvo_oapi::ToSchema))]
#[derive(Clone, Debug, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct AgentRequestedScopeDisclosure {
    pub schema: SchemaId,
    pub request_id: RequestId,
    pub agent_id: DidCoreId,
    pub controller_principal_id: DidCoreId,
    pub requested_scope: AgentKeyScope,
    pub verifier_id: DidCoreId,
    pub audience: NonEmptyString,
    pub challenge: NonEmptyString,
    #[serde(with = "canonical_timestamp")]
    pub issued_at: Timestamp,
    #[serde(with = "canonical_timestamp")]
    pub expires_at: Timestamp,
    pub proofs: [AgentRequestedScopeDisclosureProof; 1],
}

impl AgentRequestedScopeDisclosure {
    pub const SCHEMA: SchemaId = SchemaId::AgentRequestedScopeDisclosureV1;

    pub fn canonical_bytes_without_proofs(&self) -> Result<Vec<u8>> {
        canonical::canonical_json_bytes(&canonical::unsigned_value(self, &["proofs"])?)
            .map_err(Into::into)
    }

    pub fn payload_digest(&self) -> Result<Hash> {
        Hash::new(canonical::sha256_digest(
            &self.canonical_bytes_without_proofs()?,
        ))
        .map_err(Into::into)
    }

    pub fn canonical_proof_binding_bytes(
        &self,
        proof: &AgentRequestedScopeDisclosureProof,
    ) -> Result<Vec<u8>> {
        let payload_digest = self.payload_digest()?;
        canonical::canonical_json_bytes(&serde_json::json!({
            "context": DomainSeparationId::AGENT_REQUESTED_SCOPE_DISCLOSURE_PROOF_V1,
            "payload_digest": payload_digest,
            "agent_id": self.agent_id,
            "controller_principal_id": self.controller_principal_id,
            "verifier_id": self.verifier_id,
            "audience": self.audience,
            "challenge": self.challenge,
            "verification_method": proof.verification_method,
            "created_at": canonical::format_timestamp_canonical(proof.created_at),
        }))
        .map_err(Into::into)
    }

    pub fn validate(&self) -> Result<()> {
        if self.schema != Self::SCHEMA {
            return Err(WireError::Protocol(
                "agent requested-scope disclosure schema is invalid".into(),
            ));
        }
        if self.challenge.as_str().chars().count() < 16 {
            return Err(WireError::Protocol(
                "agent requested-scope disclosure challenge must contain at least 16 characters"
                    .into(),
            ));
        }
        let lifetime = self.expires_at.duration_since(self.issued_at);
        if lifetime <= jiff::SignedDuration::ZERO || lifetime > jiff::SignedDuration::from_secs(300)
        {
            return Err(WireError::Protocol(
                "agent requested-scope disclosure lifetime must be within 1..=300 seconds".into(),
            ));
        }
        let [proof] = &self.proofs;
        if proof.created_at < self.issued_at || proof.created_at >= self.expires_at {
            return Err(WireError::Protocol(
                "controller proof is outside the presentation window".into(),
            ));
        }
        if !is_disclosure_jws(&proof.jws) {
            return Err(WireError::Protocol(
                "expected a detached Ed25519 controller JWS".into(),
            ));
        }
        Ok(())
    }

    /// Check the admission cut separately from inspection of retained evidence.
    pub fn validate_at(&self, now: Timestamp) -> Result<()> {
        self.validate()?;
        if now < self.proofs[0].created_at || now >= self.expires_at {
            return Err(WireError::Protocol(
                "controller disclosure is future or expired".into(),
            ));
        }
        Ok(())
    }
}

#[derive(Serialize)]
struct AgentRequestedScopeCommitment<'a> {
    agent_id: &'a str,
    controller_principal_id: &'a str,
    kind: &'static str,
    requested_scope: &'a AgentKeyScope,
}

pub fn agent_requested_scope_digest(
    agent_id: &DidCoreId,
    controller_principal_id: &DidCoreId,
    requested_scope: &AgentKeyScope,
) -> Result<Hash> {
    Hash::new(canonical::canonical_sha256(
        &AgentRequestedScopeCommitment {
            agent_id: agent_id.as_str(),
            controller_principal_id: controller_principal_id.as_str(),
            kind: "ak.agent.requested_scope_commitment.v1",
            requested_scope,
        },
    )?)
    .map_err(Into::into)
}
