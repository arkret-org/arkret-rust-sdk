//! Consent event payloads.

use arkret_wire::ConsentScope;

use crate::internal_prelude::*;

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "kind", rename_all = "snake_case", deny_unknown_fields)]
#[cfg_attr(feature = "openapi", derive(salvo_oapi::ToSchema))]
pub enum ConsentPeer {
    Actor { actor_id: ActorId },
}

impl ConsentPeer {
    /// Preserve the complete peer identity, including its Account Station or Realm.
    pub fn actor_id(&self) -> &ActorId {
        match self {
            Self::Actor { actor_id } => actor_id,
        }
    }
}

include!("generated/consent_contracts.rs");

pub fn validate_permissions(permissions: &[ConsentPermission]) -> Result<()> {
    if permissions.len() > 4
        || permissions
            .windows(2)
            .any(|pair| pair[0].consent_scope >= pair[1].consent_scope)
    {
        return Err(WireError::Protocol(
            "Consent permissions require unique scopes in canonical order".into(),
        ));
    }
    Ok(())
}

impl ConsentReplacePayload {
    pub fn validate(&self) -> Result<()> {
        self.validate_minimal()
    }

    pub fn validate_minimal(&self) -> Result<()> {
        validate_permissions(&self.permissions)
    }
}
