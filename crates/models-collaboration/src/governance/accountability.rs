pub use arkret_models_kernel::governance::accountability::*;

use arkret_canonical::canonical;
use arkret_wire::{Result, WireError};
use chrono::{DateTime, Utc};

pub trait AccountabilityProjectionProvisionExt: Sized {
    fn from_provision(
        provision: &crate::events_payloads::agent::AgentProvisionPayload,
        envelope_created_at: DateTime<Utc>,
    ) -> Result<Self>;
}

impl AccountabilityProjectionProvisionExt for AccountabilityProjection {
    /// The provision writer's `value_projection`: `not_before` is the carrying
    /// envelope's `created_at`, which admission requires to equal the signed
    /// payload time byte for byte; `expires_at` is absent and the status is
    /// the literal `active`.
    fn from_provision(
        provision: &crate::events_payloads::agent::AgentProvisionPayload,
        envelope_created_at: DateTime<Utc>,
    ) -> Result<Self> {
        if canonical::format_timestamp_canonical(provision.created_at)
            != canonical::format_timestamp_canonical(envelope_created_at)
        {
            return Err(WireError::Protocol(
                "ak.agent.provision payload.created_at must equal envelope.created_at".to_owned(),
            ));
        }
        Ok(Self {
            issuer_id: provision.controller_principal_id.clone(),
            subject_id: provision.agent_id.clone(),
            accountability_scope: AccountabilityScopeSet::normalize([
                AccountabilityScopeKind::AgentOperator,
            ])?,
            not_before: envelope_created_at,
            expires_at: None,
            grant_status: AccountabilityGrantStatus::Active,
        })
    }
}
