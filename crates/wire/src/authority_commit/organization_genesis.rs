//! Typed original Organization Genesis producer fact.

use serde::{Deserialize, Serialize};

use crate::{
    ActorId, AuthenticatedServiceResolution, Base64UrlString, Event, EventId, EventKind,
    GenesisGovernance, Hash, ResolutionMethodHistoryEvidence, Result, WireError,
};

/// Native Org authorization source. This is not an Applet installation fact.
/// Its unique target and accepted cut come from the original Event and Commit.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct OrganizationGenesisSignerFact {
    pub event_id: EventId,
    pub method_history_evidence: ResolutionMethodHistoryEvidence,
    #[serde(
        default,
        skip_serializing_if = "Option::is_none",
        deserialize_with = "super::admission::deserialize_present_approval_signatures"
    )]
    pub approval_signatures: Option<Vec<crate::ApprovalSignature>>,
    #[serde(
        default,
        skip_serializing_if = "Option::is_none",
        deserialize_with = "arkret_canonical::serde_helpers::deserialize_non_null_optional"
    )]
    pub producer_resolution: Option<AuthenticatedServiceResolution>,
    #[serde(
        default,
        skip_serializing_if = "Option::is_none",
        deserialize_with = "arkret_canonical::serde_helpers::deserialize_non_null_optional"
    )]
    pub public_key_base64url: Option<Base64UrlString>,
}

fn invalid(message: &str) -> WireError {
    WireError::Protocol(message.to_owned())
}

impl OrganizationGenesisSignerFact {
    /// Shape only. Method authority and finite votes require the identity verifier.
    pub fn validate(&self) -> Result<()> {
        self.method_history_evidence.validate_shape()?;
        if !matches!(
            &self.method_history_evidence,
            ResolutionMethodHistoryEvidence::WebvhLog { .. }
        ) || arkret_canonical::canonical_json_bytes(&self.method_history_evidence)?.len()
            > 1024 * 1024
        {
            return Err(invalid(
                "Org Genesis requires bounded complete native WebVH evidence",
            ));
        }
        if let Some(approvals) = &self.approval_signatures {
            if !(1..=16).contains(&approvals.len()) {
                return Err(invalid("present Org approvals require 1 to 16 items"));
            }
            for approval in approvals {
                approval.validate()?;
            }
        }
        match (&self.producer_resolution, &self.public_key_base64url) {
            (Some(_), None) => Ok(()),
            (None, Some(key)) if self.approval_signatures.is_some() => {
                let bytes = arkret_canonical::base64url_decode(key.as_str())?;
                if bytes.len() != 32 || arkret_canonical::base64url_encode(&bytes) != key.as_str() {
                    return Err(invalid(
                        "Org Device source requires the canonical Ed25519 key",
                    ));
                }
                Ok(())
            }
            _ => Err(invalid(
                "Org Genesis requires one actual Service or finite Device source",
            )),
        }
    }

    pub fn digest(&self) -> Result<Hash> {
        self.validate()?;
        Ok(Hash::new(arkret_canonical::canonical_sha256(self)?)?)
    }

    /// Exact Event binding only; a candidate selector never establishes Org authority.
    pub fn validate_event_binding(
        &self,
        event: &Event,
        suite: arkret_canonical::DigestSuite,
    ) -> Result<()> {
        self.validate()?;
        if event.kind != EventKind::RealmCreate
            || self.event_id != event.event_id
            || !matches!(
                GenesisGovernance::from_genesis(event)?,
                GenesisGovernance::Organization
            )
        {
            return Err(invalid(
                "Org source belongs only to its exact native Genesis",
            ));
        }
        event.verify_event_id_matches_content_with_digest_suite(suite)?;
        event.verify_producer_proof_self_consistency(suite)?;
        match (
            event.actual_signer(),
            &self.producer_resolution,
            &self.public_key_base64url,
        ) {
            (ActorId::Service { service_id }, Some(resolution), None) => {
                resolution.validate_shape(service_id, event.created_at)
            }
            (ActorId::Account { .. }, None, Some(_))
                if event.account_device_producer()?.is_some() =>
            {
                Ok(())
            }
            _ => Err(invalid(
                "Org fact source differs from the actual Event producer",
            )),
        }
    }
}
