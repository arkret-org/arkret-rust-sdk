use arkret_canonical::Timestamp;
use arkret_wire::{
    AccountDeviceRevocationGateRecord, DetachedSignatureAlgorithm, DeviceId, Did, DidCoreId,
    DidUrl, EventId, Hash, PcrGenesisUnit, RealmId, RequestId, Result, ServiceOperationId,
    TrustDomainId, WebOrigin, WireError, canonical, project_did_to_core_id,
};
use serde::{Deserialize, Serialize};
use serde_json::Value;

use crate::artifacts_account::{
    DeviceSummaryStatus, DeviceSummaryVerificationSource, DeviceSummaryVerificationState,
    validate_device_summary_evidence,
};
use crate::handle::Handle;
use crate::principal_registration_anchor::PrincipalRegistrationAnchor;
use crate::session_credential::CanonicalSessionPublicJwk;

#[cfg_attr(feature = "openapi", derive(salvo_oapi::ToSchema))]
#[derive(Clone, Debug, Default, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct AccountRegistrationPolicyEvidence {
    #[serde(default, skip_serializing_if = "Option::is_none")]
    #[serde(deserialize_with = "arkret_canonical::serde_helpers::deserialize_non_null_optional")]
    pub verification_code: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    #[serde(deserialize_with = "arkret_canonical::serde_helpers::deserialize_non_null_optional")]
    pub organization_label: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    #[serde(deserialize_with = "arkret_canonical::serde_helpers::deserialize_non_null_optional")]
    pub invitation_token: Option<String>,
}

#[cfg_attr(feature = "openapi", derive(salvo_oapi::ToSchema))]
#[derive(Clone, Copy, Debug, Eq, Ord, PartialEq, PartialOrd, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum AccountRegistrationAuditOutcome {
    Accepted,
    RegistrationClosed,
    VerificationCodeRequired,
    VerificationCodeInvalid,
    OrganizationNotAllowed,
    InvitationRequired,
    InvitationInvalid,
    RateLimited,
    DuplicateConflict,
}

impl AccountRegistrationAuditOutcome {
    pub fn as_str(self) -> &'static str {
        match self {
            Self::Accepted => "accepted",
            Self::RegistrationClosed => "registration_closed",
            Self::VerificationCodeRequired => "verification_code_required",
            Self::VerificationCodeInvalid => "verification_code_invalid",
            Self::OrganizationNotAllowed => "organization_not_allowed",
            Self::InvitationRequired => "invitation_required",
            Self::InvitationInvalid => "invitation_invalid",
            Self::RateLimited => "rate_limited",
            Self::DuplicateConflict => "duplicate_conflict",
        }
    }
}

#[cfg_attr(feature = "openapi", derive(salvo_oapi::ToSchema))]
#[derive(Clone, Debug, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct AccountRegistrationEvidenceSummary {
    #[serde(
        default,
        deserialize_with = "arkret_canonical::serde_helpers::deserialize_non_null_optional",
        skip_serializing_if = "Option::is_none"
    )]
    pub verification_code_present: Option<bool>,
    #[serde(
        default,
        deserialize_with = "arkret_canonical::serde_helpers::deserialize_non_null_optional",
        skip_serializing_if = "Option::is_none"
    )]
    pub invitation_token_present: Option<bool>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    #[serde(deserialize_with = "arkret_canonical::serde_helpers::deserialize_non_null_optional")]
    pub organization: Option<String>,
}

#[cfg_attr(feature = "openapi", derive(salvo_oapi::ToSchema))]
#[derive(Clone, Debug, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct AccountRegistrationAudit {
    pub outcome: AccountRegistrationAuditOutcome,
    pub policy_digest: Hash,
    pub evidence: AccountRegistrationEvidenceSummary,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    #[serde(deserialize_with = "arkret_canonical::serde_helpers::deserialize_non_null_optional")]
    pub retry_after_ms: Option<u64>,
}

#[derive(Clone, Debug, PartialEq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
#[cfg_attr(feature = "openapi", derive(salvo_oapi::ToSchema))]
pub struct AccountDataEntry {
    pub account_data_key: String,
    #[serde(with = "arkret_canonical::serde_helpers::nonnegative_int64_decimal")]
    pub revision: u64,
    pub content: Value,
    #[serde(with = "arkret_canonical::serde_helpers::canonical_timestamp")]
    pub updated_at: Timestamp,
}

/// Human holder's conditional deletion of a single station-owned entry.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "account_data_key", deny_unknown_fields)]
#[cfg_attr(feature = "openapi", derive(salvo_oapi::ToSchema))]
pub enum StationCasEntryDismissRequestBody {
    #[serde(rename = "ak.account.holder_quarantine")]
    HolderQuarantine {
        #[serde(deserialize_with = "deserialize_entry_digest")]
        dismiss_entry_key: Hash,
        #[serde(with = "arkret_canonical::serde_helpers::nonnegative_int64_decimal")]
        expected_entry_revision: u64,
    },
    #[serde(rename = "ak.account.invite_delivery")]
    InviteDelivery {
        dismiss_entry_key: arkret_wire::InviteId,
        #[serde(with = "arkret_canonical::serde_helpers::nonnegative_int64_decimal")]
        expected_entry_revision: u64,
    },
}

fn deserialize_entry_digest<'de, D: serde::Deserializer<'de>>(
    d: D,
) -> std::result::Result<Hash, D::Error> {
    let digest = Hash::deserialize(d)?;
    if !digest.as_str().strip_prefix("sha256:").is_some_and(|hex| {
        hex.len() == 64
            && hex
                .bytes()
                .all(|c| c.is_ascii_digit() || (b'a'..=b'f').contains(&c))
    }) {
        return Err(serde::de::Error::custom("entry_digest requires SHA-256"));
    }
    Ok(digest)
}

impl StationCasEntryDismissRequestBody {
    pub fn account_data_key(&self) -> &'static str {
        match self {
            Self::HolderQuarantine { .. } => arkret_wire::AccountDataKey::ACCOUNT_HOLDER_QUARANTINE,
            Self::InviteDelivery { .. } => arkret_wire::AccountDataKey::ACCOUNT_INVITE_DELIVERY,
        }
    }
    pub fn expected_entry_revision(&self) -> u64 {
        match self {
            Self::HolderQuarantine {
                expected_entry_revision,
                ..
            }
            | Self::InviteDelivery {
                expected_entry_revision,
                ..
            } => *expected_entry_revision,
        }
    }
}

#[cfg(test)]
mod station_cas_dismiss_tests {
    use serde_json::json;

    use super::StationCasEntryDismissRequestBody as Request;
    #[test]
    fn dismiss_keys_and_canonical_revisions_are_bound_to_the_register() {
        let digest = format!("sha256:{}", "a".repeat(64));
        let invite = "ak:invite:AY6DJbBwavsGTQuBZZiqqw9MVcqPZ8QX8invQ3i2kpi7";
        for (key, selector, wrong) in [
            ("ak.account.holder_quarantine", digest.as_str(), invite),
            ("ak.account.invite_delivery", invite, digest.as_str()),
        ] {
            let mut value = json!({"account_data_key":key,"dismiss_entry_key":selector,"expected_entry_revision":"4"});
            let request = serde_json::from_value::<Request>(value.clone()).unwrap();
            assert_eq!(request.account_data_key(), key);
            assert_eq!(request.expected_entry_revision(), 4);
            assert_eq!(serde_json::to_value(request).unwrap(), value);
            for invalid in [json!("04"), json!(4), json!(-1), json!(null)] {
                value["expected_entry_revision"] = invalid;
                assert!(serde_json::from_value::<Request>(value.clone()).is_err());
            }
            value["expected_entry_revision"] = json!("4");
            value["dismiss_entry_key"] = json!(wrong);
            assert!(serde_json::from_value::<Request>(value.clone()).is_err());
            value["dismiss_entry_key"] = json!(selector);
            value["extra"] = json!(true);
            assert!(serde_json::from_value::<Request>(value).is_err());
        }
    }
}

/// Closed top-level RFC 9457 extensions for one Account Data revision.
///
/// `current_entry` is present only while the key has a live value. A missing
/// entry still carries the authoritative revision high-water mark.
#[derive(Clone, Debug, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
#[cfg_attr(feature = "openapi", derive(salvo_oapi::ToSchema))]
pub struct AccountDataRevisionProblemExtensions {
    pub account_data_key: String,
    #[serde(with = "arkret_canonical::serde_helpers::nonnegative_int64_decimal")]
    pub current_revision: u64,
    #[serde(
        default,
        skip_serializing_if = "Option::is_none",
        deserialize_with = "arkret_wire::serde_helpers::deserialize_non_null_optional"
    )]
    pub current_entry: Option<AccountDataEntry>,
}

#[derive(Clone, Debug, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
#[cfg_attr(feature = "openapi", derive(salvo_oapi::ToSchema))]
pub struct AccountDataPage {
    pub account_data_entries: Vec<AccountDataEntry>,
    #[serde(
        default,
        skip_serializing_if = "Option::is_none",
        deserialize_with = "arkret_canonical::serde_helpers::deserialize_non_null_optional"
    )]
    pub next_cursor: Option<String>,
    pub has_more: bool,
}

impl AccountDataPage {
    /// Reject ambiguous register identities before exposing a recovery snapshot.
    /// Content stays opaque here; each registered key has its own consumer.
    pub fn validate(&self) -> Result<()> {
        arkret_wire::cursor::validate_page_boundary(
            self.account_data_entries.len(),
            200,
            self.has_more,
            self.next_cursor.as_deref(),
        )?;
        let mut previous: Option<&str> = None;
        for row in &self.account_data_entries {
            let key = &row.account_data_key;
            if key.is_empty()
                || key.chars().count() > 256
                || key
                    .chars()
                    .any(|c| c.is_control() || c.is_whitespace() || "/\\?#".contains(c))
                || previous.is_some_and(|value| value >= key.as_str())
            {
                return Err(WireError::Protocol(
                    "account-data list has an invalid or duplicate key".into(),
                ));
            }
            previous = Some(key.as_str());
        }
        arkret_wire::cursor::validate_self_read_page_bytes(self)?;
        Ok(())
    }
}

#[cfg_attr(feature = "openapi", derive(salvo_oapi::ToSchema))]
#[derive(Clone, Debug, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct AccountDeviceSummary {
    pub device_id: DeviceId,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub display_name: Option<String>,
    pub status: DeviceSummaryStatus,
    pub verification_state: DeviceSummaryVerificationState,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub verification_source: Option<DeviceSummaryVerificationSource>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    #[serde(
        rename = "authorized_event_id",
        deserialize_with = "arkret_canonical::serde_helpers::deserialize_non_null_optional"
    )]
    pub authorized_event_ref: Option<EventId>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    #[serde(with = "arkret_canonical::serde_helpers::optional_canonical_timestamp")]
    pub authorized_at: Option<Timestamp>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    #[serde(with = "arkret_canonical::serde_helpers::optional_canonical_timestamp")]
    pub last_seen_at: Option<Timestamp>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    #[serde(with = "arkret_canonical::serde_helpers::optional_canonical_timestamp")]
    pub revoked_at: Option<Timestamp>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub revocation_states: Option<Vec<AccountDeviceRevocationGateRecord>>,
}

impl AccountDeviceSummary {
    pub fn validate(&self) -> Result<()> {
        validate_device_summary_evidence(
            self.status,
            self.verification_state,
            self.verification_source,
            self.authorized_event_ref.as_ref(),
            self.revocation_states.as_deref(),
        )
    }
}

pub const ACCOUNT_HANDOFF_AUTHENTICATION_PROOF_DOMAIN: &str =
    "ak.account_handoff_authentication_proof.v1\n";
pub const IDENTITY_CREATION_CONTROL_PROOF_DOMAIN: &str = "ak.identity_creation_control_proof.v1\n";
pub const ACCOUNT_REGISTRATION_CONTROL_PROOF_DOMAIN: &str =
    "ak.account_registration_control_proof.v1\n";

#[cfg_attr(feature = "openapi", derive(salvo_oapi::ToSchema))]
#[derive(Clone, Copy, Debug, Eq, PartialEq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum AccountHandoffAuthenticationProofKind {
    OidcCodeExchange,
}

#[cfg_attr(feature = "openapi", derive(salvo_oapi::ToSchema))]
#[derive(Clone, Debug, PartialEq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct AccountHandoffAuthenticationProof {
    pub proof_kind: AccountHandoffAuthenticationProofKind,
    pub challenge: String,
    pub request_canonical_digest: Hash,
    pub audience_id: DidCoreId,
    pub issuer_uri: String,
    pub client_id: String,
    pub redirect_uri: String,
    pub state: String,
    pub nonce: String,
    pub authorization_code: String,
    pub code_verifier: String,
    pub signature: String,
}

impl AccountHandoffAuthenticationProof {
    pub fn canonical_signing_bytes(&self) -> Result<Vec<u8>> {
        account_handoff_proof_signing_bytes(&serde_json::json!({
            "proof_kind": self.proof_kind,
            "challenge": &self.challenge,
            "request_canonical_digest": &self.request_canonical_digest,
            "audience_id": &self.audience_id,
            "issuer_uri": &self.issuer_uri,
            "client_id": &self.client_id,
            "redirect_uri": &self.redirect_uri,
            "state": &self.state,
            "nonce": &self.nonce,
            "authorization_code": &self.authorization_code,
            "code_verifier": &self.code_verifier,
        }))
    }

    fn unsigned_proof(&self) -> UnsignedAccountHandoffAuthenticationProof {
        UnsignedAccountHandoffAuthenticationProof {
            challenge: self.challenge.clone(),
            audience_id: self.audience_id.clone(),
            issuer_uri: self.issuer_uri.clone(),
            client_id: self.client_id.clone(),
            redirect_uri: self.redirect_uri.clone(),
            state: self.state.clone(),
            nonce: self.nonce.clone(),
            authorization_code: self.authorization_code.clone(),
            code_verifier: self.code_verifier.clone(),
        }
    }
}

#[cfg_attr(feature = "openapi", derive(salvo_oapi::ToSchema))]
#[derive(Clone, Debug, PartialEq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct AccountHandoffRequestBody {
    pub request_id: RequestId,
    pub proof: AccountHandoffAuthenticationProof,
}

impl AccountHandoffRequestBody {
    pub fn canonical_request_digest(&self) -> Result<Hash> {
        account_handoff_request_digest(&self.request_id, &self.proof.unsigned_proof())
    }
}

/// OIDC handoff proof members before the request digest and holder signature
/// have been derived. This authoring type is intentionally not serializable.
#[derive(Clone, Debug)]
pub struct UnsignedAccountHandoffAuthenticationProof {
    pub challenge: String,
    pub audience_id: DidCoreId,
    pub issuer_uri: String,
    pub client_id: String,
    pub redirect_uri: String,
    pub state: String,
    pub nonce: String,
    pub authorization_code: String,
    pub code_verifier: String,
}

/// Non-serializable account-handoff request authoring state.
#[derive(Clone, Debug)]
pub struct UnsignedAccountHandoffRequestBody {
    request_id: RequestId,
    proof: UnsignedAccountHandoffAuthenticationProof,
}

impl UnsignedAccountHandoffRequestBody {
    pub fn new(
        request_id: RequestId,
        proof: UnsignedAccountHandoffAuthenticationProof,
    ) -> Result<Self> {
        for (name, value) in [
            ("challenge", proof.challenge.as_str()),
            ("issuer", proof.issuer_uri.as_str()),
            ("client_id", proof.client_id.as_str()),
            ("redirect_uri", proof.redirect_uri.as_str()),
            ("state", proof.state.as_str()),
            ("nonce", proof.nonce.as_str()),
            ("authorization_code", proof.authorization_code.as_str()),
            ("code_verifier", proof.code_verifier.as_str()),
        ] {
            if value.is_empty() {
                return Err(WireError::Protocol(format!(
                    "account handoff proof {name} must not be empty"
                )));
            }
        }
        Ok(Self { request_id, proof })
    }

    pub fn canonical_request_digest(&self) -> Result<Hash> {
        account_handoff_request_digest(&self.request_id, &self.proof)
    }

    pub fn canonical_signing_bytes(&self) -> Result<Vec<u8>> {
        let request_canonical_digest = self.canonical_request_digest()?;
        account_handoff_proof_signing_bytes(&account_handoff_unsigned_proof_value(
            &self.proof,
            &request_canonical_digest,
        ))
    }

    pub fn attach_signature(
        self,
        signature: arkret_wire::Base64UrlString,
    ) -> Result<AccountHandoffRequestBody> {
        let request_canonical_digest = self.canonical_request_digest()?;
        Ok(AccountHandoffRequestBody {
            request_id: self.request_id,
            proof: AccountHandoffAuthenticationProof {
                proof_kind: AccountHandoffAuthenticationProofKind::OidcCodeExchange,
                challenge: self.proof.challenge,
                request_canonical_digest,
                audience_id: self.proof.audience_id,
                issuer_uri: self.proof.issuer_uri,
                client_id: self.proof.client_id,
                redirect_uri: self.proof.redirect_uri,
                state: self.proof.state,
                nonce: self.proof.nonce,
                authorization_code: self.proof.authorization_code,
                code_verifier: self.proof.code_verifier,
                signature: signature.into_string(),
            },
        })
    }
}

fn account_handoff_request_digest(
    request_id: &RequestId,
    proof: &UnsignedAccountHandoffAuthenticationProof,
) -> Result<Hash> {
    let value = serde_json::json!({
        "request_id": request_id,
        "proof": {
            "proof_kind": AccountHandoffAuthenticationProofKind::OidcCodeExchange,
            "challenge": &proof.challenge,
            "audience_id": &proof.audience_id,
            "issuer_uri": &proof.issuer_uri,
            "client_id": &proof.client_id,
            "redirect_uri": &proof.redirect_uri,
            "state": &proof.state,
            "nonce": &proof.nonce,
            "authorization_code": &proof.authorization_code,
            "code_verifier": &proof.code_verifier,
        }
    });
    Hash::new(canonical::canonical_sha256(&value)?).map_err(Into::into)
}

fn account_handoff_unsigned_proof_value(
    proof: &UnsignedAccountHandoffAuthenticationProof,
    request_canonical_digest: &Hash,
) -> Value {
    serde_json::json!({
        "proof_kind": AccountHandoffAuthenticationProofKind::OidcCodeExchange,
        "challenge": &proof.challenge,
        "request_canonical_digest": request_canonical_digest,
        "audience_id": &proof.audience_id,
        "issuer_uri": &proof.issuer_uri,
        "client_id": &proof.client_id,
        "redirect_uri": &proof.redirect_uri,
        "state": &proof.state,
        "nonce": &proof.nonce,
        "authorization_code": &proof.authorization_code,
        "code_verifier": &proof.code_verifier,
    })
}

fn account_handoff_proof_signing_bytes(value: &Value) -> Result<Vec<u8>> {
    let mut bytes = ACCOUNT_HANDOFF_AUTHENTICATION_PROOF_DOMAIN
        .as_bytes()
        .to_vec();
    bytes.extend(canonical::canonical_json_bytes(value)?);
    Ok(bytes)
}

#[cfg_attr(feature = "openapi", derive(salvo_oapi::ToSchema))]
#[derive(Clone, Copy, Debug, Eq, PartialEq, Serialize, Deserialize)]
pub enum AccountHandoffAllowedOperation {
    #[serde(rename = "ak.gate.account.read.onboarding.v1")]
    ReadOnboarding,
    #[serde(rename = "ak.gate.account.command.register.v1")]
    Register,
    #[serde(rename = "ak.gate.account.device_pairing.command.create.v1")]
    CreateDevicePairing,
    #[serde(rename = "ak.gate.account.session_grant.command.issue.v1")]
    IssueSessionGrant,
    #[serde(rename = "ak.gate.account.recovery_completion_grant.command.issue.v1")]
    IssueRecoveryCompletionGrant,
    #[serde(rename = "ak.gate.account.identity_creation.command.abandon.v1")]
    AbandonIdentityCreation,
    #[serde(rename = "ak.gate.account.erasure_request.command.create.v1")]
    RequestErasure,
}

pub const ACCOUNT_HANDOFF_ALLOWED_OPERATIONS: [AccountHandoffAllowedOperation; 7] = [
    AccountHandoffAllowedOperation::ReadOnboarding,
    AccountHandoffAllowedOperation::AbandonIdentityCreation,
    AccountHandoffAllowedOperation::Register,
    AccountHandoffAllowedOperation::CreateDevicePairing,
    AccountHandoffAllowedOperation::IssueSessionGrant,
    AccountHandoffAllowedOperation::IssueRecoveryCompletionGrant,
    AccountHandoffAllowedOperation::RequestErasure,
];

#[cfg_attr(feature = "openapi", derive(salvo_oapi::ToSchema))]
#[derive(Clone, Debug, PartialEq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ReservedIdentityCreation {
    pub binding_kind: AccountBindingKind,
    pub principal_id: DidCoreId,
    pub did: Did,
    pub registration_anchor_digest: Hash,
    pub principal_registration_anchor: PrincipalRegistrationAnchor,
}

impl ReservedIdentityCreation {
    pub fn from_anchor(principal_registration_anchor: PrincipalRegistrationAnchor) -> Result<Self> {
        principal_registration_anchor.validate()?;
        let did = principal_registration_anchor.did().clone();
        let principal_id = project_did_to_core_id(&did)?;
        let registration_anchor_digest = principal_registration_anchor.canonical_digest()?;
        Ok(Self {
            binding_kind: AccountBindingKind::IdentityCreation,
            principal_id,
            did,
            registration_anchor_digest,
            principal_registration_anchor,
        })
    }
}

#[cfg_attr(feature = "openapi", derive(salvo_oapi::ToSchema))]
#[derive(Clone, Copy, Debug, Default, Eq, PartialEq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum IdentityCreationLeaseState {
    #[default]
    Active,
    Reserved,
    DidPublished,
    DidValidated,
    PcrAccepted,
    AccountBound,
    Completed,
}

impl IdentityCreationLeaseState {
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Active => "active",
            Self::Reserved => "reserved",
            Self::DidPublished => "did_published",
            Self::DidValidated => "did_validated",
            Self::PcrAccepted => "pcr_accepted",
            Self::AccountBound => "account_bound",
            Self::Completed => "completed",
        }
    }

    pub const fn ordinal(self) -> u8 {
        match self {
            Self::Active => 0,
            Self::Reserved => 1,
            Self::DidPublished | Self::DidValidated => 2,
            Self::PcrAccepted => 3,
            Self::AccountBound => 4,
            Self::Completed => 5,
        }
    }

    pub const fn has_reserved_identity(self) -> bool {
        !matches!(self, Self::Active)
    }
}

impl TryFrom<&str> for IdentityCreationLeaseState {
    type Error = String;

    fn try_from(value: &str) -> std::result::Result<Self, Self::Error> {
        match value {
            "active" => Ok(Self::Active),
            "reserved" => Ok(Self::Reserved),
            "did_published" => Ok(Self::DidPublished),
            "did_validated" => Ok(Self::DidValidated),
            "pcr_accepted" => Ok(Self::PcrAccepted),
            "account_bound" => Ok(Self::AccountBound),
            "completed" => Ok(Self::Completed),
            other => Err(format!("unknown identity creation lease state: {other}")),
        }
    }
}

#[cfg(test)]
mod account_data_tests;

#[cfg(test)]
mod account_handoff_tests;

mod creation;
pub use creation::*;
mod genesis;
pub use genesis::*;
