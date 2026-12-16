//! One-round Direct verification evidence. Accepted Device authority and the
//! pending challenge are local facts and cannot be established by these bytes.
use arkret_wire::{
    AccountId, Base64UrlString, DeviceId, DidUrl, DomainSeparationId, EventId, Hash, RealmId,
    Result, WireError,
};
use chrono::{DateTime, Utc};
use serde::{Deserialize, Serialize};

use crate::events_payloads::message::ContentBlock;

fn invalid() -> WireError {
    WireError::Protocol("invalid Direct verification transcript".into())
}
fn check(value: &Base64UrlString, width: usize) -> Result<()> {
    let raw = arkret_canonical::base64url_decode(value.as_str())?;
    if raw.len() != width || arkret_canonical::base64url_encode(raw) != value.as_str() {
        return Err(invalid());
    }
    Ok(())
}
fn bytes(domain: &str, core: &impl Serialize) -> Result<Vec<u8>> {
    let mut bytes = domain.as_bytes().to_vec();
    bytes.push(b'\n');
    bytes.extend(arkret_canonical::canonical_json_bytes(core)?);
    Ok(bytes)
}
#[cfg_attr(feature = "openapi", derive(salvo_oapi::ToSchema))]
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ContactVerificationDevice {
    pub account_id: AccountId,
    pub device_id: DeviceId,
    pub verification_method: DidUrl,
    pub public_key_base64url: Base64UrlString,
    pub device_authorize_event_id: EventId,
    #[serde(rename = "authorized_device_generation")]
    pub authorized_generation_ref: u64,
}
impl ContactVerificationDevice {
    pub fn validate(&self) -> Result<()> {
        let (did, _) = self
            .verification_method
            .as_str()
            .split_once('#')
            .ok_or_else(invalid)?;
        let controller = arkret_wire::Did::new(did.to_owned())
            .and_then(|did| arkret_wire::project_did_to_core_id(&did))
            .map_err(|_| invalid())?;
        if self.authorized_generation_ref == 0 || controller != self.account_id.principal_id {
            return Err(invalid());
        }
        check(&self.public_key_base64url, 32)
    }
}

#[cfg_attr(feature = "openapi", derive(salvo_oapi::ToSchema))]
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ContactVerificationRequest {
    pub realm_id: RealmId,
    pub contact_round_id: Hash,
    pub reader: ContactVerificationDevice,
    pub peer: ContactVerificationDevice,
    pub challenge: Base64UrlString,
    #[serde(with = "arkret_canonical::serde_helpers::canonical_timestamp")]
    pub expires_at: DateTime<Utc>,
}
impl ContactVerificationRequest {
    pub fn validate(&self) -> Result<()> {
        self.reader.validate()?;
        self.peer.validate()?;
        if self.reader.account_id == self.peer.account_id
            || !self.contact_round_id.as_str().starts_with("sha256:")
        {
            return Err(invalid());
        }
        check(&self.challenge, 32)
    }
    pub fn validate_at(&self, created_at: DateTime<Utc>, now: DateTime<Utc>) -> Result<()> {
        self.validate()?;
        if created_at > now
            || self.expires_at <= now
            || self.expires_at - created_at > chrono::Duration::minutes(5)
        {
            return Err(invalid());
        }
        Ok(())
    }
}
#[cfg_attr(feature = "openapi", derive(salvo_oapi::ToSchema))]
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ContactComparisonCore {
    pub request: ContactVerificationRequest,
    pub peer_challenge: Base64UrlString,
}
impl ContactComparisonCore {
    pub fn validate(&self) -> Result<()> {
        self.request.validate()?;
        check(&self.peer_challenge, 32)
    }
    pub fn reader_signing_bytes(&self) -> Result<Vec<u8>> {
        self.validate()?;
        bytes(DomainSeparationId::CONTACT_COMPARISON_READER_V1, self)
    }
    pub fn peer_signing_bytes(&self) -> Result<Vec<u8>> {
        self.validate()?;
        bytes(DomainSeparationId::CONTACT_COMPARISON_PEER_V1, self)
    }
}
#[cfg_attr(feature = "openapi", derive(salvo_oapi::ToSchema))]
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ContactIntroductionCore {
    pub request: ContactVerificationRequest,
    pub candidate: ContactVerificationDevice,
}
impl ContactIntroductionCore {
    pub fn validate(&self) -> Result<()> {
        self.request.validate()?;
        self.candidate.validate()?;
        if self.candidate.account_id != self.request.peer.account_id
            || self.candidate.device_id == self.request.peer.device_id
        {
            return Err(invalid());
        }
        Ok(())
    }
    pub fn approver_signing_bytes(&self) -> Result<Vec<u8>> {
        self.validate()?;
        bytes(DomainSeparationId::CONTACT_INTRODUCTION_APPROVER_V1, self)
    }
    pub fn candidate_signing_bytes(&self) -> Result<Vec<u8>> {
        self.validate()?;
        bytes(DomainSeparationId::CONTACT_INTRODUCTION_CANDIDATE_V1, self)
    }
}
#[cfg_attr(feature = "openapi", derive(salvo_oapi::ToSchema))]
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ContactComparison {
    pub core: ContactComparisonCore,
    pub reader_signature: Base64UrlString,
    pub peer_signature: Base64UrlString,
}
#[cfg_attr(feature = "openapi", derive(salvo_oapi::ToSchema))]
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ContactIntroduction {
    pub core: ContactIntroductionCore,
    pub approver_signature: Base64UrlString,
    pub candidate_signature: Base64UrlString,
}
#[cfg_attr(feature = "openapi", derive(salvo_oapi::ToSchema))]
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(untagged)]
pub enum ContactVerification {
    Request(ContactVerificationRequest),
    Introduction(ContactIntroduction),
}
#[cfg_attr(feature = "openapi", derive(salvo_oapi::ToSchema))]
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
enum Kind {
    #[serde(rename = "ak.content.contact_verification")]
    Verification,
}
#[cfg_attr(feature = "openapi", derive(salvo_oapi::ToSchema))]
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
enum Empty {
    #[serde(rename = "")]
    Body,
}
#[cfg_attr(feature = "openapi", derive(salvo_oapi::ToSchema))]
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ContactVerificationBlock {
    kind: Kind,
    body: Empty,
    pub verification: ContactVerification,
}
impl ContactVerificationBlock {
    pub fn new(verification: ContactVerification) -> Self {
        Self {
            kind: Kind::Verification,
            body: Empty::Body,
            verification,
        }
    }
    pub fn validate(&self) -> Result<()> {
        match &self.verification {
            ContactVerification::Request(q) => q.validate(),
            ContactVerification::Introduction(intro) => {
                intro.core.validate()?;
                check(&intro.approver_signature, 64)?;
                check(&intro.candidate_signature, 64)
            }
        }
    }
}
impl TryFrom<&ContentBlock> for ContactVerificationBlock {
    type Error = WireError;
    fn try_from(value: &ContentBlock) -> Result<Self> {
        let result: Self = serde_json::from_value(serde_json::to_value(value)?)?;
        result.validate()?;
        Ok(result)
    }
}
impl TryFrom<&ContactVerificationBlock> for ContentBlock {
    type Error = WireError;
    fn try_from(value: &ContactVerificationBlock) -> Result<Self> {
        value.validate()?;
        Ok(serde_json::from_value(serde_json::to_value(value)?)?)
    }
}

impl ContactComparison {
    pub fn from_canonical_bytes(bytes: &[u8]) -> Result<Self> {
        let value: Self = arkret_canonical::from_canonical_json_slice(bytes)?;
        value.core.validate()?;
        check(&value.reader_signature, 64)?;
        check(&value.peer_signature, 64)?;
        Ok(value)
    }
}
impl ContactIntroduction {
    pub fn from_canonical_bytes(bytes: &[u8]) -> Result<Self> {
        let value: Self = arkret_canonical::from_canonical_json_slice(bytes)?;
        value.core.validate()?;
        check(&value.approver_signature, 64)?;
        check(&value.candidate_signature, 64)?;
        Ok(value)
    }
}
impl ContactVerificationBlock {
    pub fn from_canonical_bytes(bytes: &[u8]) -> Result<Self> {
        let value: Self = arkret_canonical::from_canonical_json_slice(bytes)?;
        value.validate()?;
        Ok(value)
    }

    /// Bind an opened top-level control to an authenticated human sender
    /// and the caller's verified request for this established Direct.
    pub fn validate_for_direct(
        &self,
        event: &arkret_wire::Event,
        sender: &ContactVerificationDevice,
        expected: &ContactVerificationRequest,
    ) -> Result<()> {
        self.validate()?;
        let (actual, author) = match &self.verification {
            ContactVerification::Request(q) => (q, &q.reader),
            ContactVerification::Introduction(intro) => {
                (&intro.core.request, &intro.core.request.peer)
            }
        };
        if event.kind != arkret_wire::EventKind::MessageCreate
            || event.scope_ref.as_realm_scope() != Some(&expected.realm_id)
            || event.executed_by.is_some()
            || event.applet_id.is_some()
            || event.actor_id.as_account_id() != Some(&author.account_id)
            || expected != actual
            || author != sender
        {
            return Err(invalid());
        }
        let payload: crate::events_payloads::message::MessageCreatePayload =
            serde_json::from_value(serde_json::to_value(&event.payload)?)?;
        if payload.encrypted_content.is_none() || payload.content.is_some() {
            return Err(invalid());
        }
        Ok(())
    }
}
