//! MLS event payloads under governance-Station commit finality.

pub use arkret_models_crypto::MlsCommitPayload;
use arkret_models_crypto::MlsGovernanceBindingPayload;
pub use arkret_wire::MlsCommitSubmission;
use arkret_wire::{
    Base64UrlString, BlobRef, EndpointId, EventId, MlsGroupId, MlsWelcomeDelivery, NonEmptyString,
    Result, ScopeRef, WireError,
};
use serde::{Deserialize, Serialize};

#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[cfg_attr(feature = "openapi", derive(salvo_oapi::ToSchema))]
#[serde(rename_all = "snake_case")]
pub enum MlsProposalType {
    Add,
    Update,
    Remove,
    Psk,
    Reinit,
    GroupContextExtensions,
    AppCustom,
}

#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct MlsGenesisEpoch;

impl Serialize for MlsGenesisEpoch {
    fn serialize<S: serde::Serializer>(
        &self,
        serializer: S,
    ) -> std::result::Result<S::Ok, S::Error> {
        arkret_canonical::serde_helpers::uint64_decimal::serialize(&0, serializer)
    }
}

impl<'de> Deserialize<'de> for MlsGenesisEpoch {
    fn deserialize<D: serde::Deserializer<'de>>(
        deserializer: D,
    ) -> std::result::Result<Self, D::Error> {
        let value = arkret_canonical::serde_helpers::uint64_decimal::deserialize(deserializer)?;
        Self::try_from(value).map_err(serde::de::Error::custom)
    }
}

#[cfg(feature = "openapi")]
impl salvo_oapi::ToSchema for MlsGenesisEpoch {
    fn to_schema(_: &mut salvo_oapi::Components) -> salvo_oapi::RefOr<salvo_oapi::schema::Schema> {
        salvo_oapi::schema::Object::new()
            .schema_type(salvo_oapi::schema::BasicType::String)
            .enum_values(["0"])
            .into()
    }
}

#[cfg(feature = "openapi")]
impl salvo_oapi::ComposeSchema for MlsGenesisEpoch {
    fn compose(
        components: &mut salvo_oapi::Components,
        _: Vec<salvo_oapi::RefOr<salvo_oapi::schema::Schema>>,
    ) -> salvo_oapi::RefOr<salvo_oapi::schema::Schema> {
        <Self as salvo_oapi::ToSchema>::to_schema(components)
    }
}

impl TryFrom<u64> for MlsGenesisEpoch {
    type Error = &'static str;

    fn try_from(value: u64) -> std::result::Result<Self, Self::Error> {
        (value == 0)
            .then_some(Self)
            .ok_or("MLS genesis epoch must be 0")
    }
}

impl From<MlsGenesisEpoch> for u64 {
    fn from(_: MlsGenesisEpoch) -> Self {
        0
    }
}

/// `ak.mls.genesis` payload. Group ordering starts when the containing Event is
/// accepted into the scope's independent Realm/Sidecar commit stream.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[cfg_attr(feature = "openapi", derive(salvo_oapi::ToSchema))]
#[serde(deny_unknown_fields)]
pub struct MlsGenesisPayload {
    pub cipher_suite: NonEmptyString,
    pub group_info_ref: BlobRef,
    pub ratchet_tree_ref: BlobRef,
    pub creator_leaf_authority: MlsGenesisCreatorLeafAuthority,
    pub governance_binding: MlsGovernanceBindingPayload,
}

impl MlsGenesisPayload {
    pub fn validate(&self) -> Result<()> {
        self.creator_leaf_authority.validate()?;
        self.governance_binding.validate()?;
        if self.governance_binding.previous_epoch() != 0
            || self.governance_binding.next_epoch() != 0
            || self.governance_binding.key_access_revision() != 0
            || self.governance_binding.base_group_state_ref().is_some()
        {
            return Err(WireError::Protocol(
                "MLS Genesis must use the epoch-zero governance binding".to_owned(),
            ));
        }
        Ok(())
    }

    pub fn effective_scope(&self) -> &ScopeRef {
        self.governance_binding.effective_scope()
    }

    pub fn mls_group_id(&self) -> Result<MlsGroupId> {
        self.governance_binding.mls_group_id()
    }
}

/// Producer-signed binding of the sole epoch-0 RFC leaf to its historical
/// endpoint authorization. The Event signer and MLS leaf keys may differ.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[cfg_attr(feature = "openapi", derive(salvo_oapi::ToSchema))]
#[serde(deny_unknown_fields)]
pub struct MlsGenesisCreatorLeafAuthority {
    pub leaf_signature_key_base64url: Base64UrlString,
    pub endpoint: EndpointId,
    #[serde(rename = "authorization_event_id")]
    pub authorization_event_ref: EventId,
}

impl MlsGenesisCreatorLeafAuthority {
    pub fn validate(&self) -> Result<()> {
        let key = arkret_canonical::base64url::base64url_decode(
            self.leaf_signature_key_base64url.as_str(),
        )
        .map_err(|_| WireError::Protocol("MLS creator leaf key is not base64url".to_owned()))?;
        if key.len() != 32
            || arkret_canonical::base64url::base64url_encode(&key)
                != self.leaf_signature_key_base64url.as_str()
        {
            return Err(WireError::Protocol(
                "MLS creator leaf key must be canonical Ed25519 public key bytes".to_owned(),
            ));
        }
        Ok(())
    }
}

// Keep the transport artifacts discoverable from the payload namespace.
pub type MlsWelcomeArtifact = MlsWelcomeDelivery;
pub type MlsWelcomeEndpoint = EndpointId;
