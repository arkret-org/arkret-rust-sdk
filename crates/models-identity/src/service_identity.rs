//! Station-owned WebVH service documents and inception material.

use arkret_canonical::canonical;
use arkret_wire::{Did, DidCoreId, DidUrl, Result, ServiceKind, WireError};
use serde::{Deserialize, Deserializer, Serialize};

/// Verification-method fragment under which a Station's own DID document
/// authorizes its Account Authority to sign as the Station.
///
/// An Account Authority holds no service DID of its own: it signs S2S calls and
/// the proofs it issues (PCR genesis relay, controller-gate attestations, handle
/// claims) as `{station_did}#<this fragment>`, and the verifier resolves that
/// exact method out of the Station's DID document. The Station publishes the
/// method at inception or by a later rotation; the Account Authority names it
/// on every proof. Both sides spell it from here so the two cannot drift - a
/// proof naming any other fragment is simply unresolvable at the verifier.
pub const ACCOUNT_AUTHORITY_ASSERTION_METHOD_FRAGMENT: &str = "account-authority";

pub use arkret_wire::CanonicalServiceUrl;

/// Local key for the Station service document.
#[derive(Clone, Debug, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize)]
#[serde(deny_unknown_fields)]
#[cfg_attr(feature = "openapi", derive(salvo_oapi::ToSchema))]
pub struct ServiceRegistrationKey {
    service_kind: ServiceKind,
    public_base_url: CanonicalServiceUrl,
}

impl ServiceRegistrationKey {
    pub fn new(service_kind: ServiceKind, public_base_url: CanonicalServiceUrl) -> Result<Self> {
        if !matches!(service_kind, ServiceKind::Station) {
            return Err(WireError::Protocol(format!(
                "service_kind {} is not valid in a service registration key",
                service_kind.as_str()
            )));
        }
        Ok(Self {
            service_kind,
            public_base_url,
        })
    }

    pub fn service_kind(&self) -> &ServiceKind {
        &self.service_kind
    }

    pub fn public_base_url(&self) -> &CanonicalServiceUrl {
        &self.public_base_url
    }
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct ServiceRegistrationKeyWire {
    service_kind: ServiceKind,
    public_base_url: CanonicalServiceUrl,
}

impl<'de> Deserialize<'de> for ServiceRegistrationKey {
    fn deserialize<D>(deserializer: D) -> std::result::Result<Self, D::Error>
    where
        D: Deserializer<'de>,
    {
        let wire = ServiceRegistrationKeyWire::deserialize(deserializer)?;
        Self::new(wire.service_kind, wire.public_base_url).map_err(serde::de::Error::custom)
    }
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields, rename_all = "camelCase")]
#[cfg_attr(feature = "openapi", derive(salvo_oapi::ToSchema))]
pub struct ServiceDidVerificationMethod {
    pub id: DidUrl,
    #[serde(rename = "type")]
    pub method_type: String,
    pub controller: Did,
    pub public_key_multibase: String,
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields, rename_all = "camelCase")]
#[cfg_attr(feature = "openapi", derive(salvo_oapi::ToSchema))]
pub struct ServiceDidEndpoint {
    pub id: DidUrl,
    #[serde(rename = "type")]
    pub endpoint_type: String,
    #[serde(rename = "service_kind")]
    #[serde(with = "registered_service")]
    pub service_kind: ServiceKind,
    pub service_endpoint: CanonicalServiceUrl,
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields, rename_all = "camelCase")]
#[cfg_attr(feature = "openapi", derive(salvo_oapi::ToSchema))]
pub struct ServiceDidDocument {
    #[serde(rename = "@context")]
    pub context: Vec<String>,
    pub id: Did,
    #[serde(
        default,
        skip_serializing_if = "arkret_canonical::OptionalField::is_absent"
    )]
    pub also_known_as: arkret_canonical::OptionalField<Vec<String>>,
    pub verification_method: Vec<ServiceDidVerificationMethod>,
    pub authentication: Vec<DidUrl>,
    pub assertion_method: Vec<DidUrl>,
    pub service: Vec<ServiceDidEndpoint>,
}

impl ServiceDidDocument {
    pub fn validate_for(&self, key: &ServiceRegistrationKey) -> Result<()> {
        self.validate_service_kind(key.service_kind())?;
        if self
            .service
            .iter()
            .find(|entry| entry.service_kind == *key.service_kind())
            .is_none_or(|entry| entry.service_endpoint != *key.public_base_url())
        {
            return Err(WireError::Protocol(
                "service inception endpoint differs from its registration key".to_owned(),
            ));
        }
        Ok(())
    }

    /// Validate a current method-native document without pinning its endpoint to inception.
    pub fn validate_service_kind(&self, service_kind: &ServiceKind) -> Result<()> {
        if self.id.method() != "webvh" {
            return Err(WireError::Protocol(
                "service registration DID document id must use did:webvh".to_owned(),
            ));
        }
        if !self
            .context
            .iter()
            .any(|value| value == "https://www.w3.org/ns/did/v1")
        {
            return Err(WireError::Protocol(
                "service DID document must include the DID Core context".to_owned(),
            ));
        }
        if self.verification_method.is_empty()
            || self.authentication.is_empty()
            || self.assertion_method.is_empty()
        {
            return Err(WireError::Protocol(
                "service DID document must publish verification, authentication, and assertion keys"
                    .to_owned(),
            ));
        }
        for method in &self.verification_method {
            if method.method_type != "Multikey" || method.controller != self.id {
                return Err(WireError::Protocol(
                    "service DID verification methods must be Multikey entries controlled by the service DID"
                        .to_owned(),
                ));
            }
            if !method.id.starts_with(&format!("{}#", self.id))
                || !is_multibase_base58(&method.public_key_multibase)
            {
                return Err(WireError::Protocol(
                    "service DID verification method id or publicKeyMultibase is invalid"
                        .to_owned(),
                ));
            }
        }
        for reference in self.authentication.iter().chain(&self.assertion_method) {
            if !self
                .verification_method
                .iter()
                .any(|method| method.id == *reference)
            {
                return Err(WireError::Protocol(
                    "service DID authentication and assertion methods must reference declared verification methods"
                        .to_owned(),
                ));
            }
        }
        for endpoint in &self.service {
            if endpoint.endpoint_type != "ArkretService"
                || !endpoint.id.starts_with(&format!("{}#", self.id))
                || !matches!(endpoint.service_kind, ServiceKind::Station)
            {
                return Err(WireError::Protocol(
                    "service DID endpoints must use the closed ArkretService registration profile"
                        .to_owned(),
                ));
            }
        }
        let bindings = self
            .service
            .iter()
            .filter(|entry| {
                entry.endpoint_type == "ArkretService" && entry.service_kind == *service_kind
            })
            .count();
        if bindings != 1 {
            return Err(WireError::Protocol(
                "service document must contain exactly one ArkretService endpoint matching service_kind"
                    .to_owned(),
            ));
        }
        Ok(())
    }

    pub fn signing_key_multibase(&self) -> Option<&str> {
        let active = self.assertion_method.first()?;
        self.verification_method
            .iter()
            .find(|method| &method.id == active)
            .map(|method| method.public_key_multibase.as_str())
    }
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields, rename_all = "camelCase")]
#[cfg_attr(feature = "openapi", derive(salvo_oapi::ToSchema))]
pub struct ServiceWebvhInceptionParameters {
    pub scid: String,
    pub method: String,
    pub portable: bool,
    pub update_keys: Vec<String>,
    pub next_key_hashes: Vec<String>,
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields, rename_all = "camelCase")]
#[cfg_attr(feature = "openapi", derive(salvo_oapi::ToSchema))]
pub struct ServiceWebvhDataIntegrityProof {
    #[serde(rename = "type")]
    pub proof_type: String,
    pub cryptosuite: String,
    pub verification_method: DidUrl,
    pub proof_purpose: String,
    pub proof_value: String,
}

impl ServiceWebvhDataIntegrityProof {
    pub fn validate_shape(&self) -> Result<()> {
        if self.proof_type != "DataIntegrityProof"
            || self.cryptosuite != "eddsa-jcs-2022"
            || self.proof_purpose != "assertionMethod"
            || !is_multibase_base58(&self.proof_value)
            || !is_did_url(&self.verification_method)
        {
            return Err(WireError::Protocol(
                "service identity proof does not match the eddsa-jcs-2022 profile".to_owned(),
            ));
        }
        Ok(())
    }
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields, rename_all = "camelCase")]
#[cfg_attr(feature = "openapi", derive(salvo_oapi::ToSchema))]
pub struct ServiceWebvhInceptionOperation {
    pub version_id: String,
    /// Keep the signed method timestamp verbatim, including fractional zeroes and offset.
    #[serde(rename = "versionTime", with = "inception_version_time")]
    pub version_created_at: String,
    pub parameters: ServiceWebvhInceptionParameters,
    pub state: ServiceDidDocument,
    pub proof: Vec<ServiceWebvhDataIntegrityProof>,
}

arkret_wire::checked_wire_field!(
    inception_version_time,
    String,
    arkret_canonical::serde_helpers::did_timestamp::parse
);

impl ServiceWebvhInceptionOperation {
    pub fn validate_for(&self, key: &ServiceRegistrationKey) -> Result<()> {
        if arkret_canonical::serde_helpers::did_timestamp::parse(&self.version_created_at).is_err()
            || !self.version_id.starts_with("1-")
            || self.parameters.method != "did:webvh:1.0"
            || !self.parameters.portable
            || self.parameters.update_keys.len() != 1
            || self.parameters.next_key_hashes.len() != 1
            || self.proof.is_empty()
        {
            return Err(WireError::Protocol(
                "service registration requires a complete did:webvh v1 inception operation"
                    .to_owned(),
            ));
        }
        let version_hash = self.version_id.strip_prefix("1-").unwrap_or_default();
        if !is_base58btc_payload(version_hash)
            || !is_base58btc_payload(&self.parameters.scid)
            || self
                .parameters
                .update_keys
                .iter()
                .any(|key| !is_multibase_base58(key))
            || self
                .parameters
                .update_keys
                .iter()
                .collect::<std::collections::BTreeSet<_>>()
                .len()
                != self.parameters.update_keys.len()
        {
            return Err(WireError::Protocol(
                "service registration WebVH identifiers or updateKeys are not canonical base58btc"
                    .to_owned(),
            ));
        }
        let did_prefix = format!("did:webvh:{}:", self.parameters.scid);
        if !self.state.id.as_str().starts_with(&did_prefix) {
            return Err(WireError::Protocol(
                "WebVH inception SCID does not match the DID document id".to_owned(),
            ));
        }
        self.state.validate_for(key)?;
        for proof in &self.proof {
            proof.validate_shape()?;
            let public_key = proof
                .verification_method
                .strip_prefix("did:key:")
                .and_then(|value| value.split_once('#').map(|(key, _)| key))
                .ok_or_else(|| {
                    WireError::Protocol(
                        "WebVH inception proof verificationMethod must be did:key".to_owned(),
                    )
                })?;
            if !self
                .parameters
                .update_keys
                .iter()
                .any(|key| key == public_key)
            {
                return Err(WireError::Protocol(
                    "WebVH inception proof must reference an updateKeys entry".to_owned(),
                ));
            }
        }
        Ok(())
    }

    pub fn log_head_digest(&self) -> Result<String> {
        sha256_canonical(self)
    }

    pub fn control_key_digest(&self) -> Result<String> {
        let key = self.parameters.update_keys.first().ok_or_else(|| {
            WireError::Protocol("WebVH inception updateKeys must not be empty".to_owned())
        })?;
        Ok(sha256_bytes(key.as_bytes()))
    }
}

/// Deterministic WebVH local id for a registration key. The principal
/// server's own long-standing `service` slot is retained; every other role is
/// namespaced by the canonical registration-key digest.
pub fn service_registration_local_id(key: &ServiceRegistrationKey) -> Result<String> {
    if key.service_kind() == &ServiceKind::Station {
        return Ok("service".to_owned());
    }
    Ok(format!(
        "service-{}",
        &service_registration_key_digest(key)?[..24]
    ))
}

pub fn service_registration_key_digest(key: &ServiceRegistrationKey) -> Result<String> {
    Ok(canonical::sha256_hex(canonical::canonical_json_bytes(
        &serde_json::to_value(key)?,
    )?))
}

fn sha256_canonical(value: &impl Serialize) -> Result<String> {
    Ok(canonical::canonical_sha256(&serde_json::to_value(value)?)?)
}

fn sha256_bytes(bytes: &[u8]) -> String {
    canonical::sha256_digest(bytes)
}

fn is_base58btc_payload(value: &str) -> bool {
    !value.is_empty()
        && value.bytes().all(|byte| {
            matches!(byte, b'1'..=b'9' | b'A'..=b'H' | b'J'..=b'N' | b'P'..=b'Z' | b'a'..=b'k' | b'm'..=b'z')
        })
}

fn is_multibase_base58(value: &str) -> bool {
    value.strip_prefix('z').is_some_and(is_base58btc_payload)
}

fn is_did_url(value: &str) -> bool {
    value
        .split_once('#')
        .is_some_and(|(did, fragment)| !fragment.is_empty() && Did::new(did.to_owned()).is_ok())
}

arkret_wire::wire_enum_subset!(registered_service, super::ServiceKind, Station);
