use super::*;

impl Serialize for RecipientMlsDurableReceipt {
    fn serialize<S: serde::Serializer>(&self, serializer: S) -> Result<S::Ok, S::Error> {
        Self::serialize(self, serializer)
    }
}

impl<'de> Deserialize<'de> for RecipientMlsDurableReceipt {
    fn deserialize<D: serde::Deserializer<'de>>(deserializer: D) -> Result<Self, D::Error> {
        let receipt = Self::deserialize(deserializer)?;
        receipt.validate_shape().map_err(serde::de::Error::custom)?;
        Ok(receipt)
    }
}

impl RecipientMlsDurableReceipt {
    pub fn recipient_principal_id(&self) -> Option<DidCoreId> {
        self.recipient_actor_id.signing_principal_id().cloned()
    }

    pub fn canonical_signing_bytes(&self) -> arkret_canonical::Result<Vec<u8>> {
        signed_receipt_canonical_signing_bytes(self, self.domain.as_str())
    }

    pub fn validate_shape(&self) -> Result<(), &'static str> {
        KeyPackageRef::new(self.keypackage_ref.as_str())?;
        if self.domain.as_str() != DomainSeparationId::MLS_RECIPIENT_DURABLE_RECEIPT_V1 {
            return Err("recipient durable receipt domain mismatch");
        }
        if self.effective_scope.canonical_mls_group_id().is_err() {
            return Err("recipient durable receipt is not for this MLS group");
        }
        self.recipient_actor_id
            .validate()
            .map_err(|_| "invalid recipient actor")?;
        let method = DidUrl::new(self.signature.kid.as_str().to_owned())
            .map_err(|_| "invalid receipt signing method")?;
        if let Some(account) = self.recipient_actor_id.as_account_id() {
            if account.station_id != self.recipient_id {
                return Err("recipient Station differs from Account");
            }
            if let arkret_wire::EndpointId::AgentRuntime {
                verification_method,
            } = &self.recipient_endpoint
            {
                if verification_method != &method {
                    return Err("recipient Agent durable receipt binding mismatch");
                }
                let bare = method
                    .as_str()
                    .split(['/', '?', '#'])
                    .next()
                    .unwrap_or_default();
                let did =
                    arkret_wire::Did::new(bare.to_owned()).map_err(|_| "invalid Agent method")?;
                if arkret_wire::project_did_to_core_id(&did).ok().as_ref()
                    != Some(&account.principal_id)
                {
                    return Err("recipient Agent method differs from Account");
                }
            }
        } else if !matches!(
            self.recipient_endpoint,
            arkret_wire::EndpointId::Device { .. }
        ) || self
            .recipient_actor_id
            .as_realm_actor_id()
            .is_none_or(|actor| Some(&actor.realm_id) != self.effective_scope.as_realm_scope())
        {
            return Err("Realm recipient durable receipt identity or endpoint differs");
        }
        Ok(())
    }
}

/// Recovery identity includes the endpoint signature.
pub fn keypackages_consume_request_digest(
    body: &RecipientMlsDurableReceipt,
) -> arkret_canonical::Result<String> {
    arkret_canonical::canonical_sha256(body)
}

#[cfg_attr(feature = "openapi", derive(salvo_oapi::ToSchema))]
#[derive(Clone, Debug, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct KeyPackageConsumeReceipt {
    pub domain: NonEmptyString,
    pub request_digest: Hash,
    pub recipient_durable_receipt: RecipientMlsDurableReceipt,
    #[serde(with = "arkret_canonical::serde_helpers::canonical_timestamp")]
    pub consumed_at: Timestamp,
    pub signature: KeyOperationSignature,
}

impl KeyPackageConsumeReceipt {
    pub fn canonical_signing_bytes(&self) -> arkret_canonical::Result<Vec<u8>> {
        signed_receipt_canonical_signing_bytes(self, self.domain.as_str())
    }

    pub fn validate_shape(&self) -> Result<(), &'static str> {
        if self.domain.as_str() != DomainSeparationId::KEYPACKAGE_CONSUME_RECEIPT_V1 {
            return Err("KeyPackage consume receipt domain mismatch");
        }
        self.recipient_durable_receipt.validate_shape()?;
        let digest = keypackages_consume_request_digest(&self.recipient_durable_receipt)
            .map_err(|_| "cannot canonicalize consume request")?;
        if self.request_digest.as_str() != digest {
            return Err("consume receipt digest differs from signed request");
        }
        Ok(())
    }
}

pub(super) fn signed_receipt_canonical_signing_bytes(
    value: &impl Serialize,
    domain: &str,
) -> arkret_canonical::Result<Vec<u8>> {
    let mut unsigned = serde_json::to_value(value)?;
    let object = unsigned.as_object_mut().ok_or_else(|| {
        arkret_canonical::CanonicalError::Protocol(
            "signed receipt must serialize as an object".to_owned(),
        )
    })?;
    object.remove("signature");
    keypackage_signing_input(&format!("{domain}\n"), &unsigned)
}

/// Self-consume wire projection of [`KeyPackageConsumeReceipt`] omitting the
/// echoed `recipient_durable_receipt`. The signature still covers the full
/// five-member receipt reconstructed locally from the frozen request.
#[cfg_attr(feature = "openapi", derive(salvo_oapi::ToSchema))]
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct KeyPackageConsumeReceiptProjection {
    pub domain: NonEmptyString,
    pub request_digest: Hash,
    #[serde(with = "arkret_canonical::serde_helpers::canonical_timestamp")]
    pub consumed_at: Timestamp,
    pub signature: KeyOperationSignature,
}

impl KeyPackageConsumeReceiptProjection {
    #[must_use]
    pub fn from_receipt(receipt: &KeyPackageConsumeReceipt) -> Self {
        Self {
            domain: receipt.domain.clone(),
            request_digest: receipt.request_digest.clone(),
            consumed_at: receipt.consumed_at,
            signature: receipt.signature.clone(),
        }
    }

    pub fn reconstruct(
        &self,
        frozen_request: RecipientMlsDurableReceipt,
    ) -> Result<KeyPackageConsumeReceipt, &'static str> {
        let receipt = KeyPackageConsumeReceipt {
            domain: self.domain.clone(),
            request_digest: self.request_digest.clone(),
            recipient_durable_receipt: frozen_request,
            consumed_at: self.consumed_at,
            signature: self.signature.clone(),
        };
        receipt.validate_shape()?;
        Ok(receipt)
    }
}

/// Public Ed25519 signing key selected by the authenticated Station for the
/// enclosing [`KeyPackagesConsumeResponseBody`].
#[cfg_attr(feature = "openapi", derive(salvo_oapi::ToSchema))]
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct KeyPackageConsumeSigningKey {
    pub verification_method: DidUrl,
    pub public_key_base64url: Base64UrlString,
}

#[cfg_attr(feature = "openapi", derive(salvo_oapi::ToSchema))]
#[derive(Clone, Debug, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct KeyPackagesConsumeResponseBody {
    pub consume_receipt: KeyPackageConsumeReceiptProjection,
    pub consume_signing_key: KeyPackageConsumeSigningKey,
}

#[cfg_attr(feature = "openapi", derive(salvo_oapi::ToSchema))]
#[derive(Clone, Debug, Serialize, Deserialize)]
#[serde(deny_unknown_fields, try_from = "RevokeBodyWire")]
pub struct KeyPackagesRevokeRequestBody {
    #[serde(deserialize_with = "deserialize_keypackage_string_list")]
    pub keypackage_refs: Vec<String>,
    pub endpoint: arkret_wire::EndpointId,
    #[serde(
        default,
        skip_serializing_if = "Option::is_none",
        deserialize_with = "arkret_canonical::serde_helpers::deserialize_non_null_optional"
    )]
    pub agent_key_authorize_event_id: Option<EventId>,
    #[serde(
        default,
        skip_serializing_if = "Option::is_none",
        deserialize_with = "arkret_canonical::serde_helpers::deserialize_non_null_optional"
    )]
    pub reason: Option<AuditReasonText>,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct RevokeBodyWire {
    #[serde(deserialize_with = "deserialize_keypackage_string_list")]
    keypackage_refs: Vec<String>,
    endpoint: arkret_wire::EndpointId,
    #[serde(
        default,
        skip_serializing_if = "Option::is_none",
        deserialize_with = "arkret_canonical::serde_helpers::deserialize_non_null_optional"
    )]
    agent_key_authorize_event_id: Option<EventId>,
    #[serde(
        default,
        skip_serializing_if = "Option::is_none",
        deserialize_with = "arkret_canonical::serde_helpers::deserialize_non_null_optional"
    )]
    reason: Option<AuditReasonText>,
}
impl TryFrom<RevokeBodyWire> for KeyPackagesRevokeRequestBody {
    type Error = &'static str;
    fn try_from(wire: RevokeBodyWire) -> Result<Self, Self::Error> {
        let body = Self {
            endpoint: wire.endpoint,
            agent_key_authorize_event_id: wire.agent_key_authorize_event_id,
            keypackage_refs: wire.keypackage_refs,
            reason: wire.reason,
        };
        body.validate_shape()?;
        Ok(body)
    }
}

impl KeyPackagesRevokeRequestBody {
    pub fn validate_shape(&self) -> Result<(), &'static str> {
        if self.keypackage_refs.is_empty()
            || self.keypackage_refs.iter().any(String::is_empty)
            || self.keypackage_refs.iter().collect::<BTreeSet<_>>().len()
                != self.keypackage_refs.len()
        {
            return Err("KeyPackage revoke refs must be nonempty and unique");
        }
        for reference in &self.keypackage_refs {
            KeyPackageRef::new(reference.as_str())?;
        }
        validate_keypackage_endpoint(&self.endpoint, self.agent_key_authorize_event_id.as_ref())
    }
}

#[cfg_attr(feature = "openapi", derive(salvo_oapi::ToSchema))]
#[derive(Clone, Debug, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct KeyPackagesRevokeResponseBody {
    pub revoked_keypackage_digests: Vec<String>,
    #[serde(
        default,
        skip_serializing_if = "arkret_canonical::OptionalField::is_absent"
    )]
    pub failures: arkret_canonical::OptionalField<Vec<Failure>>,
}

/// Transparent wrapper over `KeyBackup` for the `ak.self.keys.command.put_backup`
/// request body Salvo OpenAPI bindings.
#[cfg_attr(feature = "openapi", derive(salvo_oapi::ToSchema))]
#[derive(Clone, Debug, Serialize, Deserialize)]
#[serde(transparent)]
pub struct KeysBackupsPutRequestBody(pub KeyBackup);
