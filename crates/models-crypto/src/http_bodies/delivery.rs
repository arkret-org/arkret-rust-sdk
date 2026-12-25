use super::*;

#[derive(Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub(super) struct RecipientMlsDurableReceiptWire {
    pub(super) domain: NonEmptyString,
    pub(super) claim_id: KeypackageClaimId,
    #[serde(with = "arkret_wire::claim_request_token")]
    pub(super) claim_request_token: Base64UrlString,

    pub(super) keypackage_ref: NonEmptyString,
    #[serde(
        default,
        skip_serializing_if = "Option::is_none",
        deserialize_with = "arkret_canonical::serde_helpers::deserialize_non_null_optional"
    )]
    pub(super) recipient_account_id: Option<AccountId>,
    #[serde(
        default,
        skip_serializing_if = "Option::is_none",
        deserialize_with = "arkret_canonical::serde_helpers::deserialize_non_null_optional"
    )]
    pub(super) recipient_device_id: Option<DeviceId>,
    #[serde(
        default,
        skip_serializing_if = "Option::is_none",
        deserialize_with = "arkret_canonical::serde_helpers::deserialize_non_null_optional"
    )]
    pub(super) device_verification_method: Option<DidUrl>,
    #[serde(
        default,
        skip_serializing_if = "Option::is_none",
        deserialize_with = "arkret_canonical::serde_helpers::deserialize_non_null_optional"
    )]
    pub(super) recipient_agent_id: Option<DidCoreId>,
    #[serde(
        default,
        skip_serializing_if = "Option::is_none",
        deserialize_with = "arkret_canonical::serde_helpers::deserialize_non_null_optional"
    )]
    pub(super) recipient_agent_verification_method: Option<DidUrl>,
    #[serde(
        default,
        skip_serializing_if = "Option::is_none",
        deserialize_with = "arkret_canonical::serde_helpers::deserialize_non_null_optional"
    )]
    pub(super) agent_key_authorize_event_id: Option<EventId>,
    pub(super) recipient_id: DidCoreId,
    pub(super) effective_scope: ScopeRef,
    #[serde(with = "arkret_canonical::serde_helpers::uint64_decimal")]
    pub(super) mls_epoch: u64,
    #[serde(rename = "welcome_delivery_id")]
    pub(super) welcome_ref: MlsWelcomeDeliveryId,
    pub(super) welcome_digest: Hash,
    #[serde(with = "arkret_canonical::serde_helpers::canonical_timestamp")]
    pub(super) durable_at: Timestamp,
    #[serde(
        default,
        skip_serializing_if = "Option::is_none",
        deserialize_with = "arkret_canonical::serde_helpers::deserialize_non_null_optional"
    )]
    pub(super) recipient_actor_id: Option<ActorId>,
    pub(super) signature: KeyOperationSignature,
}

impl Serialize for RecipientMlsDurableReceipt {
    fn serialize<S>(&self, serializer: S) -> Result<S::Ok, S::Error>
    where
        S: serde::Serializer,
    {
        let (
            recipient_actor_id,
            recipient_account_id,
            recipient_device_id,
            device_verification_method,
            recipient_agent_id,
            recipient_agent_verification_method,
            agent_key_authorize_event_id,
        ) = match &self.recipient {
            RecipientMlsDurableSigner::RealmDevice {
                recipient_actor_id,
                recipient_device_id,
                device_verification_method,
            } => (
                Some(recipient_actor_id.clone()),
                None,
                Some(recipient_device_id.clone()),
                Some(device_verification_method.clone()),
                None,
                None,
                None,
            ),
            RecipientMlsDurableSigner::Device {
                recipient_account_id,
                recipient_device_id,
                device_verification_method,
            } => (
                None,
                Some(recipient_account_id.clone()),
                Some(recipient_device_id.clone()),
                Some(device_verification_method.clone()),
                None,
                None,
                None,
            ),
            RecipientMlsDurableSigner::Agent {
                recipient_agent_id,
                recipient_agent_verification_method,
                agent_key_authorize_event_id,
            } => (
                None,
                None,
                None,
                None,
                Some(recipient_agent_id.clone()),
                Some(recipient_agent_verification_method.clone()),
                Some(agent_key_authorize_event_id.clone()),
            ),
        };
        RecipientMlsDurableReceiptWire {
            claim_id: self.claim_id.clone(),
            domain: self.domain.clone(),
            claim_request_token: self.claim_request_token.clone(),
            keypackage_ref: self.keypackage_ref.clone(),
            recipient_account_id,
            recipient_actor_id,
            recipient_device_id,
            device_verification_method,
            recipient_agent_id,
            recipient_agent_verification_method,
            agent_key_authorize_event_id,
            recipient_id: self.recipient_id.clone(),
            effective_scope: self.effective_scope.clone(),
            mls_epoch: self.mls_epoch,
            welcome_ref: self.welcome_ref.clone(),
            welcome_digest: self.welcome_digest.clone(),
            durable_at: self.durable_at,
            signature: self.signature.clone(),
        }
        .serialize(serializer)
    }
}

impl<'de> Deserialize<'de> for RecipientMlsDurableReceipt {
    fn deserialize<D>(deserializer: D) -> Result<Self, D::Error>
    where
        D: serde::Deserializer<'de>,
    {
        let wire = RecipientMlsDurableReceiptWire::deserialize(deserializer)?;
        let recipient = match (
            wire.recipient_actor_id,
            wire.recipient_account_id,
            wire.recipient_device_id,
            wire.device_verification_method,
            wire.recipient_agent_id,
            wire.recipient_agent_verification_method,
            wire.agent_key_authorize_event_id,
        ) {
            (None, Some(account_id), Some(device_id), Some(method), None, None, None) => {
                RecipientMlsDurableSigner::Device {
                    recipient_account_id: account_id,
                    recipient_device_id: device_id,
                    device_verification_method: method,
                }
            }
            (None, None, None, None, Some(agent_id), Some(method), Some(event_id)) => {
                RecipientMlsDurableSigner::Agent {
                    recipient_agent_id: agent_id,
                    recipient_agent_verification_method: method,
                    agent_key_authorize_event_id: event_id,
                }
            }
            (Some(actor_id), None, Some(device_id), Some(method), None, None, None) => {
                RecipientMlsDurableSigner::RealmDevice {
                    recipient_actor_id: actor_id,
                    recipient_device_id: device_id,
                    device_verification_method: method,
                }
            }
            _ => {
                return Err(serde::de::Error::custom(
                    "recipient durable receipt must select exactly one device or Agent signer",
                ));
            }
        };
        let receipt = Self {
            domain: wire.domain,
            claim_id: wire.claim_id,
            claim_request_token: wire.claim_request_token,
            keypackage_ref: wire.keypackage_ref,
            recipient,
            recipient_id: wire.recipient_id,
            effective_scope: wire.effective_scope,
            mls_epoch: wire.mls_epoch,
            welcome_ref: wire.welcome_ref,
            welcome_digest: wire.welcome_digest,
            durable_at: wire.durable_at,
            signature: wire.signature,
        };
        receipt.validate_shape().map_err(serde::de::Error::custom)?;
        Ok(receipt)
    }
}

impl RecipientMlsDurableReceipt {
    pub fn recipient_principal_id(&self) -> Option<DidCoreId> {
        match &self.recipient {
            RecipientMlsDurableSigner::RealmDevice {
                recipient_actor_id, ..
            } => recipient_actor_id.signing_principal_id().cloned(),
            RecipientMlsDurableSigner::Device {
                recipient_account_id,
                ..
            } => Some(recipient_account_id.principal_id.clone()),
            RecipientMlsDurableSigner::Agent {
                recipient_agent_id, ..
            } => Some(recipient_agent_id.clone()),
        }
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
        match &self.recipient {
            RecipientMlsDurableSigner::RealmDevice {
                recipient_actor_id,
                device_verification_method,
                ..
            } => {
                if recipient_actor_id.as_realm_actor_id().is_none_or(|actor| {
                    Some(&actor.realm_id) != self.effective_scope.as_realm_scope()
                }) || recipient_actor_id.validate().is_err()
                    || self.signature.kid.as_str() != device_verification_method.as_str()
                {
                    return Err("Realm recipient durable receipt identity or key binding differs");
                }
            }
            RecipientMlsDurableSigner::Device {
                recipient_account_id,
                device_verification_method,
                ..
            } => {
                if recipient_account_id.station_id != self.recipient_id {
                    return Err("recipient device receipt Station differs from Account");
                }
                if self.signature.kid.as_str() != device_verification_method.as_str() {
                    return Err("recipient device receipt signature kid mismatch");
                }
            }
            RecipientMlsDurableSigner::Agent {
                recipient_agent_verification_method,
                ..
            } => {
                if self.signature.kid.as_str() != recipient_agent_verification_method.as_str() {
                    return Err("recipient Agent durable receipt binding mismatch");
                }
            }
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
#[serde(deny_unknown_fields)]
pub struct KeyPackagesRevokeRequestBody {
    #[serde(deserialize_with = "deserialize_keypackage_string_list")]
    pub keypackage_refs: Vec<String>,
    pub device_id: DeviceId,
    #[serde(
        default,
        skip_serializing_if = "Option::is_none",
        deserialize_with = "arkret_canonical::serde_helpers::deserialize_non_null_optional"
    )]
    pub reason: Option<AuditReasonText>,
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
