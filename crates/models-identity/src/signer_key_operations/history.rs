use super::*;

impl ServiceHistoricalSigningKey {
    pub fn validate(&self) -> Result<()> {
        validate_ed25519_public_key(self.public_key_base64url.as_str())?;
        let realm = self.effective_scope.realm_id().ok_or_else(|| {
            self_signer_error(
                ErrorCode::SchemaViolation,
                "Service key lacks a collaboration scope",
            )
        })?;
        if !matches!(self.effective_scope, arkret_wire::ScopeRef::Realm { .. })
            || self.registration_ref.stream_ref.realm_id() != Some(realm)
            || self.authorization_ref.stream_ref.realm_id() != Some(realm)
        {
            return Err(self_signer_error(
                ErrorCode::StateMismatch,
                "Service installation references differ from its scope",
            ));
        }
        Ok(())
    }
    pub fn validate_for_selector(
        &self,
        selector: &SignerKeyQuerySelector,
        realm: &RealmId,
    ) -> Result<()> {
        selector.validate(realm)?;
        self.validate()?;
        if !matches!(
            selector,
            SignerKeyQuerySelector::HistoricalEvent {
                sender: HistoricalSignerKeyQuerySender::Service { .. }
            }
        ) || self.effective_scope.realm_id() != Some(realm)
        {
            return Err(self_signer_error(
                ErrorCode::StateMismatch,
                "Service key requires an exact Service historical selector",
            ));
        }
        Ok(())
    }
}

/// Original governing Station or assigned Call media-service key. This is historical evidence only.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
#[cfg_attr(feature = "openapi", derive(salvo_oapi::ToSchema))]
pub struct CallServiceHistoricalSigningKey {
    pub public_key_base64url: Base64UrlString,
    #[cfg_attr(feature = "openapi", salvo(schema(value_type = String)))]
    #[serde(with = "arkret_canonical::serde_helpers::uint64_decimal")]
    pub governance_generation: u64,
    #[serde(
        default,
        skip_serializing_if = "Option::is_none",
        deserialize_with = "arkret_canonical::serde_helpers::deserialize_non_null_optional"
    )]
    pub media_assignment_ref: Option<CommittedEventRef>,
}

impl CallServiceHistoricalSigningKey {
    pub fn validate_for_stream(&self, stream: &StreamRef) -> Result<()> {
        match stream {
            StreamRef::Realm { realm_id } => self.validate_for_realm(realm_id),
            _ => Err(self_signer_error(
                ErrorCode::StateMismatch,
                "Call authority differs from its parent stream",
            )),
        }
    }

    pub fn validate_for_realm(&self, realm: &RealmId) -> Result<()> {
        validate_ed25519_public_key(self.public_key_base64url.as_str())?;
        if self
            .media_assignment_ref
            .as_ref()
            .is_some_and(|value| value.stream_ref.realm_id() != Some(realm))
        {
            return Err(self_signer_error(
                ErrorCode::StateMismatch,
                "Call media assignment belongs to another Realm",
            ));
        }
        Ok(())
    }
}

#[derive(Deserialize)]
#[serde(untagged)]
pub(super) enum QueryKeyWire {
    Device(CurrentDeviceSigningKey),
    Committed(ResolvedSignerKey),
    Service(ServiceHistoricalSigningKey),
    CallService(CallServiceHistoricalSigningKey),
}

#[derive(Serialize)]
#[serde(untagged)]
pub(super) enum QueryKeyWireRef<'a> {
    Device(&'a CurrentDeviceSigningKey),
    Committed(&'a ResolvedSignerKey),
    Service(&'a ServiceHistoricalSigningKey),
    CallService(&'a CallServiceHistoricalSigningKey),
}

/// One answer to one exact selector.
///
/// `resolved` carries key material and `unavailable` carries none. Historical
/// resolved answers additionally carry the authorization-effective
/// `accepted_at`; current answers cannot carry that member. The enum therefore
/// mirrors the schema's closed outcome branches instead of treating the time as
/// a nullable or reusable current-state field.
#[derive(Clone, Debug, PartialEq, Eq)]
#[cfg_attr(feature = "openapi", derive(salvo_oapi::ToSchema))]
pub enum SignerKeyResolution {
    CompensationStationResolved {
        selector: SignerKeyQuerySelector,
        key: CurrentDeviceSigningKey,
        accepted_at: Timestamp,
        compensation_basis_digest: arkret_wire::Hash,
    },
    CompensationDeviceResolved {
        endpoint_auth_bundle_id: arkret_wire::EndpointAuthBundleId,
        selector: SignerKeyQuerySelector,
        key: ResolvedSignerKey,
        accepted_at: Timestamp,
        compensation_basis_digest: arkret_wire::Hash,
    },
    HistoricalRealmDeviceResolved {
        authorization_event_id: arkret_wire::EventId,
        authorized_device_generation: u64,
        applet_admission: Option<Box<arkret_wire::AppletAdmission>>,
        ghost_binding: Option<Box<arkret_wire::GhostBinding>>,
        selector: SignerKeyQuerySelector,
        key: CurrentDeviceSigningKey,
        accepted_at: Timestamp,
    },
    CurrentRealmDeviceResolved {
        selector: SignerKeyQuerySelector,
        key: CurrentDeviceSigningKey,
    },
    CurrentDeviceResolved {
        endpoint_auth_bundle_id: arkret_wire::EndpointAuthBundleId,
        selector: SignerKeyQuerySelector,
        key: CurrentDeviceSigningKey,
    },
    CurrentResolved {
        endpoint_auth_bundle_id: arkret_wire::EndpointAuthBundleId,
        selector: SignerKeyQuerySelector,
        key: ResolvedSignerKey,
    },
    HistoricalResolved {
        endpoint_auth_bundle_id: arkret_wire::EndpointAuthBundleId,
        selector: SignerKeyQuerySelector,
        key: ResolvedSignerKey,
        accepted_at: Timestamp,
    },
    HistoricalServiceResolved {
        selector: SignerKeyQuerySelector,
        key: ServiceHistoricalSigningKey,
        accepted_at: Timestamp,
    },
    HistoricalCallServiceResolved {
        selector: SignerKeyQuerySelector,
        key: CallServiceHistoricalSigningKey,
        accepted_at: Timestamp,
    },
    /// The Station holds no answer it may give for this exact selector.
    ///
    /// It is one indistinguishable bucket on purpose: "no such signer", "not
    /// authorized to see it" and "not retained" are not separated, so a caller
    /// cannot probe for the existence of a signer it may not read.
    Unavailable { selector: SignerKeyQuerySelector },
}

impl SignerKeyResolution {
    /// Cross-check observable row substitutions before any consumer installs
    /// this batch. Cached originals still require the consumer's own key,
    /// authorization, history and purpose-specific signature verification.
    pub(super) fn validate_original(&self, bundle: &arkret_wire::EndpointAuthBundle) -> Result<()> {
        use arkret_wire::EndpointSubject;
        let mismatch = || {
            self_signer_error(
                ErrorCode::StateMismatch,
                "signer result does not match the endpoint original for its slot",
            )
        };
        let key = match self {
            Self::CurrentDeviceResolved { key, .. } => &key.public_key_base64url,
            Self::CurrentResolved { key, .. }
            | Self::HistoricalResolved { key, .. }
            | Self::CompensationDeviceResolved { key, .. } => &key.public_key_base64url,
            _ => return Err(mismatch()),
        };
        let selector = self.selector();
        let account = selector.actor().as_account_id().ok_or_else(mismatch)?;
        let matches = match bundle
            .capability_certificates
            .last()
            .map(|cert| &cert.endpoint_subject)
        {
            None => {
                let anchor = &bundle
                    .generation_entries
                    .last()
                    .ok_or_else(mismatch)?
                    .certificate;
                account == &bundle.account_id
                    && selector.device_id() == Some(&anchor.anchor_device_id)
                    && key == &anchor.anchor_signing_key
            }
            Some(EndpointSubject::HumanDevice {
                device_id,
                signing_key,
                ..
            }) => {
                account == &bundle.account_id
                    && selector.device_id() == Some(device_id)
                    && key == signing_key
            }
            Some(EndpointSubject::OwnedAgentRuntime {
                agent_id,
                verification_method,
                signing_key,
                ..
            }) => {
                selector.device_id().is_none()
                    && &account.principal_id == agent_id
                    && account.station_id == bundle.account_id.station_id
                    && selector.verification_method() == verification_method
                    && key == signing_key
            }
            Some(EndpointSubject::EphemeralSession { .. }) => false,
        };
        if !matches {
            return Err(mismatch());
        }
        Ok(())
    }

    pub fn endpoint_auth_bundle_id(&self) -> Option<&arkret_wire::EndpointAuthBundleId> {
        match self {
            Self::CurrentDeviceResolved {
                endpoint_auth_bundle_id,
                ..
            }
            | Self::CurrentResolved {
                endpoint_auth_bundle_id,
                ..
            }
            | Self::HistoricalResolved {
                endpoint_auth_bundle_id,
                ..
            }
            | Self::CompensationDeviceResolved {
                endpoint_auth_bundle_id,
                ..
            } => Some(endpoint_auth_bundle_id),
            _ => None,
        }
    }
    pub fn selector(&self) -> &SignerKeyQuerySelector {
        match self {
            Self::HistoricalRealmDeviceResolved { selector, .. }
            | Self::CurrentRealmDeviceResolved { selector, .. }
            | Self::CurrentDeviceResolved { selector, .. }
            | Self::CurrentResolved { selector, .. }
            | Self::HistoricalResolved { selector, .. }
            | Self::HistoricalServiceResolved { selector, .. }
            | Self::HistoricalCallServiceResolved { selector, .. }
            | Self::CompensationDeviceResolved { selector, .. }
            | Self::CompensationStationResolved { selector, .. }
            | Self::Unavailable { selector } => selector,
        }
    }

    pub fn key(&self) -> Option<&ResolvedSignerKey> {
        match self {
            Self::CurrentResolved { key, .. } | Self::HistoricalResolved { key, .. } => Some(key),
            Self::HistoricalRealmDeviceResolved { .. }
            | Self::CurrentRealmDeviceResolved { .. }
            | Self::CurrentDeviceResolved { .. }
            | Self::HistoricalServiceResolved { .. }
            | Self::HistoricalCallServiceResolved { .. }
            | Self::CompensationDeviceResolved { .. }
            | Self::CompensationStationResolved { .. }
            | Self::Unavailable { .. } => None,
        }
    }

    pub fn service_key(&self) -> Option<&ServiceHistoricalSigningKey> {
        if let Self::HistoricalServiceResolved { key, .. } = self {
            Some(key)
        } else {
            None
        }
    }

    /// Effective time of a historical authorization fact.
    pub fn accepted_at(&self) -> Option<Timestamp> {
        match self {
            Self::HistoricalResolved { accepted_at, .. }
            | Self::HistoricalServiceResolved { accepted_at, .. }
            | Self::HistoricalCallServiceResolved { accepted_at, .. }
            | Self::CompensationDeviceResolved { accepted_at, .. }
            | Self::CompensationStationResolved { accepted_at, .. } => Some(*accepted_at),
            Self::HistoricalRealmDeviceResolved { .. }
            | Self::CurrentRealmDeviceResolved { .. }
            | Self::CurrentDeviceResolved { .. }
            | Self::CurrentResolved { .. }
            | Self::Unavailable { .. } => None,
        }
    }

    pub fn validate(&self, realm_id: &RealmId) -> Result<()> {
        self.validate_for_stream(&StreamRef::Realm {
            realm_id: realm_id.clone(),
        })
    }

    pub fn validate_for_stream(&self, stream: &StreamRef) -> Result<()> {
        // The slot budget applies to the compact response. Selectors belong
        // to the frozen request, never to the response byte budget.
        validate_self_signer_bytes(
            &SignerKeyResolutionWire::try_from(self)?,
            SELF_SIGNER_RESULT_MAX_BYTES,
            false,
        )?;
        self.selector().validate_for_stream(stream)?;
        match self {
            Self::HistoricalRealmDeviceResolved {
                selector,
                key,
                authorized_device_generation,
                authorization_event_id,
                applet_admission,
                ghost_binding,
                ..
            } => {
                if !(1..=9_007_199_254_740_991).contains(authorized_device_generation)
                    || applet_admission.as_ref().is_some_and(|a| {
                        a.device_authorize_commit_ref.event_id != *authorization_event_id
                    })
                    || (ghost_binding.is_some()
                        && !applet_admission.as_ref().is_some_and(|a| {
                            a.unique_scope_gateway && a.child_grant_commit_ref.is_some()
                        }))
                {
                    return Err(self_signer_error(
                        ErrorCode::SchemaViolation,
                        "invalid historical Realm Device coordinates",
                    ));
                }
                if !matches!(
                    selector,
                    SignerKeyQuerySelector::HistoricalRealmDevice { .. }
                ) {
                    return Err(self_signer_error(
                        ErrorCode::SchemaViolation,
                        "Realm historical key requires a Realm historical selector",
                    ));
                }
                key.validate()
            }

            Self::CurrentRealmDeviceResolved { selector, key } => {
                if !matches!(selector, SignerKeyQuerySelector::CurrentRealmDevice { .. }) {
                    return Err(self_signer_error(
                        ErrorCode::SchemaViolation,
                        "current Realm key requires the current Realm device selector",
                    ));
                }
                key.validate()
            }
            Self::CurrentDeviceResolved { selector, key, .. } => {
                if !matches!(
                    selector,
                    SignerKeyQuerySelector::CurrentAdmission {
                        sender: CurrentSignerKeyQuerySender::AccountDevice { .. }
                    }
                ) {
                    return Err(self_signer_error(
                        ErrorCode::SchemaViolation,
                        "human current key requires a current account_device selector",
                    ));
                }
                key.validate()
            }
            Self::CurrentResolved { selector, key, .. } => {
                if !matches!(
                    selector,
                    SignerKeyQuerySelector::CurrentAdmission {
                        sender: CurrentSignerKeyQuerySender::Agent { .. }
                    }
                ) {
                    return Err(self_signer_error(
                        ErrorCode::SchemaViolation,
                        "current signer-key result requires a current_admission selector",
                    ));
                }
                key.validate_for_stream_selector(selector, stream)
            }
            Self::HistoricalResolved { selector, key, .. } => {
                if !selector.is_historical()
                    || matches!(
                        selector,
                        SignerKeyQuerySelector::HistoricalRealmDevice { .. }
                    )
                    || matches!(
                        selector,
                        SignerKeyQuerySelector::HistoricalEvent {
                            sender: HistoricalSignerKeyQuerySender::Service { .. }
                        }
                    )
                {
                    return Err(self_signer_error(
                        ErrorCode::SchemaViolation,
                        "historical signer-key result requires a historical_event selector",
                    ));
                }
                key.validate_for_stream_selector(selector, stream)
            }
            Self::HistoricalCallServiceResolved { selector, key, .. } => {
                if !matches!(
                    selector,
                    SignerKeyQuerySelector::HistoricalEvent {
                        sender: HistoricalSignerKeyQuerySender::Service { .. }
                    }
                ) {
                    return Err(self_signer_error(
                        ErrorCode::SchemaViolation,
                        "Call Service key requires an exact historical Service selector",
                    ));
                }
                key.validate_for_stream(stream)
            }
            Self::HistoricalServiceResolved { selector, key, .. } => {
                key.validate_for_selector(selector, stream.require_realm_id()?)
            }
            Self::CompensationDeviceResolved { selector, key, .. } => {
                key.validate_for_selector(selector, stream.require_realm_id()?)
            }
            Self::CompensationStationResolved { key, .. } => {
                stream.require_realm_id()?;
                key.validate()
            }
            Self::Unavailable { .. } => Ok(()),
        }
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub(super) enum SignerKeyQueryStatus {
    Resolved,
    Unavailable,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
pub(super) struct SignerKeyQueryResultWire {
    #[serde(
        default,
        deserialize_with = "arkret_canonical::serde_helpers::deserialize_non_null_optional"
    )]
    pub(super) authorization_event_id: Option<arkret_wire::EventId>,
    #[serde(
        default,
        deserialize_with = "arkret_canonical::serde_helpers::deserialize_non_null_optional"
    )]
    pub(super) authorized_device_generation: Option<u64>,
    #[serde(
        default,
        deserialize_with = "arkret_canonical::serde_helpers::deserialize_non_null_optional"
    )]
    pub(super) applet_admission: Option<Box<arkret_wire::AppletAdmission>>,
    #[serde(
        default,
        deserialize_with = "arkret_canonical::serde_helpers::deserialize_non_null_optional"
    )]
    pub(super) ghost_binding: Option<Box<arkret_wire::GhostBinding>>,
    #[serde(
        default,
        deserialize_with = "arkret_canonical::serde_helpers::deserialize_non_null_optional"
    )]
    #[serde(rename = "endpoint_bundle_id")]
    pub(super) endpoint_auth_bundle_id: Option<arkret_wire::EndpointAuthBundleId>,
    pub(super) selector: SignerKeyQuerySelector,
    pub(super) status: SignerKeyQueryStatus,
    #[serde(default)]
    pub(super) key: WireField<QueryKeyWire>,
    #[serde(default)]
    pub(super) accepted_at: WireField<CanonicalAcceptedAt>,
    #[serde(default)]
    pub(super) compensation_basis_digest: WireField<arkret_wire::Hash>,
}

/// Distinguish an absent member from an explicit JSON `null`. Every optional
/// member in the schema is optional-by-absence; `null` is never an alias.
#[derive(Default)]
pub(super) enum WireField<T> {
    #[default]
    Missing,
    Present(T),
}

impl<'de, T> Deserialize<'de> for WireField<T>
where
    T: Deserialize<'de>,
{
    fn deserialize<D>(deserializer: D) -> std::result::Result<Self, D::Error>
    where
        D: serde::Deserializer<'de>,
    {
        T::deserialize(deserializer).map(Self::Present)
    }
}

#[derive(Deserialize)]
#[serde(transparent)]
pub(super) struct CanonicalAcceptedAt(
    #[serde(with = "arkret_canonical::serde_helpers::canonical_timestamp")] pub(super) Timestamp,
);

#[derive(Serialize)]
pub(super) struct SignerKeyQueryResultWireRef<'a> {
    #[serde(skip_serializing_if = "Option::is_none")]
    pub(super) authorization_event_id: Option<&'a arkret_wire::EventId>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub(super) authorized_device_generation: Option<u64>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub(super) applet_admission: Option<&'a arkret_wire::AppletAdmission>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub(super) ghost_binding: Option<&'a arkret_wire::GhostBinding>,
    #[serde(skip_serializing_if = "Option::is_none")]
    #[serde(rename = "endpoint_bundle_id")]
    pub(super) endpoint_auth_bundle_id: Option<&'a arkret_wire::EndpointAuthBundleId>,
    pub(super) selector: &'a SignerKeyQuerySelector,
    pub(super) status: SignerKeyQueryStatus,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub(super) key: Option<QueryKeyWireRef<'a>>,
    #[serde(
        skip_serializing_if = "Option::is_none",
        serialize_with = "arkret_canonical::serde_helpers::serialize_optional_canonical_timestamp"
    )]
    pub(super) accepted_at: Option<Timestamp>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub(super) compensation_basis_digest: Option<&'a arkret_wire::Hash>,
}
