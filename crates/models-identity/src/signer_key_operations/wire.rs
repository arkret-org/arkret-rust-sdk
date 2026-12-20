use super::*;

#[derive(Clone, Debug, Serialize, Deserialize)]
#[serde(tag = "principal_kind", rename_all = "snake_case", deny_unknown_fields)]
pub enum ResolvedKeyWire {
    CurrentRealmDevice {
        key: CurrentDeviceSigningKey,
    },
    CurrentAgent {
        #[serde(rename = "endpoint_bundle_id")]
        endpoint_auth_bundle_id: arkret_wire::EndpointAuthBundleId,
        key: ResolvedSignerKey,
    },
    CurrentDevice {
        #[serde(rename = "endpoint_bundle_id")]
        endpoint_auth_bundle_id: arkret_wire::EndpointAuthBundleId,
        key: CurrentDeviceSigningKey,
    },
    Account {
        #[serde(rename = "endpoint_bundle_id")]
        endpoint_auth_bundle_id: arkret_wire::EndpointAuthBundleId,
        key: ResolvedSignerKey,
        #[serde(with = "arkret_canonical::serde_helpers::canonical_timestamp")]
        accepted_at: Timestamp,
    },
    Agent {
        #[serde(rename = "endpoint_bundle_id")]
        endpoint_auth_bundle_id: arkret_wire::EndpointAuthBundleId,
        key: ResolvedSignerKey,
        #[serde(with = "arkret_canonical::serde_helpers::canonical_timestamp")]
        accepted_at: Timestamp,
    },
    HistoricalService {
        key: ServiceHistoricalSigningKey,
        #[serde(with = "arkret_canonical::serde_helpers::canonical_timestamp")]
        accepted_at: Timestamp,
    },
    HistoricalCallService {
        key: CallServiceHistoricalSigningKey,
        #[serde(with = "arkret_canonical::serde_helpers::canonical_timestamp")]
        accepted_at: Timestamp,
    },
    HistoricalRealmDevice {
        authorization_event_id: arkret_wire::EventId,
        authorized_device_generation: u64,
        #[serde(
            default,
            skip_serializing_if = "Option::is_none",
            deserialize_with = "arkret_canonical::serde_helpers::deserialize_non_null_optional"
        )]
        applet_admission: Option<Box<arkret_wire::AppletAdmission>>,
        #[serde(
            default,
            skip_serializing_if = "Option::is_none",
            deserialize_with = "arkret_canonical::serde_helpers::deserialize_non_null_optional"
        )]
        ghost_binding: Option<Box<arkret_wire::GhostBinding>>,
        key: CurrentDeviceSigningKey,
        #[serde(with = "arkret_canonical::serde_helpers::canonical_timestamp")]
        accepted_at: Timestamp,
    },
    CompensationAccountDevice {
        #[serde(rename = "endpoint_bundle_id")]
        endpoint_auth_bundle_id: arkret_wire::EndpointAuthBundleId,
        key: ResolvedSignerKey,
        #[serde(with = "arkret_canonical::serde_helpers::canonical_timestamp")]
        accepted_at: Timestamp,
        compensation_basis_digest: arkret_wire::Hash,
    },
    CompensationService {
        key: CurrentDeviceSigningKey,
        #[serde(with = "arkret_canonical::serde_helpers::canonical_timestamp")]
        accepted_at: Timestamp,
        compensation_basis_digest: arkret_wire::Hash,
    },
}

impl SignerKeyResolutionWire {
    pub fn bind(self, selector: SignerKeyQuerySelector) -> Result<SignerKeyResolution> {
        let resolution = match self {
            Self::Unavailable {} => SignerKeyResolution::Unavailable { selector },
            Self::Resolved(row) => match *row {
                ResolvedKeyWire::CurrentRealmDevice { key } => {
                    SignerKeyResolution::CurrentRealmDeviceResolved { selector, key }
                }
                ResolvedKeyWire::CurrentAgent {
                    endpoint_auth_bundle_id,
                    key,
                } => SignerKeyResolution::CurrentResolved {
                    endpoint_auth_bundle_id,
                    selector,
                    key,
                },
                ResolvedKeyWire::CurrentDevice {
                    endpoint_auth_bundle_id,
                    key,
                } => SignerKeyResolution::CurrentDeviceResolved {
                    endpoint_auth_bundle_id,
                    selector,
                    key,
                },
                ResolvedKeyWire::Account {
                    endpoint_auth_bundle_id,
                    key,
                    accepted_at,
                } if matches!(
                    &selector,
                    SignerKeyQuerySelector::HistoricalEvent {
                        sender: HistoricalSignerKeyQuerySender::AccountDevice { .. }
                    }
                ) =>
                {
                    SignerKeyResolution::HistoricalResolved {
                        endpoint_auth_bundle_id,
                        selector,
                        key,
                        accepted_at,
                    }
                }
                ResolvedKeyWire::Agent {
                    endpoint_auth_bundle_id,
                    key,
                    accepted_at,
                } if matches!(
                    &selector,
                    SignerKeyQuerySelector::HistoricalEvent {
                        sender: HistoricalSignerKeyQuerySender::Agent { .. }
                    }
                ) =>
                {
                    SignerKeyResolution::HistoricalResolved {
                        endpoint_auth_bundle_id,
                        selector,
                        key,
                        accepted_at,
                    }
                }
                ResolvedKeyWire::HistoricalService { key, accepted_at } => {
                    SignerKeyResolution::HistoricalServiceResolved {
                        selector,
                        key,
                        accepted_at,
                    }
                }
                ResolvedKeyWire::HistoricalCallService { key, accepted_at } => {
                    SignerKeyResolution::HistoricalCallServiceResolved {
                        selector,
                        key,
                        accepted_at,
                    }
                }
                ResolvedKeyWire::HistoricalRealmDevice {
                    authorization_event_id,
                    authorized_device_generation,
                    applet_admission,
                    ghost_binding,
                    key,
                    accepted_at,
                } => SignerKeyResolution::HistoricalRealmDeviceResolved {
                    authorization_event_id,
                    authorized_device_generation,
                    applet_admission,
                    ghost_binding,
                    selector,
                    key,
                    accepted_at,
                },
                ResolvedKeyWire::CompensationAccountDevice {
                    endpoint_auth_bundle_id,
                    key,
                    accepted_at,
                    compensation_basis_digest,
                } => SignerKeyResolution::CompensationDeviceResolved {
                    endpoint_auth_bundle_id,
                    selector,
                    key,
                    accepted_at,
                    compensation_basis_digest,
                },
                ResolvedKeyWire::CompensationService {
                    key,
                    accepted_at,
                    compensation_basis_digest,
                } => SignerKeyResolution::CompensationStationResolved {
                    selector,
                    key,
                    accepted_at,
                    compensation_basis_digest,
                },
                _ => {
                    return Err(self_signer_error(
                        ErrorCode::StateMismatch,
                        "signer principal kind does not match its selector",
                    ));
                }
            },
        };
        arkret_canonical::canonical_json_bytes(&resolution)?;
        Ok(resolution)
    }
}

impl TryFrom<&SignerKeyResolution> for SignerKeyResolutionWire {
    type Error = arkret_wire::WireError;

    fn try_from(value: &SignerKeyResolution) -> Result<Self> {
        let resolved = match value {
            SignerKeyResolution::CurrentRealmDeviceResolved { key, .. } => {
                ResolvedKeyWire::CurrentRealmDevice { key: key.clone() }
            }
            SignerKeyResolution::Unavailable { .. } => return Ok(Self::Unavailable {}),
            SignerKeyResolution::CurrentResolved {
                endpoint_auth_bundle_id,
                key,
                ..
            } => ResolvedKeyWire::CurrentAgent {
                endpoint_auth_bundle_id: endpoint_auth_bundle_id.clone(),
                key: key.clone(),
            },
            SignerKeyResolution::CurrentDeviceResolved {
                endpoint_auth_bundle_id,
                key,
                ..
            } => ResolvedKeyWire::CurrentDevice {
                endpoint_auth_bundle_id: endpoint_auth_bundle_id.clone(),
                key: key.clone(),
            },
            SignerKeyResolution::HistoricalResolved {
                endpoint_auth_bundle_id,
                key,
                accepted_at,
                ..
            } if matches!(
                value.selector(),
                SignerKeyQuerySelector::HistoricalEvent {
                    sender: HistoricalSignerKeyQuerySender::AccountDevice { .. }
                }
            ) =>
            {
                ResolvedKeyWire::Account {
                    endpoint_auth_bundle_id: endpoint_auth_bundle_id.clone(),
                    key: key.clone(),
                    accepted_at: *accepted_at,
                }
            }
            SignerKeyResolution::HistoricalResolved {
                endpoint_auth_bundle_id,
                key,
                accepted_at,
                ..
            } if matches!(
                value.selector(),
                SignerKeyQuerySelector::HistoricalEvent {
                    sender: HistoricalSignerKeyQuerySender::Agent { .. }
                }
            ) =>
            {
                ResolvedKeyWire::Agent {
                    endpoint_auth_bundle_id: endpoint_auth_bundle_id.clone(),
                    key: key.clone(),
                    accepted_at: *accepted_at,
                }
            }
            SignerKeyResolution::HistoricalServiceResolved {
                key, accepted_at, ..
            } => ResolvedKeyWire::HistoricalService {
                key: key.clone(),
                accepted_at: *accepted_at,
            },
            SignerKeyResolution::HistoricalCallServiceResolved {
                key, accepted_at, ..
            } => ResolvedKeyWire::HistoricalCallService {
                key: key.clone(),
                accepted_at: *accepted_at,
            },
            SignerKeyResolution::HistoricalRealmDeviceResolved {
                key,
                accepted_at,
                authorization_event_id,
                authorized_device_generation,
                applet_admission,
                ghost_binding,
                ..
            } => ResolvedKeyWire::HistoricalRealmDevice {
                authorization_event_id: authorization_event_id.clone(),
                authorized_device_generation: *authorized_device_generation,
                applet_admission: applet_admission.clone(),
                ghost_binding: ghost_binding.clone(),
                key: key.clone(),
                accepted_at: *accepted_at,
            },
            SignerKeyResolution::CompensationDeviceResolved {
                endpoint_auth_bundle_id,
                key,
                accepted_at,
                compensation_basis_digest,
                ..
            } => ResolvedKeyWire::CompensationAccountDevice {
                endpoint_auth_bundle_id: endpoint_auth_bundle_id.clone(),
                key: key.clone(),
                accepted_at: *accepted_at,
                compensation_basis_digest: compensation_basis_digest.clone(),
            },
            SignerKeyResolution::CompensationStationResolved {
                key,
                accepted_at,
                compensation_basis_digest,
                ..
            } => ResolvedKeyWire::CompensationService {
                key: key.clone(),
                accepted_at: *accepted_at,
                compensation_basis_digest: compensation_basis_digest.clone(),
            },
            SignerKeyResolution::HistoricalResolved { .. } => {
                return Err(self_signer_error(
                    ErrorCode::SchemaViolation,
                    "no registered successful signer result for this selector",
                ));
            }
        };
        Ok(Self::Resolved(Box::new(resolved)))
    }
}

pub(super) fn serialize_bound_rows<S: serde::Serializer>(
    rows: &[SignerKeyResolution],
    serializer: S,
) -> std::result::Result<S::Ok, S::Error> {
    use serde::ser::SerializeSeq;
    let mut seq = serializer.serialize_seq(Some(rows.len()))?;
    for row in rows {
        seq.serialize_element(
            &SignerKeyResolutionWire::try_from(row).map_err(serde::ser::Error::custom)?,
        )?;
    }
    seq.end()
}

#[derive(Clone, Debug, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct SignerKeyQueryResponseWire {
    pub request_id: RequestId,
    pub stream_ref: StreamRef,
    pub resolutions: Vec<SignerKeyResolutionWire>,
    #[serde(
        default,
        skip_serializing_if = "Vec::is_empty",
        deserialize_with = "arkret_wire::deserialize_endpoint_auth_bundles"
    )]
    pub endpoint_auth_bundles: Vec<arkret_wire::EndpointAuthBundleEntry>,
}

impl SignerKeyQueryResponseWire {
    pub fn bind(self, request: &SignerKeysQueryRequestBody) -> Result<SignerKeyQueryResponseBody> {
        request.validate()?;
        if self.request_id != request.request_id
            || self.stream_ref != request.stream_ref
            || self.resolutions.len() != request.queries.len()
        {
            return Err(self_signer_error(
                ErrorCode::StateMismatch,
                "signer result does not match frozen query",
            ));
        }
        let bound = SignerKeyQueryResponseBody {
            endpoint_auth_bundles: self.endpoint_auth_bundles,
            request_id: self.request_id,
            stream_ref: self.stream_ref,
            recipient_account_id: request.recipient_account_id.clone(),
            recipient_actor_id: request.recipient_actor_id.clone(),
            resolutions: self
                .resolutions
                .into_iter()
                .zip(request.queries.iter().cloned())
                .map(|(result, selector)| result.bind(selector))
                .collect::<Result<Vec<_>>>()?,
        };
        bound.validate_for_request(request)?;
        Ok(bound)
    }
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize)]
#[serde(deny_unknown_fields)]
#[cfg_attr(feature = "openapi", derive(salvo_oapi::ToSchema))]
pub struct SignerKeyQueryResponseBody {
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub endpoint_auth_bundles: Vec<arkret_wire::EndpointAuthBundleEntry>,
    pub request_id: RequestId,
    pub stream_ref: StreamRef,
    /// Supplied by the authenticated invocation, never on the wire.
    #[serde(skip)]
    pub recipient_account_id: Option<AccountId>,
    #[serde(serialize_with = "serialize_bound_rows")]
    pub resolutions: Vec<SignerKeyResolution>,
    /// Supplied by the authenticated invocation, never on the wire.
    #[serde(skip)]
    pub recipient_actor_id: Option<ActorId>,
}

impl SignerKeyQueryResponseBody {
    pub fn validate(&self) -> Result<()> {
        validate_self_signer_bytes(self, SELF_SIGNER_OUTCOME_MAX_BYTES, false)?;
        validate_query_recipient(
            self.recipient_account_id.as_ref(),
            self.recipient_actor_id.as_ref(),
            &self.stream_ref,
        )?;
        if self.resolutions.is_empty() || self.resolutions.len() > MAX_SIGNER_KEY_QUERIES {
            return Err(self_signer_error(
                ErrorCode::SchemaViolation,
                "signer-key outcome requires 1..=64 resolutions",
            ));
        }
        let mut seen = BTreeSet::new();
        for result in &self.resolutions {
            result.validate_for_stream(&self.stream_ref)?;
            if !seen.insert(arkret_canonical::canonical_json_bytes(result.selector())?) {
                return Err(self_signer_error(
                    ErrorCode::SchemaViolation,
                    "duplicate signer-key result",
                ));
            }
        }
        Ok(())
    }

    pub fn validate_for_request(&self, request: &SignerKeysQueryRequestBody) -> Result<()> {
        request.validate()?;
        self.validate()?;
        if self.request_id != request.request_id
            || self.stream_ref != request.stream_ref
            || self.recipient_account_id != request.recipient_account_id
            || self.recipient_actor_id != request.recipient_actor_id
        {
            return Err(self_signer_error(
                ErrorCode::StateMismatch,
                "signer-key outcome does not match its request",
            ));
        }
        let cached = request
            .known_endpoint_bundle_ids
            .iter()
            .collect::<BTreeSet<_>>();
        arkret_wire::validate_endpoint_auth_dictionary(
            &self.endpoint_auth_bundles,
            self.resolutions
                .iter()
                .filter_map(SignerKeyResolution::endpoint_auth_bundle_id)
                .filter(|id| !cached.contains(*id)),
        )?;
        for resolution in &self.resolutions {
            if let Some(id) = resolution.endpoint_auth_bundle_id()
                && let Ok(index) = self
                    .endpoint_auth_bundles
                    .binary_search_by(|row| row.endpoint_auth_bundle_id.cmp(id))
            {
                resolution.validate_original(&self.endpoint_auth_bundles[index].bundle)?;
            }
        }
        if !self
            .resolutions
            .iter()
            .map(SignerKeyResolution::selector)
            .eq(&request.queries)
        {
            return Err(self_signer_error(
                ErrorCode::StateMismatch,
                "signer-key outcome must answer every exact selector once",
            ));
        }
        Ok(())
    }
}
