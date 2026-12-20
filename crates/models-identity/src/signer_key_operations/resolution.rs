use super::*;

impl Serialize for SignerKeyResolution {
    fn serialize<S>(&self, serializer: S) -> std::result::Result<S::Ok, S::Error>
    where
        S: serde::Serializer,
    {
        let wire = match self {
            Self::HistoricalRealmDeviceResolved {
                authorization_event_id,
                authorized_device_generation,
                applet_admission,
                ghost_binding,
                selector,
                key,
                accepted_at,
            } => {
                if !matches!(
                    selector,
                    SignerKeyQuerySelector::HistoricalRealmDevice { .. }
                ) {
                    return Err(serde::ser::Error::custom(
                        "Realm historical key has another selector",
                    ));
                }
                SignerKeyQueryResultWireRef {
                    authorization_event_id: Some(authorization_event_id),
                    authorized_device_generation: Some(*authorized_device_generation),
                    applet_admission: applet_admission.as_deref(),
                    ghost_binding: ghost_binding.as_deref(),
                    endpoint_auth_bundle_id: self.endpoint_auth_bundle_id(),
                    selector,
                    status: SignerKeyQueryStatus::Resolved,
                    key: Some(QueryKeyWireRef::Device(key)),
                    accepted_at: Some(*accepted_at),
                    compensation_basis_digest: None,
                }
            }

            Self::CurrentRealmDeviceResolved { selector, key } => {
                if !matches!(selector, SignerKeyQuerySelector::CurrentRealmDevice { .. }) {
                    return Err(serde::ser::Error::custom(
                        "current Realm key requires the current Realm device selector",
                    ));
                }
                SignerKeyQueryResultWireRef {
                    authorization_event_id: None,
                    authorized_device_generation: None,
                    applet_admission: None,
                    ghost_binding: None,
                    endpoint_auth_bundle_id: None,
                    selector,
                    status: SignerKeyQueryStatus::Resolved,
                    key: Some(QueryKeyWireRef::Device(key)),
                    accepted_at: None,
                    compensation_basis_digest: None,
                }
            }
            Self::CurrentDeviceResolved { selector, key, .. } => {
                if !matches!(
                    selector,
                    SignerKeyQuerySelector::CurrentAdmission {
                        sender: CurrentSignerKeyQuerySender::AccountDevice { .. }
                    }
                ) {
                    return Err(serde::ser::Error::custom(
                        "human current key requires a current account_device selector",
                    ));
                }
                SignerKeyQueryResultWireRef {
                    authorization_event_id: None,
                    authorized_device_generation: None,
                    applet_admission: None,
                    ghost_binding: None,
                    endpoint_auth_bundle_id: self.endpoint_auth_bundle_id(),
                    selector,
                    status: SignerKeyQueryStatus::Resolved,
                    key: Some(QueryKeyWireRef::Device(key)),
                    accepted_at: None,
                    compensation_basis_digest: None,
                }
            }
            Self::CurrentResolved { selector, key, .. } => {
                if !matches!(
                    selector,
                    SignerKeyQuerySelector::CurrentAdmission {
                        sender: CurrentSignerKeyQuerySender::Agent { .. }
                    }
                ) {
                    return Err(serde::ser::Error::custom(
                        "current signer-key result requires a current_admission selector",
                    ));
                }
                SignerKeyQueryResultWireRef {
                    authorization_event_id: None,
                    authorized_device_generation: None,
                    applet_admission: None,
                    ghost_binding: None,
                    endpoint_auth_bundle_id: self.endpoint_auth_bundle_id(),
                    selector,
                    status: SignerKeyQueryStatus::Resolved,
                    key: Some(QueryKeyWireRef::Committed(key)),
                    accepted_at: None,
                    compensation_basis_digest: None,
                }
            }
            Self::HistoricalResolved {
                selector,
                key,
                accepted_at,
                ..
            } => {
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
                    return Err(serde::ser::Error::custom(
                        "historical signer-key result requires a historical_event selector",
                    ));
                }
                SignerKeyQueryResultWireRef {
                    authorization_event_id: None,
                    authorized_device_generation: None,
                    applet_admission: None,
                    ghost_binding: None,
                    endpoint_auth_bundle_id: self.endpoint_auth_bundle_id(),
                    selector,
                    status: SignerKeyQueryStatus::Resolved,
                    key: Some(QueryKeyWireRef::Committed(key)),
                    accepted_at: Some(*accepted_at),
                    compensation_basis_digest: None,
                }
            }
            Self::HistoricalServiceResolved {
                selector,
                key,
                accepted_at,
            } => {
                if !matches!(
                    selector,
                    SignerKeyQuerySelector::HistoricalEvent {
                        sender: HistoricalSignerKeyQuerySender::Service { .. }
                    }
                ) {
                    return Err(serde::ser::Error::custom(
                        "Service key requires historical Service selector",
                    ));
                }
                SignerKeyQueryResultWireRef {
                    authorization_event_id: None,
                    authorized_device_generation: None,
                    applet_admission: None,
                    ghost_binding: None,
                    endpoint_auth_bundle_id: self.endpoint_auth_bundle_id(),
                    selector,
                    status: SignerKeyQueryStatus::Resolved,
                    key: Some(QueryKeyWireRef::Service(key)),
                    accepted_at: Some(*accepted_at),
                    compensation_basis_digest: None,
                }
            }
            Self::HistoricalCallServiceResolved {
                selector,
                key,
                accepted_at,
            } => {
                if !matches!(
                    selector,
                    SignerKeyQuerySelector::HistoricalEvent {
                        sender: HistoricalSignerKeyQuerySender::Service { .. }
                    }
                ) {
                    return Err(serde::ser::Error::custom(
                        "Service key requires historical Service selector",
                    ));
                }
                SignerKeyQueryResultWireRef {
                    authorization_event_id: None,
                    authorized_device_generation: None,
                    applet_admission: None,
                    ghost_binding: None,
                    endpoint_auth_bundle_id: self.endpoint_auth_bundle_id(),
                    selector,
                    status: SignerKeyQueryStatus::Resolved,
                    key: Some(QueryKeyWireRef::CallService(key)),
                    accepted_at: Some(*accepted_at),
                    compensation_basis_digest: None,
                }
            }
            Self::CompensationStationResolved {
                selector,
                key,
                accepted_at,
                compensation_basis_digest,
            } => {
                if !matches!(
                    selector,
                    SignerKeyQuerySelector::HistoricalEvent {
                        sender: HistoricalSignerKeyQuerySender::Service { .. }
                    }
                ) {
                    return Err(serde::ser::Error::custom(
                        "compensation executor selector differs",
                    ));
                }
                SignerKeyQueryResultWireRef {
                    authorization_event_id: None,
                    authorized_device_generation: None,
                    applet_admission: None,
                    ghost_binding: None,
                    endpoint_auth_bundle_id: self.endpoint_auth_bundle_id(),
                    selector,
                    status: SignerKeyQueryStatus::Resolved,
                    key: Some(QueryKeyWireRef::Device(key)),
                    accepted_at: Some(*accepted_at),
                    compensation_basis_digest: Some(compensation_basis_digest),
                }
            }
            Self::CompensationDeviceResolved {
                selector,
                key,
                accepted_at,
                compensation_basis_digest,
                ..
            } => {
                if !matches!(
                    selector,
                    SignerKeyQuerySelector::HistoricalEvent {
                        sender: HistoricalSignerKeyQuerySender::AccountDevice { .. }
                    }
                ) {
                    return Err(serde::ser::Error::custom(
                        "compensation executor selector differs",
                    ));
                }
                SignerKeyQueryResultWireRef {
                    authorization_event_id: None,
                    authorized_device_generation: None,
                    applet_admission: None,
                    ghost_binding: None,
                    endpoint_auth_bundle_id: self.endpoint_auth_bundle_id(),
                    selector,
                    status: SignerKeyQueryStatus::Resolved,
                    key: Some(QueryKeyWireRef::Committed(key)),
                    accepted_at: Some(*accepted_at),
                    compensation_basis_digest: Some(compensation_basis_digest),
                }
            }
            Self::Unavailable { selector } => SignerKeyQueryResultWireRef {
                authorization_event_id: None,
                authorized_device_generation: None,
                applet_admission: None,
                ghost_binding: None,
                endpoint_auth_bundle_id: self.endpoint_auth_bundle_id(),
                selector,
                status: SignerKeyQueryStatus::Unavailable,
                key: None,
                accepted_at: None,
                compensation_basis_digest: None,
            },
        };
        wire.serialize(serializer)
    }
}

impl<'de> Deserialize<'de> for SignerKeyResolution {
    fn deserialize<D>(deserializer: D) -> std::result::Result<Self, D::Error>
    where
        D: serde::Deserializer<'de>,
    {
        let wire = SignerKeyQueryResultWire::deserialize(deserializer)?;
        if (wire.authorization_event_id.is_some()
            || wire.authorized_device_generation.is_some()
            || wire.applet_admission.is_some()
            || wire.ghost_binding.is_some())
            && (!matches!(wire.status, SignerKeyQueryStatus::Resolved)
                || !matches!(
                    wire.selector,
                    SignerKeyQuerySelector::HistoricalRealmDevice { .. }
                ))
        {
            return Err(serde::de::Error::custom(
                "unexpected historical Applet evidence",
            ));
        }
        if wire.endpoint_auth_bundle_id.is_some()
            && (matches!(wire.status, SignerKeyQueryStatus::Unavailable)
                || !matches!(
                    wire.selector,
                    SignerKeyQuerySelector::CurrentAdmission { .. }
                        | SignerKeyQuerySelector::HistoricalEvent {
                            sender: HistoricalSignerKeyQuerySender::AccountDevice { .. }
                                | HistoricalSignerKeyQuerySender::Agent { .. }
                        }
                ))
        {
            return Err(serde::de::Error::custom(
                "unexpected endpoint authorization bundle ID",
            ));
        }
        if let WireField::Present(compensation_basis_digest) = wire.compensation_basis_digest {
            let WireField::Present(CanonicalAcceptedAt(accepted_at)) = wire.accepted_at else {
                return Err(serde::de::Error::custom(
                    "compensation result needs its historical time",
                ));
            };
            return match (wire.status, wire.key, &wire.selector) {
                (
                    SignerKeyQueryStatus::Resolved,
                    WireField::Present(QueryKeyWire::Committed(key)),
                    SignerKeyQuerySelector::HistoricalEvent {
                        sender: HistoricalSignerKeyQuerySender::AccountDevice { .. },
                    },
                ) => Ok(Self::CompensationDeviceResolved {
                    endpoint_auth_bundle_id: wire.endpoint_auth_bundle_id.ok_or_else(|| {
                        serde::de::Error::custom(
                            "user signer lacks an endpoint authorization bundle ID",
                        )
                    })?,
                    selector: wire.selector,
                    key,
                    accepted_at,
                    compensation_basis_digest,
                }),
                (
                    SignerKeyQueryStatus::Resolved,
                    WireField::Present(QueryKeyWire::Device(key)),
                    SignerKeyQuerySelector::HistoricalEvent {
                        sender: HistoricalSignerKeyQuerySender::Service { .. },
                    },
                ) => Ok(Self::CompensationStationResolved {
                    selector: wire.selector,
                    key,
                    accepted_at,
                    compensation_basis_digest,
                }),
                _ => Err(serde::de::Error::custom(
                    "invalid historical compensation selector or result",
                )),
            };
        }
        match (wire.status, wire.key, wire.accepted_at) {
            (
                SignerKeyQueryStatus::Resolved,
                WireField::Present(QueryKeyWire::Device(key)),
                WireField::Missing,
            ) if matches!(
                wire.selector,
                SignerKeyQuerySelector::CurrentRealmDevice { .. }
            ) =>
            {
                Ok(Self::CurrentRealmDeviceResolved {
                    selector: wire.selector,
                    key,
                })
            }
            (
                SignerKeyQueryStatus::Resolved,
                WireField::Present(QueryKeyWire::Device(key)),
                WireField::Present(CanonicalAcceptedAt(accepted_at)),
            ) if matches!(
                wire.selector,
                SignerKeyQuerySelector::HistoricalRealmDevice { .. }
            ) =>
            {
                Ok(Self::HistoricalRealmDeviceResolved {
                    authorization_event_id: wire
                        .authorization_event_id
                        .ok_or_else(|| serde::de::Error::missing_field("authorization_event_id"))?,
                    authorized_device_generation: wire.authorized_device_generation.ok_or_else(
                        || serde::de::Error::missing_field("authorized_device_generation"),
                    )?,
                    applet_admission: wire.applet_admission,
                    ghost_binding: wire.ghost_binding,
                    selector: wire.selector,
                    key,
                    accepted_at,
                })
            }

            (
                SignerKeyQueryStatus::Resolved,
                WireField::Present(QueryKeyWire::Device(key)),
                WireField::Missing,
            ) if matches!(
                wire.selector,
                SignerKeyQuerySelector::CurrentAdmission {
                    sender: CurrentSignerKeyQuerySender::AccountDevice { .. }
                }
            ) =>
            {
                Ok(Self::CurrentDeviceResolved {
                    endpoint_auth_bundle_id: wire.endpoint_auth_bundle_id.ok_or_else(|| {
                        serde::de::Error::custom(
                            "user signer lacks an endpoint authorization bundle ID",
                        )
                    })?,
                    selector: wire.selector,
                    key,
                })
            }
            (
                SignerKeyQueryStatus::Resolved,
                WireField::Present(QueryKeyWire::Committed(key)),
                WireField::Missing,
            ) if matches!(
                wire.selector,
                SignerKeyQuerySelector::CurrentAdmission {
                    sender: CurrentSignerKeyQuerySender::Agent { .. }
                }
            ) =>
            {
                Ok(Self::CurrentResolved {
                    endpoint_auth_bundle_id: wire.endpoint_auth_bundle_id.ok_or_else(|| {
                        serde::de::Error::custom(
                            "user signer lacks an endpoint authorization bundle ID",
                        )
                    })?,
                    selector: wire.selector,
                    key,
                })
            }
            (
                SignerKeyQueryStatus::Resolved,
                WireField::Present(QueryKeyWire::Committed(key)),
                WireField::Present(CanonicalAcceptedAt(accepted_at)),
            ) if wire.selector.is_historical()
                && !matches!(
                    wire.selector,
                    SignerKeyQuerySelector::HistoricalRealmDevice { .. }
                )
                && !matches!(
                    wire.selector,
                    SignerKeyQuerySelector::HistoricalEvent {
                        sender: HistoricalSignerKeyQuerySender::Service { .. }
                    }
                ) =>
            {
                Ok(Self::HistoricalResolved {
                    endpoint_auth_bundle_id: wire.endpoint_auth_bundle_id.ok_or_else(|| {
                        serde::de::Error::custom(
                            "user signer lacks an endpoint authorization bundle ID",
                        )
                    })?,
                    selector: wire.selector,
                    key,
                    accepted_at,
                })
            }
            (
                SignerKeyQueryStatus::Resolved,
                WireField::Present(QueryKeyWire::Service(key)),
                WireField::Present(CanonicalAcceptedAt(accepted_at)),
            ) if matches!(
                wire.selector,
                SignerKeyQuerySelector::HistoricalEvent {
                    sender: HistoricalSignerKeyQuerySender::Service { .. }
                }
            ) =>
            {
                Ok(Self::HistoricalServiceResolved {
                    selector: wire.selector,
                    key,
                    accepted_at,
                })
            }
            (
                SignerKeyQueryStatus::Resolved,
                WireField::Present(QueryKeyWire::CallService(key)),
                WireField::Present(CanonicalAcceptedAt(accepted_at)),
            ) if matches!(
                wire.selector,
                SignerKeyQuerySelector::HistoricalEvent {
                    sender: HistoricalSignerKeyQuerySender::Service { .. }
                }
            ) =>
            {
                Ok(Self::HistoricalCallServiceResolved {
                    selector: wire.selector,
                    key,
                    accepted_at,
                })
            }
            (SignerKeyQueryStatus::Unavailable, WireField::Missing, WireField::Missing) => {
                Ok(Self::Unavailable {
                    selector: wire.selector,
                })
            }
            (SignerKeyQueryStatus::Resolved, ..) => Err(serde::de::Error::custom(
                "resolved signer-key result has fields inconsistent with verification_mode",
            )),
            (SignerKeyQueryStatus::Unavailable, ..) => Err(serde::de::Error::custom(
                "unavailable signer-key result must not carry key or accepted_at",
            )),
        }
    }
}

/// Unbound response rows are meaningful only in the order of one frozen request.
#[derive(Clone, Debug, Serialize, Deserialize)]
#[serde(tag = "status", rename_all = "snake_case", deny_unknown_fields)]
pub enum SignerKeyResolutionWire {
    Unavailable {},
    Resolved(Box<ResolvedKeyWire>),
}
