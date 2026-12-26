//! Account Authority status publication, resolution and session revocation carriers.

use arkret_wire::{AccountId, Cursor, DeviceId, DidCoreId, Result, SessionGrantId, WireError};
use serde::{Deserialize, Serialize};

use crate::account_status::{AccountStatusReceipt, AccountStatusRecord};

/// Every hop forwards the original authority-signed record. Receipts are
/// local evidence of delivery and are never sent to another receiver.
#[derive(Clone, Debug, PartialEq, Serialize, Deserialize)]
#[cfg_attr(feature = "openapi", derive(salvo_oapi::ToSchema))]
#[serde(deny_unknown_fields)]
pub struct AccountStatusPublicationRequestBody {
    pub record: AccountStatusRecord,
}

impl AccountStatusPublicationRequestBody {
    pub fn record(&self) -> &AccountStatusRecord {
        &self.record
    }

    pub fn validate_shape(&self) -> Result<()> {
        self.record.validate_shape()
    }
}

/// `accepted` and `duplicate` are terminal for this receiver; a
/// `dependency_missing` outcome performs zero writes.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[cfg_attr(feature = "openapi", derive(salvo_oapi::ToSchema))]
#[serde(rename_all = "snake_case")]
pub enum AccountStatusPublicationStatus {
    Accepted,
    Duplicate,
    DependencyMissing,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[cfg_attr(feature = "openapi", derive(salvo_oapi::ToSchema))]
#[serde(rename_all = "snake_case")]
pub enum AccountStatusPropagationState {
    NotRequired,
    Scheduled,
    Complete,
    Incomplete,
}

// Field declaration order is byte-for-byte the properties order of
// account-operations.schema.json#/$defs/account_status_publication_response_body.
#[derive(Clone, Debug, PartialEq, Serialize, Deserialize)]
#[cfg_attr(feature = "openapi", derive(salvo_oapi::ToSchema))]
#[serde(remote = "Self", deny_unknown_fields)]
pub struct AccountStatusPublicationResponseBody {
    pub status: AccountStatusPublicationStatus,
    pub account_status_record_id: arkret_wire::AccountStatusRecordId,
    pub status_sequence: u64,
    pub account_id: AccountId,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    #[serde(deserialize_with = "arkret_canonical::serde_helpers::deserialize_non_null_optional")]
    pub current_account_status_record_id: Option<arkret_wire::AccountStatusRecordId>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    #[serde(deserialize_with = "arkret_canonical::serde_helpers::deserialize_non_null_optional")]
    pub current_status_sequence: Option<u64>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    #[serde(deserialize_with = "arkret_canonical::serde_helpers::deserialize_non_null_optional")]
    pub required_status_sequence: Option<u64>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    #[serde(deserialize_with = "arkret_canonical::serde_helpers::deserialize_non_null_optional")]
    pub barrier_cursor: Option<Cursor>,
    pub propagation_state: AccountStatusPropagationState,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    #[serde(deserialize_with = "arkret_canonical::serde_helpers::deserialize_non_null_optional")]
    pub pending_destination_count: Option<u64>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    #[serde(deserialize_with = "arkret_canonical::serde_helpers::deserialize_non_null_optional")]
    pub receipt: Option<AccountStatusReceipt>,
}

impl serde::Serialize for AccountStatusPublicationResponseBody {
    fn serialize<S: serde::Serializer>(
        &self,
        serializer: S,
    ) -> std::result::Result<S::Ok, S::Error> {
        let value = self;
        if value.validate_shape().is_err() {
            return Err(serde::ser::Error::custom(
                "invalid AccountStatusPublicationResponseBody field combination",
            ));
        }
        Self::serialize(self, serializer)
    }
}

impl<'de> serde::Deserialize<'de> for AccountStatusPublicationResponseBody {
    fn deserialize<D: serde::Deserializer<'de>>(
        deserializer: D,
    ) -> std::result::Result<Self, D::Error> {
        let value = Self::deserialize(deserializer)?;
        if value.validate_shape().is_err() {
            return Err(serde::de::Error::custom(
                "invalid AccountStatusPublicationResponseBody field combination",
            ));
        }
        Ok(value)
    }
}

impl AccountStatusPublicationResponseBody {
    pub fn validate_shape(&self) -> Result<()> {
        use AccountStatusPropagationState::{Complete, NotRequired};
        const MAX: u64 = 9_007_199_254_740_991;
        self.account_id.validate()?;
        let valid = match self.status {
            AccountStatusPublicationStatus::DependencyMissing => {
                self.receipt.is_none()
                    && self.barrier_cursor.is_none()
                    && self.pending_destination_count.is_none()
                    && self.propagation_state == NotRequired
                    && self.required_status_sequence.is_some_and(|next| {
                        next > 0
                            && next < self.status_sequence
                            && self.current_account_status_record_id.is_some() == (next > 1)
                            && self.current_status_sequence == (next > 1).then_some(next - 1)
                    })
            }
            AccountStatusPublicationStatus::Accepted
            | AccountStatusPublicationStatus::Duplicate => {
                self.required_status_sequence.is_none()
                    && self.current_status_sequence == Some(self.status_sequence)
                    && self.current_account_status_record_id.as_ref()
                        == Some(&self.account_status_record_id)
                    && self.barrier_cursor.as_ref().is_none_or(|c| {
                        c.as_str().strip_prefix("ak:cursor:").is_some_and(|v| {
                            (1..=5462).contains(&v.len())
                                && v.bytes()
                                    .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'-' | b'_'))
                        })
                    })
                    && self.pending_destination_count.is_none_or(|n| {
                        n <= MAX
                            && (n == 0 || !matches!(self.propagation_state, NotRequired | Complete))
                    })
                    && self.receipt.as_ref().is_some_and(|r| {
                        r.validate_shape().is_ok()
                            && r.account_status_record_id == self.account_status_record_id
                            && r.status_sequence == self.status_sequence
                            && r.account_id == self.account_id
                    })
            }
        };
        if !valid || !(1..=MAX).contains(&self.status_sequence) {
            return Err(WireError::Protocol(
                "invalid account status replica outcome".into(),
            ));
        }
        Ok(())
    }

    pub fn validate_for_request(
        &self,
        request: &AccountStatusPublicationRequestBody,
    ) -> Result<()> {
        self.validate_shape()?;
        request.validate_shape()?;
        let record = request.record();
        if self.account_status_record_id != record.account_status_record_id
            || self.status_sequence != record.status_sequence
            || self.account_id != record.account_id
        {
            return Err(WireError::Protocol(
                "account status publication outcome does not name the submitted record".to_owned(),
            ));
        }
        if (self.status == AccountStatusPublicationStatus::DependencyMissing)
            != self.required_status_sequence.is_some()
        {
            return Err(WireError::Protocol(
                "required_status_sequence is present exactly for dependency_missing".to_owned(),
            ));
        }
        match (self.status, self.receipt.as_ref()) {
            (AccountStatusPublicationStatus::DependencyMissing, None) => {}
            (
                AccountStatusPublicationStatus::Accepted
                | AccountStatusPublicationStatus::Duplicate,
                Some(receipt),
            ) => {
                receipt.validate_for_record(record)?;
            }
            _ => {
                return Err(WireError::Protocol(
                    "only accepted and duplicate outcomes must carry an account status receipt"
                        .to_owned(),
                ));
            }
        }
        Ok(())
    }
}

// Field declaration order is byte-for-byte the properties order of
// account-operations.schema.json#/$defs/account_status_resolve_request_body.
#[derive(Clone, Debug, PartialEq, Serialize, Deserialize)]
#[cfg_attr(feature = "openapi", derive(salvo_oapi::ToSchema))]
#[serde(deny_unknown_fields)]
pub struct AccountStatusResolveRequestBody {
    pub account_authority_id: DidCoreId,
    pub account_id: AccountId,
    pub from_status_sequence: u64,
    pub limit: u16,
}

impl AccountStatusResolveRequestBody {
    pub fn validate(&self) -> Result<()> {
        self.account_id.validate()?;
        if !(1..=9_007_199_254_740_991).contains(&self.from_status_sequence)
            || !(1..=128).contains(&self.limit)
        {
            return Err(WireError::Protocol(
                "account status resolve bounds are invalid".to_owned(),
            ));
        }
        Ok(())
    }
}

// Field declaration order is byte-for-byte the properties order of
// account-operations.schema.json#/$defs/account_status_resolve_response_body.
#[derive(Clone, Debug, PartialEq, Serialize, Deserialize)]
#[cfg_attr(feature = "openapi", derive(salvo_oapi::ToSchema))]
#[serde(deny_unknown_fields)]
pub struct AccountStatusResolveResponseBody {
    pub account_authority_id: DidCoreId,
    pub account_id: AccountId,
    pub records: Vec<AccountStatusRecord>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    #[serde(deserialize_with = "arkret_canonical::serde_helpers::deserialize_non_null_optional")]
    pub next_status_sequence: Option<u64>,
    pub has_more: bool,
}

impl AccountStatusResolveResponseBody {
    pub fn validate_for_request(&self, request: &AccountStatusResolveRequestBody) -> Result<()> {
        request.validate()?;
        if self.account_authority_id != request.account_authority_id
            || self.account_id != request.account_id
            || self.records.len() > usize::from(request.limit)
        {
            return Err(WireError::Protocol(
                "account status resolve binding mismatch".to_owned(),
            ));
        }
        for (offset, record) in self.records.iter().enumerate() {
            record.validate_shape()?;
            if record.account_authority_id != self.account_authority_id
                || record.account_id != self.account_id
                || record.status_sequence != request.from_status_sequence + offset as u64
                || record.status_sequence > 9_007_199_254_740_991
                || (offset != 0
                    && record.previous_account_status_record_id.as_ref()
                        != Some(&self.records[offset - 1].account_status_record_id))
            {
                return Err(WireError::Protocol(
                    "account status resolve range is not contiguous".to_owned(),
                ));
            }
        }
        let expected_next = self.records.last().map(|record| record.status_sequence + 1);
        if self.has_more != self.next_status_sequence.is_some()
            || self
                .next_status_sequence
                .is_some_and(|next| Some(next) != expected_next || next > 9_007_199_254_740_991)
        {
            return Err(WireError::Protocol(
                "account status resolve continuation is invalid".to_owned(),
            ));
        }
        Ok(())
    }

    /// A sealed peer's gap grant covers only the original chain up to and
    /// including the signed erasure trigger. Authorization and historical
    /// signature checks belong to the ledger consumer.
    pub fn validate_for_erasure(
        &self,
        request: &AccountStatusResolveRequestBody,
        trigger: &AccountStatusRecord,
    ) -> Result<()> {
        self.validate_for_request(request)?;
        trigger.validate_shape()?;
        let upper = trigger.status_sequence;
        let last = self.records.last();
        if trigger.status != crate::objects::account_status::AccountStatus::ErasurePending
            || trigger.account_id != self.account_id
            || trigger.account_authority_id != self.account_authority_id
            || upper > 9_007_199_254_740_991
            || (request.from_status_sequence <= upper && last.is_none())
            || last.is_some_and(|r| {
                r.status_sequence > upper || (r.status_sequence == upper && r != trigger)
            })
            || self.has_more != last.is_some_and(|r| r.status_sequence < upper)
        {
            return Err(WireError::Protocol(
                "status resolve crossed the erasure grant boundary".into(),
            ));
        }
        Ok(())
    }
}

// Field declaration order is byte-for-byte the properties order of
// account-operations.schema.json#/$defs/session_revoke_request_body.
#[derive(Clone, Debug, PartialEq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct SessionRevokeRequestBody {
    #[serde(default, skip_serializing_if = "Option::is_none")]
    #[serde(deserialize_with = "arkret_canonical::serde_helpers::deserialize_non_null_optional")]
    pub target_session_grant_id: Option<SessionGrantId>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    #[serde(deserialize_with = "arkret_canonical::serde_helpers::deserialize_non_null_optional")]
    pub target_device_id: Option<DeviceId>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    #[serde(deserialize_with = "arkret_canonical::serde_helpers::deserialize_non_null_optional")]
    pub all_sessions: Option<bool>,
    pub request_id: arkret_wire::RequestId,
}

impl SessionRevokeRequestBody {
    /// The schema pins `all_sessions` to `true` and makes the three targets
    /// mutually exclusive.
    pub fn validate_shape(&self) -> Result<()> {
        if self.all_sessions == Some(false) {
            return Err(WireError::Protocol(
                "session revoke all_sessions is pinned to true when present".to_owned(),
            ));
        }
        let targets = usize::from(self.target_session_grant_id.is_some())
            + usize::from(self.target_device_id.is_some())
            + usize::from(self.all_sessions.is_some());
        if targets > 1 {
            return Err(WireError::Protocol(
                "session revoke selects at most one of session grant, device or all sessions"
                    .to_owned(),
            ));
        }
        Ok(())
    }
}

// Field declaration order is byte-for-byte the properties order of
// account-operations.schema.json#/$defs/session_revoke_response_body.
#[derive(Clone, Debug, PartialEq, Serialize, Deserialize)]
#[cfg_attr(feature = "openapi", derive(salvo_oapi::ToSchema))]
#[serde(deny_unknown_fields)]
pub struct SessionRevokeResponseBody {
    pub revoked_count: u64,
    #[serde(
        default,
        skip_serializing_if = "arkret_canonical::OptionalField::is_absent"
    )]
    pub revoked_session_grant_ids: arkret_canonical::OptionalField<Vec<SessionGrantId>>,
}

#[cfg(test)]
mod tests {
    use serde_json::json;

    use super::*;

    #[cfg(feature = "openapi")]
    #[test]
    fn canonical_endpoint_carriers_expose_openapi_schemas() {
        fn assert_to_schema<T: salvo_oapi::ToSchema>() {}

        assert_to_schema::<AccountStatusPublicationRequestBody>();
        assert_to_schema::<AccountStatusPublicationResponseBody>();
        assert_to_schema::<AccountStatusResolveRequestBody>();
        assert_to_schema::<AccountStatusResolveResponseBody>();
        assert_to_schema::<AccountStatusRecord>();
        assert_to_schema::<AccountStatusReceipt>();
        assert_to_schema::<SessionRevokeResponseBody>();
    }

    #[test]
    fn session_revoke_request_body_targets_are_mutually_exclusive() {
        let both = json!({"request_id":"ak:request:01964137-0000-7000-8000-000000000001",
            "target_session_grant_id": SessionGrantId::new("ak:session_grant:0190c6aa-1234-7000-8000-000000000005").unwrap(),
            "all_sessions": true
        });
        let parsed: SessionRevokeRequestBody =
            serde_json::from_value(both).expect("closed revoke body");
        assert!(parsed.validate_shape().is_err());

        let single: SessionRevokeRequestBody =
            serde_json::from_value(json!({"request_id":"ak:request:01964137-0000-7000-8000-000000000001","all_sessions": true})).expect("closed revoke body");
        single.validate_shape().expect("single target");

        let false_all: SessionRevokeRequestBody =
            serde_json::from_value(json!({"request_id":"ak:request:01964137-0000-7000-8000-000000000001","all_sessions": false})).expect("closed revoke body");
        assert!(false_all.validate_shape().is_err());
    }

    #[test]
    fn session_revoke_request_body_rejects_unknown_members() {
        assert!(
            serde_json::from_value::<SessionRevokeRequestBody>(json!({"request_id":"ak:request:01964137-0000-7000-8000-000000000001","revoke_everything": true}))
                .is_err()
        );
        assert!(
            serde_json::from_value::<SessionRevokeRequestBody>(
                json!({"request_id":"ak:request:01964137-0000-7000-8000-000000000001",
                    "applet_id": "ak:applet:018f0f51-7b44-7a2e-8c2f-9b1d6e3a4c5d"
                })
            )
            .is_err(),
            "v1 session revoke has no Applet selector"
        );
    }

    #[test]
    fn session_revoke_outcome_round_trips() {
        let value = json!({"revoked_count": 2});
        let parsed: SessionRevokeResponseBody =
            serde_json::from_value(value.clone()).expect("closed outcome");
        assert_eq!(parsed.revoked_count, 2);
        assert!(parsed.revoked_session_grant_ids.is_empty());
        assert_eq!(serde_json::to_value(&parsed).unwrap(), value);
        assert!(
            serde_json::from_value::<SessionRevokeResponseBody>(json!({})).is_err(),
            "revoked_count must not become optional"
        );
    }

    #[test]
    fn account_status_publication_requires_a_valid_signed_record() {
        let initial = json!({"record": {"schema": "ak.schema.account_operations.v1"}});
        assert!(serde_json::from_value::<AccountStatusPublicationRequestBody>(initial).is_err());
    }
}
