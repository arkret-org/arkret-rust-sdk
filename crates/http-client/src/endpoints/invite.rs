use arkret_models_kernel::governance::invite_addressing::{
    InviteDeliveryResponseBody, InviteLocatorIssueRequestBody, InviteLocatorIssueResponseBody,
    InviteLocatorListResponseBody, InviteLocatorResolveRequestBody, InviteLocatorRevokeRequestBody,
    InviteLocatorRevokeResponseBody, PrincipalLocator, SelfInviteDispatchRequestBody,
};
use arkret_wire::ServiceOperationId as Operation;

use crate::client_internals::{MAX_RESPONSE_BODY_BYTES, read_body_limited};
use crate::{Client, Result};

// Delivery commits to the complete signed original. Never discard a null,
// duplicate member or other non-roundtripping input before deriving D.
fn decode_locator(bytes: &[u8]) -> Result<PrincipalLocator> {
    let invalid = || crate::Error::Protocol("invalid signed locator representation".into());
    let raw = arkret_canonical::canonical::parse_json_rejecting_duplicate_keys_within(
        bytes,
        MAX_RESPONSE_BODY_BYTES,
    )
    .map_err(|_| invalid())?;
    let locator: PrincipalLocator = serde_json::from_value(raw.clone()).map_err(|_| invalid())?;
    if serde_json::to_value(&locator).map_err(|_| invalid())? != raw {
        return Err(invalid());
    }
    locator.validate_minimal().map_err(|_| invalid())?;
    Ok(locator)
}

impl Client {
    /// Read one live owner-only page. A consumed but unbound single-use locator
    /// remains revocable and does not count against the issuance quota.
    pub async fn list_invite_locators(
        &self,
        cursor: Option<&arkret_wire::Cursor>,
        limit: Option<u32>,
    ) -> Result<InviteLocatorListResponseBody> {
        if limit.is_some_and(|n| !(1..=64).contains(&n)) {
            return Err(crate::Error::Protocol(
                "invite locator limit must be 1..=64".into(),
            ));
        }
        let mut builder = self.operation_request(Operation::SelfInviteLocatorReadListV1)?;
        if let Some(after) = cursor {
            builder = builder.query(&[("cursor", after.as_str())]);
        }
        if let Some(n) = limit {
            builder = builder.query(&[("limit", n.to_string())]);
        }
        let page: InviteLocatorListResponseBody = self.send_json(builder).await?;
        page.validate_minimal()?;
        if page.locators.len() > limit.unwrap_or(32) as usize
            || (page.has_more && page.next_cursor.as_ref() == cursor)
        {
            return Err(crate::Error::Protocol(
                "invite locator page exceeded its limit or repeated its cursor".into(),
            ));
        }
        Ok(page)
    }

    /// Resolve public introduction evidence without forwarding session credentials.
    pub async fn resolve_invite_locator(
        &self,
        request: &InviteLocatorResolveRequestBody,
    ) -> Result<PrincipalLocator> {
        request.validate_minimal()?;
        let builder = self.canonical_json_body(
            self.public_request(Operation::OpenInviteLocatorReadResolveV1)?,
            request,
        )?;
        let response = self.send_response(builder).await?;
        let bytes = read_body_limited(response, MAX_RESPONSE_BODY_BYTES).await?;
        let locator = decode_locator(&bytes)?;
        if locator.locator_ref_digest.as_str()
            != arkret_canonical::sha256_digest(request.locator_token.as_bytes())
        {
            return Err(crate::Error::Protocol(
                "locator does not answer the scanned token".into(),
            ));
        }
        Ok(locator)
    }

    pub async fn issue_invite_locator(
        &self,
        request: &InviteLocatorIssueRequestBody,
        idempotency_key: &str,
    ) -> Result<InviteLocatorIssueResponseBody> {
        request.validate_minimal()?;
        self.send_invite_command(
            Operation::SelfInviteLocatorCommandIssueV1,
            request,
            idempotency_key,
        )
        .await
    }

    /// Revoke one owned locator; retries retain the first revocation timestamp.
    pub async fn revoke_invite_locator(
        &self,
        request: &InviteLocatorRevokeRequestBody,
    ) -> Result<InviteLocatorRevokeResponseBody> {
        request.validate_minimal()?;
        let outcome: InviteLocatorRevokeResponseBody = self
            .send_operation(Operation::SelfInviteLocatorCommandRevokeV1, request)
            .await?;
        if outcome.locator_id != request.locator_id {
            return Err(crate::Error::Protocol(
                "revocation answers another invite locator".to_owned(),
            ));
        }
        Ok(outcome)
    }

    /// Dispatch an accepted invitation or submit the original signed invitation.
    pub async fn dispatch_invite(
        &self,
        request: &SelfInviteDispatchRequestBody,
        idempotency_key: &str,
    ) -> Result<InviteDeliveryResponseBody> {
        request.validate_minimal()?;
        self.send_invite_command(
            Operation::SelfInvitesCommandDispatchV1,
            request,
            idempotency_key,
        )
        .await
    }

    async fn send_invite_command<T: serde::Serialize, R: serde::de::DeserializeOwned>(
        &self,
        operation: Operation,
        request: &T,
        idempotency_key: &str,
    ) -> Result<R> {
        if idempotency_key.trim().is_empty() || idempotency_key.len() > 256 {
            return Err(crate::Error::Protocol(
                "invalid invite idempotency key".into(),
            ));
        }
        crate::client_internals::validate_header_value(
            crate::HEADER_IDEMPOTENCY_KEY,
            idempotency_key,
        )?;
        let builder = self
            .operation_request(operation)?
            .header(crate::HEADER_IDEMPOTENCY_KEY, idempotency_key);
        self.send_json(self.canonical_json_body(builder, request)?)
            .await
    }
}

#[cfg(test)]
mod tests {
    use super::decode_locator;

    #[test]
    fn owner_pages_exclude_delivery_material_and_enforce_strict_order() {
        let path = arkret_schema_conformance::default_spec_artifacts_dir()
            .unwrap()
            .join("fixtures/invite-locator-list-fixture.json");
        let fixture: serde_json::Value =
            serde_json::from_slice(&std::fs::read(path).unwrap()).unwrap();
        let cases = fixture["schema_validation_cases"].as_array().unwrap();
        assert!(!cases.is_empty());
        let valid = |value| {
            serde_json::from_value::<super::InviteLocatorListResponseBody>(value)
                .is_ok_and(|page| page.validate_minimal().is_ok())
        };
        for case in cases {
            assert_eq!(
                valid(case["instance"].clone()),
                case["expect_valid"].as_bool().unwrap(),
                "{}",
                case["case_id"]
            );
        }
        let mut page = cases
            .iter()
            .find(|case| case["case_id"] == "active_metadata")
            .unwrap()["instance"]
            .clone();
        let first = page["locators"][0].clone();
        page["locators"].as_array_mut().unwrap().push(first);
        assert!(!valid(page.clone()));
        page["locators"][1]["locator_id"] =
            serde_json::json!("ak:invite_locator:01964137-0000-7000-8000-000000000002");
        assert!(valid(page.clone()));
        page["locators"].as_array_mut().unwrap().reverse();
        assert!(!valid(page));
    }

    #[test]
    fn resolver_requires_the_exact_signed_original() {
        let path = arkret_schema_conformance::default_spec_artifacts_dir()
            .unwrap()
            .join("fixtures/invite-new-source-quota-fixture.json");
        let fixture: serde_json::Value =
            serde_json::from_slice(&std::fs::read(path).unwrap()).unwrap();
        let mut value = fixture["locator_delivery"]["same_account"][0]["original"].clone();
        let valid = value.to_string();
        assert!(decode_locator(valid.as_bytes()).is_ok());
        let duplicate = format!(r#"{{"schema":"ignored",{}"#, &valid[1..]);
        assert!(decode_locator(duplicate.as_bytes()).is_err());
        value["proofs"][0]["proof"]["domain"] = serde_json::Value::Null;
        assert!(decode_locator(value.to_string().as_bytes()).is_err());
    }
}
