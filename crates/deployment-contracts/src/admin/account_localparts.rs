//! Deployment-local account handle projection contracts.
//!
//! These DTOs belong to the product-private coauth -> coland synchronization
//! edge. They are not part of the `/_arkret/` protocol surface.

use arkret_canonical::Timestamp;
use arkret_identifiers::DidCoreId;
use serde::{Deserialize, Serialize};

#[derive(Clone, Debug, Serialize, Deserialize)]
#[cfg_attr(feature = "openapi", derive(salvo_oapi::ToSchema))]
pub struct AccountLocalpartView {
    pub id: String,
    pub localpart: String,
    pub is_primary: bool,
    #[serde(with = "arkret_canonical::serde_helpers::canonical_timestamp")]
    pub created_at: Timestamp,
    #[serde(with = "arkret_canonical::serde_helpers::canonical_timestamp")]
    pub updated_at: Timestamp,
}

#[derive(Clone, Debug, Serialize, Deserialize)]
#[cfg_attr(feature = "openapi", derive(salvo_oapi::ToSchema))]
pub struct AccountLocalpartsView {
    pub account_principal_id: DidCoreId,
    pub primary_localpart: Option<String>,
    pub localparts: Vec<AccountLocalpartView>,
}

#[derive(Clone, Debug, Serialize, Deserialize)]
#[cfg_attr(feature = "openapi", derive(salvo_oapi::ToSchema))]
#[serde(deny_unknown_fields)]
pub struct AccountLocalpartAddRequestBody {
    pub localpart: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    #[serde(deserialize_with = "arkret_canonical::serde_helpers::deserialize_non_null_optional")]
    pub is_primary: Option<bool>,
}

#[derive(Clone, Debug, Serialize, Deserialize)]
#[cfg_attr(feature = "openapi", derive(salvo_oapi::ToSchema))]
pub struct AccountLocalpartUpdateResponseBody {
    pub localpart: AccountLocalpartView,
}
