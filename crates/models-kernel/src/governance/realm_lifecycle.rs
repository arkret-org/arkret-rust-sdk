use arkret_wire::{DidCoreId, HistoryAccess, ObjectRef, RealmId, Result, SchemaId, WireError};
use serde::{Deserialize, Serialize};
use serde_json::Value;

/// Closed v1 value set for `ak.realm.join_rule`.
#[cfg_attr(feature = "openapi", derive(salvo_oapi::ToSchema))]
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum RealmJoinRuleValue {
    Public,
    Invite,
    Knock,
    Restricted,
    KnockRestricted,
    Closed,
}

impl RealmJoinRulePayload {
    pub fn new(value: RealmJoinRuleValue) -> Self {
        Self { value }
    }

    pub fn to_value(&self) -> Result<Value> {
        serde_json::to_value(self)
            .map_err(|err| WireError::Protocol(format!("realm join-rule payload serialize: {err}")))
    }
}

/// Closed v1 discoverability set for `ak.realm.discovery`.
#[cfg_attr(feature = "openapi", derive(salvo_oapi::ToSchema))]
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum RealmDiscoverability {
    Public,
    Listed,
    Restricted,
    Unlisted,
    InviteOnly,
    Secret,
}

#[cfg_attr(feature = "openapi", derive(salvo_oapi::ToSchema))]
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct RealmDirectoryVisibility {
    #[serde(
        rename = "public_directory_listed",
        default,
        skip_serializing_if = "Option::is_none"
    )]
    pub public_directory: Option<bool>,
    #[serde(
        rename = "organization_directory_listed",
        default,
        skip_serializing_if = "Option::is_none"
    )]
    pub organization_directory: Option<bool>,
    #[serde(
        rename = "source_realm_directory_listed",
        default,
        skip_serializing_if = "Option::is_none"
    )]
    pub source_realm_directory: Option<bool>,
}

#[cfg_attr(feature = "openapi", derive(salvo_oapi::ToSchema))]
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct RealmAllowedDiscoverer {
    pub selector_kind: RealmAllowedDiscovererKind,
    pub claim_kind: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub organization_id: Option<DidCoreId>,
    pub issuer_id: DidCoreId,
}

#[cfg_attr(feature = "openapi", derive(salvo_oapi::ToSchema))]
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum RealmAllowedDiscovererKind {
    Claim,
}

#[cfg_attr(feature = "openapi", derive(salvo_oapi::ToSchema))]
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum MemberCountMode {
    Exact,
    Bucketed,
    Omit,
}

#[cfg_attr(feature = "openapi", derive(salvo_oapi::ToSchema))]
#[derive(Clone, Debug, PartialEq, Serialize, Deserialize)]
#[serde(remote = "Self", deny_unknown_fields)]
pub struct MemberCountHysteresis {
    #[serde(
        default,
        skip_serializing_if = "Option::is_none",
        deserialize_with = "arkret_canonical::serde_helpers::deserialize_non_null_optional"
    )]
    pub absolute_count: Option<u64>,
    #[serde(
        default,
        skip_serializing_if = "Option::is_none",
        deserialize_with = "arkret_canonical::serde_helpers::deserialize_non_null_optional"
    )]
    pub ratio_basis_points: Option<u16>,
}

impl MemberCountHysteresis {
    pub fn validate(&self) -> Result<()> {
        if (self.absolute_count.is_none() && self.ratio_basis_points.is_none())
            || self.absolute_count.is_some_and(|count| count < 2)
            || self
                .ratio_basis_points
                .is_some_and(|ratio| !(1000..=10000).contains(&ratio))
        {
            return Err(WireError::Protocol(
                "member count hysteresis requires absolute_count >= 2 or ratio_basis_points in 1000..=10000".into(),
            ));
        }
        Ok(())
    }
}

impl Serialize for MemberCountHysteresis {
    fn serialize<S: serde::Serializer>(
        &self,
        serializer: S,
    ) -> std::result::Result<S::Ok, S::Error> {
        self.validate().map_err(serde::ser::Error::custom)?;
        MemberCountHysteresis::serialize(self, serializer)
    }
}

impl<'de> Deserialize<'de> for MemberCountHysteresis {
    fn deserialize<D: serde::Deserializer<'de>>(
        deserializer: D,
    ) -> std::result::Result<Self, D::Error> {
        let value = MemberCountHysteresis::deserialize(deserializer)?;
        value.validate().map_err(serde::de::Error::custom)?;
        Ok(value)
    }
}

#[cfg_attr(feature = "openapi", derive(salvo_oapi::ToSchema))]
#[derive(Clone, Debug, PartialEq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct RealmAntiEnumerationPolicy {
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub unlisted_exact_alias_required: Option<bool>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub member_count_mode: Option<MemberCountMode>,
    #[serde(
        rename = "not_found_blinding_enabled",
        default,
        skip_serializing_if = "Option::is_none"
    )]
    pub not_found_blinding: Option<bool>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub member_count_hysteresis: Option<MemberCountHysteresis>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub member_count_min_residence_ms: Option<u64>,
}

#[cfg_attr(feature = "openapi", derive(salvo_oapi::ToSchema))]
#[derive(Clone, Debug, PartialEq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct RealmDiscoveryValue {
    pub discoverability: RealmDiscoverability,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub directory_visibility: Option<RealmDirectoryVisibility>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub allowed_discoverers: Vec<RealmAllowedDiscoverer>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub directory_ids: Vec<DidCoreId>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub anti_enumeration: Option<RealmAntiEnumerationPolicy>,
}

impl RealmDiscoveryPayload {
    pub fn new(discoverability: RealmDiscoverability) -> Self {
        Self {
            value: RealmDiscoveryValue {
                discoverability,
                directory_visibility: None,
                allowed_discoverers: Vec::new(),
                directory_ids: Vec::new(),
                anti_enumeration: None,
            },
        }
    }

    pub fn to_value(&self) -> Result<Value> {
        serde_json::to_value(self)
            .map_err(|err| WireError::Protocol(format!("realm discovery payload serialize: {err}")))
    }
}

#[cfg_attr(feature = "openapi", derive(salvo_oapi::ToSchema))]
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum AssetDownloadMode {
    Direct,
    ProviderProxy,
    OhttpRelay,
    ClientMirror,
}

#[cfg_attr(feature = "openapi", derive(salvo_oapi::ToSchema))]
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum AssetPlaintextMetadata {
    SizeBucket,
    MediaTypeFamily,
    ContentHash,
}

#[cfg_attr(feature = "openapi", derive(salvo_oapi::ToSchema))]
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct RealmAssetPrivacyPolicyValue {
    #[serde(default, skip_serializing_if = "Option::is_none")]
    #[serde(deserialize_with = "arkret_canonical::serde_helpers::deserialize_non_null_optional")]
    pub download_mode: Option<AssetDownloadMode>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    #[serde(deserialize_with = "deserialize_allowed_modes")]
    pub allowed_modes: Vec<AssetDownloadMode>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    #[serde(deserialize_with = "arkret_canonical::serde_helpers::deserialize_non_null_optional")]
    pub routing_unlinkability_required: Option<bool>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    #[serde(deserialize_with = "arkret_canonical::serde_helpers::deserialize_non_null_optional")]
    pub direct_download_allowed: Option<bool>,
    #[serde(
        default,
        skip_serializing_if = "Option::is_none",
        deserialize_with = "deserialize_policy_list"
    )]
    pub upload_ids: Option<Vec<DidCoreId>>,
    #[serde(
        default,
        skip_serializing_if = "Option::is_none",
        deserialize_with = "deserialize_policy_list"
    )]
    pub download_proxy_ids: Option<Vec<DidCoreId>>,
    #[serde(
        default,
        skip_serializing_if = "Option::is_none",
        deserialize_with = "deserialize_policy_list"
    )]
    pub ohttp_gateway_ids: Option<Vec<DidCoreId>>,
    #[serde(
        default,
        skip_serializing_if = "Option::is_none",
        deserialize_with = "deserialize_policy_list"
    )]
    pub max_plaintext_metadata: Option<Vec<AssetPlaintextMetadata>>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    #[serde(deserialize_with = "arkret_canonical::serde_helpers::deserialize_non_null_optional")]
    pub client_digest_check_required: Option<bool>,
}

fn deserialize_policy_list<'de, D, T>(d: D) -> std::result::Result<Option<Vec<T>>, D::Error>
where
    D: serde::Deserializer<'de>,
    T: Deserialize<'de> + Eq + std::hash::Hash,
{
    let values = Vec::<T>::deserialize(d)?;
    let unique = values.iter().collect::<std::collections::HashSet<_>>();
    if unique.len() != values.len() {
        return Err(serde::de::Error::custom("duplicate policy list member"));
    }
    Ok(Some(values))
}

fn deserialize_allowed_modes<'de, D: serde::Deserializer<'de>>(
    d: D,
) -> std::result::Result<Vec<AssetDownloadMode>, D::Error> {
    let modes = Vec::<AssetDownloadMode>::deserialize(d)?;
    if modes.is_empty()
        || modes
            .iter()
            .enumerate()
            .any(|(i, m)| modes[..i].contains(m))
    {
        return Err(serde::de::Error::custom(
            "expected nonempty unique download modes",
        ));
    }
    Ok(modes)
}

impl RealmAssetPrivacyPolicyValue {
    /// A routing privacy obligation takes precedence over an explicit permission.
    pub fn permits_direct_download(&self) -> bool {
        self.routing_unlinkability_required != Some(true)
            && self.direct_download_allowed == Some(true)
            && (self.allowed_modes.is_empty()
                || (self.allowed_modes.contains(&AssetDownloadMode::Direct)
                    && self
                        .download_mode
                        .is_none_or(|mode| self.allowed_modes.contains(&mode))))
    }
}

#[cfg_attr(feature = "openapi", derive(salvo_oapi::ToSchema))]
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct RealmAssetPrivacyPolicyPayload {
    #[serde(
        deserialize_with = "deserialize_policy_write",
        serialize_with = "serialize_policy_write"
    )]
    pub value: RealmAssetPrivacyPolicyValue,
}

fn serialize_policy_write<S: serde::Serializer>(
    value: &RealmAssetPrivacyPolicyValue,
    serializer: S,
) -> std::result::Result<S::Ok, S::Error> {
    let raw = serde_json::to_value(value).map_err(serde::ser::Error::custom)?;
    deserialize_policy_write(raw.clone()).map_err(serde::ser::Error::custom)?;
    raw.serialize(serializer)
}

fn deserialize_policy_write<'de, D: serde::Deserializer<'de>>(
    d: D,
) -> std::result::Result<RealmAssetPrivacyPolicyValue, D::Error> {
    let raw = Value::deserialize(d)?;
    if raw.as_object().is_none_or(|map| map.is_empty()) {
        return Err(serde::de::Error::custom("empty asset privacy policy"));
    }
    let policy: RealmAssetPrivacyPolicyValue =
        serde_json::from_value(raw).map_err(serde::de::Error::custom)?;
    let direct = policy.direct_download_allowed == Some(true);
    let modes = &policy.allowed_modes;
    if (direct && !policy.permits_direct_download())
        || (!direct
            && (policy.download_mode == Some(AssetDownloadMode::Direct)
                || modes.contains(&AssetDownloadMode::Direct)))
        || (!modes.is_empty()
            && policy
                .download_mode
                .is_some_and(|mode| !modes.contains(&mode)))
    {
        return Err(serde::de::Error::custom("conflicting asset privacy policy"));
    }
    Ok(policy)
}

pub fn deserialize_realm_schema_refs<'de, D>(
    deserializer: D,
) -> std::result::Result<Vec<SchemaId>, D::Error>
where
    D: serde::Deserializer<'de>,
{
    let refs = Vec::<SchemaId>::deserialize(deserializer)?;
    if !refs.contains(&SchemaId::RealmV1)
        || refs.iter().collect::<std::collections::BTreeSet<_>>().len() != refs.len()
    {
        return Err(serde::de::Error::custom(
            "Realm schema set requires distinct registered IDs including the Realm schema",
        ));
    }
    Ok(refs)
}

#[cfg_attr(feature = "openapi", derive(salvo_oapi::ToSchema))]
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct RealmSchemaPayload {
    #[serde(deserialize_with = "deserialize_realm_schema_refs")]
    pub schema_refs: Vec<SchemaId>,
}

impl Default for RealmArchivePayload {
    fn default() -> Self {
        Self::new()
    }
}

impl RealmArchivePayload {
    pub fn new() -> Self {
        Self { reason: None }
    }

    pub fn with_reason(mut self, reason: impl Into<String>) -> Self {
        let reason = reason.into();
        if !reason.trim().is_empty() {
            self.reason = Some(reason);
        }
        self
    }

    pub fn to_value(&self) -> Result<Value> {
        serde_json::to_value(self)
            .map_err(|err| WireError::Protocol(format!("realm archive payload serialize: {err}")))
    }
}

impl RealmTombstonePayload {
    pub fn new(successor_realm_id: RealmId, reason: impl Into<String>) -> Self {
        Self {
            reason: reason.into(),
            successor_realm_id,
            replacement_event_id: None,
        }
    }

    pub fn to_value(&self) -> Result<Value> {
        serde_json::to_value(self)
            .map_err(|err| WireError::Protocol(format!("realm tombstone payload serialize: {err}")))
    }
}

impl ObjectLifecyclePayload {
    pub fn new(target_ref: impl Into<ObjectRef>) -> Self {
        Self {
            target_ref: target_ref.into(),
            reason: None,
        }
    }

    pub fn with_reason(mut self, reason: impl Into<String>) -> Self {
        self.reason = Some(reason.into());
        self
    }

    pub fn to_value(&self) -> Result<Value> {
        serde_json::to_value(self).map_err(|err| {
            WireError::Protocol(format!("object lifecycle payload serialize: {err}"))
        })
    }
}

#[cfg(test)]
mod object_lifecycle_tests {
    use serde_json::json;

    use super::ObjectLifecyclePayload;

    #[test]
    fn lifecycle_state_is_derived_from_event_kind() {
        let target_ref = "ak:strand:AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA";
        let payload: ObjectLifecyclePayload = serde_json::from_value(json!({
            "target_ref": target_ref,
            "reason": "archived by owner"
        }))
        .unwrap();
        assert_eq!(payload.reason.as_deref(), Some("archived by owner"));
        assert_eq!(
            payload.to_value().unwrap(),
            json!({
                "target_ref": target_ref,
                "reason": "archived by owner"
            })
        );
        assert!(
            serde_json::from_value::<ObjectLifecyclePayload>(json!({
                "target_ref": target_ref,
                "target_state": "active"
            }))
            .is_err()
        );
    }
}

/// Scope-local history-access state-machine transition.
#[cfg_attr(feature = "openapi", derive(salvo_oapi::ToSchema))]
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct HistoryAccessPayload {
    #[serde(deserialize_with = "arkret_canonical::serde_helpers::deserialize_required_nullable")]
    pub from: Option<HistoryAccess>,
    pub to: HistoryAccess,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    #[serde(deserialize_with = "arkret_canonical::serde_helpers::deserialize_non_null_optional")]
    pub reason: Option<String>,
}

impl HistoryAccessPayload {
    pub fn initialize(to: HistoryAccess) -> Self {
        Self {
            from: None,
            to,
            reason: None,
        }
    }

    pub fn tighten() -> Self {
        Self {
            from: Some(HistoryAccess::AllHistoryForCurrentMembers),
            to: HistoryAccess::SinceJoin,
            reason: None,
        }
    }

    pub fn with_reason(mut self, reason: impl Into<String>) -> Self {
        self.reason = Some(reason.into());
        self
    }

    pub fn validate(&self) -> Result<()> {
        match (&self.from, &self.to) {
            (None, _) => Ok(()),
            (Some(from), to) if from == to => Ok(()),
            (
                Some(HistoryAccess::AllHistoryForCurrentMembers),
                HistoryAccess::SinceJoin,
            ) => Ok(()),
            _ => Err(WireError::Protocol(
                "history_access permits only initialization or all_history_for_current_members to since_join"
                    .to_owned(),
            )),
        }
    }

    pub fn to_value(&self) -> Result<Value> {
        self.validate()?;
        serde_json::to_value(self)
            .map_err(|err| WireError::Protocol(format!("history access payload serialize: {err}")))
    }
}

include!("generated/realm_lifecycle_contracts.rs");

#[cfg(test)]
mod history_presence_contract_tests {
    use serde_json::json;

    use super::*;

    #[test]
    fn history_origin_null_is_present_and_missing_origin_is_rejected() {
        let wire = json!({"from":null,"to":"since_join"});
        let parsed: HistoryAccessPayload = serde_json::from_value(wire.clone()).unwrap();
        assert!(parsed.from.is_none());
        assert_eq!(serde_json::to_value(parsed).unwrap(), wire);
        assert!(
            serde_json::from_value::<HistoryAccessPayload>(json!({"to":"since_join"})).is_err()
        );
    }
}

#[cfg(test)]
mod asset_mode_tests {
    use super::*;

    #[test]
    fn policy_lists_preserve_explicit_empty_values() {
        for field in [
            "upload_ids",
            "download_proxy_ids",
            "ohttp_gateway_ids",
            "max_plaintext_metadata",
        ] {
            let raw = serde_json::json!({"value":{(field):[]}});
            let parsed: RealmAssetPrivacyPolicyPayload =
                serde_json::from_value(raw.clone()).unwrap();
            assert_eq!(serde_json::to_value(parsed).unwrap(), raw);
        }
        for value in [
            serde_json::json!({"download_mode":null}),
            serde_json::json!({"client_digest_check_required":null}),
            serde_json::json!({"max_plaintext_metadata":["size_bucket","size_bucket"]}),
        ] {
            assert!(
                serde_json::from_value::<RealmAssetPrivacyPolicyPayload>(
                    serde_json::json!({"value":value})
                )
                .is_err()
            );
        }
    }

    #[test]
    fn explicit_permission_is_bounded_by_modes_and_routing() {
        for (value, allowed) in [
            (serde_json::json!({"direct_download_allowed": true}), true),
            (
                serde_json::json!({"direct_download_allowed": true, "allowed_modes": ["provider_proxy"]}),
                false,
            ),
            (
                serde_json::json!({"direct_download_allowed": true, "routing_unlinkability_required": true}),
                false,
            ),
            (
                serde_json::json!({"direct_download_allowed": true, "allowed_modes": ["direct", "provider_proxy"], "download_mode": "provider_proxy"}),
                true,
            ),
        ] {
            let policy: RealmAssetPrivacyPolicyValue =
                serde_json::from_value(value.clone()).unwrap();
            assert_eq!(policy.permits_direct_download(), allowed);
            assert_eq!(serde_json::to_value(policy).unwrap(), value);
        }
        assert!(
            serde_json::from_value::<RealmAssetPrivacyPolicyValue>(
                serde_json::json!({"allowed_modes": []})
            )
            .is_err()
        );
    }
}
