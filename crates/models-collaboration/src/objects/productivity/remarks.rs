use super::*;

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct RealmRemarkSubject {
    pub kind: String,
    pub id: RealmId,
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct RealmRemark {
    pub version: u32,
    pub subject: RealmRemarkSubject,
    #[serde(
        default,
        skip_serializing_if = "arkret_canonical::OptionalField::is_absent"
    )]
    pub local_name: arkret_canonical::OptionalField<String>,
    #[serde(
        default,
        skip_serializing_if = "arkret_canonical::OptionalField::is_absent"
    )]
    pub note: arkret_canonical::OptionalField<String>,
    #[serde(
        default,
        skip_serializing_if = "arkret_canonical::OptionalField::is_absent"
    )]
    pub tags: arkret_canonical::OptionalField<Vec<String>>,
    #[serde(
        default,
        deserialize_with = "arkret_canonical::serde_helpers::deserialize_non_null_optional",
        skip_serializing_if = "Option::is_none"
    )]
    pub pinned: Option<bool>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    #[serde(deserialize_with = "arkret_canonical::serde_helpers::deserialize_non_null_optional")]
    pub verified_title_at_save: Option<String>,
    #[serde(
        default,
        skip_serializing_if = "arkret_canonical::OptionalField::is_absent"
    )]
    pub verified_owning_organization_at_save_ids: arkret_canonical::OptionalField<Vec<DidCoreId>>,
    #[serde(with = "arkret_canonical::serde_helpers::canonical_timestamp")]
    pub saved_at: Timestamp,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    #[serde(with = "arkret_canonical::serde_helpers::non_null_optional_canonical_timestamp")]
    pub updated_at: Option<Timestamp>,
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ContactRemarkSubject {
    pub kind: String,
    pub principal_id: DidCoreId,
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ContactRemark {
    pub version: u32,
    pub subject: ContactRemarkSubject,
    #[serde(
        default,
        skip_serializing_if = "arkret_canonical::OptionalField::is_absent"
    )]
    pub petname: arkret_canonical::OptionalField<String>,
    #[serde(
        default,
        skip_serializing_if = "arkret_canonical::OptionalField::is_absent"
    )]
    pub note: arkret_canonical::OptionalField<String>,
    #[serde(
        default,
        skip_serializing_if = "arkret_canonical::OptionalField::is_absent"
    )]
    pub tags: arkret_canonical::OptionalField<Vec<String>>,
    #[serde(
        default,
        deserialize_with = "arkret_canonical::serde_helpers::deserialize_non_null_optional",
        skip_serializing_if = "Option::is_none"
    )]
    pub pinned: Option<bool>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    #[serde(deserialize_with = "arkret_canonical::serde_helpers::deserialize_non_null_optional")]
    pub verified_handle_at_save: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    #[serde(deserialize_with = "arkret_canonical::serde_helpers::deserialize_non_null_optional")]
    pub confirmed_display_name: Option<String>,
    #[serde(with = "arkret_canonical::serde_helpers::canonical_timestamp")]
    pub saved_at: Timestamp,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    #[serde(with = "arkret_canonical::serde_helpers::non_null_optional_canonical_timestamp")]
    pub updated_at: Option<Timestamp>,
}

impl ContactRemark {
    pub fn new(principal_id: DidCoreId, petname: impl Into<String>, saved_at: Timestamp) -> Self {
        Self {
            version: 1,
            subject: ContactRemarkSubject {
                kind: "human".to_owned(),
                principal_id,
            },
            petname: Into::<String>::into(petname).into(),
            note: Default::default(),
            tags: Default::default(),
            pinned: None,
            verified_handle_at_save: None,
            confirmed_display_name: None,
            saved_at,
            updated_at: None,
        }
    }

    pub fn with_pinned_preserving_fields(
        principal_id: DidCoreId,
        existing: Option<&Self>,
        pinned: bool,
        updated_at: Timestamp,
    ) -> Self {
        let mut next = existing
            .cloned()
            .unwrap_or_else(|| Self::new(principal_id.clone(), "", updated_at));
        next.version = 1;
        next.subject = ContactRemarkSubject {
            kind: "human".to_owned(),
            principal_id,
        };
        next.pinned = Some(pinned);
        next.updated_at = Some(updated_at);
        next
    }

    /// Refreshes only the evidence-backed identity-confirmation baseline and
    /// preserves every holder-authored remark field for whole-value CAS.
    pub fn with_confirmed_display_name_preserving_fields(
        principal_id: DidCoreId,
        existing: Option<&Self>,
        confirmed_display_name: impl Into<String>,
        updated_at: Timestamp,
    ) -> Self {
        let mut next = existing
            .cloned()
            .unwrap_or_else(|| Self::new(principal_id.clone(), "", updated_at));
        next.version = 1;
        next.subject = ContactRemarkSubject {
            kind: "human".to_owned(),
            principal_id,
        };
        next.confirmed_display_name = Some(confirmed_display_name.into());
        next.updated_at = Some(updated_at);
        next
    }

    pub fn is_empty(&self) -> bool {
        self.petname.trim().is_empty()
            && self.note.trim().is_empty()
            && self.tags.is_empty()
            && !self.pinned.unwrap_or_default()
            && self.verified_handle_at_save.is_none()
            && self.confirmed_display_name.is_none()
    }

    pub fn display_name<'a>(&'a self, fallback: &'a str) -> &'a str {
        let trimmed = self.petname.trim();
        if trimmed.is_empty() {
            fallback
        } else {
            trimmed
        }
    }

    pub fn validate_for_account_data_key(&self, namespace_key: &[u8], key: &str) -> Result<()> {
        parse_contact_remark_account_data_key(key)?;
        if self.version != 1 {
            return Err(WireError::Protocol(
                "contact remark version must be 1".to_owned(),
            ));
        }
        if self.subject.kind != "human" {
            return Err(WireError::Protocol(
                "contact remark subject.kind must be human".to_owned(),
            ));
        }
        let expected_key =
            contact_remark_account_data_key(namespace_key, &self.subject.principal_id)?;
        if key != expected_key {
            return Err(WireError::Protocol(
                "contact remark subject.principal_id does not recompute to its account-data key"
                    .to_owned(),
            ));
        }
        if !self.petname.is_empty() {
            arkret_wire::validate_single_line_display_text(&self.petname, 128)?;
        }
        if let Some(display_name) = self.confirmed_display_name.as_deref() {
            arkret_wire::validate_single_line_display_text(display_name, 128)?;
        }
        if self.note.chars().count() > 4_096 {
            return Err(WireError::Protocol(
                "contact remark note exceeds 4096 code points".to_owned(),
            ));
        }
        if let Some(handle) = self.verified_handle_at_save.as_deref() {
            arkret_wire::validate_canonical_handle(handle)?;
        }
        for tag in &self.tags {
            validate_contact_remark_tag(tag)?;
        }
        Ok(())
    }
}

/// Section 3.1 tag namespace, applied as a domain rule.
///
/// The registered schema only sees an array of strings, so passing it is not
/// evidence that the namespace holds: `ak.*` is reserved for the specification
/// and a client extension MUST use a reverse-domain `<vendor>.*` prefix. An
/// unrecognised `ak.*` tag is preserved rather than dropped, so this accepts
/// any well-formed reserved tag. Contract:
/// `arkret/spec/v1/zh/discovery/client-preferences.md` (Contact Remark).
pub(super) fn validate_contact_remark_tag(tag: &str) -> Result<()> {
    let invalid =
        |reason: &str| WireError::Protocol(format!("contact remark tag {tag:?} {reason}"));
    if tag.is_empty() {
        return Err(invalid("is empty"));
    }
    let segments: Vec<&str> = tag.split('.').collect();
    if segments.len() < 2 {
        return Err(invalid(
            "is not namespaced: use a reserved ak.* tag or a reverse-domain <vendor>.* tag",
        ));
    }
    if segments.iter().any(|segment| {
        segment.is_empty()
            || !segment
                .chars()
                .all(|c| c.is_ascii_lowercase() || c.is_ascii_digit() || c == '_' || c == '-')
    }) {
        return Err(invalid("has an empty or non-canonical segment"));
    }
    Ok(())
}

pub fn contact_remark_account_data_key(
    namespace_key: &[u8],
    principal_id: &DidCoreId,
) -> Result<String> {
    let material = json!([AccountDataKey::CONTACTS_ACTOR, principal_id.as_str()]);
    let principal_key = base64url_encode(hmac_sha256(
        namespace_key,
        &canonical::canonical_json_bytes(&material)?,
    ));
    Ok(format!(
        "{}.{principal_key}",
        AccountDataKey::CONTACTS_ACTOR
    ))
}

pub fn parse_contact_remark_account_data_key(key: &str) -> Result<String> {
    let principal_key = key
        .strip_prefix(&format!(
            "{accountdatakey_contacts_actor}.",
            accountdatakey_contacts_actor = AccountDataKey::CONTACTS_ACTOR
        ))
        .ok_or_else(|| WireError::Protocol("invalid contact remark account-data key".to_owned()))?;
    if !looks_derived_key(principal_key) {
        return Err(WireError::Protocol(
            "contact remark key must end with a 43-character opaque base64url principal_key"
                .to_owned(),
        ));
    }
    Ok(principal_key.to_owned())
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct AccountBlocklistEntry {
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub entry_id: Option<arkret_wire::NonEmptyString>,
    pub target: AccountBlocklistTarget,
    #[serde(rename = "block_action_kind")]
    pub mode: AccountBlocklistMode,
    pub applies_to: Vec<AccountBlocklistSurface>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub reason_code: Option<arkret_wire::NonEmptyString>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    #[serde(with = "arkret_canonical::serde_helpers::non_null_optional_canonical_timestamp")]
    pub expires_at: Option<Timestamp>,
    #[serde(with = "arkret_canonical::serde_helpers::canonical_timestamp")]
    pub created_at: Timestamp,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum AccountBlocklistMode {
    Block,
    Mute,
    Hide,
}
