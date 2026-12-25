use super::*;

#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum AccountBlocklistSurface {
    Messages,
    Mentions,
    Dm,
    Calls,
    Contacts,
    Applets,
    Presence,
    Notifications,
    Directory,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum AccountBlocklistActorTargetKind {
    Actor,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum AccountBlocklistValueTargetKind {
    Handle,
    Domain,
    Keyword,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum AccountBlocklistDeviceTargetKind {
    Device,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum AccountBlocklistAppletTargetKind {
    Applet,
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct AccountBlocklistActorTarget {
    pub kind: AccountBlocklistActorTargetKind,
    pub actor_id: ActorId,
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct AccountBlocklistDeviceIdTarget {
    pub kind: AccountBlocklistDeviceTargetKind,
    pub object_ref: DeviceId,
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct AccountBlocklistDeviceVerificationMethodTarget {
    pub kind: AccountBlocklistDeviceTargetKind,
    pub value: arkret_wire::DidUrl,
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct AccountBlocklistAppletTarget {
    pub kind: AccountBlocklistAppletTargetKind,
    pub object_ref: arkret_wire::AppletId,
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct AccountBlocklistValueTarget {
    pub kind: AccountBlocklistValueTargetKind,
    pub value: arkret_wire::NonEmptyString,
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(untagged)]
pub enum AccountBlocklistTarget {
    Actor(AccountBlocklistActorTarget),
    DeviceId(AccountBlocklistDeviceIdTarget),
    DeviceVerificationMethod(AccountBlocklistDeviceVerificationMethodTarget),
    Applet(AccountBlocklistAppletTarget),
    Value(AccountBlocklistValueTarget),
}

impl AccountBlocklistValue {
    pub fn validate(&self) -> Result<()> {
        if self.entries.len() > 4096 {
            return Err(WireError::Protocol(
                "account blocklist entries exceed 4096".to_owned(),
            ));
        }
        let mut entry_ids = BTreeSet::new();
        let mut target_surfaces = BTreeSet::new();
        for entry in &self.entries {
            entry.validate()?;
            if let Some(entry_id) = &entry.entry_id
                && !entry_ids.insert(entry_id.as_str())
            {
                return Err(WireError::Protocol(
                    "account blocklist entry_id values must be unique".to_owned(),
                ));
            }
            let target = canonical::canonical_json_bytes(&entry.target)?;
            for surface in &entry.applies_to {
                if !target_surfaces.insert((target.clone(), *surface)) {
                    return Err(WireError::Protocol(
                        "account blocklist target surfaces must not overlap".to_owned(),
                    ));
                }
            }
        }
        Ok(())
    }
}

impl AccountBlocklistEntry {
    pub fn validate(&self) -> Result<()> {
        if self.applies_to.is_empty() {
            return Err(WireError::Protocol(
                "account blocklist applies_to must not be empty".to_owned(),
            ));
        }
        let unique_surfaces = self.applies_to.iter().copied().collect::<BTreeSet<_>>();
        if unique_surfaces.len() != self.applies_to.len() {
            return Err(WireError::Protocol(
                "account blocklist applies_to must contain unique surfaces".to_owned(),
            ));
        }
        if let AccountBlocklistTarget::Value(target) = &self.target
            && target.value.as_str().chars().count() > 512
        {
            return Err(WireError::Protocol(
                "account blocklist target value exceeds 512 characters".to_owned(),
            ));
        }
        Ok(())
    }
}

impl RealmRemark {
    pub fn new(realm_id: RealmId, saved_at: Timestamp) -> Self {
        Self {
            version: 1,
            subject: RealmRemarkSubject {
                kind: "realm".to_owned(),
                id: realm_id,
            },
            local_name: Default::default(),
            note: Default::default(),
            tags: Default::default(),
            pinned: None,
            verified_title_at_save: None,
            verified_owning_organization_at_save_ids: Default::default(),
            saved_at,
            updated_at: None,
        }
    }

    pub fn with_pinned_preserving_fields(
        realm_id: RealmId,
        existing: Option<&Self>,
        pinned: bool,
        updated_at: Timestamp,
    ) -> Self {
        let mut next = existing
            .cloned()
            .unwrap_or_else(|| Self::new(realm_id.clone(), updated_at));
        next.version = 1;
        next.subject = RealmRemarkSubject {
            kind: "realm".to_owned(),
            id: realm_id,
        };
        next.pinned = Some(pinned);
        next.updated_at = Some(updated_at);
        next
    }

    pub fn is_empty(&self) -> bool {
        self.local_name.trim().is_empty()
            && self.note.trim().is_empty()
            && self.tags.is_empty()
            && !self.pinned.unwrap_or_default()
    }

    pub fn display_name<'a>(&'a self, fallback: &'a str) -> &'a str {
        let trimmed = self.local_name.trim();
        if trimmed.is_empty() {
            fallback
        } else {
            trimmed
        }
    }

    pub fn validate_for_account_data_key(&self, key: &str) -> Result<()> {
        let realm_id = parse_realm_remark_account_data_key(key)?;
        self.validate_for_realm(&realm_id)
    }

    pub fn validate_for_realm(&self, realm_id: &RealmId) -> Result<()> {
        if self.version != 1 {
            return Err(WireError::Protocol(
                "realm remark version must be 1".to_owned(),
            ));
        }
        if self.subject.kind != "realm" {
            return Err(WireError::Protocol(
                "realm remark subject.kind must be realm".to_owned(),
            ));
        }
        if &self.subject.id != realm_id {
            return Err(WireError::Protocol(
                "realm remark subject.id must match account-data key realm_id".to_owned(),
            ));
        }
        if self.local_name.chars().count() > 128 {
            return Err(WireError::Protocol(
                "realm remark local_name exceeds 128 chars".to_owned(),
            ));
        }
        if self.note.chars().count() > 4096 {
            return Err(WireError::Protocol(
                "realm remark note exceeds 4096 chars".to_owned(),
            ));
        }
        for tag in &self.tags {
            if tag.trim().is_empty() {
                return Err(WireError::Protocol(
                    "realm remark tags must not be empty".to_owned(),
                ));
            }
        }
        Ok(())
    }
}

pub fn realm_remark_account_data_key(realm_id: &RealmId) -> String {
    format!(
        "{accountdatakey_contacts_realm}.{realm_id}",
        accountdatakey_contacts_realm = AccountDataKey::CONTACTS_REALM
    )
}

pub fn realm_id_from_realm_remark_account_data_key(key: &str) -> Option<RealmId> {
    key.strip_prefix("ak.contacts.realm.")
        .and_then(|realm_id| RealmId::new(realm_id.to_owned()).ok())
}

pub fn parse_realm_remark_account_data_key(key: &str) -> Result<RealmId> {
    realm_id_from_realm_remark_account_data_key(key).ok_or_else(|| {
        WireError::Protocol("realm remark key must be ak.contacts.realm.<realm_id>".to_owned())
    })
}

pub fn reminder_account_data_key(id: &str) -> Result<String> {
    validate_key_segment("reminder id", id)?;
    Ok(format!(
        "{accountdatakey_reminders_v1}.{id}",
        accountdatakey_reminders_v1 = AccountDataKey::REMINDER
    ))
}

pub fn scheduled_send_account_data_key(scheduled_send_id: &ScheduledSendId) -> String {
    format!(
        "{accountdatakey_scheduled_send_v1}.{scheduled_send_id}",
        accountdatakey_scheduled_send_v1 = AccountDataKey::SCHEDULED_SEND
    )
}

pub fn snooze_account_data_key(namespace_key: &[u8], target_ref: &str) -> Result<String> {
    Ok(format!(
        "{accountdatakey_snooze_v1}.{}",
        target_key(namespace_key, target_ref)?,
        accountdatakey_snooze_v1 = AccountDataKey::SNOOZE
    ))
}

pub fn saved_account_data_key(
    namespace_key: &[u8],
    collection_title: &str,
    target_ref: &str,
) -> Result<String> {
    let collection_key = collection_key(namespace_key, collection_title)?;
    let target_key = saved_target_key(namespace_key, &collection_key, target_ref)?;
    Ok(format!(
        "{accountdatakey_saved_v1}.{collection_key}.{target_key}",
        accountdatakey_saved_v1 = AccountDataKey::SAVED_ITEM
    ))
}

pub fn draft_account_data_key(
    namespace_key: &[u8],
    kind: DraftKind,
    target_ref: &str,
    draft_slot: &str,
) -> Result<String> {
    validate_key_segment("draft_slot", draft_slot)?;
    let kind = match kind {
        DraftKind::Message => "message",
        DraftKind::StrandField => "strand_field",
    };
    Ok(format!(
        "{accountdatakey_draft_v1}.{kind}.{}.{draft_slot}",
        target_key(namespace_key, target_ref)?,
        accountdatakey_draft_v1 = AccountDataKey::DRAFT
    ))
}

pub fn search_index_manifest_account_data_key(
    namespace_key: &[u8],
    scope_ref: &ScopeRef,
) -> Result<String> {
    scope_ref.validate_chat()?;
    let namespace = AccountDataKey::SEARCH_INDEX_MANIFEST;
    let suffix =
        derive_account_data_key(namespace_key, &("ak.search.index_manifest.v1", scope_ref))?;
    Ok(format!("{namespace}.{suffix}"))
}

pub fn file_transfer_account_data_key(
    namespace_key: &[u8],
    transfer_handle: &str,
) -> Result<String> {
    validate_file_transfer_handle(transfer_handle)?;
    Ok(format!(
        "{accountdatakey_file_transfer_v1}.{}",
        base64url_encode(hmac_sha256(namespace_key, transfer_handle.as_bytes())),
        accountdatakey_file_transfer_v1 = AccountDataKey::FILE_TRANSFER
    ))
}

/// Derive one opaque Account Data key segment from an RFC 8785 canonical
/// value using the account's namespace key.
pub fn derive_account_data_key<T: Serialize + ?Sized>(
    namespace_key: &[u8],
    value: &T,
) -> Result<String> {
    Ok(base64url_encode(hmac_sha256(
        namespace_key,
        &canonical::canonical_json_bytes(value)?,
    )))
}

pub fn target_key(namespace_key: &[u8], target_ref: &str) -> Result<String> {
    validate_object_ref_string("target_ref", target_ref)?;
    derive_account_data_key(namespace_key, target_ref)
}

pub fn collection_key(namespace_key: &[u8], collection_title: &str) -> Result<String> {
    let normalized = normalize_collection_title(collection_title)?;
    Ok(base64url_encode(hmac_sha256(
        namespace_key,
        normalized.as_bytes(),
    )))
}

pub fn saved_target_key(
    namespace_key: &[u8],
    collection_key: &str,
    target_ref: &str,
) -> Result<String> {
    validate_key_segment("collection_key", collection_key)?;
    validate_object_ref_string("target_ref", target_ref)?;
    // Length-prefix each component (8-byte BE) so no (collection_key,
    // target_ref) pair can collide with another split of the same bytes.
    let target_bytes = canonical::canonical_json_bytes(&target_ref)?;
    let mut material = Vec::with_capacity(16 + collection_key.len() + target_bytes.len());
    material.extend_from_slice(&(collection_key.len() as u64).to_be_bytes());
    material.extend_from_slice(collection_key.as_bytes());
    material.extend_from_slice(&(target_bytes.len() as u64).to_be_bytes());
    material.extend_from_slice(&target_bytes);
    Ok(base64url_encode(hmac_sha256(namespace_key, &material)))
}
