//! Client-side encryption for principal-private Account Data values.

use arkret_canonical::base64url::{base64url_decode, base64url_encode};
use arkret_canonical::canonical::{canonical_json_bytes, sha256_digest};
use arkret_wire::{AEAD_PROFILE_XCHACHA20_POLY1305_V1, ActorId, SchemaId};
use chacha20poly1305::aead::{Aead, KeyInit, Payload};
use chacha20poly1305::{XChaCha20Poly1305, XNonce};
use hkdf::Hkdf;
use serde::{Deserialize, Serialize};
use serde_json::Value;
use sha2::Sha256;

use crate::{Error, Result};

pub const ACCOUNT_DATA_ENCRYPTED_VALUE_VERSION: &str = "1.0";
const ACCOUNT_DATA_HKDF_SALT: &[u8] = b"arkret-account-data-value-hkdf-v1";
const ACCOUNT_DATA_NONCE_LEN: usize = 24;

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct AccountDataEncryptedValueAad {
    pub schema: String,
    pub version: String,
    pub actor_id: ActorId,
    pub account_data_key: String,
}

impl AccountDataEncryptedValueAad {
    pub fn new(actor_id: ActorId, account_data_key: impl Into<String>) -> Self {
        Self {
            schema: SchemaId::ACCOUNT_DATA_ENCRYPTED_VALUE_V1.to_owned(),
            version: ACCOUNT_DATA_ENCRYPTED_VALUE_VERSION.to_owned(),
            actor_id,
            account_data_key: account_data_key.into(),
        }
    }
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct AccountDataEncryptedValue {
    pub schema: String,
    pub version: String,
    pub aead_profile: String,
    pub key_ref: String,
    pub nonce: String,
    pub ciphertext: String,
}

impl AccountDataEncryptedValue {
    pub const SCHEMA: &'static str = SchemaId::ACCOUNT_DATA_ENCRYPTED_VALUE_V1;
}

fn protocol_error(message: impl Into<String>) -> Error {
    Error::Protocol(message.into())
}

/// Resolve a single encrypted registry pattern and check its complete, already
/// normalized parameters. No normalized spelling may replace the supplied key.
pub fn validate_account_data_key(key: &str) -> Result<()> {
    use arkret_wire::{
        AccountDataKey as K, NotificationProjectionId, RealmId, ScheduledSendId, StrandId,
    };

    let invalid = || protocol_error("unregistered or malformed encrypted account-data key");
    let mut matches = K::ALL.iter().copied().filter(|item| item.matches(key));
    let namespace = matches.next().ok_or_else(invalid)?;
    if matches.next().is_some() {
        return Err(invalid());
    }
    let tail = key.strip_prefix(namespace.as_str()).ok_or_else(invalid)?;
    let derived = |part: &str| {
        part.len() == 43
            && base64url_decode(part)
                .is_ok_and(|bytes| bytes.len() == 32 && base64url_encode(&bytes) == part)
    };
    let parameter = || tail.strip_prefix(':').ok_or_else(invalid);
    let valid = match namespace {
        K::AccountInviteDelivery | K::AccountHolderQuarantine => false,
        K::AccountBlocklist
        | K::ClientUiState
        | K::CollectionsStickers
        | K::DndSchedule
        | K::PresencePreference
        | K::PresenceVisibility
        | K::ProfilePrivateFields
        | K::PushRules
        | K::ReadReceiptPreferences => tail.is_empty(),
        K::ContactsRealm | K::TagsRealm => tail
            .strip_prefix('.')
            .is_some_and(|v| RealmId::new(v.to_owned()).is_ok()),
        K::ContactsActor => tail.strip_prefix('.').is_some_and(derived),
        K::NotificationsInbox => tail
            .strip_prefix('.')
            .is_some_and(|v| NotificationProjectionId::new(v.to_owned()).is_ok()),
        K::ScheduledSendV1 => ScheduledSendId::new(parameter()?.to_owned()).is_ok(),
        K::FileTransferV1 | K::SnoozeV1 | K::SearchIndexManifestV1 => derived(parameter()?),
        K::SavedV1 => parameter()?
            .split_once(':')
            .is_some_and(|(collection, target)| derived(collection) && derived(target)),
        K::RemindersV1 => {
            let id = parameter()?;
            !id.is_empty()
                && id
                    .bytes()
                    .all(|byte| byte.is_ascii_alphanumeric() || matches!(byte, b'.' | b'_' | b'-'))
        }
        K::DraftV1 => {
            let mut parts = parameter()?.split(':');
            let kind = parts.next();
            let target = parts.next();
            let slot = parts.next();
            target.is_some_and(derived)
                && parts.next().is_none()
                && match (kind, slot) {
                    (Some("message"), Some("compose")) => true,
                    (Some("strand_field"), Some(field)) => {
                        field.strip_prefix("field_").is_some_and(|hash| {
                            hash.len() == 64
                                && hash
                                    .bytes()
                                    .all(|b| b.is_ascii_digit() || (b'a'..=b'f').contains(&b))
                        })
                    }
                    _ => false,
                }
        }
        K::SidecarViewStateV1 => {
            let (controller, coordinates) = parameter()?.split_once(':').ok_or_else(invalid)?;
            let (realm, strand) = coordinates.rsplit_once(":ak:strand:").ok_or_else(invalid)?;
            derived(controller)
                && RealmId::new(realm.to_owned()).is_ok()
                && StrandId::new(format!("ak:strand:{strand}")).is_ok()
        }
    };
    valid.then_some(()).ok_or_else(invalid)
}

fn canonical_aad(aad: &AccountDataEncryptedValueAad) -> Result<Vec<u8>> {
    Ok(canonical_json_bytes(aad)?)
}

pub fn derive_account_data_value_key(
    account_secret: &[u8; 32],
    actor_id: &ActorId,
    account_data_key: &str,
) -> Result<[u8; 32]> {
    actor_id
        .validate()
        .map_err(|error| protocol_error(error.to_string()))?;
    validate_account_data_key(account_data_key)?;
    let info = canonical_json_bytes(&serde_json::json!({
        "schema": SchemaId::ACCOUNT_DATA_ENCRYPTED_VALUE_V1,
        "actor_id": actor_id,
        "account_data_key": account_data_key,
    }))?;
    let hkdf = Hkdf::<Sha256>::new(Some(ACCOUNT_DATA_HKDF_SALT), account_secret);
    let mut key = [0u8; 32];
    hkdf.expand(&info, &mut key)
        .map_err(|_| Error::Crypto("account-data HKDF expansion failed".to_owned()))?;
    Ok(key)
}

pub fn seal_account_data_value(
    account_secret: &[u8; 32],
    actor_id: &ActorId,
    account_data_key: &str,
    plaintext: &Value,
) -> Result<AccountDataEncryptedValue> {
    let mut nonce = [0u8; ACCOUNT_DATA_NONCE_LEN];
    getrandom::fill(&mut nonce)
        .map_err(|error| Error::Crypto(format!("account-data nonce generation failed: {error}")))?;
    seal_account_data_value_with_nonce(account_secret, actor_id, account_data_key, plaintext, nonce)
}

pub fn seal_account_data_value_with_nonce(
    account_secret: &[u8; 32],
    actor_id: &ActorId,
    account_data_key: &str,
    plaintext: &Value,
    nonce: [u8; ACCOUNT_DATA_NONCE_LEN],
) -> Result<AccountDataEncryptedValue> {
    let key = derive_account_data_value_key(account_secret, actor_id, account_data_key)?;
    let aad = AccountDataEncryptedValueAad::new(actor_id.clone(), account_data_key);
    let aad_bytes = canonical_aad(&aad)?;
    let plaintext_bytes = arkret_canonical::canonical::canonical_json_value_bytes(plaintext)?;
    let cipher = XChaCha20Poly1305::new_from_slice(&key)
        .map_err(|error| Error::Crypto(format!("account-data cipher init failed: {error}")))?;
    let nonce_value = XNonce::from(nonce);
    let ciphertext = cipher
        .encrypt(
            &nonce_value,
            Payload {
                msg: &plaintext_bytes,
                aad: &aad_bytes,
            },
        )
        .map_err(|error| Error::Crypto(format!("account-data encryption failed: {error}")))?;
    Ok(AccountDataEncryptedValue {
        schema: SchemaId::ACCOUNT_DATA_ENCRYPTED_VALUE_V1.to_owned(),
        version: ACCOUNT_DATA_ENCRYPTED_VALUE_VERSION.to_owned(),
        aead_profile: AEAD_PROFILE_XCHACHA20_POLY1305_V1.to_owned(),
        key_ref: sha256_digest(key),
        nonce: base64url_encode(nonce),
        ciphertext: base64url_encode(&ciphertext),
    })
}

pub fn validate_account_data_encrypted_value(
    value: &AccountDataEncryptedValue,
    expected_actor_id: &ActorId,
    expected_account_data_key: &str,
) -> Result<()> {
    expected_actor_id
        .validate()
        .map_err(|error| protocol_error(error.to_string()))?;
    validate_account_data_envelope_metadata(value, expected_account_data_key)
}

/// Stations can check the compact envelope but cannot authenticate its AEAD tag.
pub fn validate_account_data_envelope_metadata(
    value: &AccountDataEncryptedValue,
    expected_account_data_key: &str,
) -> Result<()> {
    validate_account_data_key(expected_account_data_key)?;
    if value.schema != SchemaId::ACCOUNT_DATA_ENCRYPTED_VALUE_V1
        || value.version != ACCOUNT_DATA_ENCRYPTED_VALUE_VERSION
        || value.aead_profile != AEAD_PROFILE_XCHACHA20_POLY1305_V1
        || !value.key_ref.strip_prefix("sha256:").is_some_and(|hex| {
            hex.len() == 64
                && hex
                    .bytes()
                    .all(|byte| byte.is_ascii_digit() || (b'a'..=b'f').contains(&byte))
        })
    {
        return Err(protocol_error(
            "unsupported account-data encrypted value envelope",
        ));
    }
    let nonce = base64url_decode(&value.nonce)
        .map_err(|error| protocol_error(format!("account-data nonce base64url: {error}")))?;
    if nonce.len() != ACCOUNT_DATA_NONCE_LEN || base64url_encode(&nonce) != value.nonce {
        return Err(protocol_error("account-data nonce must be 24 bytes"));
    }
    let ciphertext = base64url_decode(&value.ciphertext)
        .map_err(|error| protocol_error(format!("account-data ciphertext base64url: {error}")))?;
    if ciphertext.len() < 16 || base64url_encode(&ciphertext) != value.ciphertext {
        return Err(protocol_error(
            "account-data ciphertext must be canonical and include the AEAD tag",
        ));
    }
    Ok(())
}

pub fn open_account_data_value(
    account_secret: &[u8; 32],
    expected_actor_id: &ActorId,
    expected_account_data_key: &str,
    value: &AccountDataEncryptedValue,
) -> Result<Value> {
    validate_account_data_encrypted_value(value, expected_actor_id, expected_account_data_key)?;
    let key = derive_account_data_value_key(
        account_secret,
        expected_actor_id,
        expected_account_data_key,
    )?;
    if value.key_ref != sha256_digest(key) {
        return Err(protocol_error("account-data key_ref mismatch"));
    }
    let nonce = base64url_decode(&value.nonce)
        .map_err(|error| protocol_error(format!("account-data nonce base64url: {error}")))?;
    let nonce: [u8; ACCOUNT_DATA_NONCE_LEN] = nonce
        .try_into()
        .map_err(|_| protocol_error("account-data nonce must be 24 bytes"))?;
    let ciphertext = base64url_decode(&value.ciphertext)
        .map_err(|error| protocol_error(format!("account-data ciphertext base64url: {error}")))?;
    let aad_bytes = canonical_aad(&AccountDataEncryptedValueAad {
        actor_id: expected_actor_id.clone(),
        account_data_key: expected_account_data_key.to_owned(),
        schema: value.schema.clone(),
        version: value.version.clone(),
    })?;
    let cipher = XChaCha20Poly1305::new_from_slice(&key)
        .map_err(|error| Error::Crypto(format!("account-data cipher init failed: {error}")))?;
    let nonce_value = XNonce::from(nonce);
    let plaintext = cipher
        .decrypt(
            &nonce_value,
            Payload {
                msg: &ciphertext,
                aad: &aad_bytes,
            },
        )
        .map_err(|_| Error::Crypto("account-data authentication failed".to_owned()))?;
    serde_json::from_slice(&plaintext)
        .map_err(|error| protocol_error(format!("account-data plaintext JSON: {error}")))
}

#[cfg(test)]
mod tests {
    use arkret_wire::{AccountDataKey, AccountId, DidCoreId};

    use super::*;

    fn actor() -> ActorId {
        ActorId::account(AccountId::new(
            DidCoreId::new("ak:did_core:webvh:z6mkfixture".to_owned()).unwrap(),
            DidCoreId::new("ak:did_core:web:station.example").unwrap(),
        ))
    }

    #[test]
    fn account_data_value_round_trips_and_is_not_plaintext() {
        let secret = [7u8; 32];
        let plaintext = serde_json::json!({"dnd":{"enabled":true}});
        let envelope = seal_account_data_value_with_nonce(
            &secret,
            &actor(),
            AccountDataKey::DND_SCHEDULE,
            &plaintext,
            [9u8; 24],
        )
        .unwrap();
        assert!(!envelope.ciphertext.contains("enabled"));
        let mut wire = serde_json::to_value(&envelope).unwrap();
        assert!(wire.get("aad").is_none());
        wire["aad"] = serde_json::to_value(AccountDataEncryptedValueAad::new(
            actor(),
            AccountDataKey::DND_SCHEDULE,
        ))
        .unwrap();
        assert!(serde_json::from_value::<AccountDataEncryptedValue>(wire).is_err());
        assert_eq!(
            open_account_data_value(&secret, &actor(), AccountDataKey::DND_SCHEDULE, &envelope)
                .unwrap(),
            plaintext
        );
    }

    #[test]
    fn account_data_value_rejects_tamper_and_cross_domain_open() {
        let secret = [11u8; 32];
        let plaintext = serde_json::json!({"dnd":{"enabled":true}});
        let envelope = seal_account_data_value_with_nonce(
            &secret,
            &actor(),
            AccountDataKey::DND_SCHEDULE,
            &plaintext,
            [13u8; 24],
        )
        .unwrap();
        assert!(open_account_data_value(&secret, &actor(), "ak.push_rules", &envelope).is_err());
        let other_station = ActorId::account(AccountId::new(
            DidCoreId::new("ak:did_core:webvh:z6mkfixture").unwrap(),
            DidCoreId::new("ak:did_core:web:other-station.example").unwrap(),
        ));
        assert_ne!(
            derive_account_data_value_key(&secret, &actor(), AccountDataKey::DND_SCHEDULE).unwrap(),
            derive_account_data_value_key(&secret, &other_station, AccountDataKey::DND_SCHEDULE)
                .unwrap(),
        );
        assert!(
            open_account_data_value(
                &secret,
                &other_station,
                AccountDataKey::DND_SCHEDULE,
                &envelope
            )
            .is_err()
        );
        assert!(
            open_account_data_value(
                &[12u8; 32],
                &actor(),
                AccountDataKey::DND_SCHEDULE,
                &envelope,
            )
            .is_err()
        );
        let mut tampered = envelope;
        tampered.ciphertext.push('A');
        assert!(
            open_account_data_value(&secret, &actor(), AccountDataKey::DND_SCHEDULE, &tampered)
                .is_err()
        );
    }

    #[test]
    fn account_data_value_accepts_registered_multi_segment_private_key() {
        let account_data_key = "ak.saved.v1:AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA:BBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBA";
        let envelope = seal_account_data_value_with_nonce(
            &[17u8; 32],
            &actor(),
            account_data_key,
            &serde_json::json!({"saved": true}),
            [19u8; 24],
        )
        .unwrap();
        assert_eq!(
            open_account_data_value(&[17u8; 32], &actor(), account_data_key, &envelope).unwrap(),
            serde_json::json!({"saved": true})
        );
    }

    #[test]
    fn account_data_rejects_unregistered_or_ambiguous_inputs() {
        for key in [
            "ak.unknown",
            "ak.push_rules.extra",
            "ak.account.invite_delivery",
            "ak.contacts.realm",
            "ak.contacts.actor.raw",
            "ak.notifications.inbox.raw",
            "ak.saved.v1:a:b",
            "ak.scheduled_send.v1:id",
            "ak.tags.realm.x",
            "ak.sidecar.view_state.v1:missing",
            "ak.draft.v1:message:bad:compose",
        ] {
            assert!(
                derive_account_data_value_key(&[0; 32], &actor(), key).is_err(),
                "{key}"
            );
        }
    }

    #[test]
    fn encrypted_account_data_matches_independent_cas_vector() {
        let fixture = arkret_schema_conformance::spec_json_artifact(
            "fixtures/account-data-cas-convergence-fixture.json",
        )
        .unwrap();
        let kat = &fixture["encrypted_value_kat"];
        let secret: [u8; 32] = base64url_decode(kat["account_secret"].as_str().unwrap())
            .unwrap()
            .try_into()
            .unwrap();
        let owner: ActorId = serde_json::from_value(kat["context"]["actor_id"].clone()).unwrap();
        let key = kat["context"]["account_data_key"].as_str().unwrap();
        let expected: AccountDataEncryptedValue =
            serde_json::from_value(kat["envelope"].clone()).unwrap();
        let nonce = base64url_decode(&expected.nonce)
            .unwrap()
            .try_into()
            .unwrap();
        assert_eq!(
            canonical_aad(&AccountDataEncryptedValueAad::new(owner.clone(), key)).unwrap(),
            kat["aad_utf8"].as_str().unwrap().as_bytes()
        );
        assert_eq!(
            seal_account_data_value_with_nonce(&secret, &owner, key, &kat["plaintext"], nonce)
                .unwrap(),
            expected
        );
        assert_eq!(
            open_account_data_value(&secret, &owner, key, &expected).unwrap(),
            kat["plaintext"]
        );
        let cases = kat["negative_cases"].as_array().unwrap();
        assert!(cases.len() >= 7);
        for bad in cases {
            let owner = serde_json::from_value(bad["context"]["actor_id"].clone()).unwrap();
            let key = bad["context"]["account_data_key"].as_str().unwrap();
            let before_open = bad["reject_at"] == "before_open";
            match serde_json::from_value::<AccountDataEncryptedValue>(bad["envelope"].clone()) {
                Err(_) => assert!(before_open),
                Ok(value) => {
                    let error = open_account_data_value(&secret, &owner, key, &value).unwrap_err();
                    if before_open {
                        assert!(matches!(error, Error::Protocol(_)), "{error}");
                    } else {
                        assert!(matches!(error, Error::Crypto(_)), "{error}");
                    }
                }
            }
        }
    }
}
