//! Local root-block construction. Native writer, recipient policy and durable
//! PUT qualification remain the owning client's and server's responsibility.

use arkret_canonical::{base64url_decode, base64url_encode, canonical_json_bytes};
use arkret_models_crypto::{
    BackupKind, ContentRootBackupEntry, KeyBackup, KeyBackupDomainSeparation, KeyBackupPlaintext,
    KeyBackupRecipientMethod, KeyBackupSourceCommitRef, RecoveryPolicyRef, SecretStorageEntry,
};
use arkret_wire::{ActorId, BackupId, BackupSeriesId, DidUrl, EventId, Hash, SchemaId};
use serde_json::{Value, json};
use zeroize::Zeroizing;

use crate::backup::{KeyBackupAuthorizationBinding, VaultBinding};
use crate::{Error, Result};

/// An unsigned local selector, never a wire proof or a claim of native authority.
#[derive(Clone, Debug)]
pub enum ContentRootBackupAuthor {
    Device {
        binding: KeyBackupAuthorizationBinding,
        source: KeyBackupSourceCommitRef,
    },
    Agent {
        verification_method: DidUrl,
        authorization_event_ref: EventId,
    },
}

/// Only real public inputs are present before encryption and signing. This
/// draft has no Serialize implementation and contains no provisional ciphertext,
/// encapsulated key, digest, signature or secret root.
#[derive(Clone, Debug)]
pub struct ContentRootBackupDraft {
    pub backup_id: BackupId,
    pub actor_id: ActorId,
    pub created_at: arkret_canonical::Timestamp,
    pub expires_at: Option<arkret_canonical::Timestamp>,
    pub author: ContentRootBackupAuthor,
    pub recipient_key_ref: String,
    pub recovery_policy_ref: RecoveryPolicyRef,
    pub domain_separation: KeyBackupDomainSeparation,
    pub series_id: BackupSeriesId,
    pub series_sequence: u64,
    pub supersedes: Option<(BackupId, Hash)>,
}

/// A native Device's first-use backup. The public prepare input is supplied by
/// one bound current result, not reconstructed from unrelated current refs.
/// The manager archive private key is never an authoring input.
#[derive(Clone, Debug)]
pub struct RealmActorContentRootBackupDraft {
    pub backup_id: BackupId,
    pub realm_actor_id: arkret_wire::RealmActorId,
    pub created_at: arkret_canonical::Timestamp,
    pub author: KeyBackupAuthorizationBinding,
    pub prepare_input: arkret_models_crypto::ContentBackupNextPrepareInput,
    pub domain_separation: KeyBackupDomainSeparation,
    pub series_sequence: u64,
    pub supersedes: Option<(BackupId, Hash)>,
}

impl RealmActorContentRootBackupDraft {
    pub fn seal(
        self,
        root: ContentRootBackupEntry,
        sign: impl FnOnce(&[u8]) -> Result<Vec<u8>>,
    ) -> Result<KeyBackup> {
        self.prepare_input.validate()?;
        root.root_context.validate()?;
        arkret_models_crypto::validate_realm_actor_backup_scope(
            &self.realm_actor_id,
            &root.root_context.effective_scope,
        )?;
        if self.author.signature_algorithm
            != arkret_models_crypto::KeyBackupSignatureAlgorithm::Ed25519
            || (self.series_sequence == 0) != self.supersedes.is_none()
            || super::content_root_ref(&root.root_base64url, &root.root_context)? != root.root_ref
        {
            return Err(Error::Protocol(
                "invalid native root backup author, root or predecessor".into(),
            ));
        }
        self.domain_separation.validate()?;
        let recipient = &self.prepare_input.content_backup_recipient;
        let recipient_public = base64url_decode(&recipient.public_key_base64url)?;
        crate::hpke::validate_x25519_recipient_key(&recipient_public)?;
        let actor_id = ActorId::Realm {
            realm_actor_id: self.realm_actor_id,
        };
        let series_id = self.prepare_input.active_series_id;
        let bag = KeyBackupPlaintext {
            schema: SchemaId::KeyBackupPlaintextV1,
            backup_id: self.backup_id.clone(),
            backup_kind: BackupKind::SecretStorage,
            series_id: series_id.clone(),
            series_sequence: self.series_sequence,
            items: vec![SecretStorageEntry::ContentRoot(root)],
            extra: Default::default(),
        };
        let contents = bag
            .items
            .iter()
            .map(SecretStorageEntry::content_index)
            .collect::<arkret_wire::Result<Vec<_>>>()?;
        bag.validate_against(&contents)?;
        let binding = VaultBinding {
            backup_id: self.backup_id.clone(),
            subdomain: self.domain_separation.subdomain.clone(),
            actor_id: actor_id.clone(),
            device_id: Some(self.author.device_id.clone()),
            backup_kind: BackupKind::SecretStorage,
            backup_version: "kb_content_roots".into(),
            created_at: self.created_at,
            item_kinds: vec!["content_epoch_root".into()],
            recipient_method: KeyBackupRecipientMethod::RealmActorRecovery,
            recipient_key_ref: Some(recipient.key_agreement_ref.to_string()),
            aead_aad_extensions: self.domain_separation.aead_aad_extensions.clone(),
        };
        let aad = crate::backup::native_key_backup_aead_aad(
            &binding,
            &self.prepare_input.authorization_binding,
        )
        .map_err(|e| Error::Protocol(e.to_string()))?;
        let info = canonical_json_bytes(&json!({"backup_id":self.backup_id,"series_id":series_id,
            "series_sequence":self.series_sequence,"actor_id":actor_id,"backup_kind":BackupKind::SecretStorage,
            "backup_version":"kb_content_roots","created_at":arkret_canonical::format_timestamp_canonical(self.created_at)}))?;
        let plaintext = Zeroizing::new(canonical_json_bytes(&bag)?);
        let sealed =
            crate::hpke::seal_x25519_chacha20poly1305(&recipient_public, &plaintext, &info, &aad)?;
        let sealed = base64url_decode(sealed)?;
        let mut value = json!({"backup_id":self.backup_id,"actor_id":actor_id,"device_id":self.author.device_id,
            "backup_version":"kb_content_roots",
            "created_at":arkret_canonical::format_timestamp_canonical(self.created_at),
            "encryption":{"recipient_kind":"realm_actor_recovery","recipient_key_ref":recipient.key_agreement_ref,
                "hpke_suite":arkret_wire::HPKE_SUITE_X25519_CHACHA20POLY1305_V1,
                "aead":{"name":"chacha20_poly1305","enc":base64url_encode(&sealed[..32])}},
            "contents":contents,
            "ciphertext":base64url_encode(&sealed[32..]),
            "series_id":series_id,"series_sequence":self.series_sequence,"authorization_binding":self.prepare_input.authorization_binding,
            "signature_proof":{"device_id":self.author.device_id,"verification_method":self.author.verification_method,
                "signature_algorithm":"Ed25519","device_authorize_event_id":self.author.device_authorize_event_id}});
        if let Some((id, digest)) = self.supersedes {
            value["supersedes_id"] = serde_json::to_value(id)?;
            value["supersedes_digest"] = serde_json::to_value(digest)?;
        }
        let transcript = arkret_canonical::canonical::signature_transcript(
            arkret_canonical::generated::binding_prefixes::DomainPrefix::AK_KEY_BACKUP_SIGNATURE_V1,
            &value,
        )?;
        let signature = sign(&transcript)?;
        if signature.len() != 64 {
            return Err(Error::Protocol(
                "native root signer must return an actual Ed25519 signature".into(),
            ));
        }
        value["signature_proof"]["signature"] = Value::String(base64url_encode(signature));
        let backup: KeyBackup = serde_json::from_value(value)?;
        backup.validate()?;
        if backup.signing_payload_bytes()? != transcript {
            return Err(Error::Protocol(
                "native root transcript changed during construction".into(),
            ));
        }
        Ok(backup)
    }
}

impl ContentRootBackupDraft {
    /// Create a fresh immutable, unmixed root-only block. Root commitments and
    /// the entire public index are rebuilt from the actual secret entries.
    /// The callback receives the final envelope transcript after real HPKE.
    pub fn seal(
        self,
        roots: Vec<ContentRootBackupEntry>,
        recipient_public: &[u8],
        sign: impl FnOnce(&[u8]) -> Result<Vec<u8>>,
    ) -> Result<KeyBackup> {
        if matches!(self.author, ContentRootBackupAuthor::Agent { .. }) {
            return Err(Error::Protocol(
                "Agent roots require a prepared Sidecar deposit".into(),
            ));
        }
        self.seal_roots(roots, recipient_public, sign)
    }

    /// Only a current owner-issued Sidecar preparation can select an Agent root.
    /// The caller authenticates the Station response and producer before use.
    pub fn seal_sidecar_root(
        self,
        root: ContentRootBackupEntry,
        prepared: &arkret_models_crypto::SidecarBackupSeriesContextResponseBody,
        sign: impl FnOnce(&[u8]) -> Result<Vec<u8>>,
    ) -> Result<KeyBackup> {
        prepared.validate_for_request(
            &arkret_models_crypto::SidecarBackupPrepareQuery {
                realm_id: root
                    .root_context
                    .effective_scope
                    .require_realm_id()?
                    .clone(),
            },
            self.created_at,
        )?;
        if !matches!(self.author, ContentRootBackupAuthor::Agent { .. })
            || root.root_context != prepared.root_context
            || self.series_id != prepared.series_id
            || self.series_sequence != prepared.series_sequence
            || self.supersedes.as_ref().map(|(id, digest)| (id, digest))
                != prepared
                    .supersedes_id
                    .as_ref()
                    .zip(prepared.supersedes_digest.as_ref())
            || self.recovery_policy_ref != prepared.recovery_policy_ref
            || self.recipient_key_ref != prepared.backup_hpke.key_agreement_ref.as_str()
        {
            return Err(Error::Protocol(
                "Agent root differs from prepared Sidecar deposit".into(),
            ));
        }
        let bytes = arkret_canonical::multibase::decode_multibase_base58btc(
            &prepared.backup_hpke.public_key_multibase,
        )?;
        let Some((0xec, start)) = arkret_canonical::multibase::decode_multicodec_varint(&bytes)
        else {
            return Err(Error::Protocol("Sidecar backup requires X25519".into()));
        };
        self.seal_roots(vec![root], &bytes[start..], sign)
    }

    fn seal_roots(
        self,
        roots: Vec<ContentRootBackupEntry>,
        recipient_public: &[u8],
        sign: impl FnOnce(&[u8]) -> Result<Vec<u8>>,
    ) -> Result<KeyBackup> {
        let mut secret_ids = std::collections::BTreeSet::new();
        for root in &roots {
            if !secret_ids.insert(&root.secret_id)
                || super::content_root_ref(&root.root_base64url, &root.root_context)?
                    != root.root_ref
            {
                return Err(Error::Protocol(
                    "invalid root backup entry or commitment".into(),
                ));
            }
        }
        self.seal_items(
            roots
                .into_iter()
                .map(SecretStorageEntry::ContentRoot)
                .collect(),
            recipient_public,
            sign,
        )
    }

    /// Seal the single DEK under the owner's selected recovery key. The exact
    /// signed Start coordinates are authenticated in both the AAD and index.
    pub fn seal_capture_segment(
        self,
        segment: arkret_models_crypto::CallCaptureSegmentKey,
        recipient_public: &[u8],
        sign: impl FnOnce(&[u8]) -> Result<Vec<u8>>,
    ) -> Result<KeyBackup> {
        self.seal_items(
            vec![SecretStorageEntry::CallCaptureSegmentKey(segment)],
            recipient_public,
            sign,
        )
    }

    fn seal_items(
        self,
        items: Vec<SecretStorageEntry>,
        recipient_public: &[u8],
        sign: impl FnOnce(&[u8]) -> Result<Vec<u8>>,
    ) -> Result<KeyBackup> {
        if items.is_empty()
            || (self.series_sequence == 0) != self.supersedes.is_none()
            || self.recipient_key_ref.is_empty()
            || self.recovery_policy_ref.policy_revision == 0
            || self
                .expires_at
                .is_some_and(|expires| expires <= self.created_at)
        {
            return Err(Error::Protocol(
                "invalid root backup draft or series".into(),
            ));
        }
        self.domain_separation.validate()?;
        let deposit = matches!(self.author, ContentRootBackupAuthor::Device { .. })
            && matches!(items.first(), Some(SecretStorageEntry::ContentRoot(_)));
        let kind = if deposit {
            if items.len() != 1 || self.supersedes.is_some() || self.series_sequence != 0 {
                return Err(Error::Protocol(
                    "expected one independent epoch root".into(),
                ));
            }
            BackupKind::ContentEpochRootDeposit
        } else {
            BackupKind::SecretStorage
        };
        let series_id = if deposit {
            BackupSeriesId::new(self.backup_id.as_str().replacen(
                "ak:backup:",
                "ak:backup_series:",
                1,
            ))?
        } else {
            self.series_id.clone()
        };
        let bag = KeyBackupPlaintext {
            schema: SchemaId::KeyBackupPlaintextV1,
            backup_id: self.backup_id.clone(),
            backup_kind: kind,
            series_id: series_id.clone(),
            series_sequence: self.series_sequence,
            items,
            extra: Default::default(),
        };
        let contents = bag
            .items
            .iter()
            .map(SecretStorageEntry::content_index)
            .collect::<arkret_wire::Result<Vec<_>>>()?;
        bag.validate_against(&contents)?;
        let (device_id, source_commit_ref, signature_header) = match self.author {
            ContentRootBackupAuthor::Device { binding, source } => (
                Some(binding.device_id.clone()),
                Some(source),
                json!({"device_id":binding.device_id,
                    "verification_method":binding.verification_method,
                    "signature_algorithm":binding.signature_algorithm,
                    "device_authorize_event_id":binding.device_authorize_event_id}),
            ),
            ContentRootBackupAuthor::Agent {
                verification_method,
                authorization_event_ref,
            } => {
                if !matches!(contents.as_slice(), [entry] if entry.is_sidecar_deposit_item()) {
                    return Err(Error::Protocol(
                        "Agent backup author is restricted to a single owner-addressed Sidecar deposit".into(),
                    ));
                }
                (
                    None,
                    None,
                    json!({"verification_method":verification_method,
                    "signature_algorithm":"Ed25519", "agent_authorization_event_id":authorization_event_ref}),
                )
            }
        };
        let binding = VaultBinding {
            backup_id: self.backup_id.clone(),
            subdomain: self.domain_separation.subdomain.clone(),
            actor_id: self.actor_id.clone(),
            device_id: device_id.clone(),
            backup_kind: kind,
            backup_version: "kb_content_roots".into(),
            created_at: self.created_at,
            item_kinds: vec![
                if contents[0].capture_segment.is_some() {
                    "call_capture_segment_key"
                } else {
                    "content_epoch_root"
                }
                .into(),
            ],
            recipient_method: KeyBackupRecipientMethod::RecoveryPublicKey,
            recipient_key_ref: Some(self.recipient_key_ref.clone()),
            aead_aad_extensions: self.domain_separation.aead_aad_extensions.clone(),
        };
        let aad = crate::backup::recovery_key_backup_aad(&binding, &contents)
            .map_err(|e| Error::Protocol(e.to_string()))?;
        let info = canonical_json_bytes(&json!({
            "backup_id":self.backup_id,"series_id":series_id,
            "series_sequence":self.series_sequence,"actor_id":self.actor_id,
            "backup_kind":kind,"backup_version":"kb_content_roots",
            "created_at":arkret_canonical::format_timestamp_canonical(self.created_at),
        }))?;
        let plaintext = Zeroizing::new(canonical_json_bytes(&bag)?);
        let sealed =
            crate::hpke::seal_x25519_chacha20poly1305(recipient_public, &plaintext, &info, &aad)?;
        let sealed = base64url_decode(sealed)?;
        let mut value = json!({
            "backup_id":self.backup_id,"actor_id":self.actor_id,
            "backup_version":"kb_content_roots",
            "created_at":arkret_canonical::format_timestamp_canonical(self.created_at),
            "encryption":{"recipient_kind":KeyBackupRecipientMethod::RecoveryPublicKey,
                "hpke_suite":arkret_wire::HPKE_SUITE_X25519_CHACHA20POLY1305_V1,
                "recipient_key_ref":self.recipient_key_ref,
                "aead":{"name":arkret_models_crypto::KeyBackupAeadName::Chacha20Poly1305,
                    "enc":base64url_encode(&sealed[..32])}},
            "contents":contents,
            "ciphertext":base64url_encode(&sealed[32..]),

            "signature_proof":signature_header,"series_id":series_id,
            "series_sequence":self.series_sequence,"recovery_policy_ref":self.recovery_policy_ref,
        });
        let object = value.as_object_mut().expect("constructed object");
        if let Some(expires) = self.expires_at {
            object.insert(
                "expires_at".into(),
                json!(arkret_canonical::format_timestamp_canonical(expires)),
            );
        }
        if let Some(device) = device_id {
            object.insert("device_id".into(), json!(device));
        }
        if let Some(source) = source_commit_ref {
            object.insert("source_commit_ref".into(), json!(source));
        }
        if let Some((id, digest)) = self.supersedes {
            object.insert("supersedes_id".into(), json!(id));
            object.insert("supersedes_digest".into(), json!(digest));
        }
        let signed_bytes = arkret_canonical::canonical::signature_transcript(
            arkret_canonical::generated::binding_prefixes::DomainPrefix::AK_KEY_BACKUP_SIGNATURE_V1,
            &value,
        )?;
        let signature = sign(&signed_bytes)?;
        if signature.len() != 64 {
            return Err(Error::Protocol(
                "root backup signer did not return an Ed25519 signature".into(),
            ));
        }
        value["signature_proof"]["signature"] = Value::String(base64url_encode(signature));
        let envelope: KeyBackup = serde_json::from_value(value)?;
        envelope.validate()?;
        if envelope.signing_payload_bytes()? != signed_bytes {
            return Err(Error::Protocol(
                "root backup transcript changed during construction".into(),
            ));
        }
        Ok(envelope)
    }
}

#[cfg(all(test, feature = "identity-root"))]
mod native_tests {
    use ed25519_dalek::{Signer as _, SigningKey};

    use super::*;

    fn fixture() -> Value {
        serde_json::from_str(include_str!("../../../../../arkret/spec/v1/artifacts/fixtures/realm-actor-content-backup-fixture.json")).unwrap()
    }

    #[test]
    fn native_root_draft_uses_real_hpke_and_ed_with_exact_native_aad() {
        let f = fixture();
        let original: KeyBackup = serde_json::from_value(f["native_packet"].clone()).unwrap();
        assert_eq!(
            hex::encode(crate::backup::key_backup_aead_aad(&original).unwrap()),
            f["kat"]["aad_hex"].as_str().unwrap()
        );
        assert_eq!(
            hex::encode(super::super::content_root_backup_info(&original).unwrap()),
            f["kat"]["info_hex"].as_str().unwrap()
        );
        let private =
            hex::decode(f["test_material"]["archive_private_hex"].as_str().unwrap()).unwrap();
        let public = arkret_signatures::PublicKeyMaterial::Ed25519Raw {
            bytes: base64url_decode(
                f["test_material"]["device_public_base64url"]
                    .as_str()
                    .unwrap(),
            )
            .unwrap(),
        };
        let mut plaintext =
            super::super::open_content_root_backup(&original, &private, |bytes, proof| {
                arkret_signatures::proof::verify_ed25519_raw_transcript_signature(
                    bytes,
                    proof.signature.as_str(),
                    &public,
                )
                .map_err(|e| Error::Protocol(e.to_string()))
            })
            .unwrap();
        let SecretStorageEntry::ContentRoot(root) = plaintext.items.remove(0) else {
            panic!("native root fixture");
        };
        let seed: [u8; 32] = hex::decode(f["test_material"]["device_seed_hex"].as_str().unwrap())
            .unwrap()
            .try_into()
            .unwrap();
        let signer = SigningKey::from_bytes(&seed);
        let draft = RealmActorContentRootBackupDraft {
            backup_id: original.backup_id.clone(),
            realm_actor_id: original.actor_id.as_realm_actor_id().unwrap().clone(),
            created_at: original.created_at,
            author: KeyBackupAuthorizationBinding {
                device_id: original.signature_proof.device_id.clone().unwrap(),
                verification_method: original.signature_proof.verification_method.clone(),
                signature_algorithm: original.signature_proof.signature_algorithm,
                device_authorize_event_id: original
                    .signature_proof
                    .device_authorize_event_id
                    .clone()
                    .unwrap(),
            },
            prepare_input: arkret_models_crypto::ContentBackupNextPrepareInput {
                authorization_binding: original.authorization_binding.clone().unwrap(),
                content_backup_recipient: serde_json::from_value(f["recipient"].clone()).unwrap(),
                active_series_id: original.series_id.clone(),
            },
            domain_separation: original.domain_separation.clone(),
            series_sequence: 0,
            supersedes: None,
        };
        let backup = draft
            .seal(root, |bytes| Ok(signer.sign(bytes).to_bytes().to_vec()))
            .unwrap();
        let opened = super::super::open_content_root_backup(&backup, &private, |bytes, proof| {
            arkret_signatures::proof::verify_ed25519_raw_transcript_signature(
                bytes,
                proof.signature.as_str(),
                &public,
            )
            .map_err(|e| Error::Protocol(e.to_string()))
        })
        .unwrap();
        assert_eq!(serde_json::to_value(opened).unwrap(), f["plaintext"]);
        assert!(
            serde_json::to_value(&backup)
                .unwrap()
                .get("expires_at")
                .is_none()
        );
        assert!(backup.recovery_policy_ref.is_none());
        assert!(backup.source_commit_ref.is_none());
        let aad: Value =
            serde_json::from_slice(&crate::backup::key_backup_aead_aad(&backup).unwrap()).unwrap();
        assert!(aad.get("authorization_binding").is_some());
        assert!(aad.get("auth_binding").is_none());
        let mut previous_name = serde_json::to_value(&backup).unwrap();
        let binding = previous_name
            .as_object_mut()
            .unwrap()
            .remove("authorization_binding")
            .unwrap();
        previous_name["auth_binding"] = binding;
        assert!(serde_json::from_value::<KeyBackup>(previous_name).is_err());
        let mut bad = backup;
        bad.authorization_binding
            .as_mut()
            .unwrap()
            .device_generation += 1;
        assert!(
            super::super::open_content_root_backup(&bad, &private, |bytes, proof| {
                arkret_signatures::proof::verify_ed25519_raw_transcript_signature(
                    bytes,
                    proof.signature.as_str(),
                    &public,
                )
                .map_err(|e| Error::Protocol(e.to_string()))
            })
            .is_err()
        );
    }

    #[test]
    fn account_and_agent_expiry_omission_and_value_preserve_signed_bytes_and_reject_null() {
        let f: Value = serde_json::from_str(include_str!(
            "../../../../../arkret/spec/v1/artifacts/fixtures/content-history-fixture.json"
        ))
        .unwrap();
        let original: KeyBackup =
            serde_json::from_value(f["root_backup"]["envelope"].clone()).unwrap();
        let bag: KeyBackupPlaintext =
            serde_json::from_value(f["root_backup"]["plaintext"].clone()).unwrap();
        let SecretStorageEntry::ContentRoot(root) = bag.items[0].clone() else {
            panic!("root fixture");
        };
        let private =
            hex::decode(f["hpke_grant"]["recipient_private_hex"].as_str().unwrap()).unwrap();
        let public = crate::hpke::x25519_public_key(&private).unwrap();
        for agent in [false, true] {
            let seed = if agent {
                [71; 32]
            } else {
                std::array::from_fn(|i| i as u8)
            };
            let signing = SigningKey::from_bytes(&seed);
            let fingerprint = arkret_canonical::ed25519_pubkey_to_did_key_multibase(
                signing.verifying_key().as_bytes(),
            );
            let method = DidUrl::new(format!("did:key:{fingerprint}#{fingerprint}")).unwrap();
            let reference = EventId::from_digest(arkret_canonical::DigestSuite::Sha256, [72; 32]);
            // These are local cryptographic authoring inputs; current Agent
            // Sidecar deposit authorization is independently required at admission.
            let (actor, author) = if agent {
                (
                    original.actor_id.clone(),
                    ContentRootBackupAuthor::Agent {
                        verification_method: method,
                        authorization_event_ref: reference,
                    },
                )
            } else {
                (
                    original.actor_id.clone(),
                    ContentRootBackupAuthor::Device {
                        binding: KeyBackupAuthorizationBinding {
                            device_id: original.signature_proof.device_id.clone().unwrap(),
                            verification_method: method,
                            signature_algorithm: original.signature_proof.signature_algorithm,
                            device_authorize_event_id: original
                                .signature_proof
                                .device_authorize_event_id
                                .clone()
                                .unwrap(),
                        },
                        source: original.source_commit_ref.clone().unwrap(),
                    },
                )
            };
            let base = ContentRootBackupDraft {
                backup_id: original.backup_id.clone(),
                actor_id: actor,
                created_at: original.created_at,
                expires_at: None,
                author,
                recipient_key_ref: original.encryption.recipient_key_ref.clone().unwrap(),
                recovery_policy_ref: original.recovery_policy_ref.clone().unwrap(),
                domain_separation: original.domain_separation.clone(),
                series_id: original.series_id.clone(),
                series_sequence: 0,
                supersedes: None,
            };
            let sign = |bytes: &[u8]| Ok(signing.sign(bytes).to_bytes().to_vec());
            let base = if agent {
                use arkret_models_crypto::{
                    RecoveryBackupHpkeSuite, RecoveryKeyAgreementAlgorithm,
                    RecoveryKeyAgreementEntry, RecoveryKeyAgreementUse,
                    SidecarBackupSeriesContextResponseBody,
                };
                let prepared = SidecarBackupSeriesContextResponseBody {
                    realm_id: root
                        .root_context
                        .effective_scope
                        .require_realm_id()
                        .unwrap()
                        .clone(),
                    root_context: root.root_context.clone(),
                    series_id: base.series_id.clone(),
                    series_sequence: 0,
                    supersedes_id: None,
                    supersedes_digest: None,
                    recovery_policy_ref: base.recovery_policy_ref.clone(),
                    current_epoch_covered_backup: None,
                    backup_hpke: RecoveryKeyAgreementEntry {
                        key_agreement_ref: DidUrl::new(base.recipient_key_ref.clone()).unwrap(),
                        key_agreement_algorithm: RecoveryKeyAgreementAlgorithm::X25519,
                        public_key_multibase:
                            arkret_canonical::multibase::encode_multibase_base58btc(
                                [&[0xec, 1][..], &public[..]].concat(),
                            ),
                        hpke_suites: vec![RecoveryBackupHpkeSuite::X25519AeadChacha20Poly1305V1],
                        r#use: RecoveryKeyAgreementUse::BackupHpke,
                        not_before: base.created_at,
                        expires_at: base.created_at + jiff::SignedDuration::from_hours((1) * 24),
                        revoked_at: None,
                    },
                };
                let mut wrong = prepared.clone();
                wrong.series_sequence = 1;
                assert!(
                    base.clone()
                        .seal_sidecar_root(root.clone(), &wrong, |_| panic!(
                            "mismatched preparation reached signer"
                        ))
                        .is_err()
                );
                base.seal_sidecar_root(root.clone(), &prepared, sign)
            } else {
                base.seal(vec![root.clone()], &public, sign)
            }
            .unwrap();
            for expires in [
                None,
                Some(original.created_at + jiff::SignedDuration::from_hours((1) * 24)),
            ] {
                let mut packet = base.clone();
                packet.expires_at = expires;
                packet.signature_proof.signature =
                    arkret_wire::Base64UrlString::new(base64url_encode(
                        signing
                            .sign(&packet.signing_payload_bytes().unwrap())
                            .to_bytes(),
                    ))
                    .unwrap();
                let wire = serde_json::to_value(&packet).unwrap();
                assert_eq!(wire.get("expires_at").is_some(), expires.is_some());
                let mut explicit_null = wire.clone();
                explicit_null["expires_at"] = Value::Null;
                assert!(serde_json::from_value::<KeyBackup>(explicit_null).is_err());
                let restored: KeyBackup = serde_json::from_value(wire.clone()).unwrap();
                assert_eq!(serde_json::to_value(&restored).unwrap(), wire);
                assert_eq!(
                    restored.signing_payload_bytes().unwrap(),
                    packet.signing_payload_bytes().unwrap()
                );
                let opened =
                    super::super::open_content_root_backup(&restored, &private, |bytes, proof| {
                        arkret_signatures::proof::verify_ed25519_raw_transcript_signature(
                            bytes,
                            proof.signature.as_str(),
                            &arkret_signatures::PublicKeyMaterial::Ed25519Raw {
                                bytes: signing.verifying_key().to_bytes().to_vec(),
                            },
                        )
                        .map_err(|e| Error::Protocol(e.to_string()))
                    })
                    .unwrap();
                assert_eq!(
                    serde_json::to_value(opened).unwrap(),
                    serde_json::to_value(&bag).unwrap()
                );
            }
        }
    }
}
