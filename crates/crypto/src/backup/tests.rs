use super::*;

fn binding() -> VaultBinding {
    VaultBinding {
        backup_id: "ak:backup:01964137-0000-7000-8000-000000000000"
            .parse()
            .unwrap(),
        subdomain: "key_backup".to_owned(),
        actor_id: ActorId::account(arkret_wire::AccountId::new(
            "ak:did_core:webvh:z6mkfixture".parse().unwrap(),
            "ak:did_core:web:station.example".parse().unwrap(),
        )),
        device_id: None,
        backup_kind: BackupKind::SecretStorage,
        backup_version: "kb_1".to_owned(),
        created_at: "2026-08-24T00:00:00Z".parse().unwrap(),
        item_kinds: vec!["private_account_state".to_owned()],
        recipient_method: KeyBackupRecipientMethod::PassphraseKdf,
        recipient_key_ref: None,
        aead_aad_extensions: XExtensionMap::default(),
    }
}

#[test]
fn vault_round_trip_and_binding_rejection() {
    let kek = derive_vault_kek_with_salt(b"passphrase", &[7u8; VAULT_SALT_LEN]).unwrap();
    let binding = binding();
    let encrypted = encrypt_vault_with_nonce_salt(&kek, &binding, b"secret", &[9u8; 16]).unwrap();
    let opened = decrypt_vault(
        b"passphrase",
        &binding,
        &encrypted.salt_b64,
        &encrypted.nonce_b64,
        &encrypted.nonce_salt_b64,
        &encrypted.ciphertext_base64url,
    )
    .unwrap();
    assert_eq!(&*opened, b"secret");

    let mut changed = binding;
    changed.backup_version = "kb_2".to_owned();
    assert!(
        decrypt_vault(
            b"passphrase",
            &changed,
            &encrypted.salt_b64,
            &encrypted.nonce_b64,
            &encrypted.nonce_salt_b64,
            &encrypted.ciphertext_base64url,
        )
        .is_err()
    );
}

#[test]
fn passphrase_encoding_keeps_final_entropy_bit() {
    let zeros = [0u8; BACKUP_PASSPHRASE_BYTES];
    let mut final_bit = zeros;
    final_bit[BACKUP_PASSPHRASE_BYTES - 1] = 1;
    assert_ne!(
        format_backup_passphrase(&zeros),
        format_backup_passphrase(&final_bit)
    );
}

const DEVICE: &str = "ak:device:01964137-0000-7000-8000-0000000000d1";
const AUTHORIZE_EVENT: &str = "ak:event:AQNy1zG98lAoTz0YOf-2Yp2-GXeJioPlyg8nW6qxW-OB";
const PASSPHRASE: &[u8] = b"correct horse battery staple";

fn actor() -> ActorId {
    ActorId::account(arkret_wire::AccountId::new(
        "ak:did_core:webvh:z6mkfixture".parse().unwrap(),
        "ak:did_core:web:station.example".parse().unwrap(),
    ))
}

fn auth() -> KeyBackupAuthorizationBinding {
    KeyBackupAuthorizationBinding {
        device_id: DEVICE.parse().unwrap(),
        verification_method: DidUrl::new("did:web:station.example#device-1").unwrap(),
        signature_algorithm: KeyBackupSignatureAlgorithm::Ed25519,
        device_authorize_event_id: AUTHORIZE_EVENT.parse().unwrap(),
    }
}

/// Stand-in for the caller's device key: it records the exact transcript
/// the module asked it to sign, so tests can assert what was covered.
fn recording_signer(seen: &std::cell::RefCell<Vec<Vec<u8>>>) -> impl Fn(&[u8]) -> Result<Vec<u8>> {
    move |transcript: &[u8]| {
        seen.borrow_mut().push(transcript.to_vec());
        use ed25519_dalek::Signer as _;
        Ok(ed25519_dalek::SigningKey::from_bytes(&[42; 32])
            .sign(transcript)
            .to_bytes()
            .to_vec())
    }
}

fn items() -> Vec<SecretStorageSecret> {
    vec![
        SecretStorageSecret {
            item_kind: SecretStorageItemKind::PrivateAccountState,
            secret_key: "account.state".to_owned(),
            secret_base64url: Base64UrlString::new("c2VjcmV0LW9uZQ".to_owned()).unwrap(),
            secret_generation: Some(3),
            extra: XExtensionMap::default(),
        },
        SecretStorageSecret {
            item_kind: SecretStorageItemKind::MlsAccountSecret,
            secret_key: "mls.account".to_owned(),
            secret_base64url: Base64UrlString::new(arkret_canonical::base64url_encode([7; 32]))
                .unwrap(),
            secret_generation: Some(1),
            extra: XExtensionMap::default(),
        },
    ]
}

fn source_commit_ref() -> KeyBackupSourceCommitRef {
    KeyBackupSourceCommitRef {
        stream_commit_id: "ak:stream_commit:AQNy1zG98lAoTz0YOf-2Yp2-GXeJioPlyg8nW6qxW-OB"
            .parse()
            .unwrap(),
        device_generation_ref: 4,
    }
}

fn genesis(kek: &VaultKek, seen: &std::cell::RefCell<Vec<Vec<u8>>>) -> KeyBackup {
    let sign = recording_signer(seen);
    build_key_backup_envelope(
        "ak:backup:01964137-0000-7000-8000-000000000001"
            .parse()
            .unwrap(),
        actor(),
        Some(DEVICE.parse().unwrap()),
        BackupKind::SecretStorage,
        "kb_1",
        "key_backup",
        kek,
        items(),
        &auth(),
        &sign,
    )
    .unwrap()
}

#[test]
fn genesis_envelope_round_trips_through_decrypt() {
    let kek = derive_vault_kek_with_salt(PASSPHRASE, &[7u8; VAULT_SALT_LEN]).unwrap();
    let seen = std::cell::RefCell::new(Vec::new());
    let envelope = genesis(&kek, &seen);

    assert_eq!(envelope.series_sequence, 0);
    assert!(envelope.supersedes_id.is_none() && envelope.supersedes_digest.is_none());
    assert_eq!(envelope.contents.len(), 2);

    let opened = decrypt_key_backup_envelope(
        &ed25519_dalek::SigningKey::from_bytes(&[42; 32]).verifying_key(),
        PASSPHRASE,
        &envelope,
    )
    .unwrap();
    assert_eq!(opened.backup_kind, BackupKind::SecretStorage);
    assert_eq!(opened.items.len(), 2);
    assert_eq!(opened.items[0].secret_key(), Some("account.state"));
    assert_eq!(opened.items[1].secret_key(), Some("mls.account"));

    // A different passphrase must fail before the AEAD, on the commitment.
    assert!(
        decrypt_key_backup_envelope(
            &ed25519_dalek::SigningKey::from_bytes(&[42; 32]).verifying_key(),
            b"wrong passphrase",
            &envelope
        )
        .is_err()
    );
}

#[test]
fn pbkdf2_envelope_uses_wire_parameters_and_commitment() {
    let kdf = KeyBackupKdf {
        name: KeyBackupKdfName::Pbkdf2,
        salt: Base64UrlString::new("AAECAwQFBgcICQoLDA0ODw").unwrap(),
        parameters: KeyBackupKdfParameters {
            memory_kib: None,
            iterations: Some(600_000),
            parallelism: None,
            digest_algorithm: Some(
                arkret_models_crypto::key_backup::KeyBackupKdfDigestAlgorithm::Sha512,
            ),
            extra: XExtensionMap::default(),
        },
        degraded_profile_reason: Some("platform_memory_hard_kdf_unavailable".to_owned()),
        extra: XExtensionMap::default(),
    };
    let kek = derive_vault_kek_from_kdf(PASSPHRASE, &kdf).unwrap();
    let seen = std::cell::RefCell::new(Vec::new());
    let envelope = genesis(&kek, &seen);
    assert!(
        decrypt_key_backup_envelope(
            &ed25519_dalek::SigningKey::from_bytes(&[42; 32]).verifying_key(),
            PASSPHRASE,
            &envelope
        )
        .is_ok()
    );
    let mut changed = envelope.clone();
    changed
        .encryption
        .kdf
        .as_mut()
        .unwrap()
        .parameters
        .iterations = Some(600_001);
    assert!(
        decrypt_key_backup_envelope(
            &ed25519_dalek::SigningKey::from_bytes(&[42; 32]).verifying_key(),
            PASSPHRASE,
            &changed
        )
        .is_err()
    );
    let mut changed = envelope;
    changed.encryption.key_commitment =
        Some(Hash::new(format!("sha256:{}", "0".repeat(64))).unwrap());
    assert!(
        decrypt_key_backup_envelope(
            &ed25519_dalek::SigningKey::from_bytes(&[42; 32]).verifying_key(),
            PASSPHRASE,
            &changed
        )
        .is_err()
    );
}

#[test]
fn contents_index_is_required_nonempty_and_closed() {
    let kek = derive_vault_kek_with_salt(PASSPHRASE, &[7u8; VAULT_SALT_LEN]).unwrap();
    let seen = std::cell::RefCell::new(Vec::new());
    let envelope = genesis(&kek, &seen);
    let wire = serde_json::to_value(&envelope).unwrap();
    assert_eq!(wire["contents"][0]["secret_key"], "account.state");
    assert!(wire["contents"][0].get("secret_version").is_none());
    assert!(serde_json::from_value::<KeyBackup>(wire.clone()).is_ok());

    let mut missing = wire.clone();
    missing.as_object_mut().unwrap().remove("contents");
    assert!(serde_json::from_value::<KeyBackup>(missing).is_err());

    let mut empty = wire.clone();
    empty["contents"] = serde_json::json!([]);
    assert!(serde_json::from_value::<KeyBackup>(empty).is_err());
    let mut empty = envelope;
    empty.contents.clear();
    assert!(empty.validate().is_err());
    assert!(empty.signing_payload_bytes().is_err());
    assert!(serde_json::to_value(&empty).is_err());

    let mut unregistered = wire.clone();
    unregistered["contents"][0]["secret_version"] = serde_json::json!(3);
    assert!(serde_json::from_value::<KeyBackup>(unregistered).is_err());

    let mut no_identity = wire;
    no_identity["contents"][0]
        .as_object_mut()
        .unwrap()
        .remove("secret_key");
    assert!(serde_json::from_value::<KeyBackup>(no_identity).is_err());
}

#[test]
fn recovery_public_key_requires_a_positive_recovery_policy_ref() {
    let kek = derive_vault_kek_with_salt(PASSPHRASE, &[7u8; VAULT_SALT_LEN]).unwrap();
    let seen = std::cell::RefCell::new(Vec::new());
    let mut envelope = genesis(&kek, &seen);
    envelope.encryption.recipient_method = KeyBackupRecipientMethod::RecoveryPublicKey;
    envelope.encryption.recipient_key_ref = Some("did:web:alice.example#backup-hpke".to_owned());
    envelope.encryption.kdf = None;
    envelope.encryption.aead.name = KeyBackupAeadName::Chacha20Poly1305;
    envelope.encryption.aead.aead_profile = None;
    envelope.encryption.aead.nonce_salt = None;
    envelope.encryption.aead.nonce = None;
    envelope.encryption.key_commitment = None;
    envelope.encryption.aead.enc = Some(Base64UrlString::new(base64url_encode([7; 32])).unwrap());
    envelope.recovery_policy_ref = None;

    assert!(
        envelope
            .validate()
            .unwrap_err()
            .to_string()
            .contains("requires recovery_policy_ref")
    );

    envelope.recovery_policy_ref = Some(arkret_models_crypto::RecoveryPolicyRef {
        policy_id: arkret_wire::PolicyId::new("ak:policy:01964137-0000-7000-8000-000000000077")
            .unwrap(),
        policy_revision: 0,
    });
    assert!(
        envelope
            .validate()
            .unwrap_err()
            .to_string()
            .contains("version must be positive")
    );

    envelope
        .recovery_policy_ref
        .as_mut()
        .unwrap()
        .policy_revision = 1;
    let wire = serde_json::to_value(&envelope).unwrap();
    assert_eq!(wire["recovery_policy_ref"]["policy_revision"], 1);
}

#[test]
fn producer_signature_covers_the_envelope_minus_its_own_signature() {
    let kek = derive_vault_kek_with_salt(PASSPHRASE, &[7u8; VAULT_SALT_LEN]).unwrap();
    let seen = std::cell::RefCell::new(Vec::new());
    let envelope = genesis(&kek, &seen);

    let signed = seen.into_inner();
    assert_eq!(signed.len(), 1, "exactly one transcript is signed");
    // Installing the real signature must not move the transcript: §7.2
    // removes `signature_proof.signature` from the signed bytes.
    assert_eq!(signed[0], envelope.signing_payload_bytes().unwrap());
    assert_ne!(
        envelope.signature_proof.signature.as_str(),
        UNSIGNED_SIGNATURE_PLACEHOLDER,
        "the placeholder must never survive into a returned envelope"
    );
    let transcript = String::from_utf8(signed[0].clone()).unwrap();
    assert!(!transcript.contains("\"signature\""));
    for key in ["ciphertext_digest", "domain_separation", "backup_kind"] {
        let mut wire = serde_json::to_value(&envelope).unwrap();
        assert!(wire.get(key).is_none());
        wire[key] = serde_json::json!("retired");
        assert!(serde_json::from_value::<KeyBackup>(wire).is_err());
    }
    let upload = envelope.upload_for_path(&envelope.backup_id).unwrap();
    let mut wire = serde_json::to_value(&upload).unwrap();
    assert!(wire.get("backup_id").is_none());
    let restored = upload.bind_path(envelope.backup_id.clone()).unwrap();
    assert_eq!(restored, envelope);
    assert_eq!(restored.signing_payload_bytes().unwrap(), signed[0]);
    wire["backup_id"] = serde_json::json!(envelope.backup_id);
    assert!(serde_json::from_value::<arkret_models_crypto::KeyBackupUpload>(wire).is_err());
    assert!(transcript.contains("\"device_authorize_event_id\""));
}

#[test]
fn aad_is_derived_from_the_envelope_and_binds_its_metadata() {
    let kek = derive_vault_kek_with_salt(PASSPHRASE, &[7u8; VAULT_SALT_LEN]).unwrap();
    let seen = std::cell::RefCell::new(Vec::new());
    let envelope = genesis(&kek, &seen);

    // The published AAD is exactly what the sealer bound.
    let aad = String::from_utf8(key_backup_aead_aad(&envelope).unwrap()).unwrap();
    assert!(aad.starts_with(r#"{"actor_id":"#));
    assert!(aad.contains(r#""schema":"ak.schema.key_backup.v1""#));
    // item_kinds is sorted bytewise, not left in contents order.
    assert!(aad.contains(r#""item_kinds":["mls_account_secret","private_account_state"]"#));

    // Every fixed AAD member is load-bearing.
    for tamper in [
        |envelope: &mut KeyBackup| envelope.backup_version = "kb_2".to_owned(),
        |envelope: &mut KeyBackup| envelope.device_id = None,
        |envelope: &mut KeyBackup| {
            envelope.contents[0].item_kind = SecretStorageItemKind::RecoveryKeyShare;
        },
    ] {
        let mut tampered = envelope.clone();
        tamper(&mut tampered);
        assert_ne!(
            key_backup_aead_aad(&tampered).unwrap(),
            key_backup_aead_aad(&envelope).unwrap()
        );
        assert!(
            decrypt_key_backup_envelope(
                &ed25519_dalek::SigningKey::from_bytes(&[42; 32]).verifying_key(),
                PASSPHRASE,
                &tampered
            )
            .is_err()
        );
    }

    // The v1 profile admits a single HKDF domain and closed AAD.
    let mut rebranded = envelope;
    rebranded.domain_separation.subdomain = "other_vault".to_owned();
    assert!(rebranded.validate().is_err());
    assert!(serde_json::to_value(&rebranded).is_err());
    assert!(
        decrypt_key_backup_envelope(
            &ed25519_dalek::SigningKey::from_bytes(&[42; 32]).verifying_key(),
            PASSPHRASE,
            &rebranded
        )
        .is_err()
    );
}

#[test]
fn auth_data_device_binding_is_enforced_before_any_secret_is_returned() {
    let kek = derive_vault_kek_with_salt(PASSPHRASE, &[7u8; VAULT_SALT_LEN]).unwrap();
    let seen = std::cell::RefCell::new(Vec::new());
    let envelope = genesis(&kek, &seen);

    let mut tampered = envelope;
    tampered.signature_proof.device_id = Some(
        "ak:device:01964137-0000-7000-8000-0000000000d2"
            .parse()
            .unwrap(),
    );
    assert!(
        decrypt_key_backup_envelope(
            &ed25519_dalek::SigningKey::from_bytes(&[42; 32]).verifying_key(),
            PASSPHRASE,
            &tampered
        )
        .is_err()
    );

    // The builder refuses the same disagreement up front.
    let sign = recording_signer(&seen);
    assert!(
        build_key_backup_envelope(
            "ak:backup:01964137-0000-7000-8000-00000000000f"
                .parse()
                .unwrap(),
            actor(),
            Some(
                "ak:device:01964137-0000-7000-8000-0000000000d2"
                    .parse()
                    .unwrap()
            ),
            BackupKind::SecretStorage,
            "kb_1",
            "key_backup",
            &kek,
            items(),
            &auth(),
            &sign,
        )
        .is_err()
    );
}

#[test]
fn ciphertext_digest_mismatch_is_rejected() {
    let kek = derive_vault_kek_with_salt(PASSPHRASE, &[7u8; VAULT_SALT_LEN]).unwrap();
    let seen = std::cell::RefCell::new(Vec::new());
    let envelope = genesis(&kek, &seen);

    let mut tampered = envelope.clone();
    tampered.ciphertext_digest = Hash::new(format!("sha256:{}", "0".repeat(64))).unwrap();
    let error = decrypt_key_backup_envelope(
        &ed25519_dalek::SigningKey::from_bytes(&[42; 32]).verifying_key(),
        PASSPHRASE,
        &tampered,
    )
    .unwrap_err();
    assert!(
        matches!(error, KeyBackupError::InvalidInput(message) if message.contains("backup ciphertext does not match its canonical SHA-256 address"))
    );

    // Rewriting both ciphertext and its digest still fails on the AEAD tag.
    let mut swapped = envelope;
    let forged = base64url_encode(b"not the sealed vault");
    swapped.ciphertext_digest =
        Hash::new(sha256_digest(base64url_decode(&forged).unwrap())).unwrap();
    swapped.ciphertext = Base64UrlString::new(forged).unwrap();
    assert!(
        decrypt_key_backup_envelope(
            &ed25519_dalek::SigningKey::from_bytes(&[42; 32]).verifying_key(),
            PASSPHRASE,
            &swapped
        )
        .is_err()
    );
}

#[test]
fn key_commitment_is_the_published_form_of_the_commitment_digest() {
    let kek = derive_vault_kek_with_salt(PASSPHRASE, &[7u8; VAULT_SALT_LEN]).unwrap();
    let seen = std::cell::RefCell::new(Vec::new());
    let envelope = genesis(&kek, &seen);
    assert_eq!(
        envelope
            .encryption
            .key_commitment
            .as_ref()
            .unwrap()
            .as_str(),
        format!(
            "sha256:{}",
            hex::encode(commitment_digest(&kek.key, BackupKind::SecretStorage))
        )
    );

    let mut tampered = envelope;
    tampered.encryption.key_commitment =
        Some(Hash::new(format!("sha256:{}", "1".repeat(64))).unwrap());
    let error = decrypt_key_backup_envelope(
        &ed25519_dalek::SigningKey::from_bytes(&[42; 32]).verifying_key(),
        PASSPHRASE,
        &tampered,
    )
    .unwrap_err();
    assert!(error.to_string().contains("untrusted_backup_signature"));
}

#[test]
fn successor_links_to_its_predecessor_transcript_and_opens() {
    let kek = derive_vault_kek_with_salt(PASSPHRASE, &[7u8; VAULT_SALT_LEN]).unwrap();
    let seen = std::cell::RefCell::new(Vec::new());
    let predecessor = genesis(&kek, &seen);

    let sign = recording_signer(&seen);
    let successor = build_key_backup_successor_envelope(
        "ak:backup:01964137-0000-7000-8000-000000000002"
            .parse()
            .unwrap(),
        &predecessor,
        Some(DEVICE.parse().unwrap()),
        "kb_2",
        &kek,
        items(),
        &auth(),
        &sign,
        Some(source_commit_ref()),
    )
    .unwrap();

    assert_eq!(successor.series_id, predecessor.series_id);
    assert_eq!(successor.series_sequence, predecessor.series_sequence + 1);
    assert_eq!(
        successor.supersedes_id.as_ref(),
        Some(&predecessor.backup_id)
    );
    assert_eq!(
        successor.supersedes_digest.as_ref().unwrap().as_str(),
        sha256_digest(predecessor.signing_payload_bytes().unwrap())
    );
    assert_eq!(
        successor.source_commit_ref.as_ref().unwrap(),
        &source_commit_ref()
    );
    assert_eq!(
        successor.domain_separation.subdomain,
        predecessor.domain_separation.subdomain
    );
    assert!(
        decrypt_key_backup_envelope(
            &ed25519_dalek::SigningKey::from_bytes(&[42; 32]).verifying_key(),
            PASSPHRASE,
            &successor
        )
        .is_ok()
    );

    let without_source = build_key_backup_successor_envelope(
        "ak:backup:01964137-0000-7000-8000-00000000000e"
            .parse()
            .unwrap(),
        &predecessor,
        Some(DEVICE.parse().unwrap()),
        "kb_2",
        &kek,
        items(),
        &auth(),
        &sign,
        None,
    )
    .unwrap();
    assert!(without_source.source_commit_ref.is_none());
    assert_eq!(
        without_source.series_sequence,
        predecessor.series_sequence + 1
    );
    assert_eq!(
        without_source.supersedes_id.as_ref(),
        Some(&predecessor.backup_id)
    );
    assert!(without_source.supersedes_digest.is_some());

    // Re-pointing the link at another envelope breaks the chain digest.
    let mut relinked = successor;
    relinked.supersedes_digest = Some(Hash::new(format!("sha256:{}", "2".repeat(64))).unwrap());
    assert_ne!(
        relinked.supersedes_digest.as_ref().unwrap().as_str(),
        sha256_digest(predecessor.signing_payload_bytes().unwrap())
    );

    // A successor may not reuse the predecessor's backup_id.
    assert!(
        build_key_backup_successor_envelope(
            predecessor.backup_id.clone(),
            &predecessor,
            Some(DEVICE.parse().unwrap()),
            "kb_2",
            &kek,
            items(),
            &auth(),
            &sign,
            Some(source_commit_ref()),
        )
        .is_err()
    );
}

#[test]
fn envelope_source_commit_ref_has_the_only_canonical_wire_shape() {
    let kek = derive_vault_kek_with_salt(PASSPHRASE, &[7u8; VAULT_SALT_LEN]).unwrap();
    let seen = std::cell::RefCell::new(Vec::new());
    let predecessor = genesis(&kek, &seen);
    let sign = recording_signer(&seen);
    let successor = build_key_backup_successor_envelope(
        "ak:backup:01964137-0000-7000-8000-000000000012"
            .parse()
            .unwrap(),
        &predecessor,
        Some(DEVICE.parse().unwrap()),
        "kb_2",
        &kek,
        items(),
        &auth(),
        &sign,
        Some(source_commit_ref()),
    )
    .unwrap();

    let canonical = serde_json::to_value(&successor).unwrap();
    assert!(canonical.get("source_ref").is_none());
    assert_eq!(
        canonical["source_commit_ref"],
        json!({
            "stream_commit_id": source_commit_ref().stream_commit_id,
            "device_generation": 4
        })
    );

    let mut alias = canonical.clone();
    let source = alias
        .as_object_mut()
        .unwrap()
        .remove("source_commit_ref")
        .unwrap();
    alias
        .as_object_mut()
        .unwrap()
        .insert("source_ref".to_owned(), source);
    assert!(serde_json::from_value::<KeyBackup>(alias).is_err());

    let mut full_committed_ref = canonical.clone();
    full_committed_ref["source_commit_ref"] = json!({
        "committed_event_ref": {
            "event_id": AUTHORIZE_EVENT,
            "commit_id": source_commit_ref().stream_commit_id,
            "stream_ref": {
                "kind": "realm",
                "realm_id": arkret_wire::RealmId::from_event_id(
                    &AUTHORIZE_EVENT.parse::<EventId>().unwrap()
                )
            },
            "stream_position": 7
        },
        "device_generation": 4
    });
    assert!(serde_json::from_value::<KeyBackup>(full_committed_ref).is_err());

    let mut string_generation = canonical;
    string_generation["source_commit_ref"]["device_generation"] = json!("4");
    assert!(serde_json::from_value::<KeyBackup>(string_generation).is_err());

    let mut zero_generation = successor;
    zero_generation
        .source_commit_ref
        .as_mut()
        .unwrap()
        .device_generation_ref = 0;
    assert!(zero_generation.validate().is_err());
}

#[test]
fn custom_aad_extensions_are_rejected_before_signing() {
    let kek = derive_vault_kek_with_salt(PASSPHRASE, &[7u8; VAULT_SALT_LEN]).unwrap();
    let seen = std::cell::RefCell::new(Vec::new());
    let sign = recording_signer(&seen);
    let mut extensions = XExtensionMap::default();
    extensions
        .insert("x_vault_profile".to_owned(), serde_json::json!("household"))
        .unwrap();

    let attempted = build_key_backup_envelope_with_extensions(
        "ak:backup:01964137-0000-7000-8000-000000000003"
            .parse()
            .unwrap(),
        actor(),
        Some(DEVICE.parse().unwrap()),
        BackupKind::SecretStorage,
        "kb_1",
        "key_backup",
        extensions,
        &kek,
        items(),
        &auth(),
        &sign,
        Some(source_commit_ref()),
    );
    assert!(attempted.is_err());
    assert!(seen.borrow().is_empty());
}

#[test]
fn empty_item_set_is_refused() {
    let kek = derive_vault_kek_with_salt(PASSPHRASE, &[7u8; VAULT_SALT_LEN]).unwrap();
    let seen = std::cell::RefCell::new(Vec::new());
    let sign = recording_signer(&seen);
    assert!(
        build_key_backup_envelope(
            "ak:backup:01964137-0000-7000-8000-000000000004"
                .parse()
                .unwrap(),
            actor(),
            Some(DEVICE.parse().unwrap()),
            BackupKind::SecretStorage,
            "kb_1",
            "key_backup",
            &kek,
            Vec::new(),
            &auth(),
            &sign,
        )
        .is_err()
    );
}
