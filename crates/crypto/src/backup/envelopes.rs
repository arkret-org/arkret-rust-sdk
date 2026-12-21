use super::*;

pub fn commitment_digest(root: &[u8; VAULT_KDF_OUTPUT_LEN], backup_kind: BackupKind) -> Vec<u8> {
    let key = derive_subkey(root, backup_kind.hkdf_info("commitment").as_bytes());
    let digest = arkret_canonical::canonical::sha256_bytes(key.as_slice()).to_vec();
    digest
}

/// The wire form of [`commitment_digest`]: the value an envelope carries in
/// `encryption.key_commitment`. Producer and opener derive it from the same
/// helper so the published commitment is exactly the digest this module
/// computes, never a second, separately-hashed encoding of it.
pub fn key_commitment_value(
    root: &[u8; VAULT_KDF_OUTPUT_LEN],
    backup_kind: BackupKind,
) -> Result<Hash> {
    Hash::new(format!(
        "sha256:{}",
        hex::encode(commitment_digest(root, backup_kind))
    ))
    .map_err(|error| KeyBackupError::InvalidInput(format!("key commitment digest: {error}")))
}

/// Closed device authorization for a key-backup envelope. The producing device
/// is fixed before the envelope is sealed; `KeyBackup::validate` re-checks that
/// the top-level `device_id`, when present, names this same device.
#[derive(Clone, Debug)]
pub struct KeyBackupAuthorizationBinding {
    pub device_id: DeviceId,
    pub verification_method: DidUrl,
    pub signature_algorithm: KeyBackupSignatureAlgorithm,
    pub device_authorize_event_id: EventId,
}

/// Raw detached signer over the §7.2 envelope transcript
/// (`RFC8785_JCS(envelope minus signature_proof.signature)`). The caller owns key
/// custody; this module owns the bytes that get signed.
pub type KeyBackupSignFn<'a> = &'a dyn Fn(&[u8]) -> Result<Vec<u8>>;

/// Occupies `signature_proof.signature` while the envelope's own signing transcript
/// is computed. §7.2 removes that member from the transcript, so this value can
/// never reach the signed bytes, and it is replaced by the producer signature
/// before any envelope leaves this module.
pub(super) const UNSIGNED_SIGNATURE_PLACEHOLDER: &str = "AA";

pub(super) fn item_kind_wire(kind: SecretStorageItemKind) -> Result<String> {
    serde_json::to_value(kind)
        .ok()
        .and_then(|value| value.as_str().map(str::to_owned))
        .ok_or_else(|| {
            KeyBackupError::Canonical(
                "secret storage item_kind does not serialize to a wire string".to_owned(),
            )
        })
}

pub(super) fn base64url_field(value: &str) -> Result<Base64UrlString> {
    Base64UrlString::new(value.to_owned())
        .map_err(|error| KeyBackupError::Encoding(format!("base64url field: {error}")))
}

/// Rebuild the exact [`VaultBinding`] an envelope was sealed under, from the
/// envelope alone. Every AAD input is read back off the wire object, so an
/// opener can never bind different metadata than the sealer published.
pub(super) fn vault_binding_from_envelope(envelope: &KeyBackup) -> Result<VaultBinding> {
    Ok(VaultBinding {
        backup_id: envelope.backup_id.clone(),
        subdomain: envelope.domain_separation.subdomain.clone(),
        actor_id: envelope.actor_id.clone(),
        device_id: envelope.device_id.clone(),
        backup_kind: envelope.backup_kind,
        backup_version: envelope.backup_version.clone(),
        created_at: envelope.created_at,
        item_kinds: envelope
            .contents
            .iter()
            .map(|index| item_kind_wire(index.item_kind))
            .collect::<Result<Vec<_>>>()?,
        recipient_method: envelope.encryption.recipient_method,
        recipient_key_ref: envelope.encryption.recipient_key_ref.clone(),
        aead_aad_extensions: envelope.domain_separation.aead_aad_extensions.clone(),
    })
}

/// The sole §7.2 AEAD/HPKE additional authenticated data for a typed
/// key-backup envelope.
///
/// Fixed members are derived from the envelope, never accepted from a caller
/// list; `contents[].item_kind` is sorted bytewise and deduplicated, and only
/// the closed `x_*` extension map may add members.
pub fn key_backup_aead_aad(envelope: &KeyBackup) -> Result<Vec<u8>> {
    let binding = vault_binding_from_envelope(envelope)?;
    match &envelope.authorization_binding {
        Some(auth) => native_key_backup_aead_aad(&binding, auth),
        None => recovery_key_backup_aad(&binding, &envelope.contents),
    }
}

pub(crate) fn recovery_key_backup_aad(
    binding: &VaultBinding,
    contents: &[SecretStorageContentIndex],
) -> Result<Vec<u8>> {
    let [item] = contents else {
        return binding.aad();
    };
    if item.item_kind != SecretStorageItemKind::CallCaptureSegmentKey {
        return binding.aad();
    }
    let mut aad: Value = serde_json::from_slice(&binding.aad()?)
        .map_err(|e| KeyBackupError::Canonical(e.to_string()))?;
    aad.as_object_mut()
        .ok_or_else(|| KeyBackupError::Canonical("invalid capture AAD".into()))?
        .insert(
            "capture_segment".into(),
            serde_json::to_value(item).map_err(|e| KeyBackupError::Canonical(e.to_string()))?,
        );
    canonical_json_bytes(&aad).map_err(|e| KeyBackupError::Canonical(e.to_string()))
}

/// Native AAD adds the exact public accepted binding to the unchanged v1 base.
pub fn native_key_backup_aead_aad(
    binding: &VaultBinding,
    auth: &arkret_models_crypto::RealmActorBackupAuthorizationBinding,
) -> Result<Vec<u8>> {
    auth.validate()
        .map_err(|e| KeyBackupError::Canonical(e.to_string()))?;
    let mut aad: Value = serde_json::from_slice(&binding.aad()?)
        .map_err(|e| KeyBackupError::Canonical(e.to_string()))?;
    aad.as_object_mut()
        .ok_or_else(|| KeyBackupError::Canonical("invalid native backup AAD".into()))?
        .insert(
            "authorization_binding".into(),
            serde_json::to_value(auth).map_err(|e| KeyBackupError::Canonical(e.to_string()))?,
        );
    canonical_json_bytes(&aad).map_err(|e| KeyBackupError::Canonical(e.to_string()))
}

/// Authenticate with the producer key obtained from the accepted historical authorization.
pub fn verify_key_backup_signature(
    trusted_key: &ed25519_dalek::VerifyingKey,
    envelope: &KeyBackup,
) -> Result<()> {
    envelope
        .validate()
        .map_err(|err| KeyBackupError::InvalidInput(err.to_string()))?;
    let raw = base64url_decode(envelope.signature_proof.signature.as_str())
        .map_err(|err| KeyBackupError::Encoding(err.to_string()))?;
    let signature = ed25519_dalek::Signature::from_slice(&raw)
        .map_err(|err| KeyBackupError::InvalidInput(err.to_string()))?;
    let transcript = envelope
        .signing_payload_bytes()
        .map_err(|err| KeyBackupError::Canonical(err.to_string()))?;
    arkret_signatures::native_ed25519_key(&trusted_key.to_bytes())
        .map_err(|_| KeyBackupError::InvalidInput("untrusted_backup_signature".into()))?
        .verify_strict(&transcript, &signature)
        .map_err(|_| {
            KeyBackupError::InvalidInput(
                "untrusted_backup_signature: signature does not verify".into(),
            )
        })
}

/// Open a `passphrase_kdf` envelope and return its typed plaintext keybag.
///
/// Every producer/receiver invariant this module owns is enforced before any
/// secret is returned: envelope shape, recipient method, KDF and AEAD profile,
/// `ciphertext_digest`, key commitment, deterministic nonce, the §7.2 AAD, the
/// AEAD tag, and finally that the decrypted keybag matches the public
/// `contents` index it was published with.
pub fn decrypt_key_backup_envelope(
    trusted_key: &ed25519_dalek::VerifyingKey,
    passphrase: &[u8],
    envelope: &KeyBackup,
) -> Result<KeyBackupPlaintext> {
    verify_key_backup_signature(trusted_key, envelope)?;
    let plaintext = decrypt_key_backup_envelope_bytes(passphrase, envelope)?;
    let keybag = serde_json::from_slice::<KeyBackupPlaintext>(&plaintext).map_err(|error| {
        KeyBackupError::Encoding(format!(
            "decrypted key backup is not ak.schema.key_backup_plaintext.v1: {error}"
        ))
    })?;
    if keybag.schema != arkret_wire::SchemaId::KeyBackupPlaintextV1
        || keybag.backup_id != envelope.backup_id
        || keybag.backup_kind != envelope.backup_kind
        || keybag.series_id != envelope.series_id
        || keybag.series_sequence != envelope.series_sequence
    {
        return Err(KeyBackupError::InvalidInput(
            "decrypted keybag identity or series coordinates differ from its envelope".to_owned(),
        ));
    }
    keybag
        .validate_against(&envelope.contents)
        .map_err(|error| KeyBackupError::InvalidInput(error.to_string()))?;
    Ok(keybag)
}

pub(super) fn decrypt_key_backup_envelope_bytes(
    passphrase: &[u8],
    envelope: &KeyBackup,
) -> Result<Zeroizing<Vec<u8>>> {
    envelope
        .validate()
        .map_err(|error| KeyBackupError::InvalidInput(error.to_string()))?;
    if envelope.encryption.recipient_method != KeyBackupRecipientMethod::PassphraseKdf {
        return Err(KeyBackupError::InvalidInput(
            "key backup is not a passphrase_kdf envelope".to_owned(),
        ));
    }
    let kdf = envelope.encryption.kdf.as_ref().ok_or_else(|| {
        KeyBackupError::InvalidInput("passphrase_kdf envelope is missing kdf".to_owned())
    })?;
    if envelope.encryption.aead.name != KeyBackupAeadName::Xchacha20Poly1305 {
        return Err(KeyBackupError::InvalidInput(
            "passphrase_kdf envelopes use the XChaCha20-Poly1305 AEAD profile".to_owned(),
        ));
    }
    let nonce =
        envelope.encryption.aead.nonce.as_ref().ok_or_else(|| {
            KeyBackupError::InvalidInput("key backup is missing nonce".to_owned())
        })?;
    let nonce_salt = envelope
        .encryption
        .aead
        .nonce_salt
        .as_ref()
        .ok_or_else(|| {
            KeyBackupError::InvalidInput("key backup is missing nonce_salt".to_owned())
        })?;

    let ciphertext_bytes = base64url_decode(envelope.ciphertext.as_str())
        .map_err(|error| KeyBackupError::Encoding(format!("ciphertext base64: {error}")))?;
    if sha256_digest(&ciphertext_bytes) != envelope.ciphertext_digest.as_str() {
        return Err(KeyBackupError::InvalidInput(
            "key backup ciphertext_digest mismatch".to_owned(),
        ));
    }

    let kek = derive_vault_kek_from_kdf(passphrase, kdf)?;
    let expected_commitment = key_commitment_value(&kek.key, envelope.backup_kind)?;
    if !envelope
        .encryption
        .key_commitment
        .as_ref()
        .is_some_and(|commitment| {
            bool::from(
                commitment
                    .as_str()
                    .as_bytes()
                    .ct_eq(expected_commitment.as_str().as_bytes()),
            )
        })
    {
        return Err(KeyBackupError::InvalidInput(
            "key backup key_commitment mismatch".to_owned(),
        ));
    }

    decrypt_vault_with_root(
        &kek.key,
        &vault_binding_from_envelope(envelope)?,
        nonce.as_str(),
        nonce_salt.as_str(),
        envelope.ciphertext.as_str(),
    )
}

/// Build and sign a genesis `passphrase_kdf` envelope from closed plaintext
/// items.
///
/// The SDK derives the public `contents` index and the canonical
/// `ak.schema.key_backup_plaintext.v1` keybag from the same values, so
/// caller-controlled metadata can never drift from what was actually sealed.
#[allow(clippy::too_many_arguments)]
pub fn build_key_backup_envelope(
    backup_id: BackupId,
    actor_id: ActorId,
    device_id: Option<DeviceId>,
    backup_kind: BackupKind,
    backup_version: &str,
    subdomain: &str,
    kek: &VaultKek,
    items: Vec<SecretStorageSecret>,
    auth: &KeyBackupAuthorizationBinding,
    sign: KeyBackupSignFn<'_>,
) -> Result<KeyBackup> {
    build_key_backup_envelope_with_extensions(
        backup_id,
        actor_id,
        device_id,
        backup_kind,
        backup_version,
        subdomain,
        XExtensionMap::default(),
        kek,
        items,
        auth,
        sign,
        None,
    )
}

/// Build and sign a genesis envelope whose AAD additionally covers the closed
/// `x_*` extension map. Fixed AAD members stay SDK-derived and cannot be
/// overridden or shadowed by an extension.
#[allow(clippy::too_many_arguments)]
pub fn build_key_backup_envelope_with_extensions(
    backup_id: BackupId,
    actor_id: ActorId,
    device_id: Option<DeviceId>,
    backup_kind: BackupKind,
    backup_version: &str,
    subdomain: &str,
    aead_aad_extensions: XExtensionMap,
    kek: &VaultKek,
    items: Vec<SecretStorageSecret>,
    auth: &KeyBackupAuthorizationBinding,
    sign: KeyBackupSignFn<'_>,
    source_commit_ref: Option<KeyBackupSourceCommitRef>,
) -> Result<KeyBackup> {
    let series_id = BackupSeriesId::new(arkret_wire::new_prefixed_uuid7("ak:backup_series:"))
        .map_err(|error| {
            KeyBackupError::InvalidInput(format!("failed to mint backup_series id: {error}"))
        })?;
    build_key_backup_envelope_in_series(
        backup_id,
        actor_id,
        device_id,
        backup_kind,
        backup_version,
        subdomain,
        aead_aad_extensions,
        kek,
        items,
        auth,
        sign,
        series_id,
        0,
        None,
        None,
        source_commit_ref,
    )
}

/// Build and sign the next envelope of an existing series.
///
/// The successor inherits actor, class, subdomain, extension map and series
/// from `predecessor`, increments `series_sequence`, and binds the predecessor by
/// both `backup_id` and the digest of the predecessor's own §7.2 signing
/// transcript — so a successor cannot be re-pointed at a different prior
/// envelope without breaking the chain.
#[allow(clippy::too_many_arguments)]
pub fn build_key_backup_successor_envelope(
    backup_id: BackupId,
    predecessor: &KeyBackup,
    device_id: Option<DeviceId>,
    backup_version: &str,
    kek: &VaultKek,
    items: Vec<SecretStorageSecret>,
    auth: &KeyBackupAuthorizationBinding,
    sign: KeyBackupSignFn<'_>,
    source_commit_ref: Option<KeyBackupSourceCommitRef>,
) -> Result<KeyBackup> {
    if backup_id == predecessor.backup_id {
        return Err(KeyBackupError::InvalidInput(
            "successor backup_id must differ from predecessor".to_owned(),
        ));
    }
    if source_commit_ref
        .as_ref()
        .is_some_and(|source| source.device_generation_ref == 0)
    {
        return Err(KeyBackupError::InvalidInput(
            "successor source_commit_ref.device_generation_ref must be positive".to_owned(),
        ));
    }
    let series_sequence = predecessor.series_sequence.checked_add(1).ok_or_else(|| {
        KeyBackupError::InvalidInput("successor series_sequence overflow".to_owned())
    })?;
    let supersedes_digest = key_backup_supersedes_digest(predecessor)?;
    build_key_backup_envelope_in_series(
        backup_id,
        predecessor.actor_id.clone(),
        device_id,
        predecessor.backup_kind,
        backup_version,
        &predecessor.domain_separation.subdomain,
        predecessor.domain_separation.aead_aad_extensions.clone(),
        kek,
        items,
        auth,
        sign,
        predecessor.series_id.clone(),
        series_sequence,
        Some(predecessor.backup_id.clone()),
        Some(supersedes_digest),
        source_commit_ref,
    )
}

/// Digest of the predecessor's §7.2 signing transcript. Using the transcript
/// itself — rather than an ad-hoc projection — means `supersedes_digest`
/// covers exactly the bytes the predecessor's producing device signed.
pub(super) fn key_backup_supersedes_digest(predecessor: &KeyBackup) -> Result<Hash> {
    let transcript = predecessor.signing_payload_bytes().map_err(|error| {
        KeyBackupError::Canonical(format!("predecessor key backup transcript: {error}"))
    })?;
    Hash::new(sha256_digest(&transcript)).map_err(|error| {
        KeyBackupError::Canonical(format!("predecessor key backup digest: {error}"))
    })
}

#[allow(clippy::too_many_arguments)]
pub(super) fn build_key_backup_envelope_in_series(
    backup_id: BackupId,
    actor_id: ActorId,
    device_id: Option<DeviceId>,
    backup_kind: BackupKind,
    backup_version: &str,
    subdomain: &str,
    aead_aad_extensions: XExtensionMap,
    kek: &VaultKek,
    items: Vec<SecretStorageSecret>,
    auth: &KeyBackupAuthorizationBinding,
    sign: KeyBackupSignFn<'_>,
    series_id: BackupSeriesId,
    series_sequence: u64,
    supersedes_id: Option<BackupId>,
    supersedes_digest: Option<Hash>,
    source_commit_ref: Option<KeyBackupSourceCommitRef>,
) -> Result<KeyBackup> {
    if source_commit_ref
        .as_ref()
        .is_some_and(|source| source.device_generation_ref == 0)
    {
        return Err(KeyBackupError::InvalidInput(
            "source_commit_ref.device_generation_ref must be positive".to_owned(),
        ));
    }
    if items.is_empty() {
        return Err(KeyBackupError::InvalidInput(
            "key backup plaintext items must not be empty".to_owned(),
        ));
    }
    if device_id.as_ref().is_some_and(|id| id != &auth.device_id) {
        return Err(KeyBackupError::InvalidInput(
            "key backup device_id must name the signing device".to_owned(),
        ));
    }
    let domain_separation = KeyBackupDomainSeparation {
        subdomain: subdomain.to_owned(),
        aead_aad_extensions,
    };
    domain_separation
        .validate()
        .map_err(|error| KeyBackupError::InvalidInput(error.to_string()))?;

    let contents = items
        .iter()
        .map(|item| {
            item.validate()
                .map_err(|error| KeyBackupError::InvalidInput(error.to_string()))?;
            Ok(SecretStorageContentIndex {
                item_kind: item.item_kind,
                secret_id: Some(item.secret_id.clone()),
                key_ref: item
                    .core_key_ref()
                    .map_err(|error| KeyBackupError::InvalidInput(error.to_string()))?,
                capture_segment: None,
                root_context: None,
                root_ref: None,
            })
        })
        .collect::<Result<Vec<_>>>()?;
    let plaintext = KeyBackupPlaintext {
        schema: arkret_wire::SchemaId::KeyBackupPlaintextV1,
        backup_id: backup_id.clone(),
        backup_kind,
        series_id: series_id.clone(),
        series_sequence,
        items: items.into_iter().map(Into::into).collect(),
        extra: XExtensionMap::default(),
    };
    plaintext
        .validate_against(&contents)
        .map_err(|error| KeyBackupError::InvalidInput(error.to_string()))?;
    let plaintext_bytes =
        Zeroizing::new(canonical_json_bytes(&plaintext).map_err(|error| {
            KeyBackupError::Canonical(format!("key backup plaintext: {error}"))
        })?);

    // Truncate to the canonical timestamp resolution so the AAD binding
    // round-trips byte-for-byte through the persisted `created_at`.
    let created_at = normalize_timestamp_canonical(Timestamp::now());
    let binding = VaultBinding {
        backup_id: backup_id.clone(),
        subdomain: domain_separation.subdomain.clone(),
        actor_id: actor_id.clone(),
        device_id: device_id.clone(),
        backup_kind,
        backup_version: backup_version.to_owned(),
        created_at,
        item_kinds: contents
            .iter()
            .map(|index| item_kind_wire(index.item_kind))
            .collect::<Result<Vec<_>>>()?,
        recipient_method: KeyBackupRecipientMethod::PassphraseKdf,
        recipient_key_ref: None,
        aead_aad_extensions: domain_separation.aead_aad_extensions.clone(),
    };
    let ciphertext = encrypt_vault(kek, &binding, &plaintext_bytes)?;

    let encryption = KeyBackupEncryption {
        recipient_method: KeyBackupRecipientMethod::PassphraseKdf,
        recipient_key_ref: None,
        // The HPKE suite selector applies only to recipient_method =
        // recovery_public_key, so the symmetric path omits it.
        hpke_suite: None,
        kdf: Some(KeyBackupKdf {
            name: kek.kdf_name,
            salt: base64url_field(&ciphertext.salt_b64)?,
            parameters: KeyBackupKdfParameters {
                memory_kib: (kek.kdf_name == KeyBackupKdfName::Argon2id)
                    .then_some(u64::from(kek.m_kib)),
                iterations: Some(u64::from(kek.t)),
                parallelism: (kek.kdf_name == KeyBackupKdfName::Argon2id)
                    .then_some(u64::from(kek.p)),
                digest_algorithm: kek.digest_algorithm,
                extra: XExtensionMap::default(),
            },
            degraded_profile_reason: kek.degraded_profile_reason.clone(),
            extra: XExtensionMap::default(),
        }),
        aead: KeyBackupAead {
            name: KeyBackupAeadName::Xchacha20Poly1305,
            aead_profile: Some(arkret_wire::AEAD_PROFILE_XCHACHA20_POLY1305_V1.to_owned()),
            nonce_salt: Some(base64url_field(&ciphertext.nonce_salt_b64)?),
            nonce: Some(base64url_field(&ciphertext.nonce_b64)?),
            enc: None,
            extra: XExtensionMap::default(),
        },
        key_commitment: Some(key_commitment_value(&kek.key, backup_kind)?),
        extra: XExtensionMap::default(),
    };

    let mut envelope = KeyBackup {
        backup_id,
        actor_id,
        device_id,
        backup_kind,
        secret_storage_mixed: None,
        backup_version: backup_version.to_owned(),
        created_at,
        updated_at: None,
        expires_at: None,
        encryption,
        domain_separation,
        contents,
        ciphertext: base64url_field(&ciphertext.ciphertext_base64url)?,
        ciphertext_digest: Hash::new(ciphertext.digest_sha256).map_err(|error| {
            KeyBackupError::Canonical(format!("key backup ciphertext digest: {error}"))
        })?,
        plaintext_commitment: None,
        signature_proof: KeyBackupSignatureProof {
            device_id: Some(auth.device_id.clone()),
            verification_method: auth.verification_method.clone(),
            signature_algorithm: auth.signature_algorithm,
            signature: base64url_field(UNSIGNED_SIGNATURE_PLACEHOLDER)?,
            device_authorize_event_id: Some(auth.device_authorize_event_id.clone()),
            agent_authorization_event_ref: None,
        },
        retention: None,
        series_id,
        series_sequence,
        supersedes_id,
        supersedes_digest,
        source_commit_ref,
        recovery_policy_ref: None,
        authorization_binding: None,
        extra: XExtensionMap::default(),
    };

    let transcript = envelope.signing_payload_bytes().map_err(|error| {
        KeyBackupError::Canonical(format!("key backup signing transcript: {error}"))
    })?;
    let signature = sign(&transcript)?;
    if signature.is_empty() {
        return Err(KeyBackupError::InvalidInput(
            "key backup producer signature must not be empty".to_owned(),
        ));
    }
    envelope.signature_proof.signature = base64url_field(&base64url_encode(&signature))?;
    envelope
        .validate()
        .map_err(|error| KeyBackupError::InvalidInput(error.to_string()))?;
    Ok(envelope)
}
