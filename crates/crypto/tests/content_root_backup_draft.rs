#![cfg(all(
    feature = "content-history",
    feature = "backup",
    feature = "identity-root"
))]

//! Crypto construction only. The frozen metadata does not establish native
//! writer authority, recipient-policy acceptance or physical storage.

use arkret_canonical::base64url_decode;
use arkret_crypto::backup::KeyBackupAuthorizationBinding;
use arkret_crypto::content_history::{
    ContentRootBackupAuthor, ContentRootBackupDraft, content_root_backup_info,
    open_content_root_backup,
};
use arkret_models_crypto::{
    ContentRootBackupEntry, KeyBackup, KeyBackupPlaintext, SecretStorageEntry,
};
use arkret_schema_conformance::spec_json_artifact;
use ed25519_dalek::{Signer as _, Verifier as _};

struct Fixture {
    draft: ContentRootBackupDraft,
    roots: Vec<ContentRootBackupEntry>,
    public: Vec<u8>,
    private: Vec<u8>,
    signing: ed25519_dalek::SigningKey,
    bag: KeyBackupPlaintext,
    info: Vec<u8>,
}

fn fixture() -> Fixture {
    let f = spec_json_artifact("fixtures/content-history-fixture.json").unwrap();
    let envelope: KeyBackup = serde_json::from_value(f["root_backup"]["envelope"].clone()).unwrap();
    let bag: KeyBackupPlaintext =
        serde_json::from_value(f["root_backup"]["plaintext"].clone()).unwrap();
    let roots = bag
        .items
        .iter()
        .map(|item| {
            let SecretStorageEntry::ContentRoot(root) = item else {
                panic!("formal root block")
            };
            root.clone()
        })
        .collect();
    let material = arkret_crypto::identity_root::derive_identity_recovery_key_material_from_bip39(
        f["hpke_grant"]["mnemonic"].as_str().unwrap(),
        "",
        1,
    )
    .unwrap();
    let public = material.backup_hpke_public_key.to_vec();
    let signing = ed25519_dalek::SigningKey::from_bytes(
        &hex::decode(f["kat"]["signing_seed_hex"].as_str().unwrap())
            .unwrap()
            .try_into()
            .unwrap(),
    );
    let draft = ContentRootBackupDraft {
        backup_id: envelope.backup_id,
        actor_id: envelope.actor_id,
        created_at: envelope.created_at,
        expires_at: envelope.expires_at.flatten(),
        author: ContentRootBackupAuthor::Device {
            binding: KeyBackupAuthorizationBinding {
                device_id: envelope.signature_proof.device_id.unwrap(),
                verification_method: envelope.signature_proof.verification_method,
                signature_algorithm: envelope.signature_proof.signature_algorithm,
                device_authorize_event_id: envelope
                    .signature_proof
                    .device_authorize_event_id
                    .unwrap(),
            },
            source: envelope.source_commit_ref.unwrap(),
        },
        recipient_key_ref: envelope.encryption.recipient_key_ref.unwrap(),
        recovery_policy_ref: envelope.recovery_policy_ref.unwrap(),
        domain_separation: envelope.domain_separation,
        series_id: envelope.series_id,
        series_sequence: envelope.series_sequence,
        supersedes: envelope.supersedes_id.zip(envelope.supersedes_digest),
        custody: envelope
            .custodian_actor_id
            .zip(envelope.custody_authorization_ref),
    };
    Fixture {
        draft,
        roots,
        public,
        private: material.backup_hpke_derived_private_key.to_vec(),
        signing,
        bag,
        info: hex::decode(f["root_backup"]["info_hex"].as_str().unwrap()).unwrap(),
    }
}

#[test]
fn fresh_root_block_signs_only_the_real_ciphertext_and_opens_the_complete_frozen_bag() {
    let f = fixture();
    let mut signed = Vec::new();
    let envelope = f
        .draft
        .seal(f.roots, &f.public, |bytes| {
            let value: serde_json::Value = serde_json::from_slice(bytes).unwrap();
            assert!(value["signature_proof"].get("signature").is_none());
            assert_eq!(
                base64url_decode(value["encryption"]["aead"]["enc"].as_str().unwrap())
                    .unwrap()
                    .len(),
                32
            );
            let ciphertext = base64url_decode(value["ciphertext"].as_str().unwrap()).unwrap();
            assert_eq!(
                value["ciphertext_digest"],
                arkret_canonical::sha256_digest(&ciphertext)
            );
            signed = bytes.to_vec();
            Ok(f.signing.sign(bytes).to_bytes().to_vec())
        })
        .unwrap();
    assert_eq!(signed, envelope.signing_payload_bytes().unwrap());
    assert_eq!(content_root_backup_info(&envelope).unwrap(), f.info);
    let bag = open_content_root_backup(&envelope, &f.private, |bytes, proof| {
        let signature =
            ed25519_dalek::Signature::from_slice(&base64url_decode(proof.signature.as_str())?)
                .unwrap();
        f.signing
            .verifying_key()
            .verify(bytes, &signature)
            .map_err(|e| arkret_crypto::Error::Crypto(e.to_string()))
    })
    .unwrap();
    assert_eq!(
        serde_json::to_value(bag).unwrap(),
        serde_json::to_value(f.bag).unwrap()
    );
    assert!(open_content_root_backup(&envelope, &[9; 32], |_, _| Ok(())).is_err());
}

#[test]
fn compacted_successor_and_rotated_recipient_get_independent_encapsulations() {
    use arkret_models_crypto::ContentRootSecret;
    let f = fixture();
    let seal =
        |draft: ContentRootBackupDraft, roots: Vec<ContentRootBackupEntry>, recipient: &[u8]| {
            draft
                .seal(roots, recipient, |bytes| {
                    Ok(f.signing.sign(bytes).to_bytes().to_vec())
                })
                .unwrap()
        };
    let verify = |bytes: &[u8], proof: &arkret_models_crypto::KeyBackupSignatureProof| {
        let signature =
            ed25519_dalek::Signature::from_slice(&base64url_decode(proof.signature.as_str())?)
                .map_err(|e| arkret_crypto::Error::Crypto(e.to_string()))?;
        f.signing
            .verifying_key()
            .verify(bytes, &signature)
            .map_err(|e| arkret_crypto::Error::Crypto(e.to_string()))
    };
    let original = seal(f.draft.clone(), f.roots.clone(), &f.public);
    let mut fresh = f.roots[0].clone();
    fresh.secret_id = "next_epoch".into();
    fresh.root_context.epoch += 1;
    fresh.root_context.group_state_ref =
        arkret_wire::EventId::from_digest(arkret_canonical::DigestSuite::Sha256, [37; 32]);
    fresh.root_base64url = ContentRootSecret::new([41; 32]);
    fresh.root_ref = arkret_crypto::content_history::content_root_ref(
        &fresh.root_base64url,
        &fresh.root_context,
    )
    .unwrap();
    let mut roots = f.roots.clone();
    roots.push(fresh);
    let mut draft = f.draft;
    draft.backup_id =
        arkret_wire::BackupId::new("ak:backup:019a0000-0000-7000-8000-000000000002").unwrap();
    draft.series_sequence = 1;
    draft.supersedes = Some((
        original.backup_id.clone(),
        arkret_wire::Hash::new(arkret_canonical::sha256_digest(
            original.signing_payload_bytes().unwrap(),
        ))
        .unwrap(),
    ));
    let compacted = seal(draft.clone(), roots.clone(), &f.public);
    let expected = open_content_root_backup(&compacted, &f.private, verify).unwrap();
    assert_eq!(expected.items.len(), roots.len());
    let repeated_seal = seal(draft.clone(), roots.clone(), &f.public);
    assert_ne!(
        compacted.encryption.aead.enc,
        repeated_seal.encryption.aead.enc
    );
    assert_ne!(compacted.ciphertext, repeated_seal.ciphertext);
    assert_ne!(original.encryption.aead.enc, compacted.encryption.aead.enc);
    assert!(
        open_content_root_backup(&compacted, f.roots[0].root_base64url.expose(), verify).is_err()
    );
    assert!(open_content_root_backup(&compacted, &f.signing.to_bytes(), verify).is_err());

    let new_recipient = arkret_crypto::hpke::generate_x25519_keypair().unwrap();
    let multikey = arkret_crypto::identity_root::x25519_public_multikey(new_recipient.public_key());
    draft.backup_id =
        arkret_wire::BackupId::new("ak:backup:019a0000-0000-7000-8000-000000000003").unwrap();
    draft.series_sequence = 2;
    draft.supersedes = Some((
        compacted.backup_id.clone(),
        arkret_wire::Hash::new(arkret_canonical::sha256_digest(
            compacted.signing_payload_bytes().unwrap(),
        ))
        .unwrap(),
    ));
    draft.recipient_key_ref = format!("did:key:{multikey}#{multikey}");
    draft.recovery_policy_ref.policy_revision += 1;
    let rotated = seal(draft, roots, new_recipient.public_key());
    assert_ne!(compacted.encryption.aead.enc, rotated.encryption.aead.enc);
    assert!(open_content_root_backup(&rotated, &f.private, verify).is_err());
    let opened = open_content_root_backup(&rotated, new_recipient.private_key(), verify).unwrap();
    assert!(
        arkret_canonical::canonical_json_bytes(&opened.items).unwrap()
            == arkret_canonical::canonical_json_bytes(&expected.items).unwrap()
    );
}

#[test]
fn bad_root_or_series_never_reaches_the_signer() {
    let f = fixture();
    let mut wrong = f.roots.clone();
    wrong[0].root_ref =
        arkret_wire::Hash::new(arkret_canonical::sha256_digest(b"other-root")).unwrap();
    assert!(
        f.draft
            .clone()
            .seal(wrong, &f.public, |_| panic!("invalid root reached signer"))
            .is_err()
    );
    let mut duplicate = f.roots.clone();
    duplicate.push(f.roots[0].clone());
    assert!(
        f.draft
            .clone()
            .seal(duplicate, &f.public, |_| panic!("duplicate reached signer"))
            .is_err()
    );
    let mut invalid_series = f.draft;
    invalid_series.series_sequence = 0;
    invalid_series.supersedes = Some((
        invalid_series.backup_id.clone(),
        arkret_wire::Hash::new(arkret_canonical::sha256_digest(b"previous")).unwrap(),
    ));
    assert!(
        invalid_series
            .seal(f.roots, &f.public, |_| panic!(
                "invalid series reached signer"
            ))
            .is_err()
    );
}

#[test]
fn short_signature_and_agent_without_custody_cannot_form_an_envelope() {
    let f = fixture();
    assert!(
        f.draft
            .clone()
            .seal(f.roots.clone(), &f.public, |_| Ok(vec![1]))
            .is_err()
    );
    let mut agent = f.draft;
    let ContentRootBackupAuthor::Device { binding, .. } = agent.author else {
        panic!("Device fixture")
    };
    agent.author = ContentRootBackupAuthor::Agent {
        verification_method: binding.verification_method,
        authorization_event_ref: binding.device_authorize_event_id,
    };
    agent.custody = None;
    assert!(
        agent
            .seal(f.roots, &f.public, |_| panic!(
                "unqualified Agent reached signer"
            ))
            .is_err()
    );
}

#[test]
fn native_packet_authorization_binding_rejects_the_old_wire_and_aad_member() {
    let f = spec_json_artifact("fixtures/realm-actor-content-backup-fixture.json").unwrap();
    let packet: KeyBackup = serde_json::from_value(f["native_packet"].clone()).unwrap();
    let private = hex::decode(f["test_material"]["archive_private_hex"].as_str().unwrap()).unwrap();
    let public = arkret_signatures::PublicKeyMaterial::Ed25519Raw {
        bytes: base64url_decode(
            f["test_material"]["device_public_base64url"]
                .as_str()
                .unwrap(),
        )
        .unwrap(),
    };
    let original = open_content_root_backup(&packet, &private, |bytes, proof| {
        arkret_signatures::proof::verify_ed25519_raw_transcript_signature(
            bytes,
            proof.signature.as_str(),
            &public,
        )
        .map_err(|error| arkret_crypto::Error::Protocol(error.to_string()))
    })
    .unwrap();
    let wire = serde_json::to_value(&packet).unwrap();
    assert!(wire.get("authorization_binding").is_some());
    assert!(wire.get("auth_binding").is_none());
    let mut retired_wire = wire.clone();
    let binding = retired_wire
        .as_object_mut()
        .unwrap()
        .remove("authorization_binding")
        .unwrap();
    retired_wire["auth_binding"] = binding.clone();
    assert!(serde_json::from_value::<KeyBackup>(retired_wire).is_err());
    let mut duplicate_wire = wire.clone();
    duplicate_wire["auth_binding"] = binding;
    assert!(serde_json::from_value::<KeyBackup>(duplicate_wire).is_err());
    let mut null_wire = wire;
    null_wire["authorization_binding"] = serde_json::Value::Null;
    assert!(serde_json::from_value::<KeyBackup>(null_wire).is_err());

    let aad = arkret_crypto::backup::key_backup_aead_aad(&packet).unwrap();
    assert_eq!(hex::encode(&aad), f["kat"]["aad_hex"].as_str().unwrap());
    let mut retired_aad: serde_json::Value = serde_json::from_slice(&aad).unwrap();
    let binding = retired_aad
        .as_object_mut()
        .unwrap()
        .remove("authorization_binding")
        .unwrap();
    assert!(retired_aad.get("auth_binding").is_none());
    retired_aad["auth_binding"] = binding;
    let retired_aad = arkret_canonical::canonical_json_bytes(&retired_aad).unwrap();
    let mut sealed =
        base64url_decode(packet.encryption.aead.enc.as_ref().unwrap().as_str()).unwrap();
    sealed.extend_from_slice(&base64url_decode(packet.ciphertext.as_str()).unwrap());
    let sealed = arkret_canonical::base64url_encode(sealed);
    let info = content_root_backup_info(&packet).unwrap();
    let opened =
        arkret_crypto::hpke::open_x25519_chacha20poly1305(&private, &sealed, &info, &aad).unwrap();
    let opened: KeyBackupPlaintext = serde_json::from_slice(&opened).unwrap();
    assert_eq!(
        serde_json::to_value(opened).unwrap(),
        serde_json::to_value(original).unwrap()
    );
    assert!(
        arkret_crypto::hpke::open_x25519_chacha20poly1305(&private, &sealed, &info, &retired_aad,)
            .is_err(),
        "renaming only the fixed AAD member cannot authenticate the same ciphertext"
    );
}

#[test]
fn owner_opens_signed_sidecar_segments_and_the_author_can_reseal_exact_coordinates() {
    use arkret_crypto::content_history::open_call_capture_segment_backup;
    let f = fixture();
    let data = spec_json_artifact("fixtures/content-history-fixture.json").unwrap();
    for entry in data["sidecar_capture_deposits"].as_array().unwrap() {
        let envelope: KeyBackup =
            serde_json::from_value(entry["response"]["backup"].clone()).unwrap();
        let signer = &entry["response"]["deposit_signer_key"];
        let public = base64url_decode(signer["public_key_base64url"].as_str().unwrap()).unwrap();
        let author =
            ed25519_dalek::VerifyingKey::from_bytes(public.as_slice().try_into().unwrap()).unwrap();
        let segment = open_call_capture_segment_backup(&envelope, &f.private, |bytes, proof| {
            let sig =
                ed25519_dalek::Signature::from_slice(&base64url_decode(proof.signature.as_str())?)
                    .unwrap();
            author
                .verify(bytes, &sig)
                .map_err(|e| arkret_crypto::Error::Crypto(e.to_string()))
        })
        .unwrap();
        assert_eq!(
            envelope.contents[0].capture_segment.as_ref(),
            Some(&segment.coordinates())
        );
        let draft = ContentRootBackupDraft {
            actor_id: envelope.actor_id,
            author: ContentRootBackupAuthor::Agent {
                verification_method: envelope.signature_proof.verification_method,
                authorization_event_ref: envelope
                    .signature_proof
                    .agent_authorization_event_ref
                    .unwrap(),
            },
            custody: None,
            ..f.draft.clone()
        };
        let expected = serde_json::to_value(&segment).unwrap();
        let packet = draft
            .seal_capture_segment(segment, &f.public, |bytes| {
                Ok(f.signing.sign(bytes).to_bytes().to_vec())
            })
            .unwrap();
        assert!(packet.is_sidecar_deposit());
        let recovered = open_call_capture_segment_backup(&packet, &f.private, |bytes, proof| {
            let sig =
                ed25519_dalek::Signature::from_slice(&base64url_decode(proof.signature.as_str())?)
                    .unwrap();
            f.signing
                .verifying_key()
                .verify(bytes, &sig)
                .map_err(|e| arkret_crypto::Error::Crypto(e.to_string()))
        })
        .unwrap();
        assert_eq!(serde_json::to_value(recovered).unwrap(), expected);
    }
}
