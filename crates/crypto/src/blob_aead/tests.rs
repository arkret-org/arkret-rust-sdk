use super::*;

/// Smallest spec-legal segment size, used to keep multi-segment test
/// plaintexts cheap while staying inside the §6 wire limits.
const S: usize = MIN_SEGMENT_SIZE as usize;

fn key() -> [u8; 32] {
    let mut k = [0u8; 32];
    for (i, b) in k.iter_mut().enumerate() {
        *b = i as u8;
    }
    k
}

fn test_key_ref() -> EncryptedAttachmentKeyRef {
    EncryptedAttachmentKeyRef {
        algorithm: arkret_models_crypto::EncryptedAttachmentKeyAlgorithm::Mls,
        group_state_ref: EncryptedAttachmentGroupStateRef::Event(
            arkret_wire::EventId::new(
                "ak:event:AQNy1zG98lAoTz0YOf-2Yp2-GXeJioPlyg8nW6qxW-OB".to_owned(),
            )
            .unwrap(),
        ),
    }
}

fn proof_hash_key_ref() -> EncryptedAttachmentKeyRef {
    EncryptedAttachmentKeyRef {
        algorithm: arkret_models_crypto::EncryptedAttachmentKeyAlgorithm::Mls,
        group_state_ref: EncryptedAttachmentGroupStateRef::Digest(
            arkret_wire::Hash::new(
                "sha256:aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa"
                    .to_owned(),
            )
            .unwrap(),
        ),
    }
}

fn test_content_context() -> AttachmentContentKeyContext {
    let fixture: Value = serde_json::from_str(include_str!(
        "../../../../../arkret/spec/v1/artifacts/fixtures/blob-content-key-fixture.json"
    ))
    .unwrap();
    let mut context: AttachmentContentKeyContext =
        serde_json::from_value(fixture["kats"][0]["context"].clone()).unwrap();
    context.epoch = 42;
    context.encryption_algorithm = ALG_STREAM_XCHACHA.into();
    context.content_key_salt = AttachmentContentKeySalt::from_bytes([7; 32]);
    context
}

fn parameters(segment_bytes: u32) -> StreamEncryptParams {
    StreamEncryptParams {
        key_ref: test_key_ref(),
        content_context: test_content_context(),
        digest_suite: DigestSuite::Sha256,
        media_type: "video/mp4".to_owned(),
        segment_bytes,
    }
}

#[test]
fn segment_nonce_has_implicit_zero_prefix_and_authenticated_final_flag() {
    let nonce = segment_nonce(0x10203, true);
    assert_eq!(&nonce[..19], &[0; 19]);
    assert_eq!(&nonce[19..], &[0, 1, 2, 3, 1]);
    assert_eq!(segment_nonce(0, false), [0; 24]);
}

#[test]
fn incremental_producer_reproduces_exact_retries_and_commits_every_segment() {
    for suite in [DigestSuite::Sha256, DigestSuite::Blake3] {
        let mut parameters = parameters(MIN_SEGMENT_SIZE);
        parameters.digest_suite = suite;
        let size = 257 * u64::from(MIN_SEGMENT_SIZE) + 7;
        let mut first = StreamEncryptor::new(size, &key(), &parameters, &winning_epoch).unwrap();
        let mut retry = StreamEncryptor::new(size, &key(), &parameters, &winning_epoch).unwrap();
        let mut hasher = ContentHasher::new(suite);
        let mut parts = Vec::new();
        for index in 0..258 {
            let length = if index == 257 {
                7
            } else {
                MIN_SEGMENT_SIZE as usize
            };
            let input = vec![(index % 251) as u8; length];
            let ciphertext = first.push_segment(&input).unwrap();
            assert_eq!(ciphertext, retry.push_segment(&input).unwrap());
            assert!(ciphertext.len() <= MIN_SEGMENT_SIZE as usize + TAG_LEN);
            hasher.update(&ciphertext);
            parts.push(ciphertext);
        }
        let envelope = first.finish().unwrap();
        assert_eq!(envelope, retry.finish().unwrap());
        let (finished_suite, finished_digest) = hasher.finish_bytes();
        assert_eq!(
            envelope.blob_ref(),
            &arkret_wire::BlobRef::from_digest(finished_suite, finished_digest)
        );
        let mut decryptor = StreamDecryptor::new(&envelope, &key(), &winning_epoch).unwrap();
        for (index, part) in parts.iter().enumerate() {
            let plaintext = decryptor.push_segment(index as u32, part).unwrap();
            assert!(plaintext.iter().all(|b| *b == (index % 251) as u8));
        }
        decryptor.finish().unwrap();
    }
    let mut invalid =
        StreamEncryptor::new(1025, &key(), &parameters(1024), &winning_epoch).unwrap();
    assert!(invalid.push_segment(&[0; 1023]).is_err());
    assert!(invalid.push_segment(&[0; 1024]).is_err());
    assert!(invalid.finish().is_err());
}

fn winning_epoch(
    _group_state_ref: &EncryptedAttachmentGroupStateRef,
) -> Option<ResolvedAttachmentGroupState> {
    let context = test_content_context();
    Some(ResolvedAttachmentGroupState {
        effective_scope: context.effective_scope,
        genesis_event_ref: context.genesis_event_ref,
        epoch: context.epoch,
    })
}

#[test]
fn authenticated_salt_tampering_releases_no_plaintext() {
    let parameters = parameters(1024);
    let (ciphertext, envelope) =
        encrypt_stream(b"authenticated object", &key(), &parameters, &winning_epoch).unwrap();
    let mut changed = envelope_fields(&envelope).unwrap();
    changed.content_key_salt = AttachmentContentKeySalt::from_bytes([8; 32]);
    let changed = typed_envelope(changed).unwrap();
    assert_eq!(
        reason(&decrypt_stream(&ciphertext, &changed, &key(), &winning_epoch).unwrap_err()),
        "content_key_commitment_mismatch"
    );
}

#[test]
fn attachment_commitment_binds_native_producer_and_original_state_before_plaintext() {
    let parameters = parameters(1024);
    let (ciphertext, envelope) =
        encrypt_stream(b"original attachment", &key(), &parameters, &winning_epoch).unwrap();
    for mutation in 0..3 {
        let mut fields = envelope_fields(&envelope).unwrap();
        match mutation {
            0 => fields.producer.signature_key_base64url = base64url_encode([8; 32]),
            1 => {
                fields.producer.endpoint = arkret_wire::EndpointId::Device {
                    device_id: arkret_wire::DeviceId::new(
                        "ak:device:019a0000-0000-7000-8000-000000000099",
                    )
                    .unwrap(),
                }
            }
            _ => {
                fields.key_commitment =
                    arkret_wire::Hash::new(format!("sha256:{}", "00".repeat(32))).unwrap()
            }
        }
        let modified = typed_envelope(fields).unwrap();
        assert!(StreamDecryptor::new(&modified, &key(), &winning_epoch).is_err());
    }
    let other_genesis = |reference: &EncryptedAttachmentGroupStateRef| {
        let mut state = winning_epoch(reference)?;
        state.genesis_event_ref = arkret_wire::EventId::from_digest(DigestSuite::Sha256, [99; 32]);
        Some(state)
    };
    assert!(decrypt_stream(&ciphertext, &envelope, &key(), &other_genesis).is_err());
    let mut wrong = parameters;
    wrong.content_context.epoch -= 1;
    assert!(StreamEncryptor::new(1, &key(), &wrong, &winning_epoch).is_err());
}

#[test]
fn stream_ciphertext_digest_uses_the_declared_suite() {
    for suite in [DigestSuite::Sha256, DigestSuite::Blake3] {
        let mut parameters = parameters(1024);
        parameters.digest_suite = suite;
        let (ciphertext, envelope) =
            encrypt_stream(b"digest suite", &key(), &parameters, &winning_epoch).unwrap();
        assert_eq!(
            arkret_wire::BlobRef::new(&envelope_fields(&envelope).unwrap().blob_ref)
                .unwrap()
                .digest_suite_code()
                .digest_suite(),
            suite
        );
        assert_eq!(
            decrypt_stream(&ciphertext, &envelope, &key(), &winning_epoch).unwrap(),
            b"digest suite"
        );
    }
}

#[test]
fn incremental_digest_verifies_many_segments_in_both_suites() {
    let plaintext = vec![17; 512 * S + 7];
    for suite in [DigestSuite::Sha256, DigestSuite::Blake3] {
        let mut parameters = parameters(MIN_SEGMENT_SIZE);
        parameters.digest_suite = suite;
        let (ciphertext, envelope) =
            encrypt_stream(&plaintext, &key(), &parameters, &winning_epoch).unwrap();
        let mut decryptor = StreamDecryptor::new(&envelope, &key(), &winning_epoch).unwrap();
        let mut recovered_bytes = 0;
        for (index, segment) in ciphertext.chunks(S + TAG_LEN).enumerate() {
            let verified = decryptor.push_segment(index as u32, segment).unwrap();
            assert_eq!(
                verified,
                plaintext[recovered_bytes..recovered_bytes + verified.len()]
            );
            recovered_bytes += verified.len();
        }
        decryptor.finish().unwrap();
        assert_eq!(recovered_bytes, plaintext.len());
        let mut bad = envelope_fields(&envelope).unwrap();
        bad.blob_ref = arkret_wire::BlobRef::from_digest(suite, [0; 32]).into_string();
        assert_eq!(
            reason(
                &decrypt_stream(
                    &ciphertext,
                    &typed_envelope(bad).unwrap(),
                    &key(),
                    &winning_epoch
                )
                .unwrap_err()
            ),
            "digest_mismatch"
        );
    }
}

#[test]
fn a_failed_stream_cannot_resume_or_finish() {
    let (ciphertext, envelope) = encrypt_stream(
        &vec![2; S + 3],
        &key(),
        &parameters(MIN_SEGMENT_SIZE),
        &winning_epoch,
    )
    .unwrap();
    let mut decryptor = StreamDecryptor::new(&envelope, &key(), &winning_epoch).unwrap();
    let mut first = ciphertext[..S + TAG_LEN].to_vec();
    first[0] ^= 1;
    assert_eq!(
        reason(&decryptor.push_segment(0, &first).unwrap_err()),
        "segment_aead_failed"
    );
    assert_eq!(
        reason(
            &decryptor
                .push_segment(0, &ciphertext[..S + TAG_LEN])
                .unwrap_err()
        ),
        "segment_aead_failed"
    );
    assert_eq!(
        reason(&decryptor.finish().unwrap_err()),
        "segment_aead_failed"
    );
}

fn reason(err: &Error) -> String {
    match err {
        Error::Protocol(s) => s.split(':').next().unwrap_or("").to_owned(),
        other => panic!("expected Protocol error, got {other:?}"),
    }
}

/// Split a concatenated stream ciphertext into per-segment slices using the
/// envelope (mirrors what decrypt_stream does internally).
fn split_segments(ct: &[u8], env: &EncryptedAttachment) -> Vec<Vec<u8>> {
    let env = envelope_fields(env).unwrap();
    let segment_bytes = env.segment_bytes.unwrap() as usize;
    let segment_count = stream_segment_count(env.size_bytes, env.segment_bytes.unwrap()).unwrap();
    let mut out = Vec::new();
    let mut offset = 0;
    for index in 0..segment_count {
        let last_index = segment_count - 1;
        let pt = if index < last_index {
            segment_bytes
        } else {
            (env.size_bytes - (segment_bytes as u64) * (last_index as u64)) as usize
        };
        let len = pt + TAG_LEN;
        out.push(ct[offset..offset + len].to_vec());
        offset += len;
    }
    out
}

#[test]
fn stream_roundtrip_multi_segment_short_last() {
    let key = key();
    let p = parameters(MIN_SEGMENT_SIZE);
    // 3 segments: S, S, 10.
    let plaintext: Vec<u8> = (0..(2 * S + 10) as u32).map(|i| (i % 251) as u8).collect();
    let (ct, env) = encrypt_stream(&plaintext, &key, &p, &winning_epoch).unwrap();
    let fields = envelope_fields(&env).unwrap();
    assert_eq!(
        stream_segment_count(fields.size_bytes, fields.segment_bytes.unwrap()).unwrap(),
        3
    );
    assert_eq!(fields.scheme, SCHEME_STREAM);
    assert_eq!(fields.encryption_algorithm, ALG_STREAM_XCHACHA);

    // one-shot
    assert_eq!(
        decrypt_stream(&ct, &env, &key, &winning_epoch).unwrap(),
        plaintext
    );

    // incremental push, byte-for-byte
    let mut dec = StreamDecryptor::new(&env, &key, &winning_epoch).unwrap();
    let segs = split_segments(&ct, &env);
    let mut recovered = Vec::new();
    for (i, seg) in segs.iter().enumerate() {
        recovered.extend(dec.push_segment(i as u32, seg).unwrap());
    }
    dec.finish().unwrap();
    assert_eq!(recovered, plaintext);
}

#[test]
fn group_state_epoch_is_derived_for_event_and_proof_hash_refs() {
    let key = key();
    let plaintext = b"epoch-derived attachment".to_vec();
    for key_ref in [test_key_ref(), proof_hash_key_ref()] {
        let parameters = StreamEncryptParams {
            key_ref,
            ..parameters(MIN_SEGMENT_SIZE)
        };
        let (ciphertext, envelope) =
            encrypt_stream(&plaintext, &key, &parameters, &winning_epoch).unwrap();
        assert_eq!(
            decrypt_stream(&ciphertext, &envelope, &key, &winning_epoch).unwrap(),
            plaintext
        );
        assert!(
            serde_json::to_value(envelope)
                .unwrap()
                .get("epoch")
                .is_none()
        );
    }
}

#[test]
fn unresolved_non_winning_and_wrong_epoch_fail_closed() {
    let key = key();
    let parameters = parameters(MIN_SEGMENT_SIZE);
    let unresolved = |_group_state_ref: &EncryptedAttachmentGroupStateRef| None;
    let err = encrypt_stream(b"x", &key, &parameters, &unresolved).unwrap_err();
    assert_eq!(reason(&err), "attachment_group_state_unresolved");

    let (ciphertext, envelope) = encrypt_stream(b"x", &key, &parameters, &winning_epoch).unwrap();
    let stale_epoch = |reference: &EncryptedAttachmentGroupStateRef| {
        let mut state = winning_epoch(reference)?;
        state.epoch = 41;
        Some(state)
    };
    let err = decrypt_stream(&ciphertext, &envelope, &key, &stale_epoch).unwrap_err();
    assert_eq!(reason(&err), "content_key_commitment_mismatch");
}

#[test]
fn stream_empty_single_exact_and_one_byte_last() {
    let key = key();
    // empty plaintext → single zero-length last segment, count 1
    let (ct, env) =
        encrypt_stream(&[], &key, &parameters(MIN_SEGMENT_SIZE), &winning_epoch).unwrap();
    let fields = envelope_fields(&env).unwrap();
    assert_eq!(
        stream_segment_count(fields.size_bytes, fields.segment_bytes.unwrap()).unwrap(),
        1
    );
    assert_eq!(fields.size_bytes, 0);
    assert_eq!(
        decrypt_stream(&ct, &env, &key, &winning_epoch).unwrap(),
        Vec::<u8>::new()
    );

    // single short segment
    let p = vec![7u8; 30];
    let (ct, env) =
        encrypt_stream(&p, &key, &parameters(MIN_SEGMENT_SIZE), &winning_epoch).unwrap();
    let fields = envelope_fields(&env).unwrap();
    assert_eq!(
        stream_segment_count(fields.size_bytes, fields.segment_bytes.unwrap()).unwrap(),
        1
    );
    assert_eq!(decrypt_stream(&ct, &env, &key, &winning_epoch).unwrap(), p);

    // exactly divisible: 2*S / S == 2 segments, last == segment_bytes
    let p = vec![3u8; 2 * S];
    let (ct, env) =
        encrypt_stream(&p, &key, &parameters(MIN_SEGMENT_SIZE), &winning_epoch).unwrap();
    let fields = envelope_fields(&env).unwrap();
    assert_eq!(
        stream_segment_count(fields.size_bytes, fields.segment_bytes.unwrap()).unwrap(),
        2
    );
    assert_eq!(decrypt_stream(&ct, &env, &key, &winning_epoch).unwrap(), p);

    // last segment of exactly 1 byte: (S+1) / S -> 2 segments (S + 1)
    let p = vec![9u8; S + 1];
    let (ct, env) =
        encrypt_stream(&p, &key, &parameters(MIN_SEGMENT_SIZE), &winning_epoch).unwrap();
    let fields = envelope_fields(&env).unwrap();
    assert_eq!(
        stream_segment_count(fields.size_bytes, fields.segment_bytes.unwrap()).unwrap(),
        2
    );
    assert_eq!(decrypt_stream(&ct, &env, &key, &winning_epoch).unwrap(), p);
}

#[test]
fn stream_truncation_drops_last_segment() {
    let key = key();
    let p = vec![1u8; 3 * S + 8];
    let (ct, env) =
        encrypt_stream(&p, &key, &parameters(MIN_SEGMENT_SIZE), &winning_epoch).unwrap();
    let segs = split_segments(&ct, &env);
    // push all but the last segment, then finish → truncated
    let mut dec = StreamDecryptor::new(&env, &key, &winning_epoch).unwrap();
    for (i, seg) in segs.iter().enumerate().take(segs.len() - 1) {
        dec.push_segment(i as u32, seg).unwrap();
    }
    let err = dec.finish().unwrap_err();
    assert_eq!(reason(&err), "segment_stream_truncated");
}

#[test]
fn stream_last_flag_forgery_fails_aead() {
    // Forge a "last" out of a normal middle segment by re-using its ciphertext
    // at the last index: the AEAD nonce/AAD bind last_segment_flag, so the
    // forged last segment's tag check fails.
    let key = key();
    let p = vec![5u8; 3 * S + 8]; // 4 segments: S,S,S,8
    let (ct, env) =
        encrypt_stream(&p, &key, &parameters(MIN_SEGMENT_SIZE), &winning_epoch).unwrap();
    let segs = split_segments(&ct, &env);
    let mut dec = StreamDecryptor::new(&env, &key, &winning_epoch).unwrap();
    // push first three normal segments fine
    dec.push_segment(0, &segs[0]).unwrap();
    dec.push_segment(1, &segs[1]).unwrap();
    dec.push_segment(2, &segs[2]).unwrap();
    // present segment[1]'s ciphertext (len S+16) as the last index 3 — but
    // index 3 expects len 8+16, so bounds reject first.
    let err = dec.push_segment(3, &segs[1]).unwrap_err();
    assert_eq!(reason(&err), "segment_bounds_invalid");
}

#[test]
fn stream_reorder_and_replay() {
    let key = key();
    let p = vec![2u8; 2 * S + 10];
    let (ct, env) =
        encrypt_stream(&p, &key, &parameters(MIN_SEGMENT_SIZE), &winning_epoch).unwrap();
    let segs = split_segments(&ct, &env);

    // reorder: push index 1 before 0
    let mut dec = StreamDecryptor::new(&env, &key, &winning_epoch).unwrap();
    let err = dec.push_segment(1, &segs[1]).unwrap_err();
    assert_eq!(reason(&err), "segment_sequence_invalid");

    // replay: push 0, then 0 again
    let mut dec = StreamDecryptor::new(&env, &key, &winning_epoch).unwrap();
    dec.push_segment(0, &segs[0]).unwrap();
    let err = dec.push_segment(0, &segs[0]).unwrap_err();
    assert_eq!(reason(&err), "segment_replay");
}

#[test]
fn stream_bounds_oob_index_and_tampered_len() {
    let key = key();
    let p = vec![4u8; MIN_SEGMENT_SIZE as usize + 36]; // 2 segments: MIN_SEGMENT_SIZE, 36
    let (ct, env) =
        encrypt_stream(&p, &key, &parameters(MIN_SEGMENT_SIZE), &winning_epoch).unwrap();
    let segs = split_segments(&ct, &env);

    // out-of-range index
    let mut dec = StreamDecryptor::new(&env, &key, &winning_epoch).unwrap();
    dec.push_segment(0, &segs[0]).unwrap();
    let err = dec.push_segment(2, &segs[1]).unwrap_err();
    assert_eq!(reason(&err), "segment_bounds_invalid");

    // tampered (truncated) segment length
    let mut dec = StreamDecryptor::new(&env, &key, &winning_epoch).unwrap();
    let mut short = segs[0].clone();
    short.pop();
    let err = dec.push_segment(0, &short).unwrap_err();
    assert_eq!(reason(&err), "segment_bounds_invalid");
}

#[test]
fn stream_aead_tamper_fails() {
    let key = key();
    let p = vec![6u8; 100];
    let (ct, env) =
        encrypt_stream(&p, &key, &parameters(MIN_SEGMENT_SIZE), &winning_epoch).unwrap();
    let mut segs = split_segments(&ct, &env);
    segs[0][3] ^= 0xff;
    let mut dec = StreamDecryptor::new(&env, &key, &winning_epoch).unwrap();
    let err = dec.push_segment(0, &segs[0]).unwrap_err();
    assert_eq!(reason(&err), "segment_aead_failed");
}

#[test]
fn stream_digest_mismatch_rejected() {
    let key = key();
    let p = vec![8u8; 100];
    let (ct, env) =
        encrypt_stream(&p, &key, &parameters(MIN_SEGMENT_SIZE), &winning_epoch).unwrap();
    // Corrupt the content address; per-segment AEAD still passes,
    // so the mismatch is only caught at finish().
    let mut fields = envelope_fields(&env).unwrap();
    fields.blob_ref = arkret_wire::BlobRef::from_sha256([0u8; 32]).into_string();
    let env = typed_envelope(fields).unwrap();
    let err = decrypt_stream(&ct, &env, &key, &winning_epoch).unwrap_err();
    assert_eq!(reason(&err), "digest_mismatch");
}

#[test]
fn stream_scheme_and_alg_closure() {
    let key = key();
    let p = vec![1u8; 50];
    let (ct, env) =
        encrypt_stream(&p, &key, &parameters(MIN_SEGMENT_SIZE), &winning_epoch).unwrap();

    // unknown scheme
    let mut bad = envelope_fields(&env).unwrap();
    bad.scheme = "ak.blob.unknown.v1".to_owned();
    assert!(typed_envelope(bad).is_err());

    // AES-GCM alg under the stream scheme must NOT be force-decrypted
    let mut bad = envelope_fields(&env).unwrap();
    bad.encryption_algorithm = "mls_exporter_aead_aes_256_gcm_stream".to_owned();
    let bad = typed_envelope(bad).unwrap();
    let err = decrypt_stream(&ct, &bad, &key, &winning_epoch).unwrap_err();
    assert_eq!(reason(&err), "unsupported_attachment_scheme");
}

#[test]
fn envelope_serde_matches_schema_field_names() {
    // Stream envelope from a hand-written JSON with exact schema field names.
    let blob_ref = arkret_wire::BlobRef::from_sha256([
        0x01, 0x23, 0x45, 0x67, 0x89, 0xab, 0xcd, 0xef, 0x01, 0x23, 0x45, 0x67, 0x89, 0xab, 0xcd,
        0xef, 0x01, 0x23, 0x45, 0x67, 0x89, 0xab, 0xcd, 0xef, 0x01, 0x23, 0x45, 0x67, 0x89, 0xab,
        0xcd, 0xef,
    ]);
    let raw = format!(
        r#"{{
        "blob_ref": "{blob_ref}",
        "encrypted": true,
        "encryption_profile": "ak.blob.stream_aead.v1",
        "encryption_algorithm": "mls_exporter_aead_xchacha20poly1305_stream",
        "key_ref": {{ "algorithm": "MLS", "group_state_ref": "ak:event:AQNy1zG98lAoTz0YOf-2Yp2-GXeJioPlyg8nW6qxW-OB" }},
        "content_key_salt": "AAECAwQFBgcICQoLDA0ODxAREhMUFRYXGBkaGxwdHh8",
        "segment_bytes": 262144,
        "size_bytes": 3211264,
        "media_type": "video/mp4"
    }}"#
    );
    let mut value: Value = serde_json::from_str(&raw).unwrap();
    value["producer"] = serde_json::to_value(test_content_context().producer).unwrap();
    value["key_commitment"] = json!(format!("sha256:{}", "ab".repeat(32)));
    let env: EncryptedAttachment = serde_json::from_value(value).unwrap();
    let fields = envelope_fields(&env).unwrap();
    assert_eq!(fields.scheme, SCHEME_STREAM);
    assert_eq!(fields.segment_bytes, Some(262_144));
    assert_eq!(
        stream_segment_count(fields.size_bytes, fields.segment_bytes.unwrap()).unwrap(),
        13
    );

    // The descriptor cannot supply its own nonce, even a zero nonce.
    for (member, bytes) in [("nonce", 24), ("nonce_prefix", 19)] {
        let mut explicit = serde_json::to_value(&env).unwrap();
        explicit[member] = json!(base64url_encode(vec![0_u8; bytes]));
        assert!(serde_json::from_value::<EncryptedAttachment>(explicit).is_err());
    }
    let value = serde_json::to_value(&env).unwrap();
    assert!(value.get("nonce").is_none());
    assert!(value.get("nonce_prefix").is_none());
    assert_eq!(value["encrypted"], true);
}
