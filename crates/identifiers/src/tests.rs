use serde::Deserialize;

use super::*;

#[test]
fn did_validation_rejects_handles() {
    assert!(Did::new("did:webvh:z6mkfixture:alice.example").is_ok());
    assert!(Did::new("alice.example").is_err());
}

#[test]
fn did_validation_accepts_uuid_method() {
    assert!(Did::new("did:uuid:550e8400-e29b-41d4-a716-446655440000").is_ok());
}

#[test]
fn push_target_id_requires_complete_canonical_hmac_output() {
    let canonical = "ak:pseudonym:push:kosc9iQ4gVct1OB-b6X364WIFIsJFVbVzn7BMBs1sm8";
    assert_eq!(PushTargetId::new(canonical).unwrap().as_str(), canonical);
    for invalid in [
        "ak:pseudonym:push:ABCDEFGHIJKLMNOPQRSTUV",
        "ak:pseudonym:push:kosc9iQ4gVct1OB-b6X364WIFIsJFVbVzn7BMBs1sm9",
        "kosc9iQ4gVct1OB-b6X364WIFIsJFVbVzn7BMBs1sm8",
        "ak:device:kosc9iQ4gVct1OB-b6X364WIFIsJFVbVzn7BMBs1sm8",
    ] {
        assert!(PushTargetId::new(invalid).is_err(), "accepted {invalid}");
    }
}

#[test]
fn applet_id_rejects_service_did_and_untyped_values() {
    let typed =
        serde_json::from_str::<AppletId>(r#""ak:applet:018f0f51-7b44-7a2e-8c2f-9b1d6e3a4c5d""#)
            .unwrap();
    assert_eq!(
        typed.as_str(),
        "ak:applet:018f0f51-7b44-7a2e-8c2f-9b1d6e3a4c5d"
    );
    assert!(serde_json::from_str::<AppletId>(r#""ak:did_core:webvh:z6mkfixture""#).is_err());
    assert!(serde_json::from_str::<AppletId>(r#""did:webvh:z6mkfixture:applet.example""#).is_err());
    assert!(serde_json::from_str::<AppletId>(r#""applet.example""#).is_err());
}

/// Method-name segment is `[a-z0-9]+` only;
/// `.`/`-`/`_`/`:` and whitespace MUST be rejected. DID scalar fields
/// also reject DID URL query / fragment markers.
#[test]
fn did_validation_rejects_method_punctuation() {
    // Method-segment with dot/dash/underscore/colon — all rejected.
    assert!(Did::new("did:web.test:example").is_err()); // DRIFT-ALLOW: negative test
    assert!(Did::new("did:web-test:example").is_err()); // DRIFT-ALLOW: negative test
    assert!(Did::new("did:web_test:example").is_err()); // DRIFT-ALLOW: negative test
    // Method-specific-id containing whitespace — rejected.
    assert!(Did::new("did:webvh:z6mkfixture:exa mple").is_err());
    assert!(Did::new("did:webvh:z6mkfixture:exa\tmple").is_err());
    // Pure alnum method — accepted.
    assert!(Did::new("did:webvh:example").is_ok());
    // A bare resolvable DID excludes DID URL path/query/fragment components.
    assert!(Did::new("did:webvh:z6mkfixture:host.example/path").is_err());
    assert!(Did::new("did:webvh:z6mkfixture:host.example/path#frag").is_err());
    assert!(Did::new("did:webvh:z6mkfixture:host.example/path?versionId=1").is_err());
}

#[test]
fn device_id_accepts_protocol_device_forms() {
    assert!(DeviceId::new("dev_alice_1").is_err());
    assert!(DeviceId::new("ak:device:01904100-0000-7000-8000-000000000001").is_ok());
    assert!(DeviceId::new("device-1").is_err());
    // Mixed-case ULID-form rejected by the strict UUIDv7 validator.
    // (Suffix intentionally non-UUIDv7 to exercise the rejection path.)
    assert!(DeviceId::new("ak:device:01js0ke000000000000000000").is_err());
}

#[test]
fn trust_domain_id_validates_scope() {
    assert!(TrustDomainId::new("ak:trust_domain:example.net").is_ok());
    assert!(TrustDomainId::new("ak:trust_domain:Example").is_err());
    assert!(TrustDomainId::new("ak:trust_domain:").is_err());
    let too_long = format!("ak:trust_domain:{}", "a".repeat(129));
    assert!(TrustDomainId::new(too_long).is_err());
}

#[test]
fn service_and_organization_registration_receipt_ids_require_sha256_tagged_tokens() {
    let sha_receipt = ServiceRegistrationReceiptId::from_digest([0xaa; 32]);
    assert!(ServiceRegistrationReceiptId::new(sha_receipt.as_str()).is_ok());
    assert_eq!(sha_receipt.digest_bytes(), [0xaa; 32]);

    let org_receipt = OrganizationRegistrationReceiptId::from_digest([0xbb; 32]);
    assert!(OrganizationRegistrationReceiptId::new(org_receipt.as_str()).is_ok());
    assert_eq!(org_receipt.digest_bytes(), [0xbb; 32]);

    let mut blake3_token = [0xaa_u8; 33];
    blake3_token[0] = DigestSuiteCode::Blake3.as_u8();
    assert!(
        ServiceRegistrationReceiptId::new(encode_digest_token(
            ServiceRegistrationReceiptId::KIND_PREFIX,
            blake3_token,
        ))
        .is_err()
    );
    assert!(
        OrganizationRegistrationReceiptId::new(encode_digest_token(
            OrganizationRegistrationReceiptId::KIND_PREFIX,
            blake3_token,
        ))
        .is_err()
    );

    let digest64 = "a".repeat(64);
    assert!(
        ServiceRegistrationReceiptId::new(format!("ak:service_registration_receipt:{digest64}"))
            .is_err()
    );
    assert!(
        OrganizationRegistrationReceiptId::new(format!(
            "ak:organization_registration_receipt:{digest64}"
        ))
        .is_err()
    );
}

/// Each declared special form must be implemented by exactly one type, and
/// that type must accept its own registry wire form. Without this the
/// `ID_KIND` consts could be transposed between two types and the
/// `arkret-schema` set comparison would still pass.
#[test]
fn special_form_id_kinds_are_declared_once_by_their_own_type() {
    let declared: std::collections::BTreeSet<&str> =
        DECLARED_SPECIAL_FORM_ID_KINDS.iter().copied().collect();
    assert_eq!(
        declared.len(),
        DECLARED_SPECIAL_FORM_ID_KINDS.len(),
        "two special-form types claim the same registry kind"
    );

    let digest64 = "a".repeat(64);
    assert_eq!(BlobRef::ID_KIND, "blob");
    let sha_blob = BlobRef::from_sha256([0x11; 32]);
    let blake3_blob = BlobRef::from_blake3([0x22; 32]);
    assert!(BlobRef::new(sha_blob.as_str()).is_ok());
    assert!(BlobRef::new(blake3_blob.as_str()).is_ok());
    assert_eq!(
        sha_blob.suite_and_digest(),
        (DigestSuiteCode::Sha256, [0x11; 32])
    );
    assert_eq!(
        blake3_blob.suite_and_digest(),
        (DigestSuiteCode::Blake3, [0x22; 32])
    );
    assert!(BlobRef::new(format!("ak:blob:sha256:{digest64}")).is_err());
    assert!(BlobRef::new(format!("ak:blob:blake3:{digest64}")).is_err());
    assert!(BlobRef::new(format!("sha256:{digest64}")).is_err());
    assert!(BlobRef::new("ak:blob:01904100-0000-7000-8000-000000000001").is_err());
    assert!(BlobRef::new("ak:blob_record:01904100-0000-7000-8000-000000000001").is_err());
    let empty_blob = BlobRef::from_bytes(b"");
    assert_eq!(
        empty_blob.as_str(),
        encode_digest_token(
            "ak:blob:",
            [
                0x01, 0xe3, 0xb0, 0xc4, 0x42, 0x98, 0xfc, 0x1c, 0x14, 0x9a, 0xfb, 0xf4, 0xc8, 0x99,
                0x6f, 0xb9, 0x24, 0x27, 0xae, 0x41, 0xe4, 0x64, 0x9b, 0x93, 0x4c, 0xa4, 0x95, 0x99,
                0x1b, 0x78, 0x52, 0xb8, 0x55,
            ],
        )
    );
    assert!(empty_blob.matches_bytes(b""));
    assert!(!empty_blob.matches_bytes(b"non-empty"));
    assert_eq!(
        BlobRef::from_content_digest(&empty_blob.content_digest()).unwrap(),
        empty_blob
    );
    let empty_blake3 = BlobRef::from_blake3_bytes(b"");
    assert!(empty_blake3.matches_bytes(b""));
    assert!(!empty_blake3.matches_bytes(b"non-empty"));
    assert_eq!(empty_blob.as_str().parse::<BlobRef>().unwrap(), empty_blob);
    assert_eq!(Cursor::ID_KIND, "cursor");
    assert!(Cursor::new("ak:cursor:b3RoZXI").is_ok());
    assert!(Cursor::new(format!("ak:cursor:{}", "A".repeat(5462))).is_ok());
    assert!(Cursor::new(format!("ak:cursor:{}", "A".repeat(5463))).is_err());
    for token in [
        "ak:cursor:",
        "ak:cursor:one,two",
        "ak:cursor:a=",
        "ak:cursor:a b",
    ] {
        assert!(Cursor::new(token).is_err());
    }
    assert_eq!(
        OrganizationRegistrationChallengeId::ID_KIND,
        "organization_registration_challenge"
    );
    let challenge = OrganizationRegistrationChallengeId::from_bytes([0x5a; 32]);
    assert!(OrganizationRegistrationChallengeId::new(challenge.as_str()).is_ok());
    assert_eq!(challenge.challenge_bytes(), [0x5a; 32]);
    assert_eq!(
        OrganizationRegistrationReceiptId::ID_KIND,
        "organization_registration_receipt"
    );
    assert!(
        OrganizationRegistrationReceiptId::new(
            OrganizationRegistrationReceiptId::from_digest([0x33; 32]).as_str()
        )
        .is_ok()
    );
    assert_eq!(
        ServiceRegistrationReceiptId::ID_KIND,
        "service_registration_receipt"
    );
    assert!(
        ServiceRegistrationReceiptId::new(
            ServiceRegistrationReceiptId::from_digest([0x44; 32]).as_str()
        )
        .is_ok()
    );
    assert_eq!(TrustDomainId::ID_KIND, "trust_domain");
    assert!(TrustDomainId::new("ak:trust_domain:example.net").is_ok());
}

#[test]
fn active_id_kind_wrappers_accept_their_registered_wire_forms() {
    macro_rules! assert_id {
        ($ty:ty, $prefix:literal) => {{
            let value = if EVENT_DERIVED_ID_KIND_PREFIXES.contains(&$prefix) {
                let event = EventId::from_digest(arkret_canonical::DigestSuite::Sha256, [0x11; 32]);
                format!(
                    "{}{}",
                    $prefix,
                    &event.as_str()[EventId::KIND_PREFIX.len()..]
                )
            } else if DECLARED_SUITE_TAGGED_FULL_DIGEST_ID_KIND_PREFIXES.contains(&$prefix) {
                format!("{}{}", $prefix, URL_SAFE_NO_PAD.encode([1_u8; 33]))
            } else {
                format!("{}01904100-0000-7000-8000-000000000001", $prefix)
            };
            assert!(<$ty>::new(value).is_ok(), "{}", stringify!($ty));
        }};
    }

    assert_id!(ActorProfileId, "ak:actor_profile:");
    assert_id!(RtcParticipantId, "ak:rtc_participant:");
    assert_id!(BackupSeriesId, "ak:backup_series:");
    assert_id!(RecoverySessionId, "ak:recovery_session:");
    assert_id!(AppletId, "ak:applet:");
    assert_id!(BackupId, "ak:backup:");
    assert_id!(BlockId, "ak:block:");
    assert_id!(CallId, "ak:call:");
    assert_id!(ConsentId, "ak:consent:");
    assert_id!(DeviceId, "ak:device:");
    assert_id!(RuntimeInstallationId, "ak:runtime_installation:");
    assert_id!(DeviceMessageId, "ak:device_message:");
    assert_id!(DevicePairingRequestId, "ak:device_pairing_request:");
    assert_id!(EventId, "ak:event:");
    assert_id!(StrandId, "ak:strand:");
    assert_id!(GrantId, "ak:grant:");
    assert_id!(SessionGrantId, "ak:session_grant:");
    assert_id!(InviteId, "ak:invite:");
    assert_id!(MessageId, "ak:message:");
    assert_id!(MessageStreamId, "ak:message_stream:");
    assert_id!(RealmId, "ak:realm:");
    assert_id!(SpaceId, "ak:space:");
    assert_id!(PolicyId, "ak:policy:");
    assert_id!(ReceiptId, "ak:receipt:");
    assert_id!(RelationId, "ak:relation:");
    assert_id!(RequestId, "ak:request:");
    assert_id!(ScheduledSendId, "ak:scheduled_send:");
    assert_id!(TransactionId, "ak:transaction:");
}

#[test]
fn message_and_create_event_ids_retype_the_same_token() {
    let event_id = EventId::from_digest(arkret_canonical::DigestSuite::Sha256, [0x42; 32]);
    let message_id = MessageId::from_event_id(&event_id);

    assert_eq!(message_id.token_bytes(), event_id.token_bytes());
    assert_eq!(message_id.event_id(), event_id);
}

#[test]
fn session_grant_id_is_checked_issuer_allocated_uuid() {
    let id = SessionGrantId::new_v7_at(1_785_000_000_000);
    assert!(SessionGrantId::new(id.as_str()).is_ok());
    assert_eq!(SessionGrantId::try_from_uuid(id.uuid()).unwrap(), id);
    assert!(!EVENT_DERIVED_ID_KIND_PREFIXES.contains(&SessionGrantId::KIND_PREFIX));
    assert!(
        !DECLARED_SUITE_TAGGED_FULL_DIGEST_ID_KIND_PREFIXES.contains(&SessionGrantId::KIND_PREFIX)
    );
    for value in [
        "ak:session_grant:0190c6aa-1234-4000-8000-000000000001",
        "ak:session_grant:0190C6AA-1234-7000-8000-000000000001",
        "ak:session_grant:0190c6aa-1234-7000-7000-000000000001",
        "ak:session_grant:Af0GheZX08ev4L1fQoFdngIpe5c_9Lk7SQqfN4jztzDW",
    ] {
        assert!(SessionGrantId::new(value).is_err(), "{value}");
    }
    let v4 = uuid::Uuid::parse_str("0190c6aa-1234-4000-8000-000000000001").unwrap();
    assert!(SessionGrantId::try_from_uuid(v4).is_err());
}

#[test]
fn opaque_secret_and_portable_reference_do_not_authenticate_each_other() {
    let secret = SessionGrantSecret::from_bytes([0x42; 32]);
    assert_eq!(SessionGrantSecret::new(secret.as_str()).unwrap(), secret);
    assert_eq!(format!("{secret:?}"), "SessionGrantSecret(<redacted>)");
    for invalid in [
        format!("{}=", secret.as_str()),
        "a.b.c".to_owned(),
        "A".repeat(42),
        "B".repeat(43),
    ] {
        let error = SessionGrantSecret::new(&invalid).unwrap_err();
        assert!(!error.to_string().contains(&invalid));
    }
    let id = SessionGrantId::new_v7_at(1_785_000_000_000);
    let first = SessionGrantRef::new(
        DidCoreId::new("ak:did_core:web:first.example").unwrap(),
        id.clone(),
    );
    let second = SessionGrantRef::new(
        DidCoreId::new("ak:did_core:web:second.example").unwrap(),
        id,
    );
    assert_ne!(first, second);
    assert!(SessionGrantSecret::new(first.id.as_str()).is_err());
    let mut value = serde_json::to_value(&first).unwrap();
    value["session_grant"] = serde_json::to_value(secret).unwrap();
    assert!(serde_json::from_value::<SessionGrantRef>(value).is_err());
}

#[test]
fn event_suite_remains_independent_of_issuer_uuid_identity() {
    let mut blake3_event =
        EventId::from_digest(arkret_canonical::DigestSuite::Sha256, [0x42; 32]).token_bytes();
    blake3_event[0] = DigestSuiteCode::Blake3.as_u8();
    let error = EventId::new(encode_event_token(EventId::KIND_PREFIX, blake3_event)).unwrap_err();
    assert!(
        error
            .to_string()
            .starts_with("unsupported_digest_algorithm:")
    );
}

#[test]
fn hash_and_content_addressed_ids_accept_registry_algorithms() {
    let digest64 = "0".repeat(64);
    let digest128 = "0".repeat(128);

    assert!(Hash::new(format!("sha256:{digest64}")).is_ok());
    assert!(Hash::new(format!("blake3:{digest64}")).is_ok());
    assert!(Hash::new(format!("sha3_256:{digest64}")).is_err());
    assert!(Hash::new(format!("sha512:{digest128}")).is_err());
    let mut unsupported_suite = [0_u8; 33];
    unsupported_suite[0] = 0x03;
    assert!(BlobRef::new(encode_digest_token("ak:blob:", unsupported_suite)).is_err());
}

#[test]
fn suite_tagged_digest_tokens_accept_all_64_terminal_sextets_and_separate_content_binding() {
    const BASE64URL_ALPHABET: &[u8; 64] =
        b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789-_";

    let prefix_43 = format!("AQ{}", "A".repeat(41));
    let mut matching_zero_digest = 0usize;

    for (expected_last_byte, &terminal) in BASE64URL_ALPHABET.iter().enumerate() {
        let token = format!("{prefix_43}{}", terminal as char);
        let blob = BlobRef::new(format!("ak:blob:{token}")).expect("valid 33-octet BlobRef");
        assert_eq!(blob.as_str(), format!("ak:blob:{token}"));
        let (suite, digest) = blob.suite_and_digest();
        assert_eq!(suite, DigestSuiteCode::Sha256);
        assert!(digest[..31].iter().all(|&byte| byte == 0));
        assert_eq!(usize::from(digest[31]), expected_last_byte);
        if digest == [0_u8; 32] {
            matching_zero_digest += 1;
            assert_eq!(terminal, b'A');
        }

        let svc_receipt =
            ServiceRegistrationReceiptId::new(format!("ak:service_registration_receipt:{token}"))
                .expect("valid 33-octet ServiceRegistrationReceiptId");
        assert_eq!(
            usize::from(svc_receipt.digest_bytes()[31]),
            expected_last_byte
        );

        let org_receipt = OrganizationRegistrationReceiptId::new(format!(
            "ak:organization_registration_receipt:{token}"
        ))
        .expect("valid 33-octet OrganizationRegistrationReceiptId");
        assert_eq!(
            usize::from(org_receipt.digest_bytes()[31]),
            expected_last_byte
        );

        let event_id = EventId::new(format!("ak:event:{token}")).expect("valid 33-octet EventId");
        assert_eq!(usize::from(event_id.digest_bytes()[31]), expected_last_byte);
    }
    assert_eq!(matching_zero_digest, 1);

    // Structural rejection matrix on 33-octet tokens: wrong lengths, padding,
    // out-of-alphabet characters, non-zero high nibble, suite 0x00, and unknown suites.
    for invalid_payload in [
        "A".repeat(43),
        "A".repeat(45),
        String::new(),
        format!("AQ{}==", "A".repeat(40)),
        format!("AQ{}+", "A".repeat(41)),
        format!("AQ{}/", "A".repeat(41)),
        format!("AQ{} ", "A".repeat(41)),
        "A".repeat(44), // suite 0x00
    ] {
        assert!(
            BlobRef::new(format!("ak:blob:{invalid_payload}")).is_err(),
            "accepted invalid BlobRef payload: {invalid_payload}"
        );
    }
    for bad_header in [0x00_u8, 0x03, 0x0f, 0x11, 0x21, 0xf1] {
        let mut raw = [0_u8; 33];
        raw[0] = bad_header;
        let encoded = encode_digest_token("ak:blob:", raw);
        assert!(
            BlobRef::new(&encoded).is_err(),
            "accepted bad header 0x{bad_header:02x}"
        );
    }
}

#[test]
fn fixed_width_base64url_carriers_reject_nonzero_pad_bits() {
    const BASE64URL_ALPHABET: &[u8; 64] =
        b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789-_";
    const VALID_32_TERMINALS: &[u8] = b"AEIMQUYcgkosw048";
    const VALID_19_TERMINALS: &[u8] = b"AQgw";

    let head_42 = "A".repeat(42);
    for &terminal in BASE64URL_ALPHABET {
        let candidate = format!("{head_42}{}", terminal as char);
        let challenge = format!("ak:organization_registration_challenge:{candidate}");
        let expected_valid = VALID_32_TERMINALS.contains(&terminal);
        assert_eq!(
            is_canonical_base64url_32(&candidate),
            expected_valid,
            "32-byte terminal {}",
            terminal as char
        );
        assert_eq!(
            OrganizationRegistrationChallengeId::new(&challenge).is_ok(),
            expected_valid,
            "challenge id terminal {}",
            terminal as char
        );
    }

    let head_25 = "A".repeat(25);
    for &terminal in BASE64URL_ALPHABET {
        let candidate = format!("{head_25}{}", terminal as char);
        let expected_valid = VALID_19_TERMINALS.contains(&terminal);
        assert_eq!(
            is_canonical_base64url_19(&candidate),
            expected_valid,
            "19-byte terminal {}",
            terminal as char
        );
    }
}

#[test]
fn strand_id_accepts_active_strand_prefix() {
    let event_id = EventId::from_digest(arkret_canonical::DigestSuite::Sha256, [0x23; 32]);
    let strand_id = StrandId::from_event_id(&event_id);
    assert_eq!(strand_id.digest_suite_code(), DigestSuiteCode::Sha256);
    assert!(StrandId::new(strand_id.as_str()).is_ok());
    assert!(StrandId::new(format!("ak:space:{}", &strand_id.as_str()[10..])).is_err());
    assert!(StrandId::new("ak:strand:01js0ke000000000000000000").is_err());
}

#[test]
fn new_prefixed_uuid7_produces_strict_typed_id() {
    // C19.B: helper for newly-issued Arkret wire ids.
    // `ak:space:` is event-derived now, so it must NOT be minted here;
    // use a producer-allocated kind instead.
    let id = new_prefixed_uuid7("ak:receipt:");
    assert!(is_strict_typed_id(
        &id,
        "ak:receipt:",
        UUID_VERSION_PRODUCER_ALLOCATED
    ));
    // Two consecutive calls produce different ids.
    let id2 = new_prefixed_uuid7("ak:receipt:");
    assert_ne!(id, id2);
    assert!(ReceiptId::new(id).is_ok());
    // Minting for an event-derived kind is a contract violation, not a
    // valid alternative path: SpaceId can only come from from_event_id.
    assert!(SpaceId::new(new_prefixed_uuid7("ak:receipt:")).is_err());
}

#[test]
#[should_panic(expected = "ak:realm: is an event-derived kind")]
fn new_prefixed_uuid7_rejects_event_derived_kinds_in_all_build_profiles() {
    let _ = new_prefixed_uuid7("ak:realm:");
}

#[test]
fn realm_tokens_are_event_derived_and_reject_reserved_header_bits() {
    let event_id = EventId::from_digest(arkret_canonical::DigestSuite::Sha256, [0x42; 32]);
    let realm_id = RealmId::from_event_id(&event_id);
    assert_eq!(realm_id.token_bytes()[0], 0x01);
    assert_eq!(realm_id.digest_suite_code(), DigestSuiteCode::Sha256);
    assert_eq!(realm_id.event_id(), event_id);

    let mut reserved = realm_id.token_bytes();
    reserved[0] = 0x11;
    assert!(RealmId::new(encode_event_token("ak:realm:", reserved)).is_err());

    assert!(RealmId::new("ak:realm:019a6aa0-0000-7000-8000-000000000001").is_err());
    let mut blake3_token = event_id.token_bytes();
    blake3_token[0] = DigestSuiteCode::Blake3.as_u8();
    let blake3_retyped = encode_event_token("ak:realm:", blake3_token);
    assert!(
        RealmId::new(blake3_retyped).is_err(),
        "v1 Realm IDs reject non-SHA-256 Event suites"
    );
}

#[test]
fn typed_uuidv7_generation_preserves_kind_time_and_monotonicity() {
    let unix_ms = 1_725_000_123_456;
    let first = ReceiptId::new_v7_at(unix_ms);
    let second = ReceiptId::new_v7_at(unix_ms);

    assert!(first.as_str().starts_with(ReceiptId::KIND_PREFIX));
    assert!(second.as_str().starts_with(ReceiptId::KIND_PREFIX));
    assert!(first < second, "same-millisecond ids must remain ordered");

    let timestamp = first.uuid().get_timestamp().expect("UUIDv7 timestamp");
    let (seconds, nanos) = timestamp.to_unix();
    let encoded_unix_ms = seconds
        .saturating_mul(1_000)
        .saturating_add(u64::from(nanos / 1_000_000));
    assert!(
        encoded_unix_ms >= unix_ms,
        "the shared monotonic context may advance a rolled-back clock but never regress it"
    );

    let operation = LocalOperationId::new_v7_at(unix_ms);
    assert!(LocalOperationId::new(format!("ak:operation:{}", operation.as_str())).is_err());
    assert!(LocalOperationId::new(operation.into_string()).is_ok());
}

/// `DeviceMessageTransactionId` and `TransactionId` are disjoint value
/// spaces, not two spellings of one id.
///
/// The regression this pins: a to-device correlation id used to
/// be a `TransactionId`, and *every* value of that type violates the
/// device-message pattern, so the field could not be given a conformant
/// value at all.
#[test]
fn device_message_transaction_id_and_typed_transaction_id_are_disjoint() {
    // A bare UUIDv7 is what the wire actually carries, and it is accepted.
    let bare = "0196419b-0000-7000-8000-000000000000";
    assert!(DeviceMessageTransactionId::new(bare).is_ok());
    assert!(TransactionId::new(bare).is_err());

    // The typed transaction id is rejected: `:` is outside the charset.
    let typed = format!("ak:transaction:{bare}");
    assert!(TransactionId::new(typed.clone()).is_ok());
    assert!(DeviceMessageTransactionId::new(typed).is_err());

    // Charset boundaries: the punctuation the pattern allows, and
    // representative rejects.
    assert!(DeviceMessageTransactionId::new("aZ0._~=-").is_ok());
    for rejected in ["", " ", "a b", "a/b", "a+b", "a#b", "sas:1", "\u{4e2d}"] {
        assert!(
            DeviceMessageTransactionId::new(rejected).is_err(),
            "`{rejected}` must be rejected"
        );
    }

    // Length bound is 128 inclusive.
    assert!(DeviceMessageTransactionId::new("a".repeat(128)).is_ok());
    assert!(DeviceMessageTransactionId::new("a".repeat(129)).is_err());
}

#[test]
fn event_token_rejects_noncanonical_and_unsupported_values() {
    let valid = EventId::from_digest(arkret_canonical::DigestSuite::Sha256, [0; 32]);
    assert_eq!(valid.as_str().len(), 53);
    assert_eq!(valid.token_bytes().len(), 33);
    assert!(EventId::new(valid.as_str()).is_ok());
    assert!(EventId::new("ak:event:not-a-token").is_err());
    assert!(EventId::new(format!("{}=", valid.as_str())).is_err());

    let mut unknown_suite = valid.token_bytes();
    unknown_suite[0] = 0x03;
    for suite in [0x00, 0x02, 0x03, 0x04] {
        unknown_suite[0] = suite;
        let error = EventId::new(encode_event_token("ak:event:", unknown_suite)).unwrap_err();
        assert!(
            error
                .to_string()
                .starts_with("unsupported_digest_algorithm:")
        );
    }

    let mut nonzero_reserved_nibble = valid.token_bytes();
    nonzero_reserved_nibble[0] = 0x11;
    let error = EventId::new(encode_event_token("ak:event:", nonzero_reserved_nibble)).unwrap_err();
    assert!(error.to_string().starts_with("schema_violation:"));
    assert!(
        MessageId::new(encode_event_token("ak:message:", nonzero_reserved_nibble)).is_err(),
        "every Event-derived kind must reject a non-zero Event reserved nibble"
    );

    let mut invalid_alphabet = valid.as_str().to_owned();
    invalid_alphabet.pop();
    invalid_alphabet.push('+');
    assert!(EventId::new(invalid_alphabet).is_err());
}

#[test]
fn event_id_binary_layout_kat_and_strong_reference_validation() {
    let mut digest = [0_u8; 32];
    for (index, byte) in digest.iter_mut().enumerate() {
        *byte = index as u8;
    }
    let sha = EventIdentityKey::new(DigestSuiteCode::Sha256, digest);
    assert_eq!(
        sha.event_id().as_str(),
        "ak:event:AQABAgMEBQYHCAkKCwwNDg8QERITFBUWFxgZGhscHR4f"
    );
    assert_eq!(sha.event_id().digest_bytes(), digest);
    assert_eq!(sha.event_id().identity_key(), sha);
    assert_eq!(sha.event_id().event_digest(), sha.event_digest());
    assert!(
        EventIdentityKey::from_event_digest(
            &Hash::new(format!("blake3:{}", "00".repeat(32))).unwrap()
        )
        .is_err()
    );
    assert_eq!(
        EventIdentityKey::from_event_digest(&sha.event_digest()).unwrap(),
        sha
    );
}

#[test]
fn serde_deserialization_validates_identifier_values() {
    #[derive(Deserialize)]
    struct Envelope {
        space_id: SpaceId,
        hlc: Hlc,
    }

    let space_id = SpaceId::from_event_id(&EventId::from_digest(
        arkret_canonical::DigestSuite::Sha256,
        [0x55; 32],
    ));
    let valid: Envelope = serde_json::from_value(serde_json::json!({
        "space_id": space_id,
        "hlc": "01970e589d21-0004-a13f9c2e",
    }))
    .unwrap();
    assert_eq!(valid.space_id, space_id);
    assert_eq!(valid.hlc.as_str(), "01970e589d21-0004-a13f9c2e");

    let invalid_id = serde_json::from_value::<Envelope>(serde_json::json!({
        "space_id": "space-01",
        "hlc": "01970e589d21-0004-a13f9c2e",
    }));
    assert!(invalid_id.is_err());

    let invalid_hlc = serde_json::from_value::<Envelope>(serde_json::json!({
        "space_id": space_id,
        "hlc": "1970",
    }));
    assert!(invalid_hlc.is_err());
}

#[test]
fn did_and_core_id_method_adapter_kats() {
    let webvh = Did::new("did:webvh:zQ3shExampleScid:alice.example:webvh:user").unwrap();
    assert_eq!(
        project_did_to_core_id(&webvh).unwrap().as_str(),
        "ak:did_core:webvh:zQ3shExampleScid"
    );

    let web = Did::new("did:web:peer-ps.example:users:alice").unwrap();
    assert_eq!(
        project_did_to_core_id(&web).unwrap().as_str(),
        "ak:did_core:web:peer-ps.example:users:alice"
    );

    let key = Did::new("did:key:z6MkruntimeExample").unwrap();
    assert_eq!(
        project_did_to_core_id(&key).unwrap().as_str(),
        "ak:did_core:key:z6MkruntimeExample"
    );

    for invalid in [
        "did:web:example.test/path",
        "did:web:example.test?version=1",
        "did:web:example.test#key-1",
        "did:Web:example.test",
    ] {
        assert!(Did::new(invalid).is_err(), "{invalid} must fail");
    }
    assert!(Did::new(format!("did:web:{}", "a".repeat(2040))).is_ok());
    assert!(Did::new(format!("did:web:{}", "a".repeat(2041))).is_err());
    assert!(DidCoreId::new("ak:did_core:web:peer-ps.example").is_ok());
    assert!(DidCoreId::new("ak:did_core:web:peer-ps.example/path").is_err());
}

#[test]
fn web_origin_requires_canonical_origin_tuple() {
    assert_eq!(
        WebOrigin::new("https://example.com").unwrap().as_str(),
        "https://example.com"
    );
    assert_eq!(
        WebOrigin::new("http://example.com:8080").unwrap().as_str(),
        "http://example.com:8080"
    );
    for invalid in [
        "wss://example.com",
        "https://Example.COM",
        "https://example.com/",
        "https://example.com:443",
        "http://example.com:80",
        "https://example.com:65536",
        "https://user@example.com",
        "https://example.com/path",
        "https://example.com/?query=1",
        "https://example.com/#fragment",
    ] {
        assert!(WebOrigin::new(invalid).is_err(), "{invalid} must fail");
    }
}

#[test]
fn matches_shared_tagged_digest_terminal_sextet_fixture() {
    fn decode_hex_33(hex: &str) -> [u8; 33] {
        assert_eq!(hex.len(), 66);
        let mut out = [0_u8; 33];
        for (idx, slot) in out.iter_mut().enumerate() {
            *slot = u8::from_str_radix(&hex[idx * 2..idx * 2 + 2], 16).unwrap();
        }
        out
    }

    let fixture: serde_json::Value = serde_json::from_str(include_str!(
        "../../../../arkret/spec/v1/artifacts/fixtures/tagged-digest-terminal-sextet-fixture.json"
    ))
    .unwrap();

    let cases = fixture["cases"].as_array().unwrap();
    assert_eq!(cases.len(), 65);
    for case in cases {
        let case_id = case["case_id"].as_str().unwrap();
        let token = case["token"].as_str().unwrap();
        let terminal_char = case["terminal_char"].as_str().unwrap();
        assert!(token.ends_with(terminal_char), "{case_id}");
        assert_eq!(
            case["canonical_reencoded_token"].as_str().unwrap(),
            token,
            "{case_id}"
        );
        let expected_bytes = decode_hex_33(case["expected_decoded_33_bytes_hex"].as_str().unwrap());
        let expected_suite = case["expected_suite_wire_code"].as_u64().unwrap() as u8;
        let expected_last = case["expected_last_digest_octet"].as_u64().unwrap() as u8;

        if let Some(typed_event_id) = case
            .get("typed_event_id")
            .and_then(serde_json::Value::as_str)
        {
            let event_id = EventId::new(typed_event_id).expect(case_id);
            assert_eq!(event_id.token_bytes(), expected_bytes, "{case_id}");
            assert_eq!(
                event_id.digest_suite_code().as_u8(),
                expected_suite,
                "{case_id}"
            );
            assert_eq!(event_id.digest_bytes()[31], expected_last, "{case_id}");
            let zero_valid = case["zero_digest_binding_valid"].as_bool().unwrap();
            assert_eq!(
                event_id.digest_bytes() == [0_u8; 32],
                zero_valid,
                "{case_id}"
            );
        }

        if let Some(typed_blob_ref) = case
            .get("typed_blob_ref")
            .and_then(serde_json::Value::as_str)
        {
            let blob_ref = BlobRef::new(typed_blob_ref).expect(case_id);
            let (suite, digest) = blob_ref.suite_and_digest();
            assert_eq!(suite.as_u8(), expected_suite, "{case_id}");
            assert_eq!(digest, expected_bytes[1..], "{case_id}");
            assert_eq!(digest[31], expected_last, "{case_id}");
        }
    }

    let negative_cases = fixture["negative_cases"].as_array().unwrap();
    assert_eq!(negative_cases.len(), 13);
    for case in negative_cases {
        let case_id = case["case_id"].as_str().unwrap();
        let carrier_kind = case["carrier_kind"].as_str().unwrap();
        let input = case["input"].as_str().unwrap();
        match carrier_kind {
            "suite_tagged_33_byte" => {
                if input.starts_with("ak:event:") {
                    assert!(EventId::new(input).is_err(), "{case_id}");
                } else if input.starts_with("ak:blob:") {
                    assert!(BlobRef::new(input).is_err(), "{case_id}");
                } else if input.starts_with("ak:signer_evidence:") {
                    assert!(
                        !decode_digest_token(input, "ak:signer_evidence:")
                            .is_some_and(|token| token[0] == DigestSuiteCode::Sha256.as_u8()),
                        "{case_id}"
                    );
                } else {
                    panic!("unexpected suite_tagged_33_byte prefix in {case_id}: {input}");
                }
            }
            "raw_32_byte_base64url" => {
                let peer = case["canonical_peer"].as_str().unwrap();
                assert!(is_canonical_base64url_32(peer), "{case_id}");
                assert!(!is_canonical_base64url_32(input), "{case_id}");
            }
            "organization_registration_challenge_32_byte" => {
                let peer = case["canonical_peer"].as_str().unwrap();
                assert!(
                    OrganizationRegistrationChallengeId::new(peer).is_ok(),
                    "{case_id}"
                );
                assert!(
                    OrganizationRegistrationChallengeId::new(input).is_err(),
                    "{case_id}"
                );
            }
            "raw_64_byte_base64url" => {
                let peer = case["canonical_peer"].as_str().unwrap();
                assert!(
                    arkret_canonical::serde_helpers::signature_64::valid(peer),
                    "{case_id}"
                );
                assert!(
                    !arkret_canonical::serde_helpers::signature_64::valid(input),
                    "{case_id}"
                );
            }
            "raw_19_byte_base64url" => {
                let peer = case["canonical_peer"].as_str().unwrap();
                assert!(is_canonical_base64url_19(peer), "{case_id}");
                assert!(!is_canonical_base64url_19(input), "{case_id}");
            }
            other => panic!("unexpected carrier_kind {other} in {case_id}"),
        }
    }
}

#[test]
fn x25519_multikey_enforces_exact_48_char_34_byte_multicodec_layout() {
    assert!(is_x25519_multikey(
        "z6LSqJx82hap7xzqc4dRzHR7HFy2WCH8Nh7MtyLHwxcxwcTm"
    ));
    for invalid in [
        "",
        "z6LSDeviceHpkeKey",
        "z6LSqJx82hap7xzqc4dRzHR7HFy2WCH8Nh7MtyLHwxcxwcTm1",
        "z6LSqJx82hap7xzqc4dRzHR7HFy2WCH8Nh7MtyLHwxcxwcT",
        "z6LSqJx82hap7xzqc4dRzHR7HFy2WCH8Nh7MtyLHwxcxwcT0",
        "z6MkvMW3tjuvW6PqYiX8dLRNwZWyGhxe3biRDjA4ZPiBaFaJ",
    ] {
        assert!(!is_x25519_multikey(invalid), "{invalid} must be rejected");
    }
}
