use serde_json::json;

use super::*;

#[test]
fn canonical_json_sorts_object_keys() {
    let value = json!({ "b": 2, "a": 1 });
    let actual = canonical_json_string(&value).unwrap();
    assert_eq!(actual, r#"{"a":1,"b":2}"#);
    assert_eq!(
        sha256_digest(actual.as_bytes()),
        "sha256:43258cff783fe7036d8a43033f830adfc60ec037382473548ac742b888292777"
    );
}

#[test]
fn unsigned_value_drops_only_the_named_members() {
    let signed = json!({
        "actor_id": "ak:did_core:web:alice.example",
        "proof": { "jws": "..." },
        "proofs": [{ "jws": "..." }],
        "sequence": 7,
    });

    let unsigned = unsigned_value(&signed, &["proof", "proofs"]).unwrap();
    assert_eq!(
        unsigned,
        json!({ "actor_id": "ak:did_core:web:alice.example", "sequence": 7 })
    );

    // An absent member is not an error: an unsigned draft and a family that
    // omits an empty proof array both reach the same signing input as the
    // signed object with its proof stripped.
    assert_eq!(
        unsigned_value(&unsigned, &["proof", "proofs"]).unwrap(),
        unsigned
    );
}

#[test]
fn unsigned_value_rejects_a_non_object_payload() {
    assert!(matches!(
        unsigned_value(&json!([1, 2, 3]), &["proof"]),
        Err(Error::Protocol(_))
    ));
}

#[test]
fn canonical_json_rejects_float_numbers() {
    let value = json!({ "n": 1.5 });
    assert!(matches!(
        canonical_json_string(&value),
        Err(Error::NonCanonicalNumber)
    ));
}

#[test]
fn canonical_json_rejects_float_zero() {
    let value = json!({ "n": 0.0 });
    assert!(matches!(
        canonical_json_string(&value),
        Err(Error::NonCanonicalNumber)
    ));
}

#[test]
fn is_nfc_distinguishes_composition() {
    assert!(is_nfc("caf\u{e9}")); // precomposed é
    assert!(!is_nfc("cafe\u{301}")); // e + combining acute
}

#[test]
fn write_string_rejects_embedded_feff() {
    let value = json!({ "x": "a\u{feff}b" });
    assert!(matches!(
        canonical_json_bytes(&value),
        Err(Error::NonCanonicalString(_))
    ));
}

#[test]
fn canonical_json_rejects_non_nfc_string() {
    let value = json!({ "name": "cafe\u{301}" }); // decomposed e + acute
    assert!(matches!(
        canonical_json_bytes(&value),
        Err(Error::NonCanonicalString(_))
    ));
}

#[test]
fn from_canonical_json_slice_rejects_non_nfc_string() {
    let json = "{\"name\":\"cafe\u{301}\"}";
    let err = from_canonical_json_slice::<Value>(json.as_bytes()).unwrap_err();
    assert!(matches!(err, Error::NonCanonicalString(_)));
}

#[test]
fn parse_canonical_json_rejects_leading_bom() {
    let mut bytes = vec![0xEF, 0xBB, 0xBF];
    bytes.extend_from_slice(br#"{"a":1}"#);
    assert!(matches!(
        parse_canonical_json(&bytes),
        Err(Error::NonCanonicalString(_))
    ));
}

#[test]
fn validate_canonical_bytes_rejects_non_nfc_string() {
    let json = "{\"name\":\"cafe\u{301}\"}"; // decomposed é in a value
    assert!(matches!(
        validate_canonical_bytes(json.as_bytes()),
        Err(Error::NonCanonicalString(_))
    ));
}

#[test]
fn validate_canonical_bytes_accepts_nfc() {
    let json = r#"{"a":1,"name":"abc"}"#;
    assert!(validate_canonical_bytes(json.as_bytes()).is_ok());
}

#[test]
fn validate_canonical_bytes_rejects_unsorted_object_keys() {
    let bytes = br#"{"b":2,"a":1}"#;
    let err = validate_canonical_bytes(bytes).unwrap_err();
    assert!(matches!(err, Error::Protocol(_)));

    let err = from_canonical_json_slice::<Value>(bytes).unwrap_err();
    assert!(matches!(err, Error::Protocol(_)));
}

#[test]
fn validate_canonical_bytes_accepts_byte_for_byte_canonical_json() {
    let value = json!({ "b": 2, "a": { "d": 4, "c": 3 } });
    let bytes = canonical_json_bytes(&value).unwrap();
    assert_eq!(
        std::str::from_utf8(&bytes).unwrap(),
        r#"{"a":{"c":3,"d":4},"b":2}"#
    );

    validate_canonical_bytes(&bytes).unwrap();
    let parsed = from_canonical_json_slice::<Value>(&bytes).unwrap();
    assert_eq!(parsed, value);
}

#[test]
fn validate_canonical_bytes_rejects_whitespace() {
    let err = validate_canonical_bytes(br#"{ "a":1}"#).unwrap_err();
    assert!(matches!(err, Error::Protocol(_)));
}

#[test]
fn validate_canonical_bytes_rejects_alternate_string_escape() {
    let err = validate_canonical_bytes(br#"{"a":"\u0062"}"#).unwrap_err();
    assert!(matches!(err, Error::Protocol(_)));
}

#[test]
fn validate_timestamp_canonical_accepts_fixed_milliseconds() {
    assert!(validate_timestamp_canonical("2026-04-26T00:00:00.000Z").is_ok());
    assert!(validate_timestamp_canonical("2026-12-31T23:59:59.734Z").is_ok());
}

#[test]
fn validate_timestamp_canonical_rejects_offset_form() {
    assert!(validate_timestamp_canonical("2026-04-26T00:00:00+00:00").is_err());
    assert!(validate_timestamp_canonical("2026-04-26T00:00:00+05:30").is_err());
}

#[test]
fn validate_timestamp_canonical_rejects_wrong_fraction_width() {
    assert!(validate_timestamp_canonical("2026-04-26T00:00:00Z").is_err());
    assert!(validate_timestamp_canonical("2026-04-26T00:00:00.1Z").is_err());
    assert!(validate_timestamp_canonical("2026-04-26T00:00:00.123456Z").is_err());
}

#[test]
fn validate_timestamp_canonical_rejects_lowercase_t_or_z() {
    assert!(validate_timestamp_canonical("2026-04-26t00:00:00Z").is_err());
    assert!(validate_timestamp_canonical("2026-04-26T00:00:00z").is_err());
}

#[test]
fn format_timestamp_canonical_roundtrips_through_validate() {
    let when = "2026-06-03T12:34:56.789Z"
        .parse::<crate::Timestamp>()
        .unwrap();
    let formatted = format_timestamp_canonical(when);
    assert_eq!(formatted, "2026-06-03T12:34:56.789Z");
    assert_eq!(formatted.len(), 24);
    // The formatter's output MUST be accepted by the validator.
    validate_timestamp_canonical(&formatted).expect("formatted timestamp must validate");
}

#[test]
fn millisecond_timestamp_helpers_fix_precision_before_serde() {
    let when = "2026-06-03T12:34:56.789123Z"
        .parse::<crate::Timestamp>()
        .unwrap();
    let normalized = normalize_timestamp_canonical(when);

    assert_eq!(
        serde_json::to_value(normalized).unwrap(),
        serde_json::json!("2026-06-03T12:34:56.789Z")
    );
    assert_eq!(
        format_timestamp_canonical(normalized),
        "2026-06-03T12:34:56.789Z"
    );
    validate_timestamp_canonical("2026-06-03T12:34:56.789Z").unwrap();
    assert!(validate_timestamp_canonical("2026-06-03T12:34:56Z").is_err());
    assert!(validate_timestamp_canonical("2026-06-03T12:34:56.789123Z").is_err());
    assert!(validate_timestamp_canonical("2026-06-03T12:34:56.789+00:00").is_err());
}

#[test]
fn timestamp_normalization_floors_before_the_unix_epoch() {
    let value = "1969-12-31T23:59:59.999500Z"
        .parse::<crate::Timestamp>()
        .unwrap();
    let normalized = normalize_timestamp_canonical(value);

    assert_eq!(normalized.as_millisecond(), -1);
    assert_eq!(
        format_timestamp_canonical(normalized),
        "1969-12-31T23:59:59.999Z"
    );
}

#[test]
fn canonical_timestamp_lexical_order_matches_chronological_order() {
    let values = [
        "1969-12-31T23:59:59.999Z",
        "1970-01-01T00:00:00.000Z",
        "2024-02-29T23:59:59.999Z",
        "9999-12-31T23:59:59.999Z",
    ];
    for pair in values.windows(2) {
        validate_timestamp_canonical(pair[0]).unwrap();
        validate_timestamp_canonical(pair[1]).unwrap();
        assert!(pair[0] < pair[1]);
        assert!(
            pair[0].parse::<crate::Timestamp>().unwrap()
                < pair[1].parse::<crate::Timestamp>().unwrap()
        );
    }
}

#[test]
fn canonical_timestamp_rejects_all_noncanonical_wire_classes() {
    for rejected in [
        "2026-07-21T10:00:00Z",
        "2026-07-21T10:00:00.7Z",
        "2026-07-21T10:00:00.734000Z",
        "2026-07-21T18:00:00.734+08:00",
        "2026-07-21t10:00:00.734z",
        "2016-12-31T23:59:60.000Z",
        "2026-02-29T10:00:00.000Z",
        " 2026-07-21T10:00:00.000Z",
        "2026-07-21T10:00:00.000Z ",
    ] {
        assert!(
            validate_timestamp_canonical(rejected).is_err(),
            "accepted {rejected}"
        );
    }
}

#[test]
fn sha256_hex_has_no_prefix_and_matches_digest() {
    let hex = sha256_hex(b"hello");
    assert_eq!(
        hex,
        "2cf24dba5fb0a30e26e83b2ac5b9e29e1b161e5c1fa7425e73043362938b9824"
    );
    assert_eq!(hex.len(), 64);
    assert!(!hex.starts_with("sha256:"));
    assert_eq!(sha256_digest(b"hello"), format!("sha256:{hex}"));
}

#[test]
fn validate_timestamp_canonical_rejects_invalid_date() {
    assert!(validate_timestamp_canonical("2026-13-01T00:00:00.000Z").is_err());
    assert!(validate_timestamp_canonical("2026-02-30T00:00:00.000Z").is_err());
}

#[test]
fn validate_timestamp_canonical_rejects_empty_and_garbage() {
    assert!(validate_timestamp_canonical("").is_err());
    assert!(validate_timestamp_canonical("not-a-timestamp").is_err());
    assert!(validate_timestamp_canonical("Z").is_err());
}

#[test]
fn canonical_json_integer_roundtrip_preserves_sign() {
    assert_eq!(canonical_json_string(&json!(0)).unwrap(), "0");
    assert_eq!(canonical_json_string(&json!(1)).unwrap(), "1");
    assert_eq!(canonical_json_string(&json!(-1)).unwrap(), "-1");
    // The JSON safe-integer boundary `±(2^53 - 1)` MUST round-trip exactly.
    assert_eq!(
        canonical_json_string(&json!(MAX_SAFE_INTEGER)).unwrap(),
        "9007199254740991"
    );
    assert_eq!(
        canonical_json_string(&json!(-MAX_SAFE_INTEGER)).unwrap(),
        "-9007199254740991"
    );
}

#[test]
fn canonical_json_rejects_integers_outside_safe_range() {
    // Per encoding.md §2, integers beyond ±(2^53 - 1) MUST be rejected;
    // values that wide MUST be carried as explicitly-formatted strings so a
    // JS/browser verifier recomputing the digest cannot lose precision.
    assert!(matches!(
        canonical_json_string(&json!(MAX_SAFE_INTEGER + 1)),
        Err(Error::NumberOutOfSafeRange)
    ));
    assert!(matches!(
        canonical_json_string(&json!(-MAX_SAFE_INTEGER - 1)),
        Err(Error::NumberOutOfSafeRange)
    ));
    assert!(matches!(
        canonical_json_string(&json!(i64::MAX)),
        Err(Error::NumberOutOfSafeRange)
    ));
    assert!(matches!(
        canonical_json_string(&json!(i64::MIN)),
        Err(Error::NumberOutOfSafeRange)
    ));
    // u64 values above the safe-integer ceiling are rejected on the u64 arm.
    assert!(matches!(
        canonical_json_string(&json!(u64::MAX)),
        Err(Error::NumberOutOfSafeRange)
    ));
}

#[test]
fn parse_canonical_json_rejects_input_over_one_mebibyte() {
    // scalability-constraints.md §2: a single envelope over 1 MiB MUST
    // be rejected — the ingress helpers enforce the cap before parsing.
    let big_string = "a".repeat(MAX_CANONICAL_JSON_INGRESS_BYTES);
    let oversized = format!("{{\"k\":\"{big_string}\"}}");
    assert!(oversized.len() > MAX_CANONICAL_JSON_INGRESS_BYTES);
    let err = parse_canonical_json(oversized.as_bytes()).unwrap_err();
    assert!(matches!(err, Error::Protocol(_)));
    assert!(err.to_string().contains("ingress maximum"));

    let err = from_canonical_json_slice::<Value>(oversized.as_bytes()).unwrap_err();
    assert!(matches!(err, Error::Protocol(_)));
    assert!(validate_canonical_bytes(oversized.as_bytes()).is_err());

    // Exactly at the cap is still accepted (the bound is exclusive).
    let at_cap_payload = "a".repeat(MAX_CANONICAL_JSON_INGRESS_BYTES - 8);
    let at_cap = format!("{{\"k\":\"{at_cap_payload}\"}}");
    assert_eq!(at_cap.len(), MAX_CANONICAL_JSON_INGRESS_BYTES);
    parse_canonical_json(at_cap.as_bytes()).unwrap();
}

#[test]
fn parse_canonical_json_rejects_duplicate_keys() {
    // serde_json's bare from_slice silently takes last-wins; the canonical
    // ingress entry point MUST reject duplicate keys (signature malleability).
    let err = parse_canonical_json(br#"{"a":1,"a":2}"#).unwrap_err();
    assert!(matches!(err, Error::DuplicateObjectKey(ref k) if k == "a"));
}

#[test]
fn parse_canonical_json_rejects_nested_duplicate_keys() {
    let err = parse_canonical_json(br#"{"outer":{"b":1,"b":2}}"#).unwrap_err();
    assert!(matches!(err, Error::DuplicateObjectKey(ref k) if k == "b"));
}

#[test]
fn duplicate_key_diagnostic_preserves_marker_like_key_text() {
    let err = parse_canonical_json(br#"{"a at line 7":1,"a at line 7":2}"#).unwrap_err();
    assert!(matches!(
        err,
        Error::DuplicateObjectKey(ref key) if key == "a at line 7"
    ));
}

#[test]
fn canonical_value_fast_path_matches_generic_path() {
    let value = json!({"z": [3, 2, 1], "a": {"b": true}});
    assert_eq!(
        canonical_json_value_bytes(&value).unwrap(),
        canonical_json_bytes(&value).unwrap()
    );
}

#[test]
fn canonical_generic_path_rejects_floats_before_json_erases_nonfinite_values() {
    for value in [1.5, f64::NAN, f64::INFINITY, f64::NEG_INFINITY] {
        assert!(canonical_json_bytes(&value).is_err());
    }
}

#[test]
fn parse_canonical_json_accepts_distinct_keys() {
    let value = parse_canonical_json(br#"{"a":1,"b":{"c":2},"d":[1,2,3]}"#).unwrap();
    assert_eq!(value, json!({ "a": 1, "b": { "c": 2 }, "d": [1, 2, 3] }));
}

#[test]
fn canonical_json_nested_object_key_order() {
    let value = json!({ "z": { "b": 1, "a": 2 }, "a": 1 });
    let actual = canonical_json_string(&value).unwrap();
    assert_eq!(actual, r#"{"a":1,"z":{"a":2,"b":1}}"#);
}

#[test]
fn canonical_json_sorts_object_keys_by_utf16_code_units() {
    let supplementary = char::from_u32(0x10000).unwrap().to_string();
    let private_use = char::from_u32(0xE000).unwrap().to_string();
    let value = json!({ private_use.clone(): 2, supplementary.clone(): 1 });
    let actual = canonical_json_string(&value).unwrap();
    let supplementary_pos = actual.find(&format!("\"{supplementary}\"")).unwrap();
    let private_use_pos = actual.find(&format!("\"{private_use}\"")).unwrap();
    assert!(
        supplementary_pos < private_use_pos,
        "JCS sorts by UTF-16 code units, so U+10000 sorts before U+E000"
    );
}

#[test]
fn canonical_json_sorts_supplementary_before_u_ffff() {
    // Mirrors ak.vector.encoding.canonical_json.utf16_supplementary_order.v1:
    // U+1F600 (UTF-16 D83D DE00) sorts before U+FFFF because the high
    // surrogate 0xD83D compares below 0xFFFF, while code-point order would
    // reverse the two keys.
    let grin = char::from_u32(0x1F600).unwrap().to_string();
    let ffff = char::from_u32(0xFFFF).unwrap().to_string();
    let value = json!({ ffff.clone(): 2, grin.clone(): 1 });
    let actual = canonical_json_string(&value).unwrap();
    assert_eq!(actual, format!("{{\"{grin}\":1,\"{ffff}\":2}}"));
}

#[test]
fn canonical_json_string_escapes_special_characters() {
    let value = json!({ "key": "value\nwith\ttabs\"quotes\u{0001}" });
    let actual = canonical_json_string(&value).unwrap();
    assert!(actual.contains("\\n"));
    assert!(actual.contains("\\t"));
    assert!(actual.contains("\\\""));
    assert!(actual.contains("\\u0001"));
}

#[test]
fn canonical_digest_is_byte_stable_for_fixed_input() {
    // The empty-input digest is the canonical sha256(b"") value;
    // any drift here is a backwards-incompatible change downstream
    // (coland event_log, realm authority, policy hashing).
    assert_eq!(
        canonical_digest(b""),
        "sha256:e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855"
    );
    assert_eq!(
        canonical_digest(b"hello"),
        "sha256:2cf24dba5fb0a30e26e83b2ac5b9e29e1b161e5c1fa7425e73043362938b9824"
    );
}

#[test]
fn blake3_digest_matches_known_vectors_and_verifies() {
    assert_eq!(
        blake3_digest(b""),
        "blake3:af1349b9f5f9a1a6a0404dea36dcc9499bcb25c9adc112b7cc9a93cae41f3262"
    );
    assert_eq!(
        blake3_digest(b"abc"),
        "blake3:6437b3ac38465133ffb63b75273a8db548c558465d79db03fd359c6cd5bd9d85"
    );
    verify_digest(b"abc", &blake3_digest(b"abc")).unwrap();
    assert!(verify_digest(b"abd", &blake3_digest(b"abc")).is_err());
}

#[test]
fn domain_prefixed_canonical_digest_matches_registry_known_answer() {
    let transcript = serde_json::json!({
        "scopes": ["agent_operator", "contracted_service", "employment"]
    });
    assert_eq!(
        domain_prefixed_canonical_sha256("ak.accountability_scope_set.v1", &transcript).unwrap(),
        "sha256:3b184e4d6501c2b36ae5c19cfb652d5b203ebd3732e76081ba818b5ad066a9cf"
    );
}

#[test]
fn domain_prefixed_canonical_digest_is_order_stable_and_domain_bound() {
    let first = serde_json::json!({"b": 2, "a": 1});
    let reordered = serde_json::json!({"a": 1, "b": 2});
    let digest = domain_prefixed_canonical_sha256("test.example.v1", &first).unwrap();
    assert_eq!(
        digest,
        domain_prefixed_canonical_sha256("test.example.v1", &reordered).unwrap()
    );
    assert_ne!(
        digest,
        domain_prefixed_canonical_sha256("test.other.v1", &first).unwrap()
    );
    assert!(domain_prefixed_canonical_sha256("", &first).is_err());
    assert!(domain_prefixed_canonical_sha256("test.example.v1\n", &first).is_err());
}

#[test]
fn escaped_keys_surrogates_and_recursive_utf16_order() {
    for input in [
        br#"{"outer":[{"a":1,"\u0061":2}]}"#.as_slice(),
        br#"{"\ud800":1}"#,
        br#"["\udfff"]"#,
    ] {
        assert!(parse_json_rejecting_duplicate_keys(input).is_err());
    }
    let value =
        parse_json_rejecting_duplicate_keys(br#"[{"\ue000":2,"\ud83d\ude00":1},0]"#).unwrap();
    assert_eq!(
        canonical_json_string(&value).unwrap(),
        "[{\"\u{1F600}\":1,\"\u{E000}\":2},0]"
    );
}

#[test]
fn serializer_checks_wide_integers_and_preserves_custom_failures() {
    struct Invalid;
    impl Serialize for Invalid {
        fn serialize<S: serde::Serializer>(&self, _: S) -> Result<S::Ok, S::Error> {
            Err(serde::ser::Error::custom("invalid payload"))
        }
    }
    assert!(
        canonical_json_bytes(&Invalid)
            .unwrap_err()
            .to_string()
            .contains("invalid payload")
    );
    assert!(matches!(
        canonical_json_bytes(&i128::MIN),
        Err(Error::NumberOutOfSafeRange)
    ));
    assert!(matches!(
        canonical_json_bytes(&u128::MAX),
        Err(Error::NumberOutOfSafeRange)
    ));
    assert!(matches!(
        canonical_json_bytes(&[f64::NAN]),
        Err(Error::NonCanonicalNumber)
    ));
}

#[test]
fn serializer_visits_once_and_rejects_duplicate_members() {
    struct Pairs(std::cell::Cell<usize>, bool);
    impl Serialize for Pairs {
        fn serialize<S: serde::Serializer>(&self, s: S) -> Result<S::Ok, S::Error> {
            self.0.set(self.0.get() + 1);
            let mut map = s.serialize_map(None)?;
            map.serialize_entry("\u{e000}", &[1, 2])?;
            map.serialize_entry(if self.1 { "\u{e000}" } else { "\u{10000}" }, &true)?;
            map.end()
        }
    }
    let mut input = Pairs(0.into(), false);
    assert_eq!(
        canonical_json_string(&input).unwrap(),
        "{\"\u{10000}\":true,\"\u{e000}\":[1,2]}"
    );
    assert_eq!(input.0.get(), 1);
    input.1 = true;
    assert!(matches!(
        canonical_json_bytes(&input),
        Err(Error::DuplicateObjectKey(_))
    ));
}

#[test]
fn serializer_agrees_with_value_writer_for_nested_variants() {
    #[derive(Serialize)]
    enum Sample {
        Unit,
        Newtype(Option<u8>),
        Tuple(String, bool),
        Object { z: u32, a: Vec<u8> },
    }
    let input = [
        Sample::Unit,
        Sample::Newtype(None),
        Sample::Tuple("a\nb".into(), false),
        Sample::Object {
            z: 12,
            a: vec![1, 2],
        },
    ];
    assert_eq!(
        canonical_json_bytes(&input).unwrap(),
        canonical_json_value_bytes(&serde_json::to_value(input).unwrap()).unwrap()
    );
}

#[test]
fn numeric_map_keys_and_value_validation_share_the_safe_integer_limit() {
    let invalid = MAX_SAFE_INTEGER as u64 + 1;
    assert!(matches!(
        canonical_json_bytes(&std::collections::BTreeMap::from([(invalid, ())])),
        Err(Error::NumberOutOfSafeRange)
    ));
    assert!(matches!(
        validate_canonical_value(&json!(u64::MAX)),
        Err(Error::NumberOutOfSafeRange)
    ));
}

#[test]
fn precision_number_carrier_obeys_the_integer_profile() {
    #[derive(Serialize)]
    #[serde(rename = "$serde_json::private::Number")]
    struct Carrier<'a> {
        #[serde(rename = "$serde_json::private::Number")]
        token: &'a str,
    }
    for token in ["0", "-9007199254740991", "9007199254740991"] {
        assert_eq!(canonical_json_string(&Carrier { token }).unwrap(), token);
    }
    for token in [
        "1.0",
        "1e0",
        "01",
        "+1",
        "-0",
        " 1",
        "1 ",
        "1,2",
        "null",
        "9007199254740992",
        "-9007199254740992",
    ] {
        assert!(canonical_json_bytes(&Carrier { token }).is_err());
    }
    #[derive(Serialize)]
    #[serde(rename = "$serde_json::private::RawValue")]
    struct Raw {
        #[serde(rename = "$serde_json::private::RawValue")]
        token: &'static str,
    }
    assert!(canonical_json_bytes(&Raw { token: "1" }).is_err());
    let ordinary = std::collections::BTreeMap::from([("$serde_json::private::Number", "42")]);
    assert_eq!(
        canonical_json_string(&ordinary).unwrap(),
        r#"{"$serde_json::private::Number":"42"}"#
    );
}
