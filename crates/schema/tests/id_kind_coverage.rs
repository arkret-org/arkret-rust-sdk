//! Pins the SDK's declared typed-id coverage to the types it actually ships.
//!
//! `SUPPORTED_ID_KINDS` and `SUPPORTED_SPECIAL_FORM_ID_KINDS` feed the
//! `unlisted_id_kinds` / `unlisted_special_form_id_kinds` halves of
//! [`SpecArtifactBundle::drift_report`], which decide whether the SDK covers
//! the spec `id-kind-registry.json`. Until now both lists were hand-copied
//! strings with nothing tying them to `arkret-identifiers`, so either could
//! claim a kind with no newtype behind it, or silently fall behind while the
//! newtypes existed all along. Both failure modes had actually happened: the
//! uuid list lagged five kinds, and the special-form list claimed four kinds
//! the crate shipped no type for.
//!
//! `arkret-identifiers` sits below `arkret-wire` in the frozen layering, so it
//! cannot read the generated registry descriptors itself. This crate can see
//! both sides, which makes it the only correct place for the comparison.

use std::collections::BTreeSet;

use arkret_identifiers::{
    DECLARED_EVENT_TOKEN_ID_KIND_PREFIXES, DECLARED_ISSUER_ALLOCATED_ID_KIND_PREFIXES,
    DECLARED_SPECIAL_FORM_ID_KINDS, DECLARED_SUITE_TAGGED_FULL_DIGEST_ID_KIND_PREFIXES,
    DECLARED_UUID_ID_KIND_PREFIXES,
};
use arkret_schema::generated::{REGISTERED_ID_KINDS, REGISTERED_SPECIAL_FORM_ID_KINDS};
use arkret_schema_conformance::{SUPPORTED_ID_KINDS, SUPPORTED_SPECIAL_FORM_ID_KINDS};

fn accepts<T: serde::de::DeserializeOwned>(value: &str) -> bool {
    serde_json::from_value::<T>(serde_json::Value::String(value.to_owned())).is_ok()
}

#[test]
fn newly_covered_producer_ids_reject_noncanonical_wire_values() {
    macro_rules! check {
        ($ty:ty, $prefix:literal) => {
            assert!(accepts::<$ty>(concat!(
                $prefix,
                "01987de1-3914-7000-8000-000000000001"
            )));
            for suffix in [
                "01987de1-3914-4000-8000-000000000001",
                "01987DE1-3914-7000-8000-000000000001",
                "01987de1-3914-7000-7000-000000000001",
                "sha256:aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa",
                "free-form",
            ] {
                assert!(!accepts::<$ty>(&format!("{}{}", $prefix, suffix)));
            }
            assert!(!accepts::<$ty>("01987de1-3914-7000-8000-000000000001"));
        };
    }
    check!(
        arkret_identifiers::DevicePairingRequestId,
        "ak:device_pairing_request:"
    );
}

#[test]
fn newly_covered_special_forms_enforce_their_registered_shapes() {
    let valid_challenge =
        arkret_identifiers::OrganizationRegistrationChallengeId::from_bytes([0xab; 32]);
    assert!(accepts::<
        arkret_identifiers::OrganizationRegistrationChallengeId,
    >(valid_challenge.as_str()));
    for invalid in [
        "ak:organization_registration_challenge:QjKOSorlqs3IquY7OikTUTy_Z0mMiL0X2mK4jAOT4R5",
        "ak:organization_registration_challenge:QjKOSorlqs3IquY7OikTUTy_Z0mMiL0X2mK4jAOT4R",
        "QjKOSorlqs3IquY7OikTUTy_Z0mMiL0X2mK4jAOT4R4",
    ] {
        assert!(!accepts::<
            arkret_identifiers::OrganizationRegistrationChallengeId,
        >(invalid));
    }

    let mut sha256_bytes = [0xab; 33];
    sha256_bytes[0] = arkret_identifiers::DigestSuiteCode::Sha256 as u8;
    let sha256_token = arkret_identifiers::encode_digest_token("", sha256_bytes);
    let mut blake3_bytes = [0xab; 33];
    blake3_bytes[0] = arkret_identifiers::DigestSuiteCode::Blake3 as u8;
    let blake3_token = arkret_identifiers::encode_digest_token("", blake3_bytes);
    macro_rules! check_sha256_tagged {
        ($ty:ty, $prefix:literal) => {
            assert!(accepts::<$ty>(&format!("{}{}", $prefix, sha256_token)));
            for suffix in [
                blake3_token.as_str(),
                "a".repeat(43).as_str(),
                "a".repeat(45).as_str(),
                format!("sha256:{}", "ab".repeat(32)).as_str(),
            ] {
                assert!(!accepts::<$ty>(&format!("{}{}", $prefix, suffix)));
            }
            assert!(!accepts::<$ty>(&sha256_token));
        };
    }
    check_sha256_tagged!(
        arkret_identifiers::OrganizationRegistrationReceiptId,
        "ak:organization_registration_receipt:"
    );
    check_sha256_tagged!(arkret_wire::SignerEvidenceRef, "ak:signer_evidence:");
    assert!(accepts::<arkret_identifiers::DidCoreId>(
        "ak:did_core:web:service.example"
    ));
    assert!(!accepts::<arkret_identifiers::DidCoreId>(
        "did:web:service.example"
    ));
    assert!(!accepts::<arkret_identifiers::DidCoreId>(
        "ak:did_core:web:service.example/path"
    ));
}

fn declared_special_kinds() -> BTreeSet<&'static str> {
    DECLARED_SPECIAL_FORM_ID_KINDS
        .iter()
        .copied()
        .chain([
            arkret_wire::SignerEvidenceRef::ID_KIND,
            arkret_wire::EndpointBundleRef::ID_KIND,
        ])
        .chain(
            [
                arkret_identifiers::RealmAuthorityHandoffId::KIND_PREFIX,
                arkret_identifiers::StreamCommitId::KIND_PREFIX,
                arkret_identifiers::RealmSnapshotId::KIND_PREFIX,
            ]
            .map(|prefix| {
                prefix
                    .strip_prefix("ak:")
                    .and_then(|rest| rest.strip_suffix(':'))
                    .expect("special-form type has ak:<kind>: prefix")
            }),
        )
        .collect()
}

fn declared_kinds() -> BTreeSet<&'static str> {
    DECLARED_UUID_ID_KIND_PREFIXES
        .iter()
        .copied()
        .chain(DECLARED_EVENT_TOKEN_ID_KIND_PREFIXES.iter().copied())
        .chain(DECLARED_ISSUER_ALLOCATED_ID_KIND_PREFIXES.iter().copied())
        .chain(
            DECLARED_SUITE_TAGGED_FULL_DIGEST_ID_KIND_PREFIXES
                .iter()
                .copied()
                .filter(|prefix| {
                    ![
                        arkret_identifiers::RealmAuthorityHandoffId::KIND_PREFIX,
                        arkret_identifiers::StreamCommitId::KIND_PREFIX,
                        arkret_identifiers::RealmSnapshotId::KIND_PREFIX,
                    ]
                    .contains(prefix)
                }),
        )
        .chain(std::iter::once(arkret_identifiers::RealmId::KIND_PREFIX))
        .map(|prefix| {
            prefix
                .strip_prefix("ak:")
                .and_then(|rest| rest.strip_suffix(':'))
                .unwrap_or_else(|| panic!("declared id-kind prefix is not `ak:<kind>:`: {prefix}"))
        })
        .collect()
}

#[test]
fn supported_id_kinds_match_the_typed_ids_the_sdk_ships() {
    let declared = declared_kinds();
    let supported: BTreeSet<&str> = SUPPORTED_ID_KINDS.iter().copied().collect();

    let claimed_without_type: Vec<&&str> = supported.difference(&declared).collect();
    assert!(
        claimed_without_type.is_empty(),
        "SUPPORTED_ID_KINDS claims spec coverage for kinds with no typed id in \
         arkret-identifiers: {claimed_without_type:?}. Either add the newtype to the \
         declare_uuid_id_kinds! block or drop the claim — do not leave the drift gate \
         asserting support that does not exist."
    );

    let typed_but_undeclared: Vec<&&str> = declared.difference(&supported).collect();
    assert!(
        typed_but_undeclared.is_empty(),
        "arkret-identifiers ships typed ids that SUPPORTED_ID_KINDS does not declare: \
         {typed_but_undeclared:?}. Add them, otherwise drift_report reports them as \
         unlisted spec entries even though the SDK supports them."
    );
}

#[test]
fn supported_id_kinds_has_no_duplicates() {
    let unique: BTreeSet<&str> = SUPPORTED_ID_KINDS.iter().copied().collect();
    assert_eq!(
        unique.len(),
        SUPPORTED_ID_KINDS.len(),
        "SUPPORTED_ID_KINDS contains duplicate entries; set comparison would hide the \
         second copy"
    );
}

#[test]
fn supported_special_form_id_kinds_match_the_types_the_sdk_ships() {
    let declared: BTreeSet<&str> = declared_special_kinds();
    let supported: BTreeSet<&str> = SUPPORTED_SPECIAL_FORM_ID_KINDS.iter().copied().collect();

    let claimed_without_type: Vec<&&str> = supported.difference(&declared).collect();
    assert!(
        claimed_without_type.is_empty(),
        "SUPPORTED_SPECIAL_FORM_ID_KINDS claims spec coverage for kinds with no type in \
         arkret-identifiers: {claimed_without_type:?}. Either add the type to the \
         declare_special_form_id_kinds! block or drop the claim — do not leave the drift gate \
         asserting support that does not exist."
    );

    let typed_but_undeclared: Vec<&&str> = declared.difference(&supported).collect();
    assert!(
        typed_but_undeclared.is_empty(),
        "arkret-identifiers ships special-form types that SUPPORTED_SPECIAL_FORM_ID_KINDS does \
         not declare: {typed_but_undeclared:?}. Add them, otherwise drift_report reports them as \
         unlisted spec entries even though the SDK supports them."
    );
}

#[test]
fn supported_special_form_id_kinds_has_no_duplicates() {
    let unique: BTreeSet<&str> = SUPPORTED_SPECIAL_FORM_ID_KINDS.iter().copied().collect();
    assert_eq!(
        unique.len(),
        SUPPORTED_SPECIAL_FORM_ID_KINDS.len(),
        "SUPPORTED_SPECIAL_FORM_ID_KINDS contains duplicate entries; set comparison would hide \
         the second copy"
    );
}

#[test]
fn typed_id_kinds_match_the_generated_registries() {
    let declared = declared_kinds();
    let registered: BTreeSet<_> = REGISTERED_ID_KINDS.iter().map(|entry| entry.kind).collect();
    assert_eq!(declared, registered);
    assert_eq!(
        declared.len(),
        DECLARED_UUID_ID_KIND_PREFIXES.len()
            + DECLARED_EVENT_TOKEN_ID_KIND_PREFIXES.len()
            + DECLARED_ISSUER_ALLOCATED_ID_KIND_PREFIXES.len()
            + DECLARED_SUITE_TAGGED_FULL_DIGEST_ID_KIND_PREFIXES.len()
            - 3 // StreamCommit, RealmAuthorityHandoff, RealmSnapshot are special forms.
            + 1,
        "two typed ids share an `ak:<kind>:` prefix; each prefix must belong to exactly one type"
    );

    let declared_special_forms: BTreeSet<&str> = declared_special_kinds();
    assert_eq!(
        declared_special_forms.len(),
        DECLARED_SPECIAL_FORM_ID_KINDS.len() + 5,
        "two special-form types claim the same registry kind; each kind must belong to exactly \
         one type"
    );

    // The registry also describes the outer syntax of two profile extensions.
    // Their inner payloads are validated by the owning profile.
    let registered_special_forms: BTreeSet<_> = REGISTERED_SPECIAL_FORM_ID_KINDS
        .iter()
        .map(|entry| entry.kind)
        .collect();
    let mut covered_special_forms = declared_special_forms;
    for profile_extension in ["mls", "pseudonym"] {
        assert!(covered_special_forms.insert(profile_extension));
    }
    assert_eq!(covered_special_forms, registered_special_forms);
}

#[test]
fn endpoint_bundle_requires_a_suite_tagged_sha256_digest() {
    use arkret_wire::EndpointBundleRef;
    let valid = EndpointBundleRef::from_digest([0xab; 32]);
    assert!(accepts::<EndpointBundleRef>(valid.as_str()));
    let mut blake3_bytes = [0xab; 33];
    blake3_bytes[0] = arkret_identifiers::DigestSuiteCode::Blake3 as u8;
    let blake3 =
        arkret_identifiers::encode_digest_token(EndpointBundleRef::KIND_PREFIX, blake3_bytes);
    for rejected in [
        blake3.as_str(),
        &format!(
            "ak:{}:sha256:{}",
            EndpointBundleRef::ID_KIND,
            "ab".repeat(32)
        ),
        &format!("ak:{}:{}", EndpointBundleRef::ID_KIND, "a".repeat(43)),
        &format!("ak:{}:{}", EndpointBundleRef::ID_KIND, "a".repeat(45)),
    ] {
        assert!(!accepts::<EndpointBundleRef>(rejected));
    }
}
