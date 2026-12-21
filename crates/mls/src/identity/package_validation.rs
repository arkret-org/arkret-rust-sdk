use super::*;

pub(super) fn decode_key_package_at(
    provider: &OpenMlsRustCrypto,
    record: &MlsKeyPackageRecord,
    accepted_at: Option<Timestamp>,
) -> Result<KeyPackage> {
    let bytes = decode(&record.keypackage)?;
    let actual_hash = canonical::sha256_digest(&bytes);
    if actual_hash != record.keypackage_ref.as_str() {
        return Err(Error::Protocol("MLS KeyPackage hash mismatch".to_owned()));
    }

    validate_record_ciphersuite(record)?;
    let keypackage = parse_key_package_at(provider, &bytes, accepted_at)?;
    let credential = keypackage.leaf_node().credential();
    if credential.credential_type() != openmls::prelude::CredentialType::Basic
        || decode_leaf_credential(credential.serialized_content())? != record.actor_id
    {
        return Err(Error::Protocol(
            "claimed KeyPackage BasicCredential differs from record actor_id".to_owned(),
        ));
    }
    Ok(keypackage)
}

pub(super) fn validate_record_ciphersuite(record: &MlsKeyPackageRecord) -> Result<()> {
    if record.cipher_suites.as_slice() != [ARKRET_MLS_CIPHERSUITE_CANONICAL_ID] {
        return Err(Error::Protocol(format!(
            "{}: KeyPackage record cipher_suites must name the active suite",
            arkret_wire::ReasonCode::UNSUPPORTED_CIPHERSUITE
        )));
    }
    Ok(())
}

pub(super) fn parse_active_key_package(
    provider: &OpenMlsRustCrypto,
    bytes: &[u8],
) -> Result<KeyPackage> {
    parse_key_package_at(provider, bytes, None)
}

pub(super) fn parse_key_package_at(
    provider: &OpenMlsRustCrypto,
    bytes: &[u8],
    at: Option<Timestamp>,
) -> Result<KeyPackage> {
    let key_package_in = KeyPackageIn::tls_deserialize_exact(bytes).map_err(mls_error)?;
    let keypackage = match at {
        Some(at) => key_package_in.validate_with_lifetime_policy(
            provider.crypto(),
            ProtocolVersion::Mls10,
            openmls::group::LeafNodeLifetimePolicy::VerifyAt(at.as_second().try_into().map_err(
                |_| Error::Protocol("KeyPackage verification predates Unix epoch".to_owned()),
            )?),
        ),
        None => key_package_in.validate(provider.crypto(), ProtocolVersion::Mls10),
    }
    .map_err(mls_error)?;
    super::require_leaf_signing_key(keypackage.leaf_node().signature_key().as_slice())?;
    if keypackage.ciphersuite() != ARKRET_MLS_CIPHERSUITE {
        return Err(Error::Protocol(format!(
            "{}: KeyPackage cipher suite has no active registry row",
            arkret_wire::ReasonCode::UNSUPPORTED_CIPHERSUITE
        )));
    }
    Ok(keypackage)
}

pub(crate) fn verified_key_package_actor_and_signature_key(
    bytes: &[u8],
    at: Option<Timestamp>,
) -> Result<(ActorId, Vec<u8>, Option<arkret_wire::EndpointAuthBundleId>)> {
    let provider = OpenMlsRustCrypto::default();
    let keypackage = parse_key_package_at(&provider, bytes, at)?;
    let leaf = keypackage.leaf_node();
    let credential = leaf.credential();
    if credential.credential_type() != openmls::prelude::CredentialType::Basic {
        return Err(Error::Protocol(
            "KeyPackage LeafNode must carry an Arkret BasicCredential".to_owned(),
        ));
    }
    Ok((
        decode_leaf_credential(credential.serialized_content())?,
        leaf.signature_key().as_slice().to_vec(),
        endpoint_bundle_id(leaf)?,
    ))
}

/// Decode a TLS-serialized wire KeyPackage into minimal-metadata author-leaf
/// material (encryption-and-audit.md §2.10.3). The KeyPackage is
/// cryptographically validated (RFC 9420 §10) before its leaf fields are
/// trusted. `leaf_index` is caller-assigned — a wire KeyPackage carries no
/// tree position; servers folding claimed KeyPackages into an
/// [`crate::AuthorGroupStateView`] number them by iteration order.
pub fn author_leaf_from_key_package_bytes(
    bytes: &[u8],
    leaf_index: u32,
) -> Result<crate::AuthorLeaf> {
    let provider = OpenMlsRustCrypto::default();
    let keypackage = parse_active_key_package(&provider, bytes)?;
    let leaf = keypackage.leaf_node();
    let leaf_credential = leaf.credential();
    if leaf_credential.credential_type() != openmls::prelude::CredentialType::Basic {
        return Err(Error::Protocol(
            "KeyPackage LeafNode must carry an Arkret BasicCredential".to_owned(),
        ));
    }
    decode_leaf_credential(leaf_credential.serialized_content())?;
    let credential = crate::AuthorLeafCredential::Basic {
        identity: leaf_credential.serialized_content().to_vec(),
    };
    Ok(crate::AuthorLeaf {
        leaf_index,
        credential,
        signature_key: leaf.signature_key().as_slice().to_vec(),
        leaf_node_canonical_bytes: leaf.tls_serialize_detached().map_err(mls_error)?,
    })
}

/// Registered `canonical_id` of the cipher suite a TLS-serialized KeyPackage
/// declares (`mls-ciphersuite-registry.json`).
///
/// Only the active registry suite has a wire identity in v1: any other
/// suite, including a reserved one the MLS library could process, fails
/// closed with `unsupported_ciphersuite` and is never mapped onto the active
/// suite.
pub fn keypackage_ciphersuite_canonical_id(bytes: &[u8]) -> Result<&'static str> {
    let provider = OpenMlsRustCrypto::default();
    parse_active_key_package(&provider, bytes)?;
    Ok(ARKRET_MLS_CIPHERSUITE_CANONICAL_ID)
}

/// Validate the signed RFC 9420 reuse flag and lifetime at upload or claim.
/// The endpoint deadline is the earliest expiry of the verified chain.
pub fn validate_keypackage_reuse(
    bytes: &[u8],
    advertised_reusable: bool,
    endpoint_deadline: Option<Timestamp>,
) -> Result<()> {
    let package = parse_active_key_package(&OpenMlsRustCrypto::default(), bytes)?;
    if package.last_resort() != advertised_reusable {
        return Err(Error::Protocol(
            "KeyPackage reuse flag differs from the signed extension".into(),
        ));
    }
    if advertised_reusable {
        let lifetime = package.life_time();
        validate_reuse_window(
            lifetime.not_before(),
            lifetime.not_after(),
            endpoint_deadline,
        )?;
    }
    Ok(())
}

fn validate_reuse_window(before: u64, after: u64, deadline: Option<Timestamp>) -> Result<()> {
    if !after
        .checked_sub(before)
        .is_some_and(|seconds| (1..=2_592_000).contains(&seconds))
        || deadline.is_some_and(|at| u64::try_from(at.as_second()).map_or(true, |end| after > end))
    {
        return Err(Error::Protocol(
            "last-resort lifetime exceeds the authorized window".into(),
        ));
    }
    Ok(())
}

#[cfg(test)]
#[test]
fn last_resort_uses_signed_seconds_and_the_exact_chain_ceiling() {
    let end = Timestamp::from_parts(2_592_001, 0).unwrap();
    assert!(validate_reuse_window(1, 2_592_001, Some(end)).is_ok());
    assert!(validate_reuse_window(1, 2_592_002, None).is_err());
    assert!(validate_reuse_window(2, 2_592_002, Some(end)).is_err());
    assert!(
        validate_reuse_window(
            1,
            2_592_001,
            Some(end - jiff::SignedDuration::from_millis(1))
        )
        .is_err()
    );
    assert!(validate_reuse_window(1, 1, None).is_err());
    assert!(validate_reuse_window(2, 1, None).is_err());
}

/// Return the application capabilities authenticated by the KeyPackage
/// LeafNode signature.
pub fn keypackage_capabilities_from_key_package_bytes(bytes: &[u8]) -> Result<Vec<String>> {
    let provider = OpenMlsRustCrypto::default();
    let keypackage = parse_active_key_package(&provider, bytes)?;
    signed_package_capabilities(&keypackage)
}

pub(super) fn signed_package_capabilities(keypackage: &KeyPackage) -> Result<Vec<String>> {
    let extension = keypackage
        .leaf_node()
        .extensions()
        .unknown(MLS_KEYPACKAGE_CAPABILITIES_EXTENSION_TYPE)
        .ok_or_else(|| {
            Error::Protocol("KeyPackage LeafNode keypackage_capabilities is missing".to_owned())
        })?;
    decode_keypackage_capability_extension(&extension.0)
        .map_err(|error| Error::Protocol(error.to_string()))
}

/// Verify that the HTTP/storage projection exactly repeats the capabilities
/// authenticated by the KeyPackage LeafNode signature.
pub fn validate_keypackage_capability_binding(bytes: &[u8], advertised: &[String]) -> Result<()> {
    let keypackage = parse_active_key_package(&OpenMlsRustCrypto::default(), bytes)?;
    verify_package_capabilities(&keypackage, advertised)
}

pub(super) fn verify_package_capabilities(
    keypackage: &KeyPackage,
    advertised: &[String],
) -> Result<()> {
    let advertised_refs = advertised.iter().map(String::as_str).collect::<Vec<_>>();
    validate_advertised_keypackage_capabilities(&advertised_refs)
        .map_err(|error| Error::Protocol(error.to_string()))?;
    let signed = signed_package_capabilities(keypackage)?;
    if signed != advertised {
        return Err(Error::Protocol(
            "outer KeyPackage capabilities do not match signed LeafNode capabilities".to_owned(),
        ));
    }
    Ok(())
}

impl zeroize::Zeroize for OpenMlsIdentityStateSnapshot {
    fn zeroize(&mut self) {
        self.storage_entries.zeroize();
    }
}

impl zeroize::ZeroizeOnDrop for OpenMlsIdentityStateSnapshot {}
