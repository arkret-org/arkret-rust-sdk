//! Recovery-secret key schedule for principal identity roots.

use ed25519_dalek::SigningKey;
use hpke::{Kem, Serializable};
use sha2::Sha256;
use thiserror::Error;
use zeroize::{Zeroize, ZeroizeOnDrop, Zeroizing};

const EXTRACT_SALT: &[u8] = b"arkret-identity-recovery-kdf-v1";
const ROOT_INFO: &[u8] = b"arkret/did-update/root/v1";
const RECOVERY_PROOF_INFO: &[u8] = b"arkret/recovery-proof/v1";
const BACKUP_HPKE_INFO: &[u8] = b"arkret/backup-hpke/v1";
const X25519_MULTICODEC_PREFIX: [u8; 2] = [0xec, 0x01];
const HPKE_X25519_KEM_SUITE_ID: &[u8] = b"KEM\x00\x20";

#[derive(Debug, Error)]
pub enum IdentityRecoveryKdfError {
    #[error("BIP-39 mnemonic is invalid: {0}")]
    InvalidMnemonic(String),
    #[error("identity recovery requires an English 24-word BIP-39 mnemonic")]
    MnemonicMustHave24Words,
    #[error("identity recovery mnemonic entropy must be exactly 32 bytes")]
    InvalidMnemonicEntropyLength,
    #[error("identity recovery mnemonic entropy generation failed: {0}")]
    Entropy(String),
    #[error("identity recovery root generation overflow")]
    RootGenerationOverflow,
    #[error("identity recovery HKDF expansion failed")]
    HkdfExpand,
    #[error("identity recovery HPKE derivation disagrees with the RFC 9180 implementation")]
    HpkeDerivationMismatch,
}

/// Generate the canonical English 24-word BIP-39 presentation of a fresh
/// 256-bit identity recovery secret.
pub fn generate_bip39_identity_recovery_mnemonic()
-> Result<Zeroizing<String>, IdentityRecoveryKdfError> {
    let mut entropy = Zeroizing::new([0u8; 32]);
    getrandom::fill(entropy.as_mut())
        .map_err(|error| IdentityRecoveryKdfError::Entropy(error.to_string()))?;
    format_bip39_identity_recovery_mnemonic(entropy.as_ref())
}

/// Render exactly 32 bytes of recovery entropy as an English 24-word BIP-39
/// mnemonic. This is the user-facing path named by key-management.md §3.3.
pub fn format_bip39_identity_recovery_mnemonic(
    entropy: &[u8],
) -> Result<Zeroizing<String>, IdentityRecoveryKdfError> {
    let entropy: &[u8; 32] = entropy
        .try_into()
        .map_err(|_| IdentityRecoveryKdfError::InvalidMnemonicEntropyLength)?;
    let mnemonic = bip39::Mnemonic::from_entropy_in(bip39::Language::English, entropy)
        .map_err(|error| IdentityRecoveryKdfError::InvalidMnemonic(error.to_string()))?;
    Ok(Zeroizing::new(
        mnemonic.words().collect::<Vec<_>>().join(" "),
    ))
}

/// Parse and return the canonical lower-case, single-space English 24-word
/// BIP-39 presentation accepted by the identity recovery KDF.
pub fn normalize_bip39_identity_recovery_mnemonic(
    input: &str,
) -> Result<Zeroizing<String>, IdentityRecoveryKdfError> {
    let collapsed = Zeroizing::new(input.split_whitespace().collect::<Vec<_>>().join(" "));
    let lowercase = Zeroizing::new(collapsed.to_ascii_lowercase());
    let mnemonic = bip39::Mnemonic::parse_in(bip39::Language::English, lowercase.as_str())
        .map_err(|error| IdentityRecoveryKdfError::InvalidMnemonic(error.to_string()))?;
    if mnemonic.word_count() != 24 {
        return Err(IdentityRecoveryKdfError::MnemonicMustHave24Words);
    }
    Ok(Zeroizing::new(
        mnemonic.words().collect::<Vec<_>>().join(" "),
    ))
}

/// Secret and public outputs for root generation `root_generation` and its
/// mandatory next-generation pre-rotation commitment.
#[derive(Zeroize, ZeroizeOnDrop)]
pub struct IdentityRecoveryKeyMaterial {
    pub prk: [u8; 32],
    #[zeroize(skip)]
    pub root_generation: u64,
    pub root_seed: [u8; 32],
    pub next_root_seed: [u8; 32],
    pub recovery_proof_seed: [u8; 32],
    pub backup_hpke_ikm: [u8; 32],
    #[zeroize(skip)]
    pub root_public_key: [u8; 32],
    #[zeroize(skip)]
    pub root_public_key_multikey: String,
    #[zeroize(skip)]
    pub next_root_public_key: [u8; 32],
    #[zeroize(skip)]
    pub next_root_public_key_multikey: String,
    #[zeroize(skip)]
    pub recovery_proof_public_key: [u8; 32],
    #[zeroize(skip)]
    pub recovery_proof_public_key_multikey: String,
    pub backup_hpke_derived_private_key: [u8; 32],
    pub backup_hpke_serialized_private_key: [u8; 32],
    #[zeroize(skip)]
    pub backup_hpke_public_key: [u8; 32],
    #[zeroize(skip)]
    pub backup_hpke_public_key_multikey: String,
    #[zeroize(skip)]
    pub next_root_key_hash: String,
}

impl std::fmt::Debug for IdentityRecoveryKeyMaterial {
    fn fmt(&self, formatter: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        formatter
            .debug_struct("IdentityRecoveryKeyMaterial")
            .field("root_generation", &self.root_generation)
            .field("root_public_key_multikey", &self.root_public_key_multikey)
            .field(
                "next_root_public_key_multikey",
                &self.next_root_public_key_multikey,
            )
            .field("next_root_key_hash", &self.next_root_key_hash)
            .field("secret_material", &"<redacted>")
            .finish()
    }
}

/// Convert an English 24-word BIP-39 mnemonic and passphrase to its raw
/// 64-byte recovery secret. The bytes are fed directly into HKDF-Extract.
pub fn bip39_identity_recovery_secret(
    mnemonic_utf8: &str,
    passphrase_utf8: &str,
) -> Result<Zeroizing<[u8; 64]>, IdentityRecoveryKdfError> {
    let normalized = normalize_bip39_identity_recovery_mnemonic(mnemonic_utf8)?;
    let mnemonic = bip39::Mnemonic::parse_in(bip39::Language::English, normalized.as_str())
        .map_err(|error| IdentityRecoveryKdfError::InvalidMnemonic(error.to_string()))?;
    Ok(Zeroizing::new(mnemonic.to_seed(passphrase_utf8)))
}

/// Derive the complete principal identity schedule from raw recovery-secret
/// bytes. Callers should normally request generation 0 at inception.
pub fn derive_identity_recovery_key_material(
    recovery_secret_bytes: &[u8],
    root_generation: u64,
) -> Result<IdentityRecoveryKeyMaterial, IdentityRecoveryKdfError> {
    let next_generation = root_generation
        .checked_add(1)
        .ok_or(IdentityRecoveryKdfError::RootGenerationOverflow)?;
    let (mut prk_output, hkdf) =
        hkdf::Hkdf::<Sha256>::extract(Some(EXTRACT_SALT), recovery_secret_bytes);
    let mut prk = Zeroizing::new([0u8; 32]);
    prk.copy_from_slice(&prk_output);
    prk_output[..].zeroize();
    let root_seed = expand_root(&hkdf, root_generation)?;
    let next_root_seed = expand_root(&hkdf, next_generation)?;
    let recovery_proof_seed = expand_fixed(&hkdf, RECOVERY_PROOF_INFO)?;
    let backup_hpke_ikm = expand_fixed(&hkdf, BACKUP_HPKE_INFO)?;

    let root_public_key = SigningKey::from_bytes(&root_seed)
        .verifying_key()
        .to_bytes();
    let next_root_public_key = SigningKey::from_bytes(&next_root_seed)
        .verifying_key()
        .to_bytes();
    let recovery_proof_public_key = SigningKey::from_bytes(&recovery_proof_seed)
        .verifying_key()
        .to_bytes();
    let root_public_key_multikey = ed25519_public_multikey(&root_public_key);
    let next_root_public_key_multikey = ed25519_public_multikey(&next_root_public_key);
    let recovery_proof_public_key_multikey = ed25519_public_multikey(&recovery_proof_public_key);

    type BackupKem = hpke::kem::X25519HkdfSha256;
    let backup_hpke_derived_private_key =
        derive_hpke_x25519_raw_private_key(backup_hpke_ikm.as_slice())?;
    let mut backup_hpke_serialized_private_key = backup_hpke_derived_private_key.clone();
    backup_hpke_serialized_private_key[0] &= 248;
    backup_hpke_serialized_private_key[31] &= 127;
    backup_hpke_serialized_private_key[31] |= 64;
    let (backup_private_key, backup_public_key) =
        <BackupKem as Kem>::derive_keypair(backup_hpke_ikm.as_slice());
    let mut backup_private_key_bytes = backup_private_key.to_bytes();
    let matches = backup_private_key_bytes[..] == backup_hpke_serialized_private_key[..];
    backup_private_key_bytes[..].zeroize();
    if !matches {
        return Err(IdentityRecoveryKdfError::HpkeDerivationMismatch);
    }
    let backup_public_key_bytes = backup_public_key.to_bytes();
    let backup_hpke_public_key: [u8; 32] = backup_public_key_bytes[..]
        .try_into()
        .expect("X25519 public keys are exactly 32 bytes");
    let backup_hpke_public_key_multikey = x25519_public_multikey(&backup_hpke_public_key);
    let next_root_key_hash = did_webvh_next_key_hash(&next_root_public_key_multikey);

    Ok(IdentityRecoveryKeyMaterial {
        prk: *prk,
        root_generation,
        root_seed: *root_seed,
        next_root_seed: *next_root_seed,
        recovery_proof_seed: *recovery_proof_seed,
        backup_hpke_ikm: *backup_hpke_ikm,
        root_public_key,
        root_public_key_multikey,
        next_root_public_key,
        next_root_public_key_multikey,
        recovery_proof_public_key,
        recovery_proof_public_key_multikey,
        backup_hpke_derived_private_key: *backup_hpke_derived_private_key,
        backup_hpke_serialized_private_key: *backup_hpke_serialized_private_key,
        backup_hpke_public_key,
        backup_hpke_public_key_multikey,
        next_root_key_hash,
    })
}

/// BIP-39 convenience wrapper for [`derive_identity_recovery_key_material`].
pub fn derive_identity_recovery_key_material_from_bip39(
    mnemonic_utf8: &str,
    passphrase_utf8: &str,
    root_generation: u64,
) -> Result<IdentityRecoveryKeyMaterial, IdentityRecoveryKdfError> {
    let secret = bip39_identity_recovery_secret(mnemonic_utf8, passphrase_utf8)?;
    derive_identity_recovery_key_material(secret.as_slice(), root_generation)
}

/// RFC 9180 DHKEM(X25519, HKDF-SHA256) raw `LabeledExpand` output before
/// RFC 7748 clamping. This is exposed to make KAT conformance unambiguous.
pub fn derive_hpke_x25519_raw_private_key(
    ikm: &[u8],
) -> Result<Zeroizing<[u8; 32]>, IdentityRecoveryKdfError> {
    let mut labeled_ikm = Zeroizing::new(Vec::with_capacity(
        7 + HPKE_X25519_KEM_SUITE_ID.len() + 7 + ikm.len(),
    ));
    labeled_ikm.extend_from_slice(b"HPKE-v1");
    labeled_ikm.extend_from_slice(HPKE_X25519_KEM_SUITE_ID);
    labeled_ikm.extend_from_slice(b"dkp_prk");
    labeled_ikm.extend_from_slice(ikm);
    let hkdf = hkdf::Hkdf::<Sha256>::new(Some(&[]), &labeled_ikm);

    let mut labeled_info = Vec::with_capacity(2 + 7 + HPKE_X25519_KEM_SUITE_ID.len() + 2);
    labeled_info.extend_from_slice(&32u16.to_be_bytes());
    labeled_info.extend_from_slice(b"HPKE-v1");
    labeled_info.extend_from_slice(HPKE_X25519_KEM_SUITE_ID);
    labeled_info.extend_from_slice(b"sk");
    let mut output = Zeroizing::new([0u8; 32]);
    hkdf.expand(&labeled_info, output.as_mut_slice())
        .map_err(|_| IdentityRecoveryKdfError::HkdfExpand)?;
    Ok(output)
}

pub fn ed25519_public_multikey(public_key: &[u8; 32]) -> String {
    arkret_canonical::ed25519_pubkey_to_did_key_multibase(public_key)
}

pub fn x25519_public_multikey(public_key: &[u8; 32]) -> String {
    multikey(&X25519_MULTICODEC_PREFIX, public_key)
}

/// `Base58BTC(multihash(sha2-256, UTF8(root multikey)))`, with no multibase
/// prefix on the returned hash.
pub fn did_webvh_next_key_hash(root_public_key_multikey: &str) -> String {
    arkret_canonical::sha256_multihash_base58btc(root_public_key_multikey.as_bytes())
}

fn expand_root(
    hkdf: &hkdf::Hkdf<Sha256>,
    generation: u64,
) -> Result<Zeroizing<[u8; 32]>, IdentityRecoveryKdfError> {
    let mut info = Vec::with_capacity(ROOT_INFO.len() + 8);
    info.extend_from_slice(ROOT_INFO);
    info.extend_from_slice(&generation.to_be_bytes());
    let result = expand_fixed(hkdf, &info);
    info.zeroize();
    result
}

fn expand_fixed(
    hkdf: &hkdf::Hkdf<Sha256>,
    info: &[u8],
) -> Result<Zeroizing<[u8; 32]>, IdentityRecoveryKdfError> {
    let mut output = Zeroizing::new([0u8; 32]);
    hkdf.expand(info, output.as_mut_slice())
        .map_err(|_| IdentityRecoveryKdfError::HkdfExpand)?;
    Ok(output)
}

fn multikey(prefix: &[u8; 2], public_key: &[u8; 32]) -> String {
    let mut bytes = [0u8; 34];
    bytes[..2].copy_from_slice(prefix);
    bytes[2..].copy_from_slice(public_key);
    format!("z{}", arkret_canonical::multibase::encode_base58btc(bytes))
}

/// Build the first recovery-unlock policy before the device signs its transcript.
/// The caller must replace the placeholder signature before publication.
pub fn initial_recovery_policy_draft(
    principal_did: &arkret_wire::Did,
    account_id: &arkret_wire::AccountId,
    trust_domain: arkret_wire::TrustDomainId,
    key_material: &IdentityRecoveryKeyMaterial,
    verification_method: &str,
    policy_id: arkret_wire::PolicyId,
    issued_at: arkret_canonical::Timestamp,
) -> arkret_wire::Result<arkret_models_crypto::RecoveryPolicy> {
    use arkret_models_crypto::{
        RecoveryBackupHpkeSuite, RecoveryKeyAgreementAlgorithm, RecoveryKeyAgreementEntry,
        RecoveryKeyAgreementUse, RecoveryKeyEntry, RecoveryPolicy, RecoveryPolicySignatureProof,
        RecoverySignatureAlgorithm,
    };
    use arkret_wire::{DidUrl, WireError};
    let key_expires_at = issued_at + jiff::SignedDuration::from_hours((3650) * 24);
    let recovery_proof_ref = DidUrl::new(format!("{principal_did}#recovery-proof-0"))
        .map_err(|error| WireError::Protocol(error.to_string()))?;
    let backup_hpke_ref = DidUrl::new(format!("{principal_did}#backup-hpke-0"))
        .map_err(|error| WireError::Protocol(error.to_string()))?;
    let typed_policy = RecoveryPolicy {
        schema: arkret_wire::SchemaId::RECOVERY_POLICY_V1.to_owned(),
        policy_id,
        account_id: account_id.clone(),
        policy_revision: 1,
        supersedes_id: None,
        trust_domain,
        methods: vec![arkret_wire::RecoveryMethod::RecoveryUnlock {
            keys: vec![RecoveryKeyEntry {
                verification_method: recovery_proof_ref,
                public_key_multibase: key_material.recovery_proof_public_key_multikey.clone(),
                signature_algorithm: RecoverySignatureAlgorithm::Ed25519,
                not_before: issued_at,
                expires_at: key_expires_at,
                revoked_at: None,
                backup_hpke: RecoveryKeyAgreementEntry {
                    key_agreement_ref: backup_hpke_ref,
                    key_agreement_algorithm: RecoveryKeyAgreementAlgorithm::X25519,
                    public_key_multibase: key_material.backup_hpke_public_key_multikey.clone(),
                    hpke_suites: vec![RecoveryBackupHpkeSuite::X25519AeadChacha20Poly1305V1],
                    r#use: RecoveryKeyAgreementUse::BackupHpke,
                    not_before: issued_at,
                    expires_at: key_expires_at,
                    revoked_at: None,
                },
            }],
        }],
        cooldown_ms: None,
        issued_at,
        not_before: None,
        expires_at: None,
        signature_proof: RecoveryPolicySignatureProof {
            verification_method: DidUrl::new(verification_method.to_owned())
                .map_err(|error| WireError::Protocol(error.to_string()))?,
            signature_algorithm: RecoverySignatureAlgorithm::Ed25519,
            signature: arkret_wire::Base64UrlString::new("AA".to_owned())
                .map_err(|e| WireError::Protocol(e.to_string()))?,
        },
        extra: Default::default(),
    };
    typed_policy.validate_shape()?;
    Ok(typed_policy)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn recovery_schedule_preserves_raw_and_clamped_hpke_fixture_keys() {
        // identity-recovery-kdf-fixture.json, raw_uniform_secret case.
        let secret: Vec<u8> = (0..32).collect();
        let material = derive_identity_recovery_key_material(&secret, 0).unwrap();
        assert_eq!(
            hex::encode(material.backup_hpke_derived_private_key),
            "a544154ac9fa66b100ef81aac4646cb2219d1b2d543267d655ee8f9a93983efe"
        );
        assert_eq!(
            hex::encode(material.backup_hpke_serialized_private_key),
            "a044154ac9fa66b100ef81aac4646cb2219d1b2d543267d655ee8f9a93983e7e"
        );
        assert_eq!(
            hex::encode(material.backup_hpke_public_key),
            "d6b62463f35e292735477b8bafa89e226fdfe445a136d46919a7606969664234"
        );
    }

    #[test]
    fn mnemonic_helpers_share_one_canonical_24_word_representation() {
        let mnemonic = format_bip39_identity_recovery_mnemonic(&[0u8; 32]).unwrap();
        assert_eq!(mnemonic.split_whitespace().count(), 24);
        let noisy = mnemonic
            .split_whitespace()
            .map(str::to_ascii_uppercase)
            .collect::<Vec<_>>()
            .join("   ");
        assert_eq!(
            normalize_bip39_identity_recovery_mnemonic(&noisy).unwrap(),
            mnemonic
        );
        assert_eq!(
            bip39_identity_recovery_secret(&noisy, "").unwrap(),
            bip39_identity_recovery_secret(&mnemonic, "").unwrap()
        );
    }

    #[test]
    fn mnemonic_formatter_rejects_non_256_bit_entropy() {
        assert!(matches!(
            format_bip39_identity_recovery_mnemonic(&[0u8; 16]),
            Err(IdentityRecoveryKdfError::InvalidMnemonicEntropyLength)
        ));
    }
}
