use super::*;

pub(super) fn message_secret_base(bytes: &[u8]) -> Result<MessageBase<'_>> {
    use serde_json::value::RawValue;
    fn fields(bytes: &[u8]) -> Result<SecretFields<'_>> {
        let map: BTreeMap<&str, &RawValue> = serde_json::from_slice(bytes)?;
        Ok(map.into_iter().map(|(k, v)| (k, v.get())).collect())
    }
    fn take<'a>(fields: &mut SecretFields<'a>, key: &str) -> Result<&'a str> {
        fields
            .remove(key)
            .ok_or_else(|| Error::Protocol(format!("missing OpenMLS {key}")))
    }
    fn secrets<'a>(entry: &mut SecretFields<'a>) -> Result<SecretFields<'a>> {
        let mut items = fields(take(entry, "message_secrets")?.as_bytes())?;
        take(&mut items, "secret_tree")?;
        Ok(items)
    }
    let mut store = fields(bytes)?;
    let current = secrets(&mut store)?;
    let trees: Vec<&RawValue> = serde_json::from_str(take(&mut store, "past_epoch_trees")?)?;
    let mut past = Vec::with_capacity(trees.len());
    for tree in trees {
        let mut entry = fields(tree.get().as_bytes())?;
        let base = secrets(&mut entry)?;
        past.push((entry, base));
    }
    Ok(MessageBase {
        store,
        current,
        past,
    })
}

#[derive(Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(transparent)]
pub(in super::super) struct PrivateEntries(pub(in super::super) BTreeMap<String, String>);

impl std::fmt::Debug for PrivateEntries {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str("PrivateEntries(<redacted>)")
    }
}

impl std::ops::Deref for PrivateEntries {
    type Target = BTreeMap<String, String>;
    fn deref(&self) -> &Self::Target {
        &self.0
    }
}

impl Zeroize for PrivateEntries {
    fn zeroize(&mut self) {
        while let Some((mut key, mut value)) = self.0.pop_first() {
            key.zeroize();
            value.zeroize();
        }
    }
}

impl Drop for PrivateEntries {
    fn drop(&mut self) {
        self.zeroize();
    }
}

impl zeroize::ZeroizeOnDrop for PrivateEntries {}

impl Zeroize for OpenMlsStateSnapshot {
    fn zeroize(&mut self) {
        self.storage_entries.zeroize();
        self.content_roots.clear();
    }
}

impl zeroize::ZeroizeOnDrop for OpenMlsStateSnapshot {}

pub(in super::super) fn snapshot_provider_storage(
    provider: &PrivateProvider,
) -> Result<BTreeMap<String, String>> {
    let values = provider
        .storage()
        .values
        .read()
        .map_err(|_| Error::Protocol("OpenMLS storage lock poisoned".to_owned()))?;
    Ok(values
        .iter()
        .map(|(key, value)| (encode(key), encode(value)))
        .collect())
}

pub(in super::super) fn restore_provider_storage(
    provider: &PrivateProvider,
    entries: &BTreeMap<String, String>,
) -> Result<()> {
    let mut values = provider
        .storage()
        .values
        .write()
        .map_err(|_| Error::Protocol("OpenMLS storage lock poisoned".to_owned()))?;
    crate::provider::wipe_entries(&mut values);
    for (key, value) in entries {
        values.insert(decode(key)?, decode(value)?);
    }
    Ok(())
}

pub(in super::super) fn encode(bytes: &[u8]) -> String {
    base64url_encode(bytes)
}

pub(in super::super) fn decode(value: &str) -> Result<Vec<u8>> {
    Ok(base64url_decode(value)?)
}

pub(super) fn verify_group_context_governance_binding(
    context: &GroupContext,
    public_state: &MlsGovernanceBindingPublicState,
    event_payload_binding: &MlsGovernanceBindingPayload,
) -> Result<VerifiedMlsGovernanceBinding> {
    let binding = decode_group_context_governance_binding(context)?;
    crate::verify_governance_binding_against_public_state_and_payload(
        &binding,
        public_state,
        event_payload_binding,
    )
    .map_err(|rejection| Error::Protocol(rejection.code().to_owned()))
}

pub(crate) fn decode_group_context_governance_binding(
    context: &GroupContext,
) -> Result<MlsGovernanceBindingPayload> {
    let extension = context
        .extensions()
        .unknown(MLS_GOVERNANCE_BINDING_EXTENSION_TYPE)
        .ok_or_else(|| {
            Error::Protocol("MLS governance binding GroupContext extension is missing".to_owned())
        })?;
    MlsGovernanceBindingPayload::from_deterministic_cbor(&extension.0)
        .map_err(|error| Error::Protocol(error.to_string()))
}

pub(in super::super) fn arkret_required_capabilities_extension() -> Extension {
    Extension::RequiredCapabilities(RequiredCapabilitiesExtension::new(
        &[
            ExtensionType::Unknown(MLS_GOVERNANCE_BINDING_EXTENSION_TYPE),
            ExtensionType::Unknown(MLS_KEYPACKAGE_CAPABILITIES_EXTENSION_TYPE),
            ExtensionType::Unknown(MLS_REQUIRED_KEYPACKAGE_CAPABILITIES_EXTENSION_TYPE),
        ],
        &[],
        &[],
    ))
}

pub(in super::super) fn arkret_openmls_capabilities() -> Capabilities {
    arkret_openmls_capabilities_with_extensions(vec![
        ExtensionType::Unknown(MLS_GOVERNANCE_BINDING_EXTENSION_TYPE),
        ExtensionType::Unknown(MLS_KEYPACKAGE_CAPABILITIES_EXTENSION_TYPE),
        ExtensionType::Unknown(MLS_REQUIRED_KEYPACKAGE_CAPABILITIES_EXTENSION_TYPE),
    ])
}

pub(in super::super) fn arkret_openmls_capabilities_with_extensions(
    extensions: Vec<ExtensionType>,
) -> Capabilities {
    Capabilities::builder()
        .ciphersuites(vec![ARKRET_MLS_CIPHERSUITE])
        .credentials(vec![openmls::prelude::CredentialType::Basic])
        .extensions(extensions)
        .build()
}

pub(in super::super) fn keypackage_capabilities_leaf_extensions() -> Result<Extensions<LeafNode>> {
    let extension_data = encode_keypackage_capability_extension(
        crate::identity::ARKRET_MLS_KEY_PACKAGE_CAPABILITIES,
    )
    .map_err(|error| Error::Protocol(error.to_string()))?;
    Extensions::from_vec(vec![Extension::Unknown(
        MLS_KEYPACKAGE_CAPABILITIES_EXTENSION_TYPE,
        UnknownExtension(extension_data),
    )])
    .map_err(mls_error)
}

pub(super) fn required_keypackage_capabilities_group_context_extension() -> Result<Extension> {
    let extension_data = encode_keypackage_capability_extension(REQUIRED_ARKRET_GROUP_CAPABILITIES)
        .map_err(|error| Error::Protocol(error.to_string()))?;
    Ok(Extension::Unknown(
        MLS_REQUIRED_KEYPACKAGE_CAPABILITIES_EXTENSION_TYPE,
        UnknownExtension(extension_data),
    ))
}

pub(in super::super) fn arkret_group_context_extensions(
    binding: &MlsGovernanceBindingPayload,
) -> Result<Extensions<GroupContext>> {
    Extensions::from_vec(vec![
        arkret_required_capabilities_extension(),
        required_keypackage_capabilities_group_context_extension()?,
        Extension::Unknown(
            MLS_GOVERNANCE_BINDING_EXTENSION_TYPE,
            UnknownExtension(binding.to_deterministic_cbor()?),
        ),
    ])
    .map_err(mls_error)
}

pub(super) fn group_context_extensions_for_verified_binding(
    verified: VerifiedMlsGovernanceBinding,
) -> Result<Extensions<GroupContext>> {
    arkret_group_context_extensions(verified.binding())
}

pub(super) fn validate_keypackage_capability_binding(
    record: &MlsKeyPackageRecord,
    keypackage: &openmls::prelude::KeyPackage,
    required: &[String],
) -> Result<()> {
    let extension = keypackage
        .leaf_node()
        .extensions()
        .unknown(MLS_KEYPACKAGE_CAPABILITIES_EXTENSION_TYPE)
        .ok_or_else(|| {
            Error::Protocol("KeyPackage LeafNode keypackage_capabilities is missing".to_owned())
        })?;
    let signed = decode_keypackage_capability_extension(&extension.0)
        .map_err(|error| Error::Protocol(error.to_string()))?;
    if signed != record.capabilities {
        return Err(Error::Protocol(
            "outer KeyPackage capabilities do not match signed LeafNode capabilities".to_owned(),
        ));
    }
    let required = required.iter().map(String::as_str).collect::<Vec<_>>();
    let signed = signed.iter().map(String::as_str).collect::<Vec<_>>();
    validate_required_keypackage_capabilities(&required, &signed)
        .map_err(|error| Error::Protocol(error.to_string()))
}

pub(in super::super) fn group_required_capabilities(
    extensions: &Extensions<GroupContext>,
) -> Result<Vec<String>> {
    let extension = extensions
        .unknown(MLS_REQUIRED_KEYPACKAGE_CAPABILITIES_EXTENSION_TYPE)
        .ok_or_else(|| {
            Error::Protocol(
                "required_keypackage_capabilities GroupContext extension is missing".into(),
            )
        })?;
    let required = decode_keypackage_capability_extension(&extension.0)
        .map_err(|error| Error::Protocol(error.to_string()))?;
    let refs = required.iter().map(String::as_str).collect::<Vec<_>>();
    validate_required_keypackage_capabilities(REQUIRED_ARKRET_GROUP_CAPABILITIES, &refs)
        .map_err(|error| Error::Protocol(error.to_string()))?;
    Ok(required)
}

pub(in super::super) fn validate_leaf_capability_floor(
    leaf: &LeafNode,
    required: &[String],
) -> Result<()> {
    crate::identity::require_leaf_signing_key(leaf.signature_key().as_slice())?;
    let actor = crate::identity::decode_leaf_credential(leaf.credential().serialized_content())?;
    if actor.as_account_id().is_some() != crate::identity::endpoint_bundle_ref(leaf)?.is_some() {
        return Err(Error::Protocol(
            "MLS LeafNode endpoint authorization differs from actor role".into(),
        ));
    }
    let extension = leaf
        .extensions()
        .unknown(MLS_KEYPACKAGE_CAPABILITIES_EXTENSION_TYPE)
        .ok_or_else(|| Error::Protocol("LeafNode keypackage_capabilities is missing".to_owned()))?;
    let advertised = decode_keypackage_capability_extension(&extension.0)
        .map_err(|error| Error::Protocol(error.to_string()))?;
    let required = required.iter().map(String::as_str).collect::<Vec<_>>();
    let advertised = advertised.iter().map(String::as_str).collect::<Vec<_>>();
    validate_required_keypackage_capabilities(&required, &advertised)
        .map_err(|error| Error::Protocol(error.to_string()))
}

pub(super) fn validate_group_capability_floor(group: &MlsGroup, required: &[String]) -> Result<()> {
    for leaf in group.export_ratchet_tree().leaves() {
        validate_leaf_capability_floor(leaf, required)?;
    }
    Ok(())
}

pub(super) fn validate_staged_commit_capability_floor(
    current_group: &MlsGroup,
    provider: &PrivateProvider,
    staged: &StagedCommit,
) -> Result<()> {
    let required = group_required_capabilities(staged.group_context().extensions())?;
    // OpenMLS keeps only public state when this authenticated Commit removes
    // the local member. There is no prospective member tree to inspect; merge
    // the removal so subsequent content operations observe an inactive group.
    if staged.self_removed() {
        return Ok(());
    }
    let original_tree = current_group.export_ratchet_tree();
    let prospective_tree = staged
        .export_ratchet_tree(provider.crypto(), original_tree)
        .map_err(mls_error)?
        .ok_or_else(|| Error::Protocol("staged member Commit has no ratchet tree".to_owned()))?;
    for leaf in prospective_tree.leaves() {
        validate_leaf_capability_floor(leaf, &required)?;
    }
    Ok(())
}

pub(in super::super) fn mls_error(error: impl std::fmt::Debug) -> Error {
    Error::Mls(format!("{error:?}"))
}

/// A live Arkret MLS group is the only authorized source for SFrame media
/// frame / recording / transcript keys (`arkret_crypto::sframe`). The bound
/// makes a non-MLS provenance unrepresentable at the type level.
impl arkret_crypto::sframe::MlsExporterSource for ArkretMlsGroup {
    fn verify_call_epoch(
        &self,
        parent: &ScopeRef,
        id: &arkret_wire::CallId,
        epoch: u64,
    ) -> arkret_crypto::Result<()> {
        if !matches!(self.scope(), ScopeRef::Call{parent_scope,call_id} if parent_scope.as_ref()==parent && id==call_id)
            || self.epoch() != epoch
        {
            return Err(arkret_crypto::Error::Protocol(
                "frame key requires the installed Call epoch".into(),
            ));
        }
        Ok(())
    }

    fn export_secret(
        &self,
        label: &str,
        context: &[u8],
        length: usize,
    ) -> arkret_crypto::Result<Zeroizing<Vec<u8>>> {
        // Bridge the MLS behavior-layer error into the crypto-boundary error.
        ArkretMlsGroup::export_secret(self, label, context, length)
            .map_err(|error| arkret_crypto::Error::Crypto(error.to_string()))
    }
}
