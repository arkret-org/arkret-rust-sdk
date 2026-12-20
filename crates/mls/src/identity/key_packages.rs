use super::*;

impl ArkretMlsIdentity {
    /// Produce a signed single-use package with an optional private-use extension
    /// for native roster byte-budget conformance. The extension stays in the
    /// KeyPackage, so it does not enlarge every later copy of the ratchet tree.
    #[cfg(any(test, feature = "test-utils"))]
    pub fn key_package_record_with_private_extension(
        &self,
        data: Vec<u8>,
    ) -> Result<MlsKeyPackageRecord> {
        use openmls::prelude::{Extension, ExtensionType, Extensions, UnknownExtension};

        const TEST_EXTENSION: u16 = 0xffea;
        let mut supported = arkret_openmls_capabilities().extensions().to_vec();
        supported.push(ExtensionType::Unknown(TEST_EXTENSION));
        let extensions =
            Extensions::single(Extension::Unknown(TEST_EXTENSION, UnknownExtension(data)))
                .map_err(mls_error)?;
        self.build_key_package_record(
            KeyPackage::builder()
                .leaf_node_capabilities(crate::group::arkret_openmls_capabilities_with_extensions(
                    supported,
                ))
                .key_package_extensions(extensions),
        )
    }

    /// Convert a locally generated MLS record into the canonical typed upload
    /// entry shared by ordinary clients and Agent runtimes.
    pub fn key_package_upload_entry(
        &self,
        record: &MlsKeyPackageRecord,
    ) -> Result<KeyPackageUploadEntry> {
        if record.actor_id != self.actor_id || record.endpoint != self.endpoint_identity() {
            return Err(Error::Protocol(
                "MLS KeyPackage record owner differs from identity".to_owned(),
            ));
        }
        let keypackage = base64url_decode(record.keypackage.as_bytes())
            .map_err(|error| Error::Protocol(error.to_string()))?;
        if canonical::sha256_digest(&keypackage) != record.keypackage_ref.as_str() {
            return Err(Error::Protocol("MLS KeyPackage hash mismatch".to_owned()));
        }
        validate_record_ciphersuite(record)?;
        let leaf = author_leaf_from_key_package_bytes(&keypackage, 0)?;
        let crate::AuthorLeafCredential::Basic { identity } = leaf.credential else {
            return Err(Error::Protocol(
                "uploaded KeyPackage does not carry an Arkret BasicCredential".to_owned(),
            ));
        };
        let credential_actor = decode_mls_basic_credential_identity(&identity)
            .map_err(|error| Error::Protocol(error.to_string()))?;
        if credential_actor != record.actor_id {
            return Err(Error::Protocol(
                "uploaded KeyPackage credential differs from record actor_id".to_owned(),
            ));
        }
        mls_key_package_record_upload_entry(record)
            .map_err(|error| Error::Protocol(error.to_owned()))
    }

    /// Build and sign a standard KeyPackage upload request with this MLS
    /// identity key. Agent runtimes call this only after the identity private
    /// state and generated KeyPackage material are durably persisted.
    pub fn signed_key_packages_upload_request(
        &self,
        records: &[MlsKeyPackageRecord],
        verification_method: &str,
    ) -> Result<KeyPackagesUploadRequestBody> {
        if records.is_empty() {
            return Err(Error::Protocol(
                "KeyPackage upload requires at least one record".to_owned(),
            ));
        }
        let keypackages = records
            .iter()
            .map(|record| self.key_package_upload_entry(record))
            .collect::<Result<Vec<_>>>()?;
        let (principal_id, device_id, agent_verification_method, agent_key_authorize_event_id) =
            match (&self.profile, &self.endpoint) {
                (
                    ArkretMlsIdentityProfile::HumanDevice | ArkretMlsIdentityProfile::RealmDevice,
                    MlsEndpointIdentity::HumanDevice {
                        principal_id,
                        device_id,
                    },
                ) => (principal_id.clone(), Some(device_id.clone()), None, None),
                (
                    ArkretMlsIdentityProfile::Agent {
                        verification_method: method,
                        agent_key_authorize_event_id,
                    },
                    MlsEndpointIdentity::AgentRuntime { agent_id, .. },
                ) if method.as_str() == verification_method => (
                    agent_id.clone(),
                    None,
                    Some(method.clone()),
                    Some(agent_key_authorize_event_id.clone()),
                ),
                _ => {
                    return Err(Error::Protocol(
                        "MLS identity profile/endpoint or upload signer mismatch".to_owned(),
                    ));
                }
            };
        if self.actor_id.signing_principal_id() != Some(&principal_id) {
            return Err(Error::Protocol("upload signer differs from actor".into()));
        }
        let body = KeyPackagesUploadRequestBody {
            endpoint_auth_bundles: self.endpoint_auth_bundle.clone().into_iter().collect(),
            actor_id: self.actor_id.clone(),
            device_id,
            agent_verification_method,
            agent_key_authorize_event_id,
            keypackages,
            expires_at: None,
            strand_id: None,
            mls_group_id: None,
        };
        body.validate_shape()
            .map_err(|error| Error::Protocol(error.to_owned()))?;
        Ok(body)
    }

    /// Sign the recipient's durable-acceptance receipt with the exact MLS
    /// endpoint key that owned the claimed KeyPackage. This is called only
    /// after the joined snapshot has crossed the client's durable barrier.
    pub fn sign_recipient_mls_durable_receipt(
        &self,
        mut receipt: RecipientMlsDurableReceipt,
    ) -> Result<RecipientMlsDurableReceipt> {
        let verification_method = self.durable_receipt_method(&receipt)?;
        receipt.signature = self.sign_keypackage_input(
            verification_method.as_str(),
            &receipt.canonical_signing_bytes()?,
        )?;
        receipt
            .validate_shape()
            .map_err(|error| Error::Protocol(error.to_owned()))?;
        Ok(receipt)
    }

    pub(super) fn durable_receipt_method(
        &self,
        receipt: &RecipientMlsDurableReceipt,
    ) -> Result<DidUrl> {
        let verification_method = match (&self.endpoint, &receipt.recipient) {
            (
                MlsEndpointIdentity::HumanDevice {
                    principal_id,
                    device_id,
                },
                RecipientMlsDurableSigner::RealmDevice {
                    recipient_actor_id,
                    recipient_device_id,
                    device_verification_method,
                },
            ) if &self.actor_id == recipient_actor_id
                && recipient_actor_id.as_realm_actor_id().is_some()
                && recipient_actor_id.signing_principal_id() == Some(principal_id)
                && recipient_device_id == device_id =>
            {
                device_verification_method
            }
            (
                MlsEndpointIdentity::HumanDevice {
                    principal_id,
                    device_id,
                },
                RecipientMlsDurableSigner::Device {
                    recipient_account_id,
                    recipient_device_id,
                    device_verification_method,
                },
            ) if self.actor_id.as_account_id() == Some(recipient_account_id)
                && &recipient_account_id.principal_id == principal_id
                && recipient_device_id == device_id =>
            {
                device_verification_method
            }
            (
                MlsEndpointIdentity::AgentRuntime {
                    agent_id,
                    verification_method,
                    agent_key_authorize_event_id,
                },
                RecipientMlsDurableSigner::Agent {
                    recipient_agent_id,
                    recipient_agent_verification_method,
                    agent_key_authorize_event_id: recipient_agent_key_authorize_event_id,
                },
            ) if self
                .actor_id
                .as_account_id()
                .is_some_and(|account| account.station_id == receipt.recipient_id)
                && receipt.recipient_principal_id().as_ref() == Some(agent_id)
                && recipient_agent_id == agent_id
                && recipient_agent_verification_method == verification_method
                && recipient_agent_key_authorize_event_id == agent_key_authorize_event_id =>
            {
                recipient_agent_verification_method
            }
            _ => {
                return Err(Error::Protocol(
                    "recipient durable receipt does not match this MLS endpoint".to_owned(),
                ));
            }
        }
        .clone();
        Ok(verification_method)
    }

    /// Reuse the original endpoint signature without signing a second envelope.
    pub fn signed_key_packages_consume_request(
        &self,
        claim_id: KeypackageClaimId,
        recipient_durable_receipt: RecipientMlsDurableReceipt,
    ) -> Result<RecipientMlsDurableReceipt> {
        if claim_id != recipient_durable_receipt.claim_id {
            return Err(Error::Protocol(
                "consume claim differs from signed receipt".into(),
            ));
        }
        recipient_durable_receipt
            .validate_shape()
            .map_err(|e| Error::Protocol(e.into()))?;
        let method = self.durable_receipt_method(&recipient_durable_receipt)?;
        arkret_signatures::keypackages::verify_keypackage_signing_input(
            self.signer
                .public()
                .try_into()
                .map_err(|_| Error::Protocol("invalid endpoint public key".into()))?,
            method.as_str(),
            &recipient_durable_receipt.canonical_signing_bytes()?,
            &recipient_durable_receipt.signature,
        )
        .map_err(|e| Error::Protocol(e.to_string()))?;
        Ok(recipient_durable_receipt)
    }

    pub(super) fn sign_keypackage_input(
        &self,
        verification_method: &str,
        signing_input: &[u8],
    ) -> Result<KeyOperationSignature> {
        let signature = self.signer.sign(signing_input).map_err(mls_error)?;
        arkret_signatures::keypackages::keypackage_signature_from_bytes(
            verification_method,
            &signature,
        )
        .map_err(|error| Error::Protocol(error.to_string()))
    }

    pub(super) fn build_key_package_record(
        &self,
        builder: openmls::key_packages::KeyPackageBuilder,
    ) -> Result<MlsKeyPackageRecord> {
        let keypackage = builder
            .leaf_node_extensions(self.bound_leaf_extensions()?)
            .build(
                ARKRET_MLS_CIPHERSUITE,
                &self.provider,
                &self.signer,
                self.credential.clone(),
            )
            .map_err(mls_error)?;
        let keypackage = keypackage.key_package();
        let key_package_bytes = keypackage.tls_serialize_detached().map_err(mls_error)?;
        let keypackage_ref = Hash::new(canonical::sha256_digest(&key_package_bytes))?;

        let created_at = Timestamp::now();
        Ok(MlsKeyPackageRecord {
            keypackage_id: format!("ak:mls:kp:{}", uuid::Uuid::now_v7()),
            actor_id: self.actor_id.clone(),
            endpoint: self.endpoint_identity(),
            keypackage: encode(&key_package_bytes),
            keypackage_ref,
            cipher_suites: vec![ARKRET_MLS_CIPHERSUITE_CANONICAL_ID.to_owned()],
            capabilities: ARKRET_MLS_KEY_PACKAGE_CAPABILITIES
                .iter()
                .map(|capability| (*capability).to_owned())
                .collect(),
            state: arkret_models_crypto::MlsKeyPackageState::Published,
            claim_id: None,
            created_at,
            expires_at: Some(created_at + jiff::SignedDuration::from_hours((7) * 24)),
            last_resort: keypackage.last_resort(),
        })
    }

    /// Check the exact locally held private bundle before reconstructing
    /// public inventory metadata from a verified Station claim.
    pub fn holds_private_key_package(&self, record: &MlsKeyPackageRecord) -> Result<bool> {
        self.holds_matching_private_bundle(record, None)
    }

    /// Repair lost public inventory only when the private bundle is still held
    /// and its exact signed package appears in the authenticated winning Add.
    pub fn holds_private_key_package_for_accepted_add(
        &self,
        record: &MlsKeyPackageRecord,
        winning: &CommittedEventFullView,
    ) -> Result<bool> {
        let at = accepted_package_time(&record.keypackage, winning)?;
        self.holds_matching_private_bundle(record, Some(at))
    }

    pub(super) fn holds_matching_private_bundle(
        &self,
        record: &MlsKeyPackageRecord,
        accepted_at: Option<Timestamp>,
    ) -> Result<bool> {
        if record.actor_id != self.actor_id || record.endpoint != self.endpoint {
            return Ok(false);
        }
        let package = decode_key_package_at(&self.provider, record, accepted_at)?;
        let reference = package
            .hash_ref(self.provider.crypto())
            .map_err(mls_error)?;
        let bundle: Option<KeyPackageBundle> = self
            .provider
            .storage()
            .key_package(&reference)
            .map_err(mls_error)?;
        Ok(bundle.is_some_and(|bundle| bundle.key_package() == &package))
    }
}
