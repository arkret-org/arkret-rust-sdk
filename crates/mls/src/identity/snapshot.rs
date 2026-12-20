use super::*;

impl ArkretMlsIdentity {
    pub fn export_private_state(&self) -> Result<zeroize::Zeroizing<Vec<u8>>> {
        let snapshot = OpenMlsIdentityStateSnapshot {
            endpoint_auth_bundle: self.endpoint_auth_bundle.clone(),
            context: ARKRET_OPENMLS_IDENTITY_STATE_SNAPSHOT.to_owned(),
            actor_id: self.actor_id.clone(),
            endpoint: self.endpoint.clone(),
            profile: self.profile.clone(),
            signer_public_key: encode(self.signer.public()),
            storage_entries: crate::group::PrivateEntries(snapshot_provider_storage(
                &self.provider,
            )?),
        };
        serde_json::to_vec(&snapshot)
            .map(zeroize::Zeroizing::new)
            .map_err(Into::into)
    }

    pub fn restore_from_private_state(
        expected_actor_id: ActorId,
        expected_endpoint: MlsEndpointIdentity,
        serialized_state: &[u8],
    ) -> Result<Self> {
        Self::restore_checked(
            expected_actor_id,
            expected_endpoint,
            serialized_state,
            Self::validate_local_authority,
        )
    }

    /// Restore isolated tests that explicitly bind preassigned actor IDs.
    #[cfg(any(test, feature = "test-utils"))]
    pub fn restore_test_codec_identity(
        expected_actor_id: ActorId,
        expected_endpoint: MlsEndpointIdentity,
        serialized_state: &[u8],
    ) -> Result<Self> {
        Self::restore_checked(
            expected_actor_id,
            expected_endpoint,
            serialized_state,
            Self::validate_test_codec_authority,
        )
    }

    pub(super) fn restore_checked(
        expected_actor_id: ActorId,
        expected_endpoint: MlsEndpointIdentity,
        serialized_state: &[u8],
        check: fn(&Self) -> Result<()>,
    ) -> Result<Self> {
        let snapshot: OpenMlsIdentityStateSnapshot = serde_json::from_slice(serialized_state)?;
        if snapshot.context != ARKRET_OPENMLS_IDENTITY_STATE_SNAPSHOT {
            return Err(Error::Protocol(
                "unsupported OpenMLS identity state snapshot".to_owned(),
            ));
        }
        if snapshot.actor_id != expected_actor_id || snapshot.endpoint != expected_endpoint {
            return Err(Error::Protocol(
                "OpenMLS identity state snapshot metadata mismatch".to_owned(),
            ));
        }

        let provider = OpenMlsRustCrypto::default();
        restore_provider_storage(&provider, &snapshot.storage_entries)?;
        let signer_public_key = decode(&snapshot.signer_public_key)?;
        let signer = SignatureKeyPair::read(
            provider.storage(),
            &signer_public_key,
            ARKRET_MLS_CIPHERSUITE.signature_algorithm(),
        )
        .ok_or_else(|| Error::Protocol("OpenMLS signer is missing from snapshot".to_owned()))?;
        if signer.public() != signer_public_key.as_slice() {
            return Err(Error::Protocol(
                "restored MLS signer differs from snapshot".into(),
            ));
        }
        let credential = CredentialWithKey {
            credential: BasicCredential::new(
                snapshot.profile.credential_bytes(&snapshot.actor_id)?,
            )
            .into(),
            signature_key: signer.public().into(),
        };

        let restored = Self {
            endpoint_auth_bundle: snapshot.endpoint_auth_bundle,
            actor_id: snapshot.actor_id,
            endpoint: snapshot.endpoint,
            profile: snapshot.profile,
            provider,
            signer,
            credential,
        };
        check(&restored)?;
        Ok(restored)
    }
}
