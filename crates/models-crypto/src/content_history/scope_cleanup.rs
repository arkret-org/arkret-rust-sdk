//! Closed cleanup byte bindings. Native qualification and first acceptance
//! time are independent from decoding or hashing these protocol objects.

use super::*;

/// Borrowed unsigned source projection, before a signature exists.
/// This input only determines signing bytes; native authority stays with its owner.
#[derive(Serialize)]
pub struct ContentRecoveryScopeCleanupAuthorizationUnsigned<'a> {
    pub replacement: &'a ContentEndpoint,
    pub inventory_digest: &'a arkret_wire::Hash,
    pub inventory_entry: &'a ContentRecoveryInventoryEntry,
    pub destination_service_id: &'a arkret_wire::DidCoreId,
    pub census_commitment: &'a ContentRecoveryCensusCommitment,
    pub nonce_base64url: &'a str,
    pub delivery_challenge_base64url: &'a str,
    pub verification_method: &'a arkret_wire::DidUrl,
    #[serde(with = "arkret_canonical::serde_helpers::canonical_timestamp")]
    pub attested_at: arkret_canonical::Timestamp,
    #[serde(with = "arkret_canonical::serde_helpers::canonical_timestamp")]
    pub expires_at: arkret_canonical::Timestamp,
}

fn validate_signature_shape(
    signature: &crate::KeyOperationSignature,
    method: &arkret_wire::DidUrl,
) -> Result<()> {
    let bytes = base64url_decode(signature.signature.as_str())
        .map_err(|error| WireError::Protocol(error.to_string()))?;
    if signature.kid.as_str() != method.as_str()
        || signature
            .signature_algorithm
            .as_ref()
            .is_some_and(|alg| alg.as_str() != "Ed25519")
        || bytes.len() != 64
        || base64url_encode(&bytes) != signature.signature.as_str()
    {
        return protocol("cleanup signature shape differs from its exact method");
    }
    Ok(())
}

fn signing_bytes(domain: &[u8], value: &impl Serialize) -> Result<Vec<u8>> {
    let value = arkret_canonical::unsigned_value(value, &["signature"])?;
    let mut bytes = domain.to_vec();
    bytes.extend(arkret_canonical::canonical_json_bytes(&value)?);
    Ok(bytes)
}

impl ContentRecoveryScopeCleanupRequestBody {
    pub fn validate(&self) -> Result<()> {
        sha256_ref(&self.inventory_digest)?;
        self.effective_scope.validate_chat()?;
        bytes32(&self.nonce_base64url)?;
        Ok(())
    }
}

impl ContentRecoveryScopeCleanupAuthorization {
    pub fn validate(&self) -> Result<()> {
        self.replacement.validate()?;
        if self.replacement.actor_id.as_account_id().is_none()
            || self.expires_at <= self.attested_at
            || self.expires_at - self.attested_at > jiff::SignedDuration::from_secs(300)
        {
            return protocol("invalid cleanup source subject or source window");
        }
        sha256_ref(&self.inventory_digest)?;
        self.inventory_entry
            .validate_for_replacement(&self.replacement)?;
        bytes32(&self.nonce_base64url)?;
        bytes32(&self.delivery_challenge_base64url)?;
        self.census_commitment.validate()?;
        validate_signature_shape(&self.signature, &self.verification_method)
    }

    /// Stable I excludes route, current challenge, method and source renewal.
    /// Predecessor references are a separately frozen native association,
    /// authenticated by the complete source signature rather than this digest.
    /// Its hash is not native authorization or an outer transport cache key.
    pub fn intent_digest(&self) -> Result<arkret_wire::Hash> {
        Self::intent_digest_for(
            &self.replacement,
            &self.inventory_digest,
            &self.inventory_entry,
            &self.nonce_base64url,
        )
    }

    /// The same closed I before a native owner signs any outer source.
    /// This byte projection does not create or qualify a source attestation.
    pub fn intent_digest_for(
        replacement: &ContentEndpoint,
        inventory_digest: &arkret_wire::Hash,
        inventory_entry: &ContentRecoveryInventoryEntry,
        nonce_base64url: &str,
    ) -> Result<arkret_wire::Hash> {
        #[derive(Serialize)]
        struct Intent<'a> {
            replacement: &'a ContentEndpoint,
            inventory_digest: &'a arkret_wire::Hash,
            inventory_entry: &'a ContentRecoveryInventoryEntry,
            nonce_base64url: &'a str,
        }
        let mut bytes = b"ak.mls.recovery_scope_cleanup_request.v1\n".to_vec();
        bytes.extend(arkret_canonical::canonical_json_bytes(&Intent {
            replacement,
            inventory_digest,
            inventory_entry,
            nonce_base64url,
        })?);
        Ok(arkret_wire::Hash::new(arkret_canonical::sha256_digest(
            bytes,
        ))?)
    }

    pub fn signing_bytes(&self) -> Result<Vec<u8>> {
        Self::signing_bytes_for(&ContentRecoveryScopeCleanupAuthorizationUnsigned {
            replacement: &self.replacement,
            inventory_digest: &self.inventory_digest,
            inventory_entry: &self.inventory_entry,
            destination_service_id: &self.destination_service_id,
            census_commitment: &self.census_commitment,
            nonce_base64url: &self.nonce_base64url,
            delivery_challenge_base64url: &self.delivery_challenge_base64url,
            verification_method: &self.verification_method,
            attested_at: self.attested_at,
            expires_at: self.expires_at,
        })
    }

    /// Original unsigned source bytes, before any signature slot exists.
    /// Native episode, inventory and first-winner qualification remain with
    /// their respective owners; this is only the closed signing projection.
    pub fn signing_bytes_for(
        unsigned: &ContentRecoveryScopeCleanupAuthorizationUnsigned<'_>,
    ) -> Result<Vec<u8>> {
        signing_bytes(
            b"ak.mls.recovery_scope_cleanup_authorization.v1\n",
            unsigned,
        )
    }
}

struct ProofCoordinates<'a> {
    replacement: &'a ContentEndpoint,
    inventory_digest: &'a arkret_wire::Hash,
    request_digest: &'a arkret_wire::Hash,
    effective_scope: &'a arkret_wire::ScopeRef,
    genesis_event_ref: &'a arkret_wire::EventId,
    scope_cut: &'a arkret_wire::CommittedEventRef,
    nonce: &'a str,
    method: &'a arkret_wire::DidUrl,
    signature: &'a crate::KeyOperationSignature,
}

impl ContentScopeRetirementProof {
    fn coordinates(&self) -> ProofCoordinates<'_> {
        let (Self::Removed {
            replacement,
            inventory_digest,
            request_digest,
            effective_scope,
            genesis_event_ref,
            scope_cut,
            nonce_base64url,
            verification_method,
            signature,
            ..
        }
        | Self::Terminated {
            replacement,
            inventory_digest,
            request_digest,
            effective_scope,
            genesis_event_ref,
            scope_cut,
            nonce_base64url,
            verification_method,
            signature,
            ..
        }) = self;
        ProofCoordinates {
            replacement,
            inventory_digest,
            request_digest,
            effective_scope,
            genesis_event_ref,
            scope_cut,
            nonce: nonce_base64url,
            method: verification_method,
            signature,
        }
    }

    pub fn validate_shape(&self) -> Result<()> {
        let proof = self.coordinates();
        proof.replacement.validate()?;
        if proof.replacement.actor_id.as_account_id().is_none()
            || proof.scope_cut.stream_ref
                != arkret_wire::StreamRef::from_scope(proof.effective_scope, None)?
        {
            return protocol("retirement proof subject or scope cut differs");
        }
        bytes32(proof.nonce)?;
        sha256_ref(proof.inventory_digest)?;
        sha256_ref(proof.request_digest)?;
        match self {
            Self::Removed {
                remaining_old_leaf_count,
                ..
            } if *remaining_old_leaf_count != 0 => {
                return protocol("removed proof retains old leaves");
            }
            Self::Terminated {
                terminal_source_digest,
                ..
            } => sha256_ref(terminal_source_digest)?,
            _ => {}
        }
        validate_signature_shape(proof.signature, proof.method)
    }

    pub fn signing_bytes(&self) -> Result<Vec<u8>> {
        signing_bytes(b"ak.mls.scope_retirement.v1\n", self)
    }
}

impl ContentRetiredScopeCleanup {
    pub fn validate_shape(&self) -> Result<()> {
        self.retirement_proof.validate_shape()
    }
}

impl ContentScopeRetirementDeliveryAttestation {
    pub fn validate_shape(&self) -> Result<()> {
        for digest in [
            &self.request_digest,
            &self.authorization_digest,
            &self.proof_digest,
        ] {
            sha256_ref(digest)?;
        }
        bytes32(&self.nonce_base64url)?;
        bytes32(&self.delivery_challenge_base64url)?;
        if self.expires_at <= self.attested_at
            || self.expires_at - self.attested_at > jiff::SignedDuration::from_secs(300)
        {
            return protocol("invalid retirement delivery window");
        }
        validate_signature_shape(&self.signature, &self.verification_method)
    }

    pub fn signing_bytes(&self) -> Result<Vec<u8>> {
        signing_bytes(b"ak.mls.scope_retirement_delivery.v1\n", self)
    }
}

impl ContentRecoveryScopeCleanupResponseBody {
    pub fn validate_shape(&self) -> Result<()> {
        if let Self::Retired(result) = self {
            result.cleanup.validate_shape()?;
            result.delivery_attestation.validate_shape()?;
            let proof = result.cleanup.retirement_proof.coordinates();
            let delivery = &result.delivery_attestation;
            if delivery.request_digest != *proof.request_digest
                || delivery.nonce_base64url != proof.nonce
                || delivery.proof_digest.as_str()
                    != arkret_canonical::canonical_sha256(&result.cleanup.retirement_proof)?
                || proof
                    .replacement
                    .actor_id
                    .as_account_id()
                    .map(|account| &account.station_id)
                    != Some(&delivery.recipient_service_id)
            {
                return protocol("current delivery differs from the original subject or proof");
            }
        }
        Ok(())
    }

    /// Bind current delivery to a complete origin source, without assuming the
    /// current governor/key is the historical proof's governor/key.
    pub fn validate_for_source(
        &self,
        source: &ContentRecoveryScopeCleanupAuthorization,
    ) -> Result<()> {
        self.validate_shape()?;
        source.validate()?;
        if matches!(self, Self::Staged(_)) {
            return protocol("staged cannot confirm a source");
        }
        if let Self::Retired(result) = self {
            result.cleanup.retirement_proof.validate_binding(
                &source.replacement,
                &source.inventory_entry,
                &source.inventory_digest,
            )?;
            let delivery = &result.delivery_attestation;
            if delivery.request_digest != source.intent_digest()?
                || delivery.authorization_digest.as_str()
                    != arkret_canonical::canonical_sha256(source)?
                || delivery.delivery_challenge_base64url != source.delivery_challenge_base64url
                || !arkret_wire::ProtocolTimeToleranceScenario::DeliverySource.accepts_window(
                    source.attested_at,
                    source.expires_at,
                    delivery.attested_at,
                )
                || delivery.expires_at > source.expires_at
            {
                return protocol("retirement delivery differs from its current authorization");
            }
        }
        Ok(())
    }
}

impl TryFrom<&ContentRecoveryScopeCleanupResponseBody> for ContentRecoveryScopeCleanupSelfDelivery {
    type Error = WireError;
    fn try_from(peer: &ContentRecoveryScopeCleanupResponseBody) -> Result<Self> {
        match peer {
            ContentRecoveryScopeCleanupResponseBody::Pending(pending) => {
                Ok(Self::Pending(pending.clone()))
            }
            ContentRecoveryScopeCleanupResponseBody::Retired(retired) => {
                Ok(Self::Retired(ContentRecoveryScopeCleanupSelfRetired {
                    cleanup: retired.cleanup.clone(),
                }))
            }
            ContentRecoveryScopeCleanupResponseBody::Staged(_) => {
                protocol("staging is not a delivery outcome")
            }
        }
    }
}

impl ContentRecoveryScopeCleanupSelfResponseBody {
    /// Exact-key projection shape only. The host qualifies the own Station,
    /// original signatures, current reader and first acceptance time separately.
    pub fn validate_for_request(
        &self,
        request: &ContentRecoveryScopeCleanupRequestBody,
    ) -> Result<()> {
        request.validate()?;
        match &self.delivery {
            ContentRecoveryScopeCleanupSelfDelivery::Pending(_)
                if self.attestor_signing_key.is_none() =>
            {
                Ok(())
            }
            ContentRecoveryScopeCleanupSelfDelivery::Retired(result) => {
                result.cleanup.validate_shape()?;
                let old = self
                    .attestor_signing_key
                    .as_ref()
                    .ok_or_else(|| WireError::Protocol("original proof key missing".into()))?;
                let proof = result.cleanup.retirement_proof.coordinates();
                bytes32(old.public_key_base64url.as_str())?;
                if proof.replacement.authorization_event_ref != request.authorization_event_ref
                    || *proof.inventory_digest != request.inventory_digest
                    || *proof.effective_scope != request.effective_scope
                    || *proof.genesis_event_ref != request.genesis_event_ref
                    || proof.nonce != request.nonce_base64url
                    || old.verification_method != *proof.method
                    || old.proof_digest.as_str()
                        != arkret_canonical::canonical_sha256(&result.cleanup.retirement_proof)?
                {
                    return protocol(
                        "self retirement response differs from the exact request or projected keys",
                    );
                }
                Ok(())
            }
            _ => protocol("pending retirement response discloses signing keys"),
        }
    }
}

impl ContentRecoveryCensusCommitment {
    pub fn validate(&self) -> Result<()> {
        if self.predecessor_count > (1u64 << 53) - 1 || self.superseded_count > (1u64 << 53) - 1 {
            return protocol("cleanup census count is outside the safe integer range");
        }
        sha256_ref(&self.predecessor_digest)?;
        sha256_ref(&self.superseded_digest)?;
        Ok(())
    }

    pub fn from_arrays(
        predecessors: &[arkret_wire::EventId],
        superseded: &[ContentSupersededEndpoint],
    ) -> Result<Self> {
        fn array_digest<T: Serialize>(items: &[T]) -> Result<arkret_wire::Hash> {
            use sha2::{Digest, Sha256};
            let mut hash = Sha256::new();
            hash.update(b"[");
            let mut previous = None;
            for item in items {
                let bytes = arkret_canonical::canonical_json_bytes(item)?;
                if let Some(prior) = previous {
                    if prior >= bytes {
                        return protocol("cleanup census is not strictly ordered");
                    }
                    hash.update(b",");
                }
                hash.update(&bytes);
                previous = Some(bytes);
            }
            hash.update(b"]");
            Ok(arkret_wire::Hash::new(format!(
                "sha256:{}",
                hex::encode(hash.finalize())
            ))?)
        }
        let result = Self {
            predecessor_count: predecessors.len() as u64,
            predecessor_digest: array_digest(predecessors)?,
            superseded_count: superseded.len() as u64,
            superseded_digest: array_digest(superseded)?,
        };
        result.validate()?;
        Ok(result)
    }
}
