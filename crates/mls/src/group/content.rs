use super::*;

impl ArkretMlsGroup {
    /// Export or restore only the registered content root, never the MLS key schedule.
    /// Context must already be pinned to original accepted group and strategy facts.
    pub fn content_root(
        &mut self,
        context: &arkret_models_crypto::ContentRootContext,
    ) -> Result<arkret_models_crypto::ContentRootSecret> {
        let root = self.export_content_root(context)?;
        let index = String::from_utf8(canonical::canonical_json_bytes(context)?)
            .map_err(|_| Error::Protocol("invalid canonical root context".to_owned()))?;
        self.content_roots.insert(index, root.clone());
        Ok(root)
    }

    /// Read an available root without mutating the MLS checkpoint.
    pub fn export_content_root(
        &self,
        context: &arkret_models_crypto::ContentRootContext,
    ) -> Result<arkret_models_crypto::ContentRootSecret> {
        context.validate()?;
        if context.effective_scope != self.scope
            || context.cipher_suite != self.group_ciphersuite_canonical_id()?
        {
            return Err(Error::Protocol(
                "content root belongs to another group or suite".to_owned(),
            ));
        }
        let bytes = canonical::canonical_json_bytes(context)?;
        let index = String::from_utf8(bytes.clone())
            .map_err(|_| Error::Protocol("invalid canonical root context".to_owned()))?;
        if let Some(root) = self.content_roots.get(&index) {
            return Ok(root.clone());
        }
        if context.epoch != self.epoch() || !self.is_active() {
            return Err(Error::Protocol(
                "content root unavailable; restore its authorized original backup".to_owned(),
            ));
        }
        let secret = crate::exporter_kdf::export_registered_secret(
            self,
            arkret_wire::ExporterLabelId::EpochContentRootV1,
            &bytes,
            32,
        )?;
        let root = arkret_models_crypto::ContentRootSecret::new(
            secret
                .as_slice()
                .try_into()
                .map_err(|_| Error::Crypto("invalid content exporter width".to_owned()))?,
        );
        Ok(root)
    }

    /// Import an authorized history-only root after original backup authentication.
    /// This never installs old MLS private state, membership or endpoint authority.
    pub fn install_content_root(
        &mut self,
        item: &arkret_models_crypto::ContentRootBackupEntry,
    ) -> Result<()> {
        item.root_context.validate()?;
        if item.root_context.effective_scope != self.scope
            || arkret_crypto::content_history::content_root_ref(
                &item.root_base64url,
                &item.root_context,
            )? != item.root_ref
        {
            return Err(Error::Protocol(
                "history root context or commitment mismatch".to_owned(),
            ));
        }
        let index = String::from_utf8(canonical::canonical_json_bytes(&item.root_context)?)
            .map_err(|_| Error::Protocol("invalid canonical root context".to_owned()))?;
        if self
            .content_roots
            .get(&index)
            .is_some_and(|old| old != &item.root_base64url)
        {
            return Err(Error::Protocol(
                "history root conflicts with accepted local root".to_owned(),
            ));
        }
        self.content_roots
            .insert(index, item.root_base64url.clone());
        Ok(())
    }

    pub fn encrypt_payload(
        &mut self,
        header: EventContentPreEncryptionHeader,
        plaintext: &[u8],
    ) -> Result<EncryptedPayload> {
        header.validate()?;
        self.verified_local_content_sender_domain(&header.sender_domain)?;
        let producer = &header.material.content_context.producer;
        if !self.is_active()
            || header.scheme != EncryptedPayloadScheme::EpochContentAead
            || header.mls_group_id != self.group_id()
            || header.epoch != self.epoch()
            || producer != &self.local_content_endpoint()?
        {
            return Err(Error::Protocol(
                "content header differs from the active native endpoint".to_owned(),
            ));
        }
        let root = self.content_root(&header.material.content_context.root_context)?;
        let ciphertext = arkret_crypto::content_history::seal_content(&root, &header, plaintext)?;
        let payload_digest =
            EncryptedPayload::payload_digest_for_header(&header, ciphertext.clone())?;
        Ok(EncryptedPayload {
            scheme: EncryptedPayloadScheme::EpochContentAead,
            group_id: self.group_id(),
            epoch: self.epoch(),
            content_type: header.content_type.clone(),
            ciphertext,
            pre_encryption_header: header,
            payload_digest,
        })
    }

    /// The caller has verified the original Event proof and exact historical author.
    pub fn decrypt_payload(&mut self, payload: &EncryptedPayload) -> Result<Vec<u8>> {
        payload.verify_payload_digest()?;
        if payload.scheme != EncryptedPayloadScheme::EpochContentAead
            || payload.group_id != self.group_id()
            || payload.epoch > self.epoch()
        {
            return Err(Error::Protocol(
                "content scheme, scope or epoch mismatch".to_owned(),
            ));
        }
        let root = self.content_root(
            &payload
                .pre_encryption_header
                .material
                .content_context
                .root_context,
        )?;
        arkret_crypto::content_history::open_content(
            &root,
            &payload.pre_encryption_header,
            &payload.ciphertext,
        )
        .map_err(Into::into)
    }
}
