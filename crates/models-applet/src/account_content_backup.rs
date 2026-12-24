//! Account and Sidecar backup responses.

include!("generated/account_content_backup_contracts.rs");

impl SidecarDepositBackupUnlockResponseBody {
    pub fn validate(&self) -> arkret_wire::Result<()> {
        let signer = &self.deposit_signer_key;
        self.backup
            .validate_deposit_author(&signer.agent_account_id)?;
        let proof = &self.backup.signature_proof;
        let key = arkret_canonical::base64url_decode(signer.public_key_base64url.as_str())?;
        if self.backup.backup_id != signer.backup_id
            || proof.agent_authorization_event_ref.as_ref()
                != Some(&signer.agent_authorization_event_ref)
            || proof.verification_method != signer.verification_method
            || key.len() != 32
            || arkret_canonical::base64url_encode(key) != signer.public_key_base64url.as_str()
        {
            return Err(arkret_wire::WireError::Protocol(
                "Sidecar deposit signer binding mismatch".into(),
            ));
        }
        Ok(())
    }
}
impl serde::Serialize for KeysBackupsUnlockResponseBody {
    fn serialize<S: serde::Serializer>(&self, serializer: S) -> Result<S::Ok, S::Error> {
        KeysBackupsUnlockResponseBody::serialize(self, serializer)
    }
}
impl<'de> serde::Deserialize<'de> for KeysBackupsUnlockResponseBody {
    fn deserialize<D: serde::Deserializer<'de>>(deserializer: D) -> Result<Self, D::Error> {
        let value = serde_json::Value::deserialize(deserializer)?;
        let result =
            KeysBackupsUnlockResponseBody::deserialize(value).map_err(serde::de::Error::custom)?;
        if matches!(&result, Self::Account(packet) if packet.actor_id.as_realm_actor_id().is_some() || packet.is_sidecar_deposit())
        {
            return Err(serde::de::Error::custom(
                "unlock requires the complete provenance response",
            ));
        }
        if let Self::Sidecar(deposit) = &result {
            deposit.validate().map_err(serde::de::Error::custom)?;
        }
        Ok(result)
    }
}
