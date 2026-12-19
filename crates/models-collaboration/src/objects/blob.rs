//! Blob object and upload response wire shapes.

use arkret_canonical::Timestamp;
pub use arkret_models_crypto::encrypted_attachment::{
    AttachmentContentKeyContext, AttachmentContentKeySalt, EncryptedAttachment,
    EncryptedAttachmentGroupStateRef, EncryptedAttachmentKeyAlgorithm, EncryptedAttachmentKeyRef,
    EncryptedAttachmentMarker, StreamEncryptedAttachment, StreamEncryptionAlgorithm,
    StreamEncryptionScheme, WholeFileEncryptedAttachment, WholeFileEncryptionAlgorithm,
    WholeFileEncryptionScheme,
};
use arkret_wire::{ActorId, BlobId, BlobRef, Hash, SchemaId};
use serde::{Deserialize, Serialize};

#[cfg_attr(feature = "openapi", derive(salvo_oapi::ToSchema))]
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub enum BlobStorageEncryptionScheme {
    #[serde(rename = "ak.blob.whole_file_aead.v1")]
    WholeFileV1,
    #[serde(rename = "ak.blob.stream_aead.v1")]
    StreamV1,
}

#[cfg_attr(feature = "openapi", derive(salvo_oapi::ToSchema))]
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct BlobStorageEncryption {
    #[serde(rename = "encryption_profile")]
    pub scheme: BlobStorageEncryptionScheme,
}

fn deserialize_storage_encryption<'de, D>(
    deserializer: D,
) -> Result<Option<BlobStorageEncryption>, D::Error>
where
    D: serde::Deserializer<'de>,
{
    Option::<BlobStorageEncryption>::deserialize(deserializer)
}

#[cfg_attr(feature = "openapi", derive(salvo_oapi::ToSchema))]
#[derive(Clone, Debug, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Blob {
    pub blob_id: BlobId,
    pub schema: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    #[serde(deserialize_with = "arkret_canonical::serde_helpers::deserialize_non_null_optional")]
    pub scope_ref: Option<arkret_wire::ScopeRef>,
    pub content_digest: Hash,
    pub size_bytes: u64,
    pub media_type: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    #[serde(deserialize_with = "arkret_canonical::serde_helpers::deserialize_non_null_optional")]
    pub filename: Option<String>,
    #[serde(deserialize_with = "deserialize_storage_encryption")]
    pub encryption: Option<BlobStorageEncryption>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    #[serde(deserialize_with = "arkret_canonical::serde_helpers::deserialize_non_null_optional")]
    pub thumbnail_blob_ref: Option<BlobRef>,
    pub created_by: ActorId,
    #[serde(with = "arkret_canonical::serde_helpers::canonical_timestamp")]
    pub created_at: Timestamp,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    #[serde(deserialize_with = "arkret_canonical::serde_helpers::deserialize_non_null_optional")]
    pub updated_by: Option<ActorId>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    #[serde(with = "arkret_canonical::serde_helpers::non_null_optional_canonical_timestamp")]
    pub updated_at: Option<Timestamp>,
}

impl Blob {
    pub const SCHEMA: &'static str = SchemaId::BLOB_V1;
}

#[cfg_attr(feature = "openapi", derive(salvo_oapi::ToSchema))]
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum BlobVisibility {
    Public,
    #[default]
    RealmBound,
    ActorPrivate,
    DeviceBound,
}

impl BlobVisibility {
    pub fn as_str(self) -> &'static str {
        match self {
            Self::Public => "public",
            Self::RealmBound => "realm_bound",
            Self::ActorPrivate => "actor_private",
            Self::DeviceBound => "device_bound",
        }
    }
}

#[cfg_attr(feature = "openapi", derive(salvo_oapi::ToSchema))]
#[derive(Clone, Debug, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct BlobUploadMetadata {
    #[serde(skip_serializing_if = "Option::is_none")]
    pub scope_ref: Option<arkret_wire::ScopeRef>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub content_digest: Option<Hash>,
    /// Spec rename (head 37ce729): `size` → `size_bytes` on blob/media metadata.
    pub size_bytes: u64,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub media_type: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub filename: Option<String>,
    #[serde(deserialize_with = "deserialize_storage_encryption")]
    pub encryption: Option<BlobStorageEncryption>,
}

#[cfg_attr(feature = "openapi", derive(salvo_oapi::ToSchema))]
#[derive(Clone, Debug, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct BlobUploadResponseBody {
    pub blob_ref: BlobRef,
    /// Spec rename (head 37ce729): `size` → `size_bytes` on blob/media metadata.
    pub size_bytes: u64,
    #[serde(skip_serializing_if = "Option::is_none")]
    #[serde(
        default,
        deserialize_with = "arkret_canonical::serde_helpers::deserialize_non_null_optional"
    )]
    pub media_type: Option<String>,
}

#[cfg_attr(feature = "openapi", derive(salvo_oapi::ToSchema))]
#[derive(Clone, Debug, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct BlobPresignRequestBody {
    pub blob_ref: BlobRef,
    #[serde(skip_serializing_if = "Option::is_none")]
    #[serde(
        default,
        deserialize_with = "arkret_canonical::serde_helpers::deserialize_non_null_optional"
    )]
    pub scope_ref: Option<arkret_wire::ScopeRef>,
    #[serde(skip_serializing_if = "Option::is_none")]
    #[serde(
        default,
        deserialize_with = "arkret_canonical::serde_helpers::deserialize_non_null_optional"
    )]
    pub max_age_ms: Option<u64>,
    #[serde(skip_serializing_if = "Option::is_none")]
    #[serde(
        default,
        deserialize_with = "arkret_canonical::serde_helpers::deserialize_non_null_optional"
    )]
    pub purpose: Option<String>,
}

#[cfg_attr(feature = "openapi", derive(salvo_oapi::ToSchema))]
#[derive(Clone, Debug, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct BlobPresignResponseBody {
    pub url: String,
    #[serde(with = "arkret_canonical::serde_helpers::canonical_timestamp")]
    pub expires_at: Timestamp,
    #[serde(skip_serializing_if = "Option::is_none")]
    #[serde(
        default,
        deserialize_with = "arkret_canonical::serde_helpers::deserialize_non_null_optional"
    )]
    pub purpose: Option<String>,
}

#[cfg(test)]
mod storage_encryption_tests {
    use serde_json::json;

    use super::*;

    #[test]
    fn upload_requires_explicit_storage_classification() {
        let mut body = json!({"size_bytes": 3});
        assert!(serde_json::from_value::<BlobUploadMetadata>(body.clone()).is_err());
        body["encryption"] = serde_json::Value::Null;
        let metadata: BlobUploadMetadata = serde_json::from_value(body.clone()).unwrap();
        assert_eq!(
            serde_json::to_value(metadata).unwrap()["encryption"],
            json!(null)
        );
        for scheme in ["ak.blob.whole_file_aead.v1", "ak.blob.stream_aead.v1"] {
            body["encryption"] = json!({"encryption_profile": scheme});
            assert!(serde_json::from_value::<BlobUploadMetadata>(body.clone()).is_ok());
        }
        for invalid in [
            json!({"encryption_profile": "unknown"}),
            json!({"encryption_profile": "ak.blob.stream_aead.v1", "key_ref": "private"}),
        ] {
            body["encryption"] = invalid;
            assert!(serde_json::from_value::<BlobUploadMetadata>(body.clone()).is_err());
        }
        body["encryption"] = json!(null);
        body["purpose"] = json!("file_transfer");
        assert!(serde_json::from_value::<BlobUploadMetadata>(body).is_err());
    }
}
