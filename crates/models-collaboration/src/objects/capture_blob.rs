//! Independent Service capture uploads. Authorization and Stop history belong
//! to the governing Station. No key material is part of this transport.
use arkret_canonical::canonical::{canonical_json_bytes, digest_hex, digest_suite, sha256_hex};
use arkret_wire::{BlobRef, DidCoreId, ErrorCode, Result, StreamCommitId, WireError};
use serde::{Deserialize, Serialize};

use super::blob::BlobUploadResponseBody;
use crate::events_payloads::call::{
    CallRecordingArtifact, CallTranscriptArtifact, CaptureProducer,
};

#[derive(Clone, Debug, Serialize, Deserialize)]
#[serde(untagged)]
pub enum CaptureBlobArtifact {
    Recording(Box<CallRecordingArtifact>),
    Transcript(Box<CallTranscriptArtifact>),
}

impl CaptureBlobArtifact {
    pub fn validate_service(&self, source: &DidCoreId) -> Result<()> {
        let producer = match self {
            Self::Recording(a) => {
                a.validate()?;
                &a.produced_by
            }
            Self::Transcript(a) => {
                a.validate()?;
                &a.produced_by
            }
        };
        if !matches!(producer, CaptureProducer::MediaService { service_id } if service_id == source)
        {
            return Err(WireError::ProtocolCode {
                code: ErrorCode::MediaPermissionDenied,
                message: "capture producer differs from signed service".into(),
            });
        }
        Ok(())
    }

    pub fn commitment(&self) -> (&BlobRef, u64) {
        match self {
            Self::Recording(a) => (&a.blob_ref, a.size_bytes),
            Self::Transcript(a) => (&a.blob_ref, a.size_bytes),
        }
    }
}

fn mismatch() -> WireError {
    WireError::ProtocolCode {
        code: ErrorCode::BlobDigestMismatch,
        message: "capture bytes differ from frozen artifact".into(),
    }
}

/// The body borrows the original frozen bytes for the entire retry lifetime.
pub struct CaptureBlobUpload<'a> {
    artifact: CaptureBlobArtifact,
    stop: StreamCommitId,
    content: &'a [u8],
}

impl<'a> CaptureBlobUpload<'a> {
    pub fn new(
        artifact: CaptureBlobArtifact,
        stop: StreamCommitId,
        content: &'a [u8],
        source: &DidCoreId,
    ) -> Result<Self> {
        artifact.validate_service(source)?;
        let (blob, size) = artifact.commitment();
        let (suite, digest) = blob
            .as_str()
            .strip_prefix("ak:blob:")
            .and_then(|s| s.split_once(':'))
            .ok_or_else(mismatch)?;
        if size != content.len() as u64
            || digest_hex(digest_suite(suite).map_err(|_| mismatch())?, content) != digest
        {
            return Err(mismatch());
        }
        Ok(Self {
            artifact,
            stop,
            content,
        })
    }

    pub fn artifact(&self) -> &CaptureBlobArtifact {
        &self.artifact
    }
    pub fn stopped_state_commit_id(&self) -> &StreamCommitId {
        &self.stop
    }

    /// Local comparison only. Never sufficient for Ready admission.
    pub fn check_response(&self, response: &BlobUploadResponseBody) -> Result<()> {
        if self.artifact.commitment() != (&response.blob_ref, response.size_bytes)
            || response
                .media_type
                .as_deref()
                .is_some_and(|m| m != "application/octet-stream")
        {
            return Err(mismatch());
        }
        Ok(())
    }

    /// Sign the complete ordered parts, including framing, on each attempt.
    pub fn multipart(&self) -> Result<CaptureMultipart<'a>> {
        let json =
            canonical_json_bytes(&self.artifact).map_err(|e| WireError::Protocol(e.to_string()))?;
        let boundary = sha256_hex(&json);
        let marker = format!("--{boundary}");
        if [&json[..], self.content, self.stop.as_str().as_bytes()]
            .iter()
            .any(|bytes| {
                bytes
                    .split(|b| *b == b'\n')
                    .any(|line| line.starts_with(marker.as_bytes()))
            })
        {
            return Err(WireError::Protocol(
                "capture multipart boundary collision".into(),
            ));
        }
        let mut head = format!("{marker}\r\nContent-Disposition: form-data; name=\"artifact\"\r\nContent-Type: application/json\r\n\r\n").into_bytes();
        head.extend(json);
        head.extend_from_slice(format!("\r\n{marker}\r\nContent-Disposition: form-data; name=\"stopped_state_commit_id\"\r\nContent-Type: text/plain\r\n\r\n{}\r\n{marker}\r\nContent-Disposition: form-data; name=\"content\"\r\nContent-Type: application/octet-stream\r\n\r\n",self.stop.as_str()).as_bytes());
        Ok(CaptureMultipart {
            content_type: format!("multipart/form-data; boundary={boundary}"),
            head,
            content: self.content,
            tail: format!("\r\n{marker}--\r\n").into_bytes(),
        })
    }
}

pub struct CaptureMultipart<'a> {
    content_type: String,
    head: Vec<u8>,
    content: &'a [u8],
    tail: Vec<u8>,
}

impl CaptureMultipart<'_> {
    pub fn content_type(&self) -> &str {
        &self.content_type
    }
    pub fn parts(&self) -> [&[u8]; 3] {
        [&self.head, self.content, &self.tail]
    }
}
