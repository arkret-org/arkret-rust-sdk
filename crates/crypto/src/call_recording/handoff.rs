//! Private HPKE byte layer. The host verifies current governance, recipient
//! key agreement, signature, expiry and segment ownership before use.
use arkret_canonical::{base64url_decode, base64url_encode, canonical_json_bytes};
use arkret_models_crypto::RecordingCaptureKind;
use arkret_wire::{CallId, CallRecordingId, DidCoreId, DidUrl, EventId, ScopeRef, StreamCommitId};
use serde::Serialize;
use zeroize::Zeroizing;

use crate::{Error, Result, hpke};

const INFO: &[u8] = b"ak.rtc_capture_dek_handoff.v1";

/// Reconstruct from verified local state on both sides. Never accept the
/// sender's choice of a policy revision, recipient key, Start or epoch.
#[derive(Clone, Debug, Serialize)]
pub struct CaptureDekBinding {
    pub service_id: DidCoreId,
    pub recipient_key_id: DidUrl,
    pub capture_kind: RecordingCaptureKind,
    pub scope_ref: ScopeRef,
    pub call_id: CallId,
    pub focus_handle: String,
    pub recording_id: CallRecordingId,
    pub start_event_id: EventId,
    pub start_commit_id: StreamCommitId,
    pub policy_revision: u64,
    #[serde(with = "arkret_canonical::serde_helpers::uint64_decimal")]
    pub mls_epoch: u64,
}

impl CaptureDekBinding {
    /// Include these exact bytes in the authenticated delivery together with
    /// the sealed value, sender identity and original authorization deadline.
    pub fn associated_data(&self) -> Result<Vec<u8>> {
        if self.focus_handle.trim().is_empty()
            || self.focus_handle.chars().any(char::is_control)
            || !(1..=9_007_199_254_740_991).contains(&self.policy_revision)
            || self.scope_ref.validate_chat().is_err()
        {
            return Err(Error::Protocol("invalid capture context".into()));
        }
        Ok(canonical_json_bytes(self)?)
    }

    pub fn seal(&self, recipient: &[u8; 32], dek: &[u8; 32]) -> Result<String> {
        hpke::validate_x25519_recipient_key(recipient)?;
        hpke::seal_x25519_chacha20poly1305(recipient, dek, INFO, &self.associated_data()?)
    }

    pub fn open(&self, recipient: &[u8; 32], sealed: &str) -> Result<Zeroizing<[u8; 32]>> {
        if sealed.len() != 107 || base64url_encode(base64url_decode(sealed.as_bytes())?) != sealed {
            return Err(Error::Protocol("noncanonical capture ciphertext".into()));
        }
        let raw = Zeroizing::new(hpke::open_x25519_chacha20poly1305(
            recipient,
            sealed,
            INFO,
            &self.associated_data()?,
        )?);
        let mut key = Zeroizing::new([0; 32]);
        if raw.len() != key.len() {
            return Err(Error::Protocol("invalid capture secret length".into()));
        }
        key.copy_from_slice(&raw);
        Ok(key)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn independent_hpke_vector_and_scope_substitution() {
        let suffix = "AXhKITzz2LgqYwjEx7_O3gNJ1DFsB6563X_fKZ-Lqk1X";
        let binding = CaptureDekBinding {
            service_id: DidCoreId::new("ak:did_core:web:media.example").unwrap(),
            recipient_key_id: DidUrl::new("did:web:media.example#key-1").unwrap(),
            capture_kind: RecordingCaptureKind::Recording,
            scope_ref: ScopeRef::realm(
                arkret_wire::RealmId::new(format!("ak:realm:{suffix}")).unwrap(),
            ),
            call_id: CallId::new(format!("ak:call:{suffix}")).unwrap(),
            focus_handle: "focus-1".into(),
            recording_id: CallRecordingId::new("segment-1").unwrap(),
            start_event_id: EventId::new(format!("ak:event:{suffix}")).unwrap(),
            start_commit_id: StreamCommitId::new(format!("ak:stream_commit:{suffix}")).unwrap(),
            policy_revision: 1,
            mls_epoch: 0,
        };
        // Independent RFC 9180 fixture with fixed test-only ephemeral bytes [6; 32].
        let sealed = "9bLW5g-Ud-MQwpgtqqbJE2wQihd3xZR-RI-jfWgXRVdss3WIZEmWY3muzCPNy7Djm8t6rCZx_iw_Sw9llfTniRIjn3EshPPeKI59KFzjtlk";
        assert_eq!(*binding.open(&[5; 32], sealed).unwrap(), [7; 32]);
        let random = binding
            .seal(&hpke::x25519_public_key(&[5; 32]).unwrap(), &[8; 32])
            .unwrap();
        assert_eq!(*binding.open(&[5; 32], &random).unwrap(), [8; 32]);
        assert!(binding.open(&[9; 32], sealed).is_err());
        let mut other = binding.clone();
        other.mls_epoch = 1;
        assert!(other.open(&[5; 32], sealed).is_err());
        other = binding.clone();
        other.policy_revision += 1;
        assert!(other.open(&[5; 32], sealed).is_err());
        other = binding.clone();
        other.focus_handle.push('2');
        assert!(other.open(&[5; 32], sealed).is_err());
    }
}
