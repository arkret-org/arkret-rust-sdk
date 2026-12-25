//! SFrame media frame-key derivation.
//!
//! Per `crypto-media/media-service-binding.md` §8.1, realtime media frame keys
//! MUST be derived from the Arkret MLS exporter — never from a backend's own
//! KMS or a self-generated random key. This module binds the fixed wire label
//! to a real MLS exporter source and rejects any other key provenance with
//! [`e2ee_key_source_unauthorised`](ReasonCode::E2EE_KEY_SOURCE_UNAUTHORISED).
//!
//! - Frame key: label `ak-rtc-frame-key/v1`, Context = canonical JSON of `{scope_ref, call_id,
//!   focus_handle, epoch_id, participant_id, device_id}`.
//!
//! All derivations output `KDF.Nh = 32` bytes (RFC 9420 §8 `MLS-Exporter`).

use arkret_canonical::canonical::canonical_json_bytes;
use arkret_wire::{
    ActorId, CallId, EndpointId, ExporterLabelId, ReasonCode, RtcParticipantId, ScopeRef,
};
use serde::{Deserialize, Serialize};
use zeroize::Zeroizing;

use crate::{Error, Result};

/// Fixed canonical wire label for SFrame media frame keys
/// (`media-service-binding.md` §8.1). Used byte-for-byte; MUST NOT be mixed
/// with any other exporter label.
pub const FRAME_KEY_LABEL: &str = ExporterLabelId::RTC_FRAME_KEY_V1;

/// Output length of every media key derivation, in bytes (`KDF.Nh = 32`).
pub const MEDIA_KEY_LEN: usize = 32;

/// An MLS exporter that can derive epoch-bound secrets via RFC 9420 §8.5.
///
/// Implemented by `arkret_mls::ArkretMlsGroup` (the impl lives in the
/// `arkret-mls` crate, which depends on this one). Requiring this trait as the
/// only key source is what makes a non-MLS provenance impossible to express:
/// callers cannot hand in raw random bytes, only a live MLS group can satisfy
/// the bound.
pub trait MlsExporterSource {
    /// Verify the exact installed Call group and epoch before deriving a frame key.
    fn verify_call_epoch(
        &self,
        parent_scope: &ScopeRef,
        call_id: &CallId,
        epoch_id: u64,
    ) -> Result<()>;

    /// Derive `length` bytes for `(label, context)` from the current epoch's
    /// key schedule. Two members on the same epoch MUST agree. The output is
    /// key material: it is returned [`Zeroizing`] so it is wiped on drop.
    fn export_secret(
        &self,
        label: &str,
        context: &[u8],
        length: usize,
    ) -> Result<Zeroizing<Vec<u8>>>;
}

/// Sender-bound context for an SFrame frame key, serialized as the exporter
/// `Context`. Field order is fixed by `media-service-binding.md` §8.1; the
/// canonical JSON serializer sorts keys, so the on-wire bytes are stable
/// regardless of declaration order.
#[derive(Clone, Debug, PartialEq, Eq, Serialize)]
#[serde(tag = "frame_key_kind", rename_all = "snake_case", deny_unknown_fields)]
pub enum FrameKeyContext {
    Direct {
        scope_ref: ScopeRef,
        call_id: CallId,
        #[serde(with = "arkret_canonical::serde_helpers::uint64_decimal")]
        epoch_id: u64,
        actor_id: ActorId,
        endpoint: EndpointId,
    },
    Focus {
        scope_ref: ScopeRef,
        call_id: CallId,
        #[serde(with = "arkret_canonical::serde_helpers::uint64_decimal")]
        epoch_id: u64,
        focus_handle: String,
        participant_id: RtcParticipantId,
        endpoint: EndpointId,
    },
}

#[derive(Deserialize)]
#[serde(tag = "frame_key_kind", rename_all = "snake_case", deny_unknown_fields)]
enum FrameKeyContextWire {
    Direct {
        scope_ref: ScopeRef,
        call_id: CallId,
        #[serde(with = "arkret_canonical::serde_helpers::uint64_decimal")]
        epoch_id: u64,
        actor_id: ActorId,
        endpoint: EndpointId,
    },
    Focus {
        scope_ref: ScopeRef,
        call_id: CallId,
        #[serde(with = "arkret_canonical::serde_helpers::uint64_decimal")]
        epoch_id: u64,
        focus_handle: String,
        participant_id: RtcParticipantId,
        endpoint: EndpointId,
    },
}

impl<'de> Deserialize<'de> for FrameKeyContext {
    fn deserialize<D: serde::Deserializer<'de>>(
        deserializer: D,
    ) -> std::result::Result<Self, D::Error> {
        let context = match FrameKeyContextWire::deserialize(deserializer)? {
            FrameKeyContextWire::Direct {
                scope_ref,
                call_id,
                epoch_id,
                actor_id,
                endpoint,
            } => Self::Direct {
                scope_ref,
                call_id,
                epoch_id,
                actor_id,
                endpoint,
            },
            FrameKeyContextWire::Focus {
                scope_ref,
                call_id,
                epoch_id,
                focus_handle,
                participant_id,
                endpoint,
            } => {
                if !arkret_canonical::canonical::is_nfc(&focus_handle) {
                    return Err(serde::de::Error::custom(
                        "frame key focus_handle must use Unicode NFC",
                    ));
                }
                Self::Focus {
                    scope_ref,
                    call_id,
                    epoch_id,
                    focus_handle,
                    participant_id,
                    endpoint,
                }
            }
        };
        context
            .ensure_sender_bound()
            .map_err(serde::de::Error::custom)?;
        Ok(context)
    }
}

impl FrameKeyContext {
    fn ensure_sender_bound(&self) -> Result<()> {
        let scope = match self {
            Self::Direct {
                scope_ref,
                actor_id,
                ..
            } => {
                actor_id
                    .validate()
                    .map_err(|e| Error::Protocol(e.to_string()))?;
                scope_ref
            }
            Self::Focus {
                scope_ref,
                focus_handle,
                ..
            } => {
                arkret_wire::validate_bounded_non_typed_identifier(focus_handle, 64).map_err(
                    |reason| {
                        Error::Protocol(format!(
                            "{}: invalid frame key focus_handle: {reason}",
                            ReasonCode::E2EE_KEY_SOURCE_UNAUTHORISED
                        ))
                    },
                )?;
                scope_ref
            }
        };
        scope
            .validate_chat()
            .map_err(|e| Error::Protocol(e.to_string()))?;
        Ok(())
    }
}

/// Derive the 32-byte SFrame frame key for one sender at one epoch.
///
/// `source` MUST be a live Arkret MLS group: any non-MLS key source is
/// unrepresentable, which satisfies the §8.1 mandate that frame keys never come
/// from a backend KMS. The label is the byte-for-byte [`FRAME_KEY_LABEL`] and
/// the Context is the canonical JSON of `context`.
pub fn derive_frame_key(
    source: &impl MlsExporterSource,
    context: &FrameKeyContext,
) -> Result<Zeroizing<Vec<u8>>> {
    context.ensure_sender_bound()?;
    match context {
        FrameKeyContext::Direct {
            scope_ref,
            call_id,
            epoch_id,
            ..
        }
        | FrameKeyContext::Focus {
            scope_ref,
            call_id,
            epoch_id,
            ..
        } => source.verify_call_epoch(scope_ref, call_id, *epoch_id)?,
    }
    let context_bytes = canonical_json_bytes(context)?;
    let key = source.export_secret(FRAME_KEY_LABEL, &context_bytes, MEDIA_KEY_LEN)?;
    ensure_key_len(&key)?;
    Ok(key)
}

fn ensure_key_len(key: &[u8]) -> Result<()> {
    if key.len() != MEDIA_KEY_LEN {
        return Err(Error::Protocol(format!(
            "{}: media key exporter returned {} bytes, expected {}",
            ReasonCode::E2EE_KEY_SOURCE_UNAUTHORISED,
            key.len(),
            MEDIA_KEY_LEN
        )));
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    /// Deterministic stand-in for an MLS exporter: HKDF-free, simply hashes
    /// `(label, context)` into a stable 32-byte block. It models the contract
    /// (same input → same output, distinct label/context → distinct output)
    /// without spinning a full OpenMLS group, so the derivation wiring can be
    /// asserted deterministically.
    struct FixedExporter {
        seed: &'static [u8],
    }

    impl MlsExporterSource for FixedExporter {
        fn verify_call_epoch(&self, _: &ScopeRef, _: &CallId, _: u64) -> Result<()> {
            Ok(())
        }
        fn export_secret(
            &self,
            label: &str,
            context: &[u8],
            length: usize,
        ) -> Result<Zeroizing<Vec<u8>>> {
            let label_len = (label.len() as u64).to_le_bytes();
            let context_len = (context.len() as u64).to_le_bytes();
            let digest = arkret_canonical::canonical::sha256_bytes_from_slices(&[
                self.seed,
                &label_len,
                label.as_bytes(),
                &context_len,
                context,
            ]);
            Ok(Zeroizing::new(digest[..length].to_vec()))
        }
    }

    use arkret_wire::{DeviceId, RealmId};
    fn realm() -> RealmId {
        RealmId::new("ak:realm:AVxu7KCm9qmiOqakDKBXUia9rbZ3NBurP875XbqG1rbs").unwrap()
    }

    fn call() -> CallId {
        CallId::new("ak:call:AVxshP1cCAeTx94DZvt3ODhEjNR9Da4hbdzLBzwPU-T1").unwrap()
    }

    fn device() -> DeviceId {
        DeviceId::new("ak:device:01904100-0000-7000-8000-000000000005").unwrap()
    }

    fn frame_context() -> FrameKeyContext {
        FrameKeyContext::Focus {
            scope_ref: ScopeRef::realm(realm()),
            call_id: call(),
            focus_handle: "fra-1".to_owned(),
            epoch_id: 7,
            participant_id: RtcParticipantId::new(
                "ak:rtc_participant:0198c2f4-0000-7000-8000-000000000000",
            )
            .unwrap(),
            endpoint: EndpointId::Device {
                device_id: device(),
            },
        }
    }

    #[test]
    fn frame_key_is_deterministic_for_fixed_exporter_input() {
        let exporter = FixedExporter { seed: b"epoch-7" };
        let context = frame_context();
        let a = derive_frame_key(&exporter, &context).unwrap();
        let b = derive_frame_key(&exporter, &context).unwrap();
        assert_eq!(a.len(), MEDIA_KEY_LEN);
        assert_eq!(a, b, "same exporter + context MUST be deterministic");
    }

    #[test]
    fn frame_key_diverges_on_epoch_and_participant() {
        let exporter = FixedExporter { seed: b"epoch-7" };
        let base = derive_frame_key(&exporter, &frame_context()).unwrap();

        let mut next_epoch = frame_context();
        if let FrameKeyContext::Focus { epoch_id, .. } = &mut next_epoch {
            *epoch_id = 8;
        }
        assert_ne!(base, derive_frame_key(&exporter, &next_epoch).unwrap());

        let mut other_sender = frame_context();
        if let FrameKeyContext::Focus { participant_id, .. } = &mut other_sender {
            *participant_id =
                RtcParticipantId::new("ak:rtc_participant:0198c2f4-0000-7000-8000-000000000001")
                    .unwrap();
        }
        assert_ne!(base, derive_frame_key(&exporter, &other_sender).unwrap());
    }

    #[test]
    fn empty_sender_binding_fails_closed() {
        let exporter = FixedExporter { seed: b"epoch-7" };
        assert!(RtcParticipantId::new("").is_err());
        assert!(RtcParticipantId::new("ak:rtc_participant:other").is_err());

        let mut no_focus = frame_context();
        if let FrameKeyContext::Focus { focus_handle, .. } = &mut no_focus {
            *focus_handle = String::new();
        }
        assert!(derive_frame_key(&exporter, &no_focus).is_err());

        let mut wire = serde_json::to_value(frame_context()).unwrap();
        let roundtrip: FrameKeyContext = serde_json::from_value(wire.clone()).unwrap();
        assert_eq!(roundtrip, frame_context());
        wire["epoch_id"] = serde_json::json!(u64::MAX.to_string());
        let max_epoch: FrameKeyContext = serde_json::from_value(wire.clone()).unwrap();
        assert!(
            matches!(max_epoch, FrameKeyContext::Focus { epoch_id, .. } if epoch_id == u64::MAX)
        );
        wire["epoch_id"] = serde_json::json!(7);
        assert!(serde_json::from_value::<FrameKeyContext>(wire.clone()).is_err());
        let mut extra = serde_json::to_value(frame_context()).unwrap();
        extra["extra_field"] = serde_json::json!("forbidden");
        assert!(serde_json::from_value::<FrameKeyContext>(extra).is_err());
    }

    #[test]
    fn frame_context_canonical_bytes_are_key_sorted_and_stable() {
        // The Context is canonical JSON; assert the exact byte layout so a
        // future field reorder or rename is caught as a wire change.
        let bytes = canonical_json_bytes(&frame_context()).unwrap();
        let text = String::from_utf8(bytes).unwrap();
        assert_eq!(
            text,
            "{\"call_id\":\"ak:call:AVxshP1cCAeTx94DZvt3ODhEjNR9Da4hbdzLBzwPU-T1\",\
             \"endpoint\":{\"device_id\":\"ak:device:01904100-0000-7000-8000-000000000005\",\"kind\":\"device\"},\
             \"epoch_id\":\"7\",\
             \"focus_handle\":\"fra-1\",\
             \"frame_key_kind\":\"focus\",\"participant_id\":\"ak:rtc_participant:0198c2f4-0000-7000-8000-000000000000\",\
             \"scope_ref\":{\"kind\":\"realm\",\"realm_id\":\"ak:realm:AVxu7KCm9qmiOqakDKBXUia9rbZ3NBurP875XbqG1rbs\"}}"
        );
    }
    #[test]
    fn focus_profile_is_checked_before_export_and_keeps_exact_canonical_literals() {
        #[derive(Default)]
        struct CapturingExporter(std::cell::RefCell<Vec<Vec<u8>>>);
        impl MlsExporterSource for CapturingExporter {
            fn verify_call_epoch(&self, _: &ScopeRef, _: &CallId, _: u64) -> Result<()> {
                Ok(())
            }
            fn export_secret(
                &self,
                _: &str,
                context: &[u8],
                _: usize,
            ) -> Result<Zeroizing<Vec<u8>>> {
                self.0.borrow_mut().push(context.to_vec());
                Ok(Zeroizing::new(vec![7; MEDIA_KEY_LEN]))
            }
        }
        let exporter = CapturingExporter::default();
        for literal in [" ".to_owned(), "é".to_owned(), "🦀".repeat(64)] {
            let mut context = frame_context();
            if let FrameKeyContext::Focus { focus_handle, .. } = &mut context {
                *focus_handle = literal.clone();
            }
            context.ensure_sender_bound().unwrap();
            if !arkret_canonical::canonical::is_nfc(&literal) {
                let before = exporter.0.borrow().len();
                assert!(
                    derive_frame_key(&exporter, &context)
                        .unwrap_err()
                        .to_string()
                        .contains("Unicode NFC")
                );
                assert!(
                    matches!(&context, FrameKeyContext::Focus{focus_handle,..} if focus_handle==&literal)
                );
                assert_eq!(exporter.0.borrow().len(), before);
                continue;
            }
            derive_frame_key(&exporter, &context).unwrap();
            let captured = exporter.0.borrow();
            assert_eq!(
                captured.last().unwrap(),
                &canonical_json_bytes(&context).unwrap()
            );
            let value: serde_json::Value =
                serde_json::from_slice(captured.last().unwrap()).unwrap();
            assert_eq!(value["focus_handle"], literal);
        }
        let before = exporter.0.borrow().len();
        for literal in [String::new(), "ak:focus:invalid".into(), "🦀".repeat(65)] {
            let mut context = frame_context();
            if let FrameKeyContext::Focus { focus_handle, .. } = &mut context {
                *focus_handle = literal;
            }
            assert!(derive_frame_key(&exporter, &context).is_err());
            assert_eq!(exporter.0.borrow().len(), before);
        }
    }
}
