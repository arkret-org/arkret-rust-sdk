use arkret_models_collaboration::signal_message_stream::{
    MessageStreamAbort, MessageStreamAbortReason, MessageStreamDelta, MessageStreamFormat,
    MessageStreamFrame, MessageStreamKeyframe, SignalTargetRef,
};
use arkret_wire::{EventId, MessageId, MessageStreamId, SchemaId, StrandId};

#[test]
fn stream_frames_match_the_closed_signal_plaintext_schema() {
    let event = EventId::from_digest(arkret_canonical::DigestSuite::Sha256, [0x42; 32]);
    let target = SignalTargetRef::Strand {
        strand_id: StrandId::from_event_id(&event),
    };
    let message = MessageId::from_event_id(&event);
    let stream = MessageStreamId::new_v7_at(1_790_000_000_000);
    let frames = [
        MessageStreamFrame::Keyframe(
            MessageStreamKeyframe::new(
                1,
                target.clone(),
                message.clone(),
                0,
                stream.clone(),
                0,
                MessageStreamFormat::Plain,
                "hello",
                false,
            )
            .unwrap(),
        ),
        MessageStreamFrame::Delta(
            MessageStreamDelta::new(
                2,
                target.clone(),
                message.clone(),
                0,
                stream.clone(),
                1,
                0,
                " world",
            )
            .unwrap(),
        ),
        MessageStreamFrame::Abort(
            MessageStreamAbort::new(
                3,
                target,
                message,
                0,
                stream,
                2,
                MessageStreamAbortReason::GenerationCancelled,
            )
            .unwrap(),
        ),
    ];
    let artifacts = arkret_schema_conformance::default_spec_artifacts_dir().unwrap();
    let registry =
        arkret_schema_conformance::schema_registry_from_spec_artifacts(&artifacts).unwrap();
    for frame in frames {
        let value = serde_json::to_value(&frame).unwrap();
        registry
            .validate_value(SchemaId::SIGNAL_MESSAGE_STREAM_V1, &value)
            .unwrap();
        assert_eq!(
            serde_json::from_value::<MessageStreamFrame>(value.clone()).unwrap(),
            frame
        );
        let mut obsolete = value;
        obsolete["track_name"] = "discussion".into();
        assert!(
            registry
                .validate_value(SchemaId::SIGNAL_MESSAGE_STREAM_V1, &obsolete)
                .is_err()
        );
        assert!(serde_json::from_value::<MessageStreamFrame>(obsolete).is_err());
    }
}
