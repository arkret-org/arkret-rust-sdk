#![cfg(feature = "collaboration")]
//! Formal transcripts for the two native Direct-only exchanges.
use arkret_canonical::canonical_json_bytes;
use arkret_models_collaboration::contact_trust::{
    ContactComparison, ContactVerification, ContactVerificationBlock,
};
use arkret_models_collaboration::events_payloads::message::{ContentBlock, validate_content_block};
use arkret_signatures::contact_trust::{verify_contact_comparison, verify_contact_introduction};

#[test]
fn direct_comparison_and_introduction_bind_the_four_original_device_signatures() {
    let fixture = arkret_schema_conformance::spec_json_artifact(
        "fixtures/final-conformance-closure-fixture.json",
    )
    .unwrap();
    let sample = &fixture["cases"]
        .as_array()
        .unwrap()
        .iter()
        .find(|item| item["vector_id"] == "ak.vector.contact.device_verification.v1")
        .unwrap()["samples"][0];
    let comparison = ContactComparison::from_canonical_bytes(
        &canonical_json_bytes(&sample["comparison"]).unwrap(),
    )
    .unwrap();
    verify_contact_comparison(&comparison).unwrap();
    for name in ["request", "response"] {
        let block = ContactVerificationBlock::from_canonical_bytes(
            &canonical_json_bytes(&sample[name]).unwrap(),
        )
        .unwrap();
        let message = ContentBlock::try_from(&block).unwrap();
        validate_content_block(&serde_json::to_value(&message).unwrap()).unwrap();
        assert_eq!(ContactVerificationBlock::try_from(&message).unwrap(), block);
        match &block.verification {
            ContactVerification::Request(request) => request
                .validate_at(
                    request.expires_at - jiff::SignedDuration::from_mins(3),
                    request.expires_at - jiff::SignedDuration::from_secs(10),
                )
                .unwrap(),
            ContactVerification::Introduction(proof) => verify_contact_introduction(proof).unwrap(),
        }
    }
}
