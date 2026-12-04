#![cfg(feature = "content-history")]

use arkret_crypto::content_history::{open_agent_recovery_manifest, seal_agent_recovery_manifest};
use arkret_crypto::hpke::generate_x25519_keypair;
use arkret_models_crypto::{AgentRecoveryDelivery, ContentRecoveryPreparation};
use arkret_schema_conformance::spec_json_artifact;
use serde_json::json;

#[test]
fn publishing_a_manifest_preserves_its_aad_and_binds_the_original_recipient_and_cut() {
    let fixture = spec_json_artifact("fixtures/content-history-fixture.json").unwrap();
    let mut value = fixture["recovery_preparation_encoding"]["prepared"].clone();
    value["replacement"]["endpoint"] =
        json!({"kind":"agent_runtime","verification_method":"did:web:agent.example#runtime"});
    let mut prepared: ContentRecoveryPreparation = serde_json::from_value(value).unwrap();
    let recipient = generate_x25519_keypair().unwrap();
    let original = b"private transport test data";
    let sealed = seal_agent_recovery_manifest(&prepared, recipient.public_key(), original).unwrap();
    assert!(open_agent_recovery_manifest(&prepared, recipient.private_key(), &sealed).is_err());
    let mut commit = prepared.pcr_cut.clone();
    commit.stream_position += 1;
    prepared.agent_delivery = Some(AgentRecoveryDelivery {
        custodian_commit: commit,
        sealed_manifest_ref: arkret_wire::BlobRef::from_bytes(&sealed),
    });
    let opened = open_agent_recovery_manifest(&prepared, recipient.private_key(), &sealed).unwrap();
    assert_eq!(opened.as_slice(), original);
    let other = generate_x25519_keypair().unwrap();
    assert!(open_agent_recovery_manifest(&prepared, other.private_key(), &sealed).is_err());
    prepared.pcr_cut.stream_position += 1;
    prepared
        .agent_delivery
        .as_mut()
        .unwrap()
        .custodian_commit
        .stream_position += 1;
    prepared.validate().unwrap();
    assert!(open_agent_recovery_manifest(&prepared, recipient.private_key(), &sealed).is_err());
}
