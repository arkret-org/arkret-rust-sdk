#![cfg(feature = "collaboration")]

use arkret_models_kernel::events_payloads::device_identity::DeviceAuthorizePayload;
use arkret_schema_conformance::spec_json_artifact;
use arkret_signatures::verify_device_authorize_possession;

#[test]
fn anchor_proof_must_match_authorization_account_and_generation() {
    let genesis = spec_json_artifact("fixtures/pcr-genesis-fixture.json").unwrap();
    let recovery =
        spec_json_artifact("fixtures/security-transaction-resilience-fixture.json").unwrap();
    for value in [
        &genesis["founding_authorize"]["payload"],
        &recovery["single_submit_recovery_kat"]["receipt"]["recovery_unit"]["events"][1]["event"]["payload"],
    ] {
        let mut payload: DeviceAuthorizePayload = serde_json::from_value(value.clone()).unwrap();
        let account = payload
            .account_generation_certificate
            .as_ref()
            .unwrap()
            .account_id
            .clone();
        assert!(payload.device_signature.is_none());
        verify_device_authorize_possession(&payload, &account).unwrap();
        payload.authorized_device_generation += 1;
        assert!(verify_device_authorize_possession(&payload, &account).is_err());
        payload.authorized_device_generation -= 1;
        payload
            .account_generation_certificate
            .as_mut()
            .unwrap()
            .anchor_device_pop_signature =
            arkret_wire::Base64UrlString::new(arkret_canonical::base64url_encode([0; 64])).unwrap();
        assert!(verify_device_authorize_possession(&payload, &account).is_err());
    }
}
