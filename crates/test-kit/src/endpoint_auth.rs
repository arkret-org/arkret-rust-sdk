//! Shared deterministic endpoint fixtures for protocol tests.
pub use arkret_crypto::test_support::{
    bind_founding_policy, codec_only_anchor, generation_cert, generation_cert_with_hpke,
};

#[cfg(test)]
mod tests {
    #[test]
    fn webvh_anchor_requires_both_signatures_and_the_exact_endpoint() {
        use arkret_wire::{
            Base64UrlString, DeviceId, DidCoreId, EndpointAuthPins, EndpointSubject, GenesisSalt,
        };

        use crate::pcr_genesis::{HumanPcrFixtureInput, HumanPcrOriginalsFixture};
        let at = "2026-09-10T00:00:00Z".parse().unwrap();
        let fixture = HumanPcrOriginalsFixture::webvh(HumanPcrFixtureInput {
            station_id: &DidCoreId::new("ak:did_core:web:station.example").unwrap(),
            endpoint: &"https://station.example/".parse().unwrap(),
            root_seed: [66; 32],
            next_root_seed: [67; 32],
            device_seed: [95; 32],
            device_hpke_private_key: [68; 32],
            device_id: DeviceId::new("ak:device:01964137-0000-7000-8000-00000000000d").unwrap(),
            genesis_salt: GenesisSalt::new("AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA").unwrap(),
            created_at: at,
        })
        .unwrap();
        let mut pins = EndpointAuthPins::default();
        let entry = &fixture.endpoint_auth_bundle;
        let cert = &entry.bundle.generation_entries[0].certificate;
        let subject = EndpointSubject::HumanDevice {
            device_id: fixture.device_id.clone(),
            signing_key: cert.anchor_signing_key.clone(),
            hpke_key: cert.anchor_hpke_key.clone(),
            algorithms: cert.anchor_algorithms.clone(),
        };
        let verify = |candidate: &arkret_wire::EndpointAuthBundleEntry,
                      expected: &EndpointSubject| {
            let verifier =
                arkret_identity::WebvhEndpointVerifier::new(candidate, &fixture.account, at, &pins)
                    .unwrap();
            arkret_signatures::endpoint_auth::verify_endpoint_auth_bundle(
                candidate,
                &fixture.account,
                expected,
                at,
                &verifier,
            )
        };
        verify(entry, &subject).unwrap();
        let mut other = subject.clone();
        if let EndpointSubject::HumanDevice { device_id, .. } = &mut other {
            *device_id = DeviceId::new("ak:device:01964137-0000-7000-8000-00000000000e").unwrap();
        }
        assert!(verify(entry, &other).is_err());
        for root in [false, true] {
            let mut bad = entry.clone();
            let cert = &mut bad.bundle.generation_entries[0].certificate;
            let forged = Base64UrlString::new(arkret_canonical::base64url_encode([0; 64])).unwrap();
            if root {
                cert.authority_proof.signatures[0] = forged;
            } else {
                cert.anchor_device_pop_signature = forged;
            }
            bad.endpoint_bundle_ref = bad.bundle.content_ref().unwrap();
            assert!(verify(&bad, &subject).is_err());
        }
        assert_eq!(pins.current_generation(), 0);
        pins.advance(entry).unwrap();
        assert_eq!(pins.current_generation(), 1);
        let mut fork = entry.clone();
        fork.bundle.generation_entries[0]
            .certificate
            .anchor_algorithms
            .push("fork".into());
        fork.endpoint_bundle_ref = fork.bundle.content_ref().unwrap();
        assert!(pins.verify_historical_prefix(&fork).is_err());
    }

    #[test]
    fn codec_fixture_does_not_prove_an_unrelated_account() {
        let account = arkret_wire::AccountId::new(
            arkret_wire::DidCoreId::new("ak:did_core:web:codec.example").unwrap(),
            arkret_wire::DidCoreId::new("ak:did_core:web:station.example").unwrap(),
        );
        let device =
            arkret_wire::DeviceId::new("ak:device:01964137-0000-7000-8000-00000000000d").unwrap();
        let entry = super::codec_only_anchor(account.clone(), device, [55; 32]).unwrap();
        entry.validate_content_address().unwrap();
        assert!(
            arkret_identity::verify_endpoint_control_history(
                &account,
                &entry.bundle.did_webvh_control_proof
            )
            .is_err()
        );
    }
}
