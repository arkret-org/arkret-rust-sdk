use arkret_models_collaboration::call_invitation::{
    domain_signing_input, voluntary_join_signing_input_from_value,
};

#[test]
fn registered_call_and_consent_inputs_match_the_formal_lf_vectors() {
    let path = std::path::Path::new(env!("CARGO_MANIFEST_DIR"))
        .join("../../../arkret/spec/v1/artifacts/fixtures/crypto-signature-fixture.json");
    let fixture: serde_json::Value = serde_json::from_slice(&std::fs::read(path).unwrap()).unwrap();
    let mut checked = 0;
    for vector in fixture["domain_separation_kats"].as_array().unwrap() {
        let domain = vector["domain"].as_str().unwrap();
        if !matches!(
            domain,
            "ak.call.invitation.v1"
                | "ak.call.invitation.admission.v1"
                | "ak.call.voluntary_join.v1"
                | "ak.consent.current_read.v1"
        ) {
            continue;
        }
        let bytes = if domain == "ak.call.voluntary_join.v1" {
            voluntary_join_signing_input_from_value(&vector["signed_object"]).unwrap()
        } else {
            domain_signing_input(domain, &vector["signed_object"], "proof").unwrap()
        };
        assert_eq!(bytes[domain.len()], b'\n');
        let encoded = bytes
            .iter()
            .map(|byte| format!("{byte:02x}"))
            .collect::<String>();
        assert_eq!(
            encoded,
            format!(
                "{}{}",
                vector["prefix_hex"].as_str().unwrap(),
                vector["unsigned_canonical_hex"].as_str().unwrap()
            ),
            "{domain}"
        );
        checked += 1;
    }
    assert_eq!(checked, 4);
}
