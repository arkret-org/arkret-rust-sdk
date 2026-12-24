use arkret_models_identity::service_identity::{ServiceDidDocument, ServiceDidEndpoint};
use serde_json::json;

#[test]
fn arkret_service_extension_uses_owned_spelling_beside_w3c_members() {
    let value = json!({
        "id": "did:web:station.example#coland",
        "type": "ArkretService",
        "service_kind": "station",
        "serviceEndpoint": "https://station.example/"
    });
    let endpoint: ServiceDidEndpoint = serde_json::from_value(value.clone()).unwrap();
    assert_eq!(serde_json::to_value(endpoint).unwrap(), value);

    let mut previous_name = value.clone();
    previous_name
        .as_object_mut()
        .unwrap()
        .remove("service_kind");
    previous_name["serviceKind"] = json!("station");
    assert!(serde_json::from_value::<ServiceDidEndpoint>(previous_name).is_err());

    let mut mixed = value;
    mixed["serviceKind"] = json!("station");
    assert!(serde_json::from_value::<ServiceDidEndpoint>(mixed).is_err());
}

#[test]
fn service_method_references_require_did_urls_and_preserve_w3c_names() {
    let did = "did:webvh:z6mkfixture:station.example:webvh:service";
    let method = format!("{did}#key-1");
    let document = json!({
        "@context": ["https://www.w3.org/ns/did/v1"],
        "id": did,
        "verificationMethod": [{
            "id": method, "type": "Multikey", "controller": did, "publicKeyMultibase": "z6Mkabc"
        }],
        "authentication": [method],
        "assertionMethod": [method],
        "service": [{
            "id": format!("{did}#service"), "type": "ArkretService",
            "service_kind": "station", "serviceEndpoint": "https://station.example/"
        }]
    });
    let parsed: ServiceDidDocument = serde_json::from_value(document.clone()).unwrap();
    assert_eq!(serde_json::to_value(parsed).unwrap(), document);
    for pointer in [
        "/verificationMethod/0/id",
        "/authentication/0",
        "/assertionMethod/0",
        "/service/0/id",
    ] {
        let mut invalid = document.clone();
        *invalid.pointer_mut(pointer).unwrap() = json!(did);
        assert!(
            serde_json::from_value::<ServiceDidDocument>(invalid).is_err(),
            "{pointer}"
        );
    }
}
