#![no_main]
use libfuzzer_sys::fuzz_target;

fuzz_target!(|data: &[u8]| {
    let did = arkret_wire::Did::new(
        "did:webvh:QmNeYrZsfRc7rMmasMWDoLP2hSbzSK2pf867qHFc8mmcNC:alice.example",
    )
    .unwrap();
    let mut parts = data.splitn(2, |b| *b == 0);
    let _ = arkret_identity::verify_did_webvh_v1_chain_and_witness_bytes(
        &did,
        parts.next().unwrap(),
        parts.next(),
    );
});
