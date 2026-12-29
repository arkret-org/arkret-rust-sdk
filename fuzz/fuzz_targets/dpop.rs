#![no_main]
use libfuzzer_sys::fuzz_target;

fuzz_target!(|data: &[u8]| {
    let Ok(text) = std::str::from_utf8(data) else {
        return;
    };
    use arkret_signatures::dpop::{
        DpopVerificationRequest, canonicalize_dpop_htu, verify_dpop_proof,
    };
    let _ = canonicalize_dpop_htu(text);
    let _ = verify_dpop_proof(&DpopVerificationRequest {
        proof_jwt: text,
        method: "GET",
        htu: "https://station.example/",
        access_token: None,
        expected_nonce: None,
        now: arkret_canonical::Timestamp::from_parts(1800000000, 0).unwrap(),
        max_age: jiff::SignedDuration::from_secs(30),
        max_future_skew: jiff::SignedDuration::from_secs(30),
    });
});
