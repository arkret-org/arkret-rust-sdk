#![no_main]
use libfuzzer_sys::fuzz_target;

fuzz_target!(|data: &[u8]| {
    let Ok(text) = std::str::from_utf8(data) else {
        return;
    };
    use arkret_signatures::http_signature::{
        ContentDigest, parse_signature_header, parse_signature_input,
    };
    let _ = parse_signature_input(text);
    let _ = parse_signature_header(text, "sig1");
    let _ = ContentDigest::parse(text);
});
