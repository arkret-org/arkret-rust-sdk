#![no_main]
use libfuzzer_sys::fuzz_target;

fuzz_target!(|data: &[u8]| {
    let Ok(text) = std::str::from_utf8(data) else {
        return;
    };
    use arkret_wire::string_profiles::*;
    let _ = validate_canonical_handle(text);
    let _ = validate_canonical_agent_slug(text);
    let _ = validate_canonical_idna_domain(text);
    let _ = validate_canonical_human_identifier(text, 128);
    let _ = arkret_wire::patch::parse_object_path(text);
});
