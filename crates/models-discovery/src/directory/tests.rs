use super::PublicRealmMetadata;

#[test]
fn validates_raw_https_locator_and_byte_limit() {
    let valid = |s: &str| {
        PublicRealmMetadata {
            display_name: "Realm".into(),
            summary: None,
            public_locator: Some(s.into()),
            avatar_blob_ref: None,
        }
        .validate()
        .is_ok()
    };
    for s in [
        "https://example.org",
        "https://example.org:1/?q=@a%20b",
        "https://[::1]:65535/a",
    ] {
        assert!(valid(s), "{s:?}");
    }
    for s in [
        "",
        "/realm",
        "http://example.org",
        "https:///path",
        "https://?q",
        "https://a#",
        "https://a/#f",
        "https://@a",
        "https://a:b@host",
        "https://a:0",
        "https://a:",
        "https://a:65536",
        "https://a:foo",
        "https://[bad]",
        "https://a\\b",
        "https://a/%xy",
        "https://a\nb",
        "https://a/\u{0085}",
        "https://a b",
        "https://a/\0",
    ] {
        assert!(!valid(s), "{s:?}");
    }
    let limit = format!("https://a/{}", "\u{00E9}".repeat(1019));
    assert!(valid(&limit));
    assert!(!valid(&(limit + "a")));
}
