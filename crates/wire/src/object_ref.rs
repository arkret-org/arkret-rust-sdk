//! Canonical validator for `event-payload.schema.json#/$defs/object_ref`.

use std::sync::LazyLock;

use regex::Regex;

static OBJECT_REF: LazyLock<Regex> = LazyLock::new(|| {
    Regex::new(
        concat!(
            r"^((?:ak:realm:[A-Za-z0-9_-]{44}|",
            r"ak:(space|actor_profile|strand|message|relation|event|grant|invite|realm_invite_link|call):[A-Za-z0-9_-]{44}|",
            r"ak:policy:[0-9a-f]{8}-[0-9a-f]{4}-7[0-9a-f]{3}-[89ab][0-9a-f]{3}-[0-9a-f]{12})|",
            r"ak:blob:[A-Za-z0-9_-]{44}|did:[a-z0-9]+:[A-Za-z0-9._:%-]+|(sha256|blake3):[0-9a-f]{64})$"
        ),
    )
    .expect("object_ref regex compiles")
});

#[must_use]
pub fn is_object_ref(value: &str) -> bool {
    if value.len() > 512 || !OBJECT_REF.is_match(value) {
        return false;
    }
    if value.starts_with("ak:blob:") {
        return crate::BlobRef::new(value).is_ok();
    }
    true
}

/// Built-in attribution paths. Extension paths require committed definitions.
#[must_use]
pub fn caller_preservable_paths(target: &str) -> &'static [&'static str] {
    if !is_object_ref(target) {
        return &[];
    }
    match target
        .split(':')
        .nth(1)
        .filter(|_| target.starts_with("ak:"))
    {
        Some("event") => &["actor_id", "created_at"],
        Some("message" | "strand" | "space" | "relation") => {
            &["created_at", "created_by", "updated_at", "updated_by"]
        }
        Some("actor_profile") => &["actor_id", "created_at", "updated_at", "updated_by"],
        _ => &[],
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn object_reference_did_is_ascii_bare_and_bounded() {
        for invalid in [
            "did:",
            "did:x:",
            "did:web:例",
            "did:x:key#frag",
            "did:x:sub/path",
            "did:X:value",
            "did:x:sub?query",
        ] {
            assert!(!is_object_ref(invalid));
        }
        assert!(is_object_ref(&format!("did:x:{}", "a".repeat(506))));
        assert!(!is_object_ref(&format!("did:x:{}", "a".repeat(507))));
        assert!(caller_preservable_paths("did:web:account.example").is_empty());
    }
}
