//! Canonical validator for `common-ids.schema.json#/$defs/event_payload_object_ref`.

#[must_use]
pub fn is_object_ref(value: &str) -> bool {
    if value.len() > 512 {
        return false;
    }
    if let Some(did) = value.strip_prefix("did:") {
        return did.split_once(':').is_some_and(|(method, id)| {
            !method.is_empty()
                && method
                    .bytes()
                    .all(|b| b.is_ascii_lowercase() || b.is_ascii_digit())
                && !id.is_empty()
                && id.bytes().all(|b| {
                    b.is_ascii_alphanumeric() || matches!(b, b'.' | b'_' | b':' | b'%' | b'-')
                })
        });
    }
    let Some(rest) = value.strip_prefix("ak:") else {
        return crate::Hash::new(value).is_ok();
    };
    let Some((kind, id)) = rest.split_once(':') else {
        return false;
    };
    match kind {
        "policy" => crate::PolicyId::new(value).is_ok(),
        "blob" => id.len() == 44 && crate::BlobRef::new(value).is_ok(),
        "realm" | "space" | "actor_profile" | "strand" | "message" | "relation" | "event"
        | "grant" | "invite" | "realm_invite_link" | "call" => {
            id.len() == 44
                && id
                    .bytes()
                    .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'_' | b'-'))
        }
        _ => false,
    }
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
    fn object_reference_dispatch_preserves_kind_specific_grammars() {
        let id = "a_0-".repeat(11);
        assert!(is_object_ref(&format!("ak:realm_invite_link:{id}")));
        assert!(!is_object_ref(&format!("ak:space:{id}x")));
        assert!(!is_object_ref(&format!("ak:other:{id}")));
        assert!(is_object_ref(
            "ak:policy:018fd010-0000-7000-8000-000000000001"
        ));
        assert!(!is_object_ref(
            "ak:policy:018fd010-0000-4000-8000-000000000001"
        ));
        assert!(is_object_ref(&format!("blake3:{}", "1a".repeat(32))));
        assert!(!is_object_ref(&format!("sha256:{}", "1A".repeat(32))));
    }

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
