use super::*;

/// Validate a DID scalar. Method name
/// MUST be lowercase ASCII alpha + digits only (no `.`/`-`/`_`/`:`);
/// method-specific-id MUST be non-empty and contain no whitespace, fragment,
/// or query marker. DID URL fields use a separate string surface and require a
/// `#key` fragment.
///
/// Zero-allocation public validator for the DID scalar form. This is the same
/// predicate used by `id_type!(Did, is_did)`, exposed for downstream callers
/// that need validation without constructing a [`Did`].
pub fn is_did(value: &str) -> bool {
    if value.len() > 2048 {
        return false;
    }
    let Some(remainder) = value.strip_prefix("did:") else {
        return false;
    };
    let Some((method, method_specific_id)) = remainder.split_once(':') else {
        return false;
    };
    if method.is_empty()
        || method_specific_id.is_empty()
        || !method
            .bytes()
            .all(|b| b.is_ascii_lowercase() || b.is_ascii_digit())
    {
        return false;
    }
    let mut bytes = method_specific_id.bytes();
    while let Some(byte) = bytes.next() {
        match byte {
            b'A'..=b'Z' | b'a'..=b'z' | b'0'..=b'9' | b'.' | b'_' | b'-' => {}
            b':' if bytes.len() != 0 => {}
            b'%' if (0..2).all(|_| bytes.next().is_some_and(|digit| digit.is_ascii_hexdigit())) => {
            }
            _ => return false,
        }
    }
    true
}

/// Validate the stable DID-derived identity-core form registered by the
/// protocol. A core id is deliberately not a DID and cannot be sent to a DID
/// resolver without a separately verified current [`Did`].
pub fn is_core_id(value: &str) -> bool {
    let Some(remainder) = value.strip_prefix("ak:did_core:") else {
        return false;
    };
    let Some((method, method_specific_core)) = remainder.split_once(':') else {
        return false;
    };
    !method.is_empty()
        && method
            .bytes()
            .all(|b| b.is_ascii_lowercase() || b.is_ascii_digit())
        && !method_specific_core.is_empty()
        && !method_specific_core
            .chars()
            .any(|ch| ch.is_control() || ch.is_whitespace() || matches!(ch, '/' | '?' | '#'))
        && value.len() <= 512
}

pub(super) fn is_hash(value: &str) -> bool {
    let Some((algorithm, digest)) = value.split_once(':') else {
        return false;
    };
    let expected_len = match algorithm {
        "sha256" | "blake3" => 64,
        _ => return false,
    };
    digest.len() == expected_len
        && digest
            .bytes()
            .all(|b| b.is_ascii_hexdigit() && !b.is_ascii_uppercase())
}

/// Validate the `ak:plan:<base64url>` wire form. The suffix is an opaque,
/// non-empty, unpadded base64url token. Spec: id-kind-registry.json
/// `special_forms[plan]`; pattern matches applet-install-plan.schema.json
/// `^ak:plan:[A-Za-z0-9_-]+$`.
pub fn is_plan_id(value: &str) -> bool {
    value
        .strip_prefix("ak:plan:")
        .is_some_and(|token| !token.is_empty() && URL_SAFE_NO_PAD.decode(token).is_ok())
}

/// Validate the `ak:service_registration_receipt:<sha256-hex>` wire form. The
/// suffix is the lower-case hex SHA-256 over the canonical receipt claims, so
/// it is exactly 64 hex digits — unlike `is_hash`, which carries its own
/// `<algo>:` prefix. Spec: id-kind-registry.json
/// `special_forms[service_registration_receipt]`; pattern matches
/// service-operation-dtos.schema.json
/// `^ak:service_registration_receipt:[0-9a-f]{64}$`.
pub fn is_service_registration_receipt_id(value: &str) -> bool {
    is_hex_identifier(value, "ak:service_registration_receipt:")
}

pub(super) fn is_hex_identifier(value: &str, prefix: &str) -> bool {
    match value.strip_prefix(prefix) {
        Some(digest) => {
            digest.len() == 64
                && digest
                    .bytes()
                    .all(|b| b.is_ascii_hexdigit() && !b.is_ascii_uppercase())
        }
        None => false,
    }
}

/// Validate the `ak:trust_domain:<scope>` wire form. Scope MUST be lowercase
/// `[a-z0-9._:-]` (alphanumerics + dot/dash/underscore/colon), max 128 chars,
/// non-empty. Round R2/R3 (2026-05-20). Spec: id-kind-registry.json
/// `special_forms[trust_domain]`; pattern matches the recovery trust-domain contract
/// `^ak:trust_domain:[a-z0-9][a-z0-9._\-:]{0,127}$`.
///
/// Zero-allocation public validator for the trust-domain wire form. This is
/// the same predicate used by `id_type!(TrustDomainId, is_trust_domain)`.
pub fn is_trust_domain(value: &str) -> bool {
    let Some(scope) = value.strip_prefix("ak:trust_domain:") else {
        return false;
    };
    if scope.is_empty() || scope.len() > 128 {
        return false;
    }
    let bytes = scope.as_bytes();
    if !matches!(bytes[0], b'a'..=b'z' | b'0'..=b'9') {
        return false;
    }
    scope.bytes().all(|b| {
        matches!(
            b,
            b'a'..=b'z' | b'0'..=b'9' | b'.' | b'_' | b'-' | b':'
        )
    })
}

/// Strict typed-ID validator: payload MUST be a canonical RFC 9562 UUID
/// version 7 (36 chars, lower-case hex `xxxxxxxx-xxxx-7xxx-Nxxx-xxxxxxxxxxxx`
/// where N ∈ {8,9,a,b}) per `conformance/encoding.md` §4. Use this when
/// you need to reject malformed wire input (e.g. ULIDs, UUIDv4); the
/// default `has_prefix` only checks the kind prefix and is more permissive.
pub fn is_strict_typed_id(value: &str, prefix: &str, version_nibble: u8) -> bool {
    match value.strip_prefix(prefix) {
        Some(payload) => is_lowercase_typed_uuid(payload, version_nibble),
        None => false,
    }
}

/// Generate a fresh canonical `<prefix><uuidv7>` identifier string using a
/// freshly generated RFC 9562 UUIDv7. The output is always lowercase hex per
/// `conformance/encoding.md` §4 and is the canonical wire form for typed
/// `ak:<kind>:` identifiers (Arkret v1, 2026-05-09 onward).
pub fn new_prefixed_uuid7(prefix: &str) -> String {
    assert!(
        !EVENT_DERIVED_ID_KIND_PREFIXES.contains(&prefix),
        "{prefix} is an event-derived kind: its id MUST come from          <Kind>Id::from_event_id, never from a freshly minted identifier"
    );
    format!("{prefix}{}", uuid_v7_at(platform_unix_ms()))
}
