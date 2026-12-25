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

/// Validate a canonical unpadded Base64URL encoding of a fixed 32-octet value
/// (43 characters with zero pad bits in the final sextet `[AEIMQUYcgkosw048]`).
pub fn is_canonical_base64url_32(encoded: &str) -> bool {
    encoded.len() == 43
        && encoded
            .bytes()
            .all(|byte| byte.is_ascii_alphanumeric() || matches!(byte, b'_' | b'-'))
        && matches!(
            encoded.as_bytes()[42],
            b'A' | b'E'
                | b'I'
                | b'M'
                | b'Q'
                | b'U'
                | b'Y'
                | b'c'
                | b'g'
                | b'k'
                | b'o'
                | b's'
                | b'w'
                | b'0'
                | b'4'
                | b'8'
        )
        && URL_SAFE_NO_PAD.decode(encoded).ok().is_some_and(|decoded| {
            decoded.len() == 32 && URL_SAFE_NO_PAD.encode(&decoded) == encoded
        })
}

/// Validate a canonical unpadded Base64URL encoding of a fixed 19-octet value
/// (26 characters with zero pad bits in the final sextet `[AQgw]`).
pub fn is_canonical_base64url_19(encoded: &str) -> bool {
    encoded.len() == 26
        && encoded
            .bytes()
            .all(|byte| byte.is_ascii_alphanumeric() || matches!(byte, b'_' | b'-'))
        && matches!(encoded.as_bytes()[25], b'A' | b'Q' | b'g' | b'w')
        && URL_SAFE_NO_PAD.decode(encoded).ok().is_some_and(|decoded| {
            decoded.len() == 19 && URL_SAFE_NO_PAD.encode(&decoded) == encoded
        })
}

/// Validate the `ak:organization_registration_challenge:<43-char-base64url>` wire form.
pub fn is_organization_registration_challenge_id(value: &str) -> bool {
    value
        .strip_prefix(OrganizationRegistrationChallengeId::KIND_PREFIX)
        .is_some_and(is_canonical_base64url_32)
}

/// Validate the `ak:organization_registration_receipt:<44-char-suite-tagged-token>`
/// wire form (fixed SHA-256 suite code `0x01`).
pub fn is_organization_registration_receipt_id(value: &str) -> bool {
    decode_digest_token(value, OrganizationRegistrationReceiptId::KIND_PREFIX)
        .is_some_and(|token| token[0] == DigestSuiteCode::Sha256.as_u8())
}

/// Validate the `ak:service_registration_receipt:<44-char-suite-tagged-token>`
/// wire form (fixed SHA-256 suite code `0x01`).
pub fn is_service_registration_receipt_id(value: &str) -> bool {
    decode_digest_token(value, ServiceRegistrationReceiptId::KIND_PREFIX)
        .is_some_and(|token| token[0] == DigestSuiteCode::Sha256.as_u8())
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

/// Canonical 48-character multibase Base58btc X25519 public key (`z6LS...`,
/// decoding to 34 octets `[0xec, 0x01] || 32-byte key`).
pub fn is_x25519_multikey(value: &str) -> bool {
    const ALPHABET: &[u8; 58] = b"123456789ABCDEFGHJKLMNPQRSTUVWXYZabcdefghijkmnopqrstuvwxyz";
    if value.len() != 48 || !value.starts_with("z6LS") {
        return false;
    }
    let body = &value.as_bytes()[1..];
    if body.first() == Some(&b'1') {
        return false;
    }
    let mut bytes = [0_u8; 34];
    let mut length = 0_usize;
    for &ch in body {
        let Some(digit) = ALPHABET.iter().position(|&c| c == ch) else {
            return false;
        };
        let mut carry = digit as u32;
        for slot in bytes[..length].iter_mut() {
            carry += (*slot as u32) * 58;
            *slot = (carry & 0xff) as u8;
            carry >>= 8;
        }
        while carry > 0 {
            if length >= bytes.len() {
                return false;
            }
            bytes[length] = (carry & 0xff) as u8;
            length += 1;
            carry >>= 8;
        }
    }
    if length != 34 {
        return false;
    }
    bytes.reverse();
    bytes[0] == 0xec && bytes[1] == 0x01
}
