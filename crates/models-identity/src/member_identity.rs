//! Realm member identity segments and display-cache commitments.

use arkret_canonical::Timestamp;
#[cfg(test)]
use arkret_wire::DidCoreId;
use arkret_wire::{ActorId, BlobRef, DidUrl, EventId, Hash, RealmId, Result, SchemaId, canonical};
use serde::{Deserialize, Serialize};

/// Realm-scoped, actor-scoped full `member_identity` segment.
///
/// Carried by `ak.member.identity.update` in plaintext or inside an
/// `encrypted_envelope` carrier. Replacement events that name
/// `segment=member_identity` MUST carry this complete object.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct MemberIdentity {
    /// `ak.schema.member_identity.v1`.
    pub schema: String,
    pub realm_id: RealmId,
    pub actor_id: ActorId,
    pub subject_actor_id: ActorId,
    pub display_profile: DisplayProfile,
    #[serde(with = "arkret_canonical::serde_helpers::canonical_timestamp")]
    pub asserted_at: Timestamp,
    #[serde(skip_serializing_if = "Option::is_none")]
    #[serde(
        default,
        with = "arkret_canonical::serde_helpers::non_null_optional_canonical_timestamp"
    )]
    pub expires_at: Option<Timestamp>,
    pub proof: MemberIdentityProof,
}

impl MemberIdentity {
    pub const SCHEMA: &'static str = SchemaId::MEMBER_IDENTITY_V1;
    /// Constructor that fills in the canonical schema discriminator so
    /// callers can't drift from `ak.schema.member_identity.v1`.
    pub fn new(
        realm_id: RealmId,
        actor_id: ActorId,
        subject_actor_id: ActorId,
        display_profile: DisplayProfile,
        asserted_at: Timestamp,
        proof: MemberIdentityProof,
    ) -> Self {
        Self {
            schema: SchemaId::MEMBER_IDENTITY_V1.to_owned(),
            realm_id,
            actor_id,
            subject_actor_id,
            display_profile,
            asserted_at,
            expires_at: None,
            proof,
        }
    }

    /// Canonical-JSON digest helper. Returns the `sha256:<hex>` digest
    /// over the RFC 8785 JCS canonical JSON of this MemberIdentity with
    /// the top-level `proof` field excluded. The signature in `proof`
    /// MUST cover the same canonical bytes.
    ///
    /// Exported so coland + inkson + cotest agree on the exact bytes
    /// used for the original MemberIdentity signature.
    pub fn canonical_payload_sha256(&self) -> Result<String> {
        let bytes = self.canonical_payload_bytes()?;
        Ok(canonical::sha256_digest(bytes))
    }

    /// Raw canonical-JSON bytes (RFC 8785 JCS) with the top-level
    /// `proof` field excluded. The signature in `proof` MUST cover the
    /// same canonical bytes.
    pub fn canonical_payload_bytes(&self) -> Result<Vec<u8>> {
        let value = canonical::unsigned_value(self, &["proof"])?;
        Ok(canonical::canonical_json_value_bytes(&value)?)
    }
}

/// Display profile carried inside a [`MemberIdentity`].
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct DisplayProfile {
    /// 1..=128 chars per spec; we keep validation at the schema layer
    /// rather than re-implementing UTF-16 codepoint counting here.
    pub display_name: String,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub avatar_blob_ref: Option<BlobRef>,
}

/// Signing proof carried by every [`MemberIdentity`]. Verified
/// out-of-band (MLS / DID signature suite); this struct just types the
/// wire surface.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct MemberIdentityProof {
    /// `did:method:identifier#fragment`.
    pub verification_method: DidUrl,
    /// Base64url-encoded raw signature bytes (per schema pattern
    /// `^[A-Za-z0-9_-]+$`).
    pub signature: String,
}

/// `segment` field on a `ak.member.identity.update` payload. v1 core
/// defines a single full `member_identity` segment; v1 receivers MUST
/// reject any other value. Narrower segments require a future
/// schema/profile revision that extends this enum.
pub use arkret_wire::MemberIdentitySegment;

/// Carrier for the actual `member_identity` segment body. Mirrors the
/// `oneOf` in the spec schema: plaintext [`MemberIdentity`] OR encrypted
/// envelope. The encrypted branch uses the exact registered wire member.
#[allow(clippy::large_enum_variant)]
#[derive(Clone, Debug, PartialEq, Serialize, Deserialize)]
#[serde(untagged, deny_unknown_fields)]
pub enum IdentityPayloadCarrier {
    MemberIdentity {
        member_identity: MemberIdentity,
    },
    EncryptedPayload {
        encrypted_payload: arkret_models_crypto::EncryptedEnvelope,
    },
}

impl IdentityPayloadCarrier {
    /// Local display-cache commitment over the exact carrier.
    pub fn carrier_sha256(&self) -> Result<String> {
        Ok(canonical::sha256_digest(canonical::canonical_json_bytes(
            self,
        )?))
    }
}

/// Full current segment with a required nullable revision guard.
#[derive(Clone, Debug, PartialEq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct MemberIdentityUpdatePayload {
    #[serde(rename = "member_actor_id")]
    pub member_id: ActorId,
    pub segment: MemberIdentitySegment,
    pub identity_payload: IdentityPayloadCarrier,
    /// Null requires that no prior revision exists.
    #[serde(deserialize_with = "arkret_canonical::serde_helpers::deserialize_required_nullable")]
    pub expected_commit_id: Option<arkret_wire::StreamCommitId>,
}

impl MemberIdentityUpdatePayload {
    pub fn validate_for_tuple(
        &self,
        realm_id: &RealmId,
        member_id: &ActorId,
        segment: MemberIdentitySegment,
    ) -> Result<()> {
        if member_id
            .as_realm_actor_id()
            .is_some_and(|actor| &actor.realm_id != realm_id)
        {
            return Err(arkret_wire::WireError::Protocol(
                "member identity actor belongs to another Realm".into(),
            ));
        }
        if &self.member_id != member_id || self.segment != segment {
            return Err(arkret_wire::WireError::Protocol(
                "member identity differs from its exact selector".into(),
            ));
        }
        Ok(())
    }
}

/// Per-(event_id, segment) entry used by
/// [`member_display_state_digest`].
#[derive(Clone, Debug, PartialEq, Eq, Serialize)]
pub struct EffectiveIdentityEntry {
    pub event_id: EventId,
    pub segment: MemberIdentitySegment,
    pub payload_digest: Hash,
}

/// Visible handle-claim summary folded into the roster
/// [`member_display_state_digest`]. Mirrors the spec
/// `{claim_digest, status, revocation_digest, cache_expires_at}` status-view summary.
#[derive(Clone, Debug, PartialEq, Eq, Serialize)]
pub struct RosterHandleClaimDigestEntry {
    pub claim_digest: Hash,
    pub status: crate::HandleClaimStatus,
    pub revocation_digest: Option<Hash>,
    #[serde(with = "arkret_canonical::serde_helpers::canonical_timestamp")]
    pub cache_expires_at: Timestamp,
}

/// R3.2 — roster `member_display_state_digest` projection.
///
/// SHA-256 over RFC 8785 JCS canonical JSON of
/// `{realm_id, actor_id, effective_events:[{event_id, segment, payload_digest}],
///   handle_claims:[{claim_digest, status, revocation_digest, cache_expires_at}]}`
/// with `effective_events` sorted by `(segment, event_id)` and
/// `handle_claims` sorted by `claim_digest`.
///
/// Used for roster display cache invalidation. Folds the visible
/// handle-claim digest set so handle reassignment (issuer signs a new
/// claim / revokes an old one) changes the digest. A refreshed signed status
/// view also changes `cache_expires_at`, so stale evidence cannot retain a roster
/// display cache key.
pub fn member_display_state_digest(
    realm_id: &RealmId,
    actor_id: &ActorId,
    entries: &[EffectiveIdentityEntry],
    handle_claims: &[RosterHandleClaimDigestEntry],
) -> Result<String> {
    let sorted_events = sorted_effective_entries(entries);
    let mut sorted_claims: Vec<&RosterHandleClaimDigestEntry> = handle_claims.iter().collect();
    sorted_claims.sort_by(|a, b| a.claim_digest.as_str().cmp(b.claim_digest.as_str()));

    let projection = serde_json::json!({
        "realm_id": realm_id,
        "actor_id": actor_id,
        "effective_events": sorted_events,
        "handle_claims": sorted_claims,
    });
    Ok(canonical::sha256_digest(canonical::canonical_json_bytes(
        &projection,
    )?))
}

fn sorted_effective_entries(entries: &[EffectiveIdentityEntry]) -> Vec<&EffectiveIdentityEntry> {
    let mut sorted: Vec<&EffectiveIdentityEntry> = entries.iter().collect();
    sorted.sort_by(|a, b| {
        let seg_a = serde_json::to_string(&a.segment).unwrap_or_default();
        let seg_b = serde_json::to_string(&b.segment).unwrap_or_default();
        seg_a
            .cmp(&seg_b)
            .then_with(|| a.event_id.as_str().cmp(b.event_id.as_str()))
    });
    sorted
}

#[cfg(test)]
mod tests {
    use super::*;

    fn fake_realm() -> RealmId {
        RealmId::new("ak:realm:AdkQ-RmB1a8zyc52yl9GWAsodQ_EUle1WAVZqbO7pc19").unwrap()
    }

    fn fake_actor(label: &str) -> ActorId {
        ActorId::service(DidCoreId::new(format!("ak:did_core:webvh:{label}")).unwrap())
    }

    fn fake_principal(label: &str) -> ActorId {
        ActorId::service(DidCoreId::new(format!("ak:did_core:webvh:{label}")).unwrap())
    }

    fn sample_identity(name: &str) -> MemberIdentity {
        MemberIdentity::new(
            fake_realm(),
            fake_actor("alice"),
            fake_principal("alice-principal"),
            DisplayProfile {
                display_name: name.to_owned(),
                avatar_blob_ref: None,
            },
            Timestamp::now(),
            MemberIdentityProof {
                verification_method: DidUrl::new("did:webvh:z6mkfixture:alice.example#key-1")
                    .unwrap(),
                signature: "AAAA".to_owned(),
            },
        )
    }

    #[test]
    fn canonical_payload_digest_excludes_proof() {
        let a = sample_identity("Alice");
        let mut b = a.clone();
        // Mutate proof.signature; canonical_payload_sha256 MUST be
        // invariant under proof field mutations.
        b.proof.signature = "BBBB".to_owned();
        // asserted_at is the only timestamp; pin it equal across both.
        b.asserted_at = a.asserted_at;
        assert_eq!(
            a.canonical_payload_sha256().unwrap(),
            b.canonical_payload_sha256().unwrap(),
        );
    }

    #[test]
    fn current_segment_is_the_exact_payload_with_a_required_nullable_guard() {
        let identity = sample_identity("Unverified");
        let actor = identity.actor_id.clone();
        let realm = identity.realm_id.clone();
        let mut value = serde_json::json!({"member_actor_id":actor,"segment":"member_identity","identity_payload":{"member_identity":identity},"expected_commit_id":null});
        let parsed: MemberIdentityUpdatePayload = serde_json::from_value(value.clone()).unwrap();
        parsed
            .validate_for_tuple(&realm, &actor, MemberIdentitySegment::MemberIdentity)
            .unwrap();
        assert!(
            parsed
                .validate_for_tuple(
                    &realm,
                    &fake_actor("other"),
                    MemberIdentitySegment::MemberIdentity
                )
                .is_err()
        );
        assert_eq!(serde_json::to_value(parsed).unwrap(), value);
        for field in ["replaces", "assertions"] {
            let mut invalid = value.clone();
            invalid[field] = serde_json::json!([]);
            assert!(serde_json::from_value::<MemberIdentityUpdatePayload>(invalid).is_err());
        }
        value.as_object_mut().unwrap().remove("expected_commit_id");
        assert!(serde_json::from_value::<MemberIdentityUpdatePayload>(value).is_err());
    }
}
