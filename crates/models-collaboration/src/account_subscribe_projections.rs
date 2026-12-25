//! Account-subscribe projection rows that are carried by, but not owned by,
//! the subscribe frame envelope.
//!
//! `account-subscribe-frame.schema.json` puts two closed projections inside
//! otherwise generic containers: the member roster carried by one
//! `realm_sync_entry`, and the Agent runtime approval branch of one
//! `notification_delta`. Both are product surfaces with their own closed field
//! sets and their own fail-closed disclosure rules, so they live here as typed
//! counterparts rather than inside the frame module.

use arkret_models_identity::handle_claim::HandleClaim;
use arkret_wire::{AccountId, ActorId, Cursor, Event, EventId, Hash, Result, WireError};
use serde::{Deserialize, Serialize};

/// Effective membership rows a roster may disclose.
///
/// Invite lifecycle records are not membership and never appear here, which is
/// why the enum is closed at the two effective `ak.member.state` values.
/// `account-subscribe-frame.schema.json#/$defs/member_roster_entry.membership`.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
#[cfg_attr(feature = "openapi", derive(salvo_oapi::ToSchema))]
pub enum MemberRosterMembership {
    Join,
    Knock,
}

// Counterpart for
// `account-subscribe-frame.schema.json#/$defs/member_roster_entry`.
//
// The schema's `dependentRequired` block is the entry's whole privacy rule:
// inline identity Events, handle-claim digests, inline handle claims and the
// truncation flag are all linkable to one member, so each one may appear only
// when `subject_account_id` is already disclosed. [`Self::validate`] enforces
// that, so an entry that reaches a caller has never leaked a subject through
// a side channel the projection itself declined to disclose.
// Field declaration order is byte-for-byte the properties order of
// account-subscribe-frame.schema.json#/$defs/member_roster_entry.

impl MemberRosterEntry {
    pub fn validate(&self) -> Result<()> {
        if self.subject_account_id.is_some() != self.member_display_state_digest.is_some()
            || self
                .member_display_state_digest
                .as_ref()
                .is_some_and(|h| !h.as_str().starts_with("sha256:"))
            || self
                .identity_event_ids
                .as_option()
                .is_some_and(|ids| ids.len() != 1 || self.identity_events.is_some())
            || self
                .identity_events
                .as_ref()
                .is_some_and(|events| events.len() != 1)
        {
            return Err(WireError::Protocol(
                "invalid roster disclosure or identity cardinality".into(),
            ));
        }
        if self.subject_account_id.is_none() {
            for (member, present) in [
                ("identity_event_ids", !self.identity_event_ids.is_absent()),
                ("identity_events", self.identity_events.is_some()),
                ("handle_claim_digests", self.handle_claim_digests.is_some()),
                ("handle_claims", self.handle_claims.is_some()),
                (
                    "handle_claims_limited",
                    self.handle_claims_limited.is_some(),
                ),
            ] {
                if present {
                    return Err(WireError::Protocol(format!(
                        "member roster entry {member} requires a disclosed subject_account_id"
                    )));
                }
            }
        }
        require_unique(
            "identity_event_ids",
            self.identity_event_ids.iter().map(EventId::as_str),
        )?;
        if let Some(digests) = &self.handle_claim_digests {
            require_unique("handle_claim_digests", digests.iter().map(Hash::as_str))?;
        }
        if let Some(claims) = &self.handle_claims
            && let Some(subject) = &self.subject_account_id
        {
            for claim in claims {
                if claim.claim.subject_account_id != *subject {
                    return Err(WireError::Protocol(
                        "member roster handle claim subject_account_id must equal the entry subject"
                            .to_owned(),
                    ));
                }
            }
        }
        Ok(())
    }
}

fn require_unique<'a>(member: &str, values: impl Iterator<Item = &'a str>) -> Result<()> {
    let mut seen: Vec<&str> = Vec::new();
    for value in values {
        if seen.contains(&value) {
            return Err(WireError::Protocol(format!(
                "member roster entry {member} must not repeat a value"
            )));
        }
        seen.push(value);
    }
    Ok(())
}

// Counterpart for
// `account-subscribe-frame.schema.json#/$defs/member_roster`.
// Field declaration order is byte-for-byte the properties order of
// account-subscribe-frame.schema.json#/$defs/member_roster.

impl MemberRoster {
    pub const MAX_ENTRIES: usize = 100;

    pub fn validate(&self) -> Result<()> {
        if self.limited != self.next_cursor.is_some() || (self.limited && self.entries.is_empty()) {
            return Err(WireError::Protocol(
                "inconsistent member roster continuation".into(),
            ));
        }
        if self.entries.len() > Self::MAX_ENTRIES {
            return Err(WireError::Protocol(
                "member roster page carries at most 100 entries".to_owned(),
            ));
        }
        for entry in &self.entries {
            entry.validate()?;
        }
        Ok(())
    }
}

/// Correlation id of one Agent runtime approval request.
#[cfg(test)]
mod tests {
    use serde_json::{Value, json};

    use super::*;

    const EVENT: &str = "ak:event:Aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa";
    const OTHER_EVENT: &str = "ak:event:Abbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb";
    const DIGEST: &str = "sha256:1111111111111111111111111111111111111111111111111111111111111111";
    const OTHER_DIGEST: &str =
        "blake3:2222222222222222222222222222222222222222222222222222222222222222";

    fn subject() -> Value {
        json!({
            "principal_id": "ak:did_core:webvh:z6mkmemberprincipal",
            "station_id": "ak:did_core:webvh:z6mkmemberstation"
        })
    }

    fn entry_value() -> Value {
        json!({
            "actor_id": { "kind": "account", "account_id": subject() },
            "membership": "join",
            "subject_account_id": subject(),
            "identity_event_ids": [EVENT],
            "member_display_state_digest": DIGEST,
            "handle_claim_digests": [DIGEST, OTHER_DIGEST],
            "handle_claims_limited": true
        })
    }

    fn undisclosed_entry_value() -> Value {
        json!({
            "actor_id": { "kind": "account", "account_id": subject() },
            "membership": "knock"
        })
    }

    #[test]
    fn entry_round_trips_in_schema_property_order() {
        let entry: MemberRosterEntry = serde_json::from_value(entry_value()).unwrap();
        assert_eq!(entry.membership, MemberRosterMembership::Join);
        assert_eq!(entry.identity_event_ids.len(), 1);
        assert_eq!(entry.handle_claims_limited, Some(true));
        assert!(entry.handle_claims.is_none());
        entry.validate().unwrap();
        assert_eq!(serde_json::to_value(&entry).unwrap(), entry_value());
    }

    #[test]
    fn only_actor_id_and_membership_are_required() {
        let entry: MemberRosterEntry = serde_json::from_value(undisclosed_entry_value()).unwrap();
        entry.validate().unwrap();
        assert!(entry.subject_account_id.is_none());
        assert!(entry.identity_event_ids.is_empty());
        assert_eq!(
            serde_json::to_value(&entry).unwrap(),
            undisclosed_entry_value()
        );

        for member in ["actor_id", "membership"] {
            let mut missing = entry_value();
            missing.as_object_mut().unwrap().remove(member);
            assert!(serde_json::from_value::<MemberRosterEntry>(missing).is_err());
        }
    }

    #[test]
    fn linkable_members_require_a_disclosed_subject() {
        for (member, value) in [
            ("identity_event_ids", json!([EVENT])),
            ("member_display_state_digest", json!(DIGEST)),
            ("identity_events", json!([])),
            ("handle_claim_digests", json!([DIGEST])),
            ("handle_claims", json!([])),
            ("handle_claims_limited", json!(false)),
        ] {
            let mut undisclosed = undisclosed_entry_value();
            undisclosed
                .as_object_mut()
                .unwrap()
                .insert(member.to_owned(), value);
            let entry: MemberRosterEntry = serde_json::from_value(undisclosed).unwrap();
            assert!(
                entry.validate().is_err(),
                "{member} must require subject_account_id"
            );
        }
    }

    #[test]
    fn membership_never_carries_an_invite_lifecycle_value() {
        for (wire, expected) in [
            ("join", MemberRosterMembership::Join),
            ("knock", MemberRosterMembership::Knock),
        ] {
            let decoded: MemberRosterMembership = serde_json::from_value(json!(wire)).unwrap();
            assert_eq!(decoded, expected);
        }
        for refused in ["invite", "leave", "ban"] {
            assert!(serde_json::from_value::<MemberRosterMembership>(json!(refused)).is_err());
        }
    }

    #[test]
    fn repeated_digests_and_event_ids_are_refused() {
        for invalid in [json!([]), json!([EVENT, OTHER_EVENT])] {
            let mut wire = entry_value();
            wire["identity_event_ids"] = invalid;
            assert!(
                serde_json::from_value::<MemberRosterEntry>(wire)
                    .unwrap()
                    .validate()
                    .is_err()
            );
        }
        let mut repeated = entry_value();
        repeated
            .as_object_mut()
            .unwrap()
            .insert("identity_event_ids".to_owned(), json!([EVENT, EVENT]));
        let entry: MemberRosterEntry = serde_json::from_value(repeated).unwrap();
        assert!(entry.validate().is_err());

        let mut repeated = entry_value();
        repeated
            .as_object_mut()
            .unwrap()
            .insert("handle_claim_digests".to_owned(), json!([DIGEST, DIGEST]));
        let entry: MemberRosterEntry = serde_json::from_value(repeated).unwrap();
        assert!(entry.validate().is_err());
    }

    #[test]
    fn entries_reject_unknown_members() {
        let mut extended = entry_value();
        extended
            .as_object_mut()
            .unwrap()
            .insert("display_name".to_owned(), json!("Ada"));
        assert!(serde_json::from_value::<MemberRosterEntry>(extended).is_err());

        let mut roster = json!({ "members": [], "has_more": false });
        roster
            .as_object_mut()
            .unwrap()
            .insert("total".to_owned(), json!(0));
        assert!(serde_json::from_value::<MemberRoster>(roster).is_err());
    }

    #[test]
    fn roster_page_is_capped_and_validates_each_entry() {
        let roster: MemberRoster = serde_json::from_value(json!({
            "members": [entry_value()],
            "has_more": true,
            "next_cursor": "ak:cursor:Zm9ydGhlbmV4dHBhZ2U"
        }))
        .unwrap();
        roster.validate().unwrap();
        assert!(roster.limited);
        assert!(roster.next_cursor.is_some());

        let oversized = MemberRoster {
            entries: vec![
                serde_json::from_value::<MemberRosterEntry>(entry_value()).unwrap();
                MemberRoster::MAX_ENTRIES + 1
            ],
            limited: true,
            next_cursor: None,
        };
        assert!(oversized.validate().is_err());
    }
}

include!("generated/account_subscribe_projections_contracts.rs");
