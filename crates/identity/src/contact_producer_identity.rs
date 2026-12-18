//! Owned-Agent `did:key` birth identity checks for the registered Contact source projection.
//!
//! Owned Agents anchor identity in an immutable Ed25519 `did:key` birth DID with
//! zero public DID history (`0453` / `0552`). The enclosing carrier independently
//! authenticates the source Station receipt/projection and verifies the exact
//! original Event signature against its source-frozen producer descriptor.
use arkret_models_collaboration::contact_operations::{ContactPeer, ContactProducerSigner};
use arkret_wire::{Did, Event, EventId, GrantId, project_did_to_core_id};

use crate::{IdentityError, Result};

const BASE58_ALPHABET: &[u8; 58] = b"123456789ABCDEFGHJKLMNPQRSTUVWXYZabcdefghijkmnopqrstuvwxyz";

fn invalid(detail: impl std::fmt::Display) -> IdentityError {
    IdentityError::Protocol(format!("Contact Agent birth identity: {detail}"))
}

/// Decode the 32-byte Ed25519 birth public key from a `did:key:z6Mk...` DID.
pub fn decode_ed25519_did_key_birth_pubkey(did: &Did) -> Result<[u8; 32]> {
    let multibase = did
        .as_str()
        .strip_prefix("did:key:z")
        .ok_or_else(|| invalid("owned Agent DID must use an Ed25519 did:key birth anchor"))?;
    if multibase.is_empty() || multibase.contains('#') {
        return Err(invalid("malformed did:key birth anchor"));
    }
    let mut bytes = Vec::<u8>::new();
    for ch in multibase.bytes() {
        let Some(digit) = BASE58_ALPHABET.iter().position(|b| *b == ch) else {
            return Err(invalid("did:key contains non-base58btc character"));
        };
        let mut carry = digit as u32;
        for byte in &mut bytes {
            let val = (*byte as u32) * 58 + carry;
            *byte = (val & 0xff) as u8;
            carry = val >> 8;
        }
        while carry > 0 {
            bytes.push((carry & 0xff) as u8);
            carry >>= 8;
        }
    }
    let leading_zeros = multibase.bytes().take_while(|b| *b == b'1').count();
    bytes.resize(bytes.len() + leading_zeros, 0);
    bytes.reverse();
    if bytes.len() != 34 || bytes[0] != 0xed || bytes[1] != 0x01 {
        return Err(invalid(
            "did:key birth anchor must carry a 32-byte Ed25519 multicodec key",
        ));
    }
    let mut pubkey = [0u8; 32];
    pubkey.copy_from_slice(&bytes[2..]);
    Ok(pubkey)
}

/// Extract and validate the owned-Agent `did:key` birth identity from a source-frozen
/// Contact producer descriptor (`Direct` runtime key or `Delegated` controller device).
pub fn agent_contact_identity_did(
    event: &Event,
    holder: &ContactPeer,
    signer: &ContactProducerSigner,
) -> Result<Did> {
    if !matches!(
        event.kind.as_str(),
        arkret_wire::event_kind_str::CONTACT_REQUESTED
            | arkret_wire::event_kind_str::CONTACT_ACCEPTED
            | arkret_wire::event_kind_str::CONTACT_REJECTED
            | arkret_wire::event_kind_str::CONTACT_SCOPE_UPDATE
            | arkret_wire::event_kind_str::CONTACT_TOMBSTONE
    ) {
        return Err(invalid(
            "source projection is not registered for this Event kind",
        ));
    }
    if event.scope_ref.as_realm_scope().is_none() {
        return Err(invalid(
            "Contact Event must execute in an Agent PCR realm scope",
        ));
    }
    signer.validate_for_event(event, holder).map_err(invalid)?;
    let ContactPeer::Agent {
        actor_id,
        controller_account_id: controller,
    } = holder
    else {
        return Err(invalid("holder is not an Agent"));
    };
    if actor_id.as_account_id().is_none()
        || actor_id != &event.actor_id
        || actor_id.fixed_route_service_id() != Some(&controller.station_id)
    {
        return Err(invalid(
            "Agent holder, source Station and controller do not form the exact account pair",
        ));
    }

    let did = match signer.delegated_actor_did() {
        Some(delegated_did) => {
            let reference = event
                .authorization_ref
                .as_ref()
                .ok_or_else(|| invalid("controller Contact Event omits authorization_ref"))?;
            if EventId::new(reference.as_str()).is_err()
                && GrantId::new(reference.as_str()).is_err()
            {
                return Err(invalid(
                    "controller Contact authorization_ref must be an accepted EventId or GrantId",
                ));
            }
            let controller_method_did =
                crate::verification_method_did(signer.verification_method().as_str())?;
            if project_did_to_core_id(&controller_method_did).map_err(invalid)?
                != controller.principal_id
            {
                return Err(invalid(
                    "delegated Contact verification_method does not belong to the controller",
                ));
            }
            delegated_did.clone()
        }
        None => {
            let (base, fragment) = signer
                .verification_method()
                .as_str()
                .split_once('#')
                .ok_or_else(|| invalid("Agent runtime verification_method lacks key fragment"))?;
            let did = Did::new(base.to_owned()).map_err(invalid)?;
            let birth_multibase = base
                .strip_prefix("did:key:")
                .ok_or_else(|| invalid("owned Agent runtime method must use birth did:key base"))?;
            if fragment.is_empty() || fragment == birth_multibase || fragment.starts_with("ak:") {
                return Err(invalid(
                    "Agent runtime key selector must name an authorized local key_id, never the birth key",
                ));
            }
            let birth_pubkey = decode_ed25519_did_key_birth_pubkey(&did)?;
            let runtime_pubkey = signer.public_key_bytes().map_err(invalid)?;
            if runtime_pubkey == birth_pubkey {
                return Err(invalid(
                    "Agent birth public key is forbidden as a runtime Contact producer signer",
                ));
            }
            did
        }
    };

    let _birth_pubkey = decode_ed25519_did_key_birth_pubkey(&did)?;
    if did.method() != "key"
        || Some(&project_did_to_core_id(&did).map_err(invalid)?) != actor_id.signing_principal_id()
    {
        return Err(invalid(
            "birth did:key does not bind the complete Agent actor",
        ));
    }
    Ok(did)
}

/// Verify the owned-Agent `did:key` birth identity and producer-branch invariants
/// without resolving any public DID history (`0453` / `0552`).
pub fn validate_agent_contact_birth_identity(
    event: &Event,
    holder: &ContactPeer,
    signer: &ContactProducerSigner,
) -> Result<Did> {
    agent_contact_identity_did(event, holder, signer)
}
