//! Public Blob dependencies from disclosed PCR control originals.

use std::collections::BTreeSet;

use arkret_wire::{BlobRef, Event, EventKind, Result};

use crate::EventPayloadExt as _;

/// Public material referred to by a PCR control original. A patch may
/// name an avatar only at its registered object path.
pub fn pcr_public_blob_dependencies(event: &Event) -> Result<BTreeSet<BlobRef>> {
    let mut blobs = BTreeSet::new();
    match event.kind {
        EventKind::MlsGenesis => {
            let genesis = event.as_mls_genesis()?;
            blobs.extend([genesis.group_info_ref, genesis.ratchet_tree_ref]);
        }
        EventKind::MlsCommit => {
            let commit = event.as_mls_commit()?;
            blobs.extend([
                commit.group_info_ref().clone(),
                commit.ratchet_tree_ref().clone(),
            ]);
        }
        EventKind::ActorProfileCreate => {
            if let Some(avatar) = event.as_profile_create()?.object.avatar_blob_ref {
                blobs.insert(BlobRef::new(avatar.to_string())?);
            }
        }
        EventKind::ActorProfileUpdate => {
            for (path, op) in event.as_profile_update()?.patch.iter() {
                if arkret_wire::patch::parse_object_path(path)?.as_slice() == ["avatar_blob_ref"]
                    && op.op() == arkret_wire::patch::PatchOpKind::Set
                    && let Some(value) = op.value().filter(|value| !value.is_null())
                {
                    blobs.insert(serde_json::from_value(value.clone())?);
                }
            }
        }
        _ => {}
    }
    Ok(blobs)
}
