//! OpenMLS-free persistence boundary for MLS group snapshots.

use arkret_wire::WireError;

use crate::MlsGroupStateRecord;

/// Sink for the provider-opaque MLS group-state snapshot record.
pub trait MlsGroupStateSink {
    /// Persist (or roll-forward) a group-state snapshot.
    fn put_mls_group_state(&mut self, record: MlsGroupStateRecord) -> Result<(), WireError>;
}
