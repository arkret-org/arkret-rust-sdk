//! One-step removal reservation for the active MLS suite. Inputs describe
//! verified public state and maximum mandatory skeletons, never observed
//! traffic averages or an online subset of the group.

const MIB: u64 = 1 << 20;

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct MlsSubmissionBytes {
    pub event: u64,
    pub group_info: u64,
    pub tree: u64,
    pub self_json: u64,
    pub peer_json: u64,
    pub self_content: u64,
    pub peer_content: u64,
}

impl MlsSubmissionBytes {
    pub const LIMITS: Self = Self {
        event: MIB,
        group_info: 4 * MIB,
        tree: 4 * MIB,
        self_json: 8 * MIB,
        peer_json: 8 * MIB,
        self_content: 16 * MIB,
        peer_content: 16 * MIB,
    };

    fn exceeds(self, other: Self) -> bool {
        self.event > other.event
            || self.tree > other.tree
            || self.group_info > other.group_info
            || self.self_json > other.self_json
            || self.peer_json > other.peer_json
            || self.self_content > other.self_content
            || self.peer_content > other.peer_content
    }

    pub fn check_actual(self) -> Result<(), MlsCapacityError> {
        if self.exceeds(Self::LIMITS) {
            return Err(MlsCapacityError::PayloadTooLarge);
        }
        Ok(())
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq, thiserror::Error)]
pub enum MlsCapacityError {
    #[error("payload_too_large")]
    PayloadTooLarge,
    #[error("failed_precondition")]
    FailedPrecondition,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum MlsRouteBound {
    NotApplicable,
    Bytes(u64),
    Unbounded,
}

/// Byte maxima under the native RFC 9420 and JCS encoding rules. The
/// handshake includes GroupContextExtensions and the replacement leaf,
/// excluding inline Remove entries and path nodes. The Event and outer
/// skeletons include quotes but omit embedded payloads as specified.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct MlsRemovalSkeleton {
    pub handshake: u64,
    pub replacement_leaf: u64,
    pub group_info: u64,
    pub embeds_tree: bool,
    pub event: u64,
    pub self_outer: MlsRouteBound,
    pub peer_outer: MlsRouteBound,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct MlsCleanupCut {
    pub slots: u64,
    pub occupied: u64,
    pub tree_bytes: u64,
    pub all_submitters: MlsRemovalSkeleton,
}

fn encoded(n: u64) -> u64 {
    n.checked_mul(4).map_or(u64::MAX, |x| x.div_ceil(3))
}

fn outer(route: MlsRouteBound, common: u64, local: bool) -> u64 {
    match route {
        MlsRouteBound::NotApplicable if !local => 0,
        MlsRouteBound::Bytes(n) => n.saturating_add(common),
        _ => u64::MAX,
    }
}

impl MlsCleanupCut {
    pub fn removal_bound(
        self,
        n: u64,
        skeleton: MlsRemovalSkeleton,
    ) -> Result<MlsSubmissionBytes, MlsCapacityError> {
        if self.occupied == 0 || self.occupied > self.slots || n == 0 || n >= self.occupied {
            return Err(MlsCapacityError::FailedPrecondition);
        }
        let depth = u64::from(self.slots.ilog2()) + u64::from(!self.slots.is_power_of_two());
        let handshake = skeleton
            .handshake
            .saturating_add(n.saturating_mul(7))
            .saturating_add(depth * 40)
            .saturating_add((self.occupied - 1).saturating_mul(88));
        let tree = self
            .tree_bytes
            .saturating_add(skeleton.replacement_leaf)
            .saturating_add(6 + 78 * depth);
        let group_info =
            skeleton
                .group_info
                .saturating_add(if skeleton.embeds_tree { tree } else { 0 });
        let event = skeleton.event.saturating_add(encoded(handshake));
        let common = event
            .saturating_add(encoded(tree))
            .saturating_add(encoded(group_info));
        let self_json = outer(skeleton.self_outer, common, true);
        let peer_json = outer(skeleton.peer_outer, common, false);
        Ok(MlsSubmissionBytes {
            event,
            group_info,
            tree,
            self_json,
            peer_json,
            self_content: self_json,
            peer_content: peer_json,
        })
    }

    fn single(self) -> Result<MlsSubmissionBytes, MlsCapacityError> {
        if self.occupied == 1 && self.slots >= 1 {
            return Ok(MlsSubmissionBytes {
                event: 0,
                tree: 0,
                group_info: 0,
                self_json: 0,
                peer_json: 0,
                self_content: 0,
                peer_content: 0,
            });
        }
        self.removal_bound(1, self.all_submitters)
    }

    /// For a verified pure exclusion only call check_actual. Every other
    /// transition, including recovery External Commit, passes this gate.
    /// successor is the complete pending set size and the replacement's
    /// skeleton, supplied only if the winning transition leaves old leaves.
    pub fn admit(
        self,
        before: Option<Self>,
        actual: MlsSubmissionBytes,
        successor: Option<(u64, MlsRemovalSkeleton)>,
    ) -> Result<(), MlsCapacityError> {
        actual.check_actual()?;
        let bound = self.single()?;
        let growing = match before {
            None => true,
            Some(old) => {
                self.occupied > old.occupied
                    || self.slots > old.slots
                    || bound.exceeds(old.single()?)
            }
        };
        if growing && bound.exceeds(MlsSubmissionBytes::LIMITS) {
            return Err(MlsCapacityError::FailedPrecondition);
        }
        if let Some((n, replacement)) = successor
            && self
                .removal_bound(n, replacement)?
                .exceeds(MlsSubmissionBytes::LIMITS)
        {
            return Err(MlsCapacityError::FailedPrecondition);
        }
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn cut() -> MlsCleanupCut {
        MlsCleanupCut {
            slots: 4,
            occupied: 3,
            tree_bytes: 2000,
            all_submitters: MlsRemovalSkeleton {
                handshake: 700,
                replacement_leaf: 300,
                group_info: 512,
                embeds_tree: false,
                event: 1024,
                self_outer: MlsRouteBound::Bytes(2048),
                peer_outer: MlsRouteBound::Bytes(4096),
            },
        }
    }

    #[test]
    fn worst_case_and_successor_are_independent() {
        let mut exact = cut();
        let actual = MlsSubmissionBytes::LIMITS;
        exact.all_submitters.event += MIB - exact.single().unwrap().event;
        assert!(exact.admit(None, actual, None).is_ok());
        let denied = Err(MlsCapacityError::FailedPrecondition);
        for bigger in [
            MlsCleanupCut { slots: 8, ..exact },
            MlsCleanupCut {
                occupied: 4,
                ..exact
            },
            MlsCleanupCut {
                slots: 8,
                occupied: 5,
                ..exact
            },
        ] {
            assert_eq!(bigger.admit(Some(exact), actual, None), denied);
        }
        assert_eq!(
            exact.admit(Some(exact), actual, Some((2, exact.all_submitters))),
            denied
        );
        assert!(
            exact
                .admit(Some(exact), actual, Some((1, exact.all_submitters)))
                .is_ok()
        );
        exact.all_submitters.event += 1;
        assert_eq!(exact.admit(None, actual, None), denied);
        assert!(actual.check_actual().is_ok());
        assert_eq!(
            exact.admit(
                None,
                MlsSubmissionBytes {
                    peer_json: 8 * MIB + 1,
                    ..actual
                },
                None
            ),
            Err(MlsCapacityError::PayloadTooLarge)
        );
    }

    #[test]
    fn no_unknown_or_overflowing_reservation() {
        let mut state = cut();
        let actual = MlsSubmissionBytes::LIMITS;
        state.all_submitters.peer_outer = MlsRouteBound::Unbounded;
        assert!(state.admit(None, actual, None).is_err());
        state.all_submitters.peer_outer = MlsRouteBound::NotApplicable;
        assert!(state.admit(None, actual, None).is_ok());
        state.all_submitters.handshake = u64::MAX;
        assert!(state.admit(None, actual, None).is_err());
        state.occupied = 1;
        assert!(state.admit(None, actual, None).is_ok());
    }
}
