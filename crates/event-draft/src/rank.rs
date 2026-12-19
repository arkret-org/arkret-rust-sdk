//! LexoRank-style rank interval arithmetic for container ordering drafts.

use arkret_models_collaboration::events_payloads::SpaceRebalanceRanksPayload;
use arkret_wire::{Hash, ReasonCode, SpaceId, StrandId};

use crate::{EventDraftError, Result};

const RANK_ALPHABET: &[u8; 62] = b"0123456789ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz";
const RANK_MAX_LEN: usize = 128;

pub fn rank_between(before: Option<&str>, after: Option<&str>) -> Result<String> {
    let left = before.unwrap_or("");
    let right = after.unwrap_or("");
    for bound in [before, after].into_iter().flatten() {
        validate_rank_boundary(bound)?;
    }
    if !left.is_empty() && !right.is_empty() && left >= right {
        return Err(EventDraftError::Protocol(format!(
            "invalid rank interval '{left}'..'{right}'"
        )));
    }

    let mut prefix = String::new();
    let mut right_bounded = !right.is_empty();
    while prefix.len() < RANK_MAX_LEN {
        let index = prefix.len();
        let left_digit = left.as_bytes().get(index).copied();
        let low = left_digit.map_or(-1, |byte| {
            rank_value(byte).expect("validated rank boundary")
        });
        let high = if right_bounded {
            rank_value(right.as_bytes()[index]).expect("validated rank boundary")
        } else {
            RANK_ALPHABET.len() as i16
        };

        if high - low > 1 {
            let midpoint = ((low + high) / 2) as usize;
            prefix.push(RANK_ALPHABET[midpoint] as char);
            if midpoint != 0 {
                return Ok(prefix);
            }
            // A zero midpoint lies strictly below this digit of the right
            // bound. Prefer extending it with a non-zero digit.
            right_bounded = false;
        } else if let Some(byte) = left_digit {
            prefix.push(byte as char);
            if right_bounded && low < high {
                right_bounded = false;
            }
        } else if right_bounded && index + 1 < right.len() {
            prefix.push(RANK_ALPHABET[0] as char);
        } else {
            break;
        }
    }
    if !prefix.is_empty() && prefix.as_str() > left && (right.is_empty() || prefix.as_str() < right)
    {
        return Ok(prefix);
    }
    // A full-length key can still have a successor across an earlier digit.
    if let Some(index) = left.bytes().rposition(|byte| byte != b'z') {
        let digit = rank_value(left.as_bytes()[index]).expect("validated rank boundary") as usize;
        let mut successor = left[..index].to_owned();
        successor.push(RANK_ALPHABET[digit + 1] as char);
        if right.is_empty() || successor.as_str() < right {
            return Ok(successor);
        }
    }
    Err(EventDraftError::Protocol(
        "rank interval is exhausted".to_owned(),
    ))
}

pub fn rank_exhausted(before: Option<&str>, after: Option<&str>) -> Result<bool> {
    match rank_between(before, after) {
        Ok(_) => Ok(false),
        Err(EventDraftError::Protocol(message)) if message == "rank interval is exhausted" => {
            Ok(true)
        }
        Err(error) => Err(error),
    }
}

fn validate_rank_boundary(rank: &str) -> Result<()> {
    if rank.is_empty()
        || rank.len() > RANK_MAX_LEN
        || !rank.bytes().all(|byte| rank_value(byte).is_some())
    {
        return Err(EventDraftError::Protocol(format!("invalid rank '{rank}'")));
    }
    Ok(())
}

fn rank_value(byte: u8) -> Option<i16> {
    RANK_ALPHABET
        .iter()
        .position(|candidate| *candidate == byte)
        .map(|index| index as i16)
}

/// Deterministic order-preserving fixed 6-char rank distribution (`ak.space.rebalance_ranks`,
/// 0851).
pub fn canonical_even_ranks(n: usize) -> Result<Vec<String>> {
    if n == 0 || n > 1_000_000 {
        return Err(EventDraftError::Protocol(format!(
            "canonical_even_ranks count must be in 1..=1000000, got {n}"
        )));
    }
    const BASE: u128 = 62;
    const L: u128 = BASE * BASE * BASE * BASE * BASE;
    const S: u128 = 60 * L;
    let denom = (n as u128) + 1;
    let mut out = Vec::with_capacity(n);
    for i in 0..n {
        let mut v = L + ((i as u128 + 1) * S) / denom;
        let mut buf = [b'0'; 6];
        for pos in (0..6).rev() {
            buf[pos] = RANK_ALPHABET[(v % BASE) as usize];
            v /= BASE;
        }
        out.push(String::from_utf8(buf.to_vec()).expect("ASCII rank"));
    }
    Ok(out)
}

/// Active positions read at a single board/list cut, ordered by rank and
/// Strand id. The caller supplies the complete list and checks authority.
struct ListSnapshot {
    ordered: Vec<(StrandId, String)>,
}

impl ListSnapshot {
    fn new(mut positions: Vec<(StrandId, String)>) -> Result<Self> {
        let mut ids = std::collections::BTreeSet::new();
        for (strand, rank) in &positions {
            if rank.is_empty() || !ids.insert(strand) {
                return Err(EventDraftError::Protocol(
                    "list snapshot requires one nonempty rank per Strand".into(),
                ));
            }
            validate_rank_boundary(rank)?;
        }
        positions.sort_unstable_by(|(a, x), (b, y)| x.cmp(y).then_with(|| a.cmp(b)));
        Ok(Self { ordered: positions })
    }

    fn digest(&self) -> Result<Hash> {
        #[derive(serde::Serialize)]
        struct Position<'a> {
            strand_id: &'a StrandId,
            rank: &'a str,
        }
        let before: Vec<_> = self
            .ordered
            .iter()
            .map(|(strand_id, rank)| Position { strand_id, rank })
            .collect();
        Ok(Hash::new(arkret_canonical::canonical_sha256(&before)?)?)
    }

    fn require_rebalance(&self) -> Result<()> {
        if rank_exhausted(None, self.ordered.first().map(|(_, rank)| rank.as_str()))?
            || self.ordered.iter().any(|(_, rank)| rank.len() >= 64)
            || rank_exhausted(self.ordered.last().map(|(_, rank)| rank.as_str()), None)?
        {
            return Ok(());
        }
        for pair in self.ordered.windows(2) {
            let (left, right) = (&pair[0].1, &pair[1].1);
            if left == right || rank_exhausted(Some(left), Some(right))? {
                return Ok(());
            }
        }
        Err(EventDraftError::Protocol(
            ReasonCode::RANK_REBALANCE_NOT_NEEDED.into(),
        ))
    }
}

/// Draft the fixed-size §3.6.1 guard from the observed complete list.
pub fn prepare_rank_rebalance(
    board_space_id: SpaceId,
    list_space_id: SpaceId,
    positions: Vec<(StrandId, String)>,
) -> Result<SpaceRebalanceRanksPayload> {
    let snapshot = ListSnapshot::new(positions)?;
    snapshot.require_rebalance()?;
    let payload = SpaceRebalanceRanksPayload {
        board_space_id,
        list_space_id,
        expected_card_count: snapshot.ordered.len() as u64,
        expected_list_snapshot_digest: snapshot.digest()?,
    };
    payload.validate()?;
    Ok(payload)
}

/// Verify the count and exact ordered snapshot before computing the only
/// permitted new ranks. Persist all returned values under one StreamCommit.
pub fn apply_rank_rebalance(
    payload: &SpaceRebalanceRanksPayload,
    positions: Vec<(StrandId, String)>,
) -> Result<Vec<(StrandId, String)>> {
    payload.validate()?;
    if positions.len() as u64 != payload.expected_card_count {
        return Err(EventDraftError::Protocol(
            ReasonCode::RANK_REBALANCE_STALE_SNAPSHOT.into(),
        ));
    }
    let snapshot = ListSnapshot::new(positions)?;
    if snapshot.digest()? != payload.expected_list_snapshot_digest {
        return Err(EventDraftError::Protocol(
            ReasonCode::RANK_REBALANCE_STALE_SNAPSHOT.into(),
        ));
    }
    snapshot.require_rebalance()?;
    let ranks = canonical_even_ranks(snapshot.ordered.len())?;
    Ok(snapshot
        .ordered
        .into_iter()
        .map(|(strand, _)| strand)
        .zip(ranks)
        .collect())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn rank_interval_regressions() {
        for (left, right, expected) in [
            ("01", "100", Some("0V")),
            ("", "0", None),
            ("", "00", Some("0")),
            ("A", "A000", Some("A00")),
            ("", "01", Some("00U")),
            ("0", "01", Some("00U")),
        ] {
            assert_eq!(
                rank_between((!left.is_empty()).then_some(left), Some(right))
                    .ok()
                    .as_deref(),
                expected
            );
        }
        let full = format!("A{}", "z".repeat(127));
        assert_eq!(rank_between(Some(&full), Some("B0")).unwrap(), "B");
        assert!(rank_exhausted(Some(&"z".repeat(128)), None).unwrap());
        let prefix = "A".repeat(127);
        assert_eq!(
            rank_between(Some(&format!("{prefix}0")), Some(&format!("{prefix}2"))).unwrap(),
            format!("{prefix}1"),
        );
        for (left, right) in [("", "U"), ("01", "100")] {
            let mut right = right.to_owned();
            for _ in 0..80 {
                let next = rank_between((!left.is_empty()).then_some(left), Some(&right)).unwrap();
                assert!(left < next.as_str() && next < right);
                assert!(!next.ends_with('0'));
                right = next;
            }
        }
    }

    #[test]
    fn authority_rebalance_preserves_total_order_across_snapshot_read_orders() {
        let board = SpaceId::new("ak:space:AY6DJbBwavsGTQuBZZiqqw9MVcqPZ8QX8invQ3i2kpi7").unwrap();
        let list = SpaceId::new("ak:space:AUl4PuPYccbXn1G6ELp6eIIBxEMjcgAj8cXBfX9KLb1G").unwrap();
        let a = StrandId::new("ak:strand:AUifoAUG8AEOHYXp999WnI7WlLt19ByDoqYUsFwbw4A4").unwrap();
        let b = StrandId::new("ak:strand:AY6DJbBwavsGTQuBZZiqqw9MVcqPZ8QX8invQ3i2kpi7").unwrap();
        for (first, second) in [
            ("0".into(), "T".into()),
            ("P".into(), "P".into()),
            ("V".into(), "V0".into()),
            ("M".into(), "z".repeat(128)),
            ("1".repeat(64), "A".into()),
        ] {
            let mut positions = vec![(b.clone(), second), (a.clone(), first)];
            let guard =
                prepare_rank_rebalance(board.clone(), list.clone(), positions.clone()).unwrap();
            positions.reverse();
            assert_eq!(
                apply_rank_rebalance(&guard, positions).unwrap(),
                vec![(a.clone(), "L00000".into()), (b.clone(), "f00000".into())],
            );
        }
    }

    #[test]
    fn canonical_even_ranks_kats() {
        assert_eq!(canonical_even_ranks(1).unwrap(), vec!["V00000"]);
        assert_eq!(canonical_even_ranks(2).unwrap(), vec!["L00000", "f00000"]);
        assert_eq!(
            canonical_even_ranks(3).unwrap(),
            vec!["G00000", "V00000", "k00000"]
        );
    }
}
