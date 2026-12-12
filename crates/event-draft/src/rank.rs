//! LexoRank-style rank interval arithmetic for container ordering drafts.

use crate::{EventDraftError, Result};

const RANK_ALPHABET: &[u8; 62] = b"0123456789ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz";
const RANK_MAX_LEN: usize = 128;

pub fn rank_between(before: Option<&str>, after: Option<&str>) -> Result<String> {
    let left = before.unwrap_or("");
    let right = after.unwrap_or("");
    validate_rank_boundary(left)?;
    validate_rank_boundary(right)?;
    if !left.is_empty() && !right.is_empty() && left >= right {
        return Err(EventDraftError::Protocol(format!(
            "invalid rank interval '{left}'..'{right}'"
        )));
    }

    let mut prefix = String::new();
    let mut index = 0;
    while prefix.len() < RANK_MAX_LEN {
        let low = left
            .as_bytes()
            .get(index)
            .map(|byte| rank_value(*byte).expect("validated rank boundary"))
            .unwrap_or(-1);
        let high = if right.is_empty() {
            RANK_ALPHABET.len() as i16
        } else {
            right
                .as_bytes()
                .get(index)
                .map(|byte| rank_value(*byte).expect("validated rank boundary"))
                .unwrap_or(RANK_ALPHABET.len() as i16)
        };
        if high - low > 1 {
            let midpoint = ((low + high) / 2) as usize;
            prefix.push(RANK_ALPHABET[midpoint] as char);
            return Ok(prefix);
        }
        if let Some(byte) = left.as_bytes().get(index) {
            prefix.push(*byte as char);
        } else {
            prefix.push(RANK_ALPHABET[0] as char);
            if !right.is_empty() && prefix == right {
                return Err(EventDraftError::Protocol(
                    "rank interval is exhausted".to_owned(),
                ));
            }
            return Ok(prefix);
        }
        index += 1;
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
    if rank.len() > RANK_MAX_LEN || !rank.bytes().all(|byte| rank_value(byte).is_some()) {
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

#[cfg(test)]
mod tests {
    use super::canonical_even_ranks;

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
