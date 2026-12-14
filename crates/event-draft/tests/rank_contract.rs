#![cfg(feature = "extension")]

use arkret_event_draft::{rank_between, rank_exhausted};

#[test]
fn rank_helpers_generate_between_and_detect_exhaustion() {
    let first = rank_between(None, None).unwrap();
    let second = rank_between(Some(&first), None).unwrap();
    assert!(first < second);
    assert!(first.bytes().all(|byte| byte.is_ascii_alphanumeric()));
    assert!(second.bytes().all(|byte| byte.is_ascii_alphanumeric()));
    assert!(rank_exhausted(None, Some("0")).unwrap());
}

#[test]
fn full_length_lower_bound_can_advance_an_earlier_digit() {
    let lower = format!("A{}", "z".repeat(127));
    assert_eq!(rank_between(Some(&lower), Some("B0")).unwrap(), "B");
    assert!(rank_exhausted(Some(&lower), Some("B")).unwrap());
    assert!(rank_exhausted(Some(&"z".repeat(128)), None).unwrap());
}
