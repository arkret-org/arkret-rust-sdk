use arkret_canonical::Timestamp;
use arkret_identity::mls_join_delegation::verify_reserved_membership_author;
use arkret_wire::EventAdmissionSubmission;

/// Submit the original membership Event with its single-use reservation.
/// The initial submission precedes the claim and carries no compensation.
pub async fn submit_reserved_membership(
    client: &crate::Client,
    submission: &arkret_identity::VerifiedSubmission<EventAdmissionSubmission>,
    author_key: &[u8; 32],
    now: Timestamp,
) -> crate::Result<arkret_wire::AuthoritySubmitResponseBody> {
    verify_reserved_membership_author(submission.wire(), author_key, now)?;
    client.submit_event(submission).await
}
