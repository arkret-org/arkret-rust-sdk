use arkret_canonical::Timestamp;
use arkret_identity::mls_join_delegation::verify_mls_join_delegation_author;
use arkret_wire::EventAdmissionSubmission;

/// Submit a reserved MLS join membership Event together with its G-escrowed
/// `mls_join_admission_receipt` and pre-signed `mls_join_timeout_compensation`.
pub async fn submit_reserved_membership(
    client: &crate::Client,
    submission: &arkret_identity::VerifiedSubmission<EventAdmissionSubmission>,
    author_key: &[u8; 32],
    now: Timestamp,
) -> crate::Result<arkret_wire::AuthoritySubmitResponseBody> {
    verify_mls_join_delegation_author(submission.wire(), author_key, now)?;
    client.submit_event(submission).await
}
