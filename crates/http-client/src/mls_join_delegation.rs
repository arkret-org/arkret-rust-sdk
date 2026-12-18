use arkret_identity::mls_join_delegation::{
    JoinDelegationAcknowledgement, confirm_join_delegation_custody,
};
use arkret_wire::EventAdmissionSubmission;

/// First publication from the author after the two independent private deliveries.
pub async fn submit_reserved_membership(
    client: &crate::Client,
    submission: &arkret_identity::VerifiedSubmission<EventAdmissionSubmission>,
    station: &JoinDelegationAcknowledgement,
    executor: &JoinDelegationAcknowledgement,
) -> crate::Result<arkret_wire::AuthoritySubmitResponseBody> {
    confirm_join_delegation_custody(submission.wire(), station, executor)?;
    client.submit_event(submission).await
}
