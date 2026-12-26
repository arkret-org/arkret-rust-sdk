//! First cross-station Realm join endpoints on [`Client`].
//!
//! The `self` and `peer` faces of `realm-join-intake.schema.json`
//! (`sync/federation.md` sections 5.3 to 5.3.4, `sync/invite-addressing.md`
//! section 7.1). There is no application-status read: a join Event's outcome
//! comes back synchronously from Event submit and an uncertain result is
//! resolved by an exact retry of the same bytes. Every outcome is checked against the exact request
//! that produced it before it is returned, because these results reach a caller
//! that is not yet a member and therefore has no accepted state to compare
//! them with.
//!
//! Submission itself is not here: a prepared join is signed by the caller and
//! goes through `ak.self.events.command.submit.v1` like any other Control
//! Move.

use arkret_models_kernel::governance::realm_join_intake::{
    PeerBootstrapFirst, PeerBootstrapPage, PeerRealmJoinBootstrapRequestBody,
    PeerRealmJoinBootstrapResponseBody, PeerRealmJoinPreviewRequestBody,
    PeerRealmJoinPreviewResponseBody, SelfRealmJoinPrepareRequestBody,
    SelfRealmJoinPrepareResponseBody, SelfRealmJoinPreviewRequestBody,
    SelfRealmJoinPreviewResponseBody,
};
use arkret_wire::ServiceOperationId as Operation;

use crate::{Client, Result};

impl Client {
    /// Read a pre-join Realm preview from this account's own Station.
    ///
    /// This is the only preview entry point a client has. The Station verifies
    /// the Realm's current governance Station with its own nonce from the
    /// target's locator hints and reads the preview from it; the client never
    /// contacts the inviter Station, a Directory or the governance Station.
    pub async fn self_realm_join_preview(
        &self,
        request: &SelfRealmJoinPreviewRequestBody,
    ) -> Result<SelfRealmJoinPreviewResponseBody> {
        request.validate()?;
        let outcome: SelfRealmJoinPreviewResponseBody = self
            .send_operation(Operation::SelfRealmJoinReadPreviewV1, request)
            .await?;
        outcome.validate_for_request(request)?;
        Ok(outcome)
    }

    /// Return the verified, nonce-bound authority bundle and current Realm
    /// stream head for one join attempt. This read neither reserves a commit
    /// position nor authorizes admission of a later producer-signed Event.
    pub async fn self_realm_join_prepare(
        &self,
        request: &SelfRealmJoinPrepareRequestBody,
    ) -> Result<SelfRealmJoinPrepareResponseBody> {
        request.validate()?;
        let outcome: SelfRealmJoinPrepareResponseBody = self
            .post_protocol_replay_safe(Operation::SelfRealmJoinCommandPrepareV1, request)
            .await?;
        outcome.validate_for_request(request)?;
        Ok(outcome)
    }

    /// Read a pre-join preview from the Realm's current governance Station.
    ///
    /// Service-to-service only: the invitee's own Station calls this, and the
    /// invitee's local bearer or session credential is never forwarded.
    pub async fn peer_realm_join_preview(
        &self,
        request: &PeerRealmJoinPreviewRequestBody,
    ) -> Result<PeerRealmJoinPreviewResponseBody> {
        request.validate()?;
        let outcome: PeerRealmJoinPreviewResponseBody = self
            .send_operation(Operation::PeerRealmJoinReadPreviewV1, request)
            .await?;
        outcome.validate_for_request(request)?;
        Ok(outcome)
    }

    /// Fetch one signed snapshot and the stream heads visible after the
    /// membership Commit. The caller verifies the authority bundle and
    /// snapshot, then scans each permitted stream to its advertised head.
    pub async fn peer_realm_join_bootstrap(
        &self,
        request: &PeerRealmJoinBootstrapRequestBody,
    ) -> Result<PeerRealmJoinBootstrapResponseBody> {
        request.validate_selectors()?;
        if request.cursor.is_some() || request.content_intent.is_some() {
            return Err(crate::Error::Protocol(
                "expected initial membership bootstrap".into(),
            ));
        }
        let first: PeerBootstrapFirst = self
            .send_operation(Operation::PeerRealmJoinReadBootstrapV1, request)
            .await?;
        if first.request_id != request.request_id
            || first.snapshot.manifest.realm_id != request.realm_id
        {
            return Err(crate::Error::Protocol(
                "wrong bootstrap request or realm".into(),
            ));
        }
        first.validate_genesis_endpoint_evidence(&request.known_endpoint_bundle_refs)?;
        let generation = first.snapshot.manifest.governance_generation;
        let mut assembly = first.snapshot.start()?;
        while let Some((id, cursor)) = assembly.continuation()? {
            let mut continuation = request.clone();
            continuation.known_endpoint_bundle_refs.clear();
            continuation.cursor = Some(cursor.to_owned());
            continuation.snapshot_id = Some(id.clone());
            continuation.governance_generation = Some(generation);
            let response: PeerBootstrapPage = self
                .send_operation(Operation::PeerRealmJoinReadBootstrapV1, &continuation)
                .await?;
            if response.request_id != continuation.request_id {
                return Err(crate::Error::Protocol(
                    "wrong bootstrap continuation request".into(),
                ));
            }
            assembly.push(response.snapshot_page)?;
        }
        let outcome = PeerRealmJoinBootstrapResponseBody {
            request_id: first.request_id,
            authority_bundle: first.authority_bundle,
            producer_signer_fact: first.producer_signer_fact,
            endpoint_auth_bundles: first.endpoint_auth_bundles,
            snapshot: assembly.finish()?,
        };
        outcome.validate_genesis_producer_fact()?;
        outcome.snapshot.validate_coverage()?;
        super::events::validate_snapshot_redactions(&outcome.snapshot)?;
        Ok(outcome)
    }
}
