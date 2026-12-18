//! Authority-committed event synchronization.
//!
//! Each Realm and Sidecar has its own linear commit stream. Producer
//! Events do not form a predecessor graph; ordering and finality are carried
//! exclusively by the governance Station's [`StreamCommit`] records.

use arkret_models_kernel::authority_commit::AuthorityRealmAuthorityHandoffRequestBody;
pub use arkret_wire::{
    AuthorityCommitStatus, AuthorityRejectionStatus, AuthoritySubmitRequestBody,
    AuthoritySubmitResponseBody, CommitStreamHead, CommittedEventFullView, CommittedEventRef,
    CommittedEventView, CommittedEventWithheldView, EventAdmissionSubmission, EventDisclosure,
    EventDisclosureStatus, RealmAuthorityBundle, RealmAuthorityBundleRequestBody,
    RealmAuthorityCurrentAssertion, RealmAuthorityHandoff, RealmAuthorityTransition,
    RealmStateSnapshot, RetentionAndHistoryFloor, StreamCommit, StreamCommitAuthorityRef,
    StreamHistoryFloor, StreamRef, StreamScanRequestBody, StreamScanResponseBody,
};
