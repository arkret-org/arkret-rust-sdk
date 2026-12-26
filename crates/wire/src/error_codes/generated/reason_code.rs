// @generated; do not edit by hand.
// Generator: tools/spec-codegen
// Input: registry/error-code-registry.json
// Entries: reason_codes=411, reserved_not_emitted=5

use serde::{Deserialize, Deserializer, Serialize, Serializer};

#[derive(Clone, Debug, PartialEq, Eq, Hash)]
pub enum ReasonCode {
    /// The local verifier recomputed a different AAD digest before attempting decryption.
    AadDigestMismatch,
    /// The authenticated service account is already bound to a principal_id different from the
    /// DID locally derived from the frozen identity-creation draft. The client MUST fail closed,
    /// visibly disclose the conflict, and MUST NOT adopt the returned principal or silently
    /// regenerate a replacement identity.
    AccountBindingPrincipalMismatch,
    /// Sub-reason for failed_precondition when a non-tombstone encrypted account-data write
    /// references an mls_account_secret commitment not covered by every initialized mandatory
    /// recovery slot, or no mandatory recovery slot has been initialized. See
    /// zh/identity/key-backup.md §1.2.
    AccountDataKeyNotBackedUp,
    /// The principal account is deactivated. Existing session grants are invalidated and
    /// protected requests MUST fail closed; new session issuance MAY surface the same code with
    /// a 403 policy-denial status.
    AccountDeactivated,
    /// The principal account is in terminal erasure_pending state. Existing session grants are
    /// invalidated and protected requests MUST fail closed with this code instead of a generic
    /// unauthenticated response.
    AccountErased,
    /// Reject without state advancement. Endpoint authorization failure:
    /// account_generation_equivocation. See device-key-directory.md section 1.2.
    AccountGenerationEquivocation,
    /// The principal account is locked. Existing session grants are invalidated and protected
    /// requests MUST fail closed; new session issuance MAY surface the same code with a 403
    /// policy-denial status.
    AccountLocked,
    /// A Station received an otherwise valid AccountStatusRecord whose binding_revision is lower
    /// than the durable floor for the same Account Authority and account. The receiver MUST
    /// return failed_precondition with this reason, perform zero replica/outbox/erasure-intent
    /// writes, and MUST NOT retry the same record. See zh/identity/account-lifecycle.md §3.
    AccountStatusBindingRollback,
    /// A Station received an AccountStatusRecord that conflicts with the issuer-ledger chain:
    /// either the durable status_sequence already names a different record, or the next
    /// status_sequence does not name the durable head as previous_account_status_record_id. The
    /// receiver MUST return failed_precondition with this reason, perform zero writes, stop
    /// automatic retry or gap recovery for the conflicting record, and quarantine/alert for
    /// operator investigation. It MUST NOT reuse duplicate_conflict, which is reserved by this
    /// operation for Idempotency-Key reuse with different canonical request bytes. See
    /// zh/identity/account-lifecycle.md §3. Also applies when an authorized erasure peer
    /// snapshot request names a different record from the accepted erasure_pending head.
    AccountStatusRecordFork,
    /// A Station received an otherwise valid AccountStatusRecord whose status_sequence is lower
    /// than its durable replica head. The durable head is the only comparison baseline, so this
    /// reason applies even when the submitted record is byte-identical to a history row the
    /// receiver still stores for that status_sequence; a retained history row MUST NOT downgrade
    /// the outcome to duplicate. The receiver MUST return failed_precondition with this reason,
    /// perform zero writes, and treat the exact record as terminal/non-retryable. duplicate is
    /// reserved for a submission whose status_sequence and record identity both equal the
    /// durable head. The full ordered classification is
    /// registry/account-status-replica-decision-table.json. See zh/identity/account-lifecycle.md
    /// §3.1.
    AccountStatusRecordStale,
    /// An Account Authority issuer-ledger mutation requested a `from â†’ to` status
    /// transition not permitted by the account-status legal-transition table â€” e.g.
    /// reactivating a `deactivated` account. The current-head transaction MUST fail with zero
    /// account-row/ledger/audit/outbox writes. A successor after `erasure_pending` uses the more
    /// specific `erasure_pending_is_terminal`. See zh/identity/account-lifecycle.md §3.
    AccountStatusTransitionInvalid,
    /// The principal account is suspended. Existing sessions may observe account state where
    /// permitted, but new session issuance and writes MUST fail closed with this code.
    AccountSuspended,
    /// Returned in three surfaces. (1) `event_envelope` / `auth_decision`: an Actor Profile
    /// update declares an `accountable_principal_ids[]` entry without a corresponding active
    /// `ak.identity.accountability_grant` (issuer=that DID, subject=profile.principal_id,
    /// grant_status=active, within validity window). Reducer MUST reject the entire Event with
    /// this reason and MUST NOT accept a field-stripped projection. See zh/models/actor.md
    /// §3.3.1. (2) `service_call`: returned by orchestrator HTTP operations that fan-out an
    /// accountability grant â€” `ak.self.agent.command.provision.v1` rejects when the
    /// controller cannot present an issuable accountability grant for the new agent principal,
    /// and `ak.agent.resume` rejects when the controller's accountability grant over the agent
    /// has been revoked or has lapsed its freshness window since `ak.agent.pause`. HTTP callers
    /// MUST treat this as a precondition-class failure, not transient.
    AccountabilityGrantMissing,
    /// An AEAD-encrypted payload (encrypted_payload, blob attachment, to_device, etc.) repeated
    /// a per-(key_ref, epoch, device_id) counter already seen by the receiver. The receiver MUST
    /// reject the payload before AEAD decryption to prevent attempted nonce reuse against a
    /// valid sender device. See zh/crypto-media/media-and-blob.md §3.1 and
    /// zh/conformance/encoding.md §10.1.
    AeadNonceCounterReplay,
    /// A request targeted an Agent principal whose current `agent_status` current state is
    /// `deactivated` (terminal). The endpoint MUST fail closed and no resume path exists. The
    /// accepted parent lifecycle witness is sufficient to make all subordinate authorization
    /// ineffective; asynchronous cleanup need not synthesize key/grant revoke Events and cannot
    /// restore authority. Callers MUST NOT treat this as transient. See
    /// zh/identity/agent-key-lifecycle.md §1.1.
    AgentDeactivated,
    /// The requested grant or execution scope exceeds the exact current controller-signed
    /// authorizing key scope. The immutable birth requested_scope commitment is an identity
    /// binding only; a new explicit controller-signed key authorization may widen scope on the
    /// same Agent DID/PCR.
    AgentGrantExceedsKeyScope,
    /// An authenticated Agent still references its current, unrevoked authorization but now
    /// &gt;= effective_expires_at, the minimum of optional authorize.expires_at, mandatory
    /// endpoint_capability_certificate.expires_at and the controller ceiling. Stop automatic
    /// retries. Preserve the key and durable Signal sequence until controller reauthorization. A
    /// replacement event never revives a former endpoint instance.
    AgentKeyAuthorizationExpired,
    /// The exact accepted key authorization omits operations required by its selected runtime
    /// capability. Reject with failed_precondition; the controller may explicitly authorize a
    /// new key scope, including widening on the same Agent DID/PCR. Initial provision
    /// completeness is checked independently.
    AgentKeyScopeReauthorizationRequired,
    /// An Agent action or mention fanout requires the current target-local
    /// deployment/Realm/Strand participation policy, but one or more required layers are stale,
    /// unavailable, or unverifiable. The action-time gate treats the unresolved policy as all
    /// false. The controller's private selection remains stored unchanged. See
    /// zh/authz/capabilities.md §5.4.
    AgentParticipationCeilingUnresolved,
    /// A participation setting cannot enable an action disabled by the deployment or the
    /// enclosing Realm. See zh/authz/capabilities.md.
    AgentParticipationCeilingWiden,
    /// A request targeted an agent principal whose current `agent_status` current state is
    /// `paused`. Auth Server MUST reject new agent session grants, and any submit / sidecar /
    /// grant-management call by or for the paused agent MUST fail closed until `ak.agent.resume`
    /// lands. Distinct from `capability_denied` so callers can surface the recoverable lifecycle
    /// state. See zh/identity/agent-key-lifecycle.md §1.1.
    AgentPaused,
    /// A second ak.agent.provision declared a principal_control_realm_id that another accepted
    /// provision already claims. Inside one controller PCR the commit-ordered projection claim
    /// current state rejects it; across controllers the Station's local uniqueness index rejects
    /// it. Either way the write set is empty and the earlier claim is untouched. See
    /// zh/identity/agent-key-lifecycle.md §1.3.
    AgentPcrGenesisDeclarationConflict,
    /// A agent_control ak.realm.create was submitted without an already accepted
    /// ak.agent.provision in the controller PCR whose payload.principal_control_realm_id equals
    /// retype(this genesis event_id). The genesis carries no ref to its provision, so this
    /// reverse look-up is the whole binding: no match MUST fail closed with zero writes, and the
    /// receiver MUST NOT materialize the Realm, the agent-status transition or any partial
    /// projection. See zh/identity/agent-key-lifecycle.md §1.3.
    AgentPcrGenesisDeclarationMissing,
    /// An accepted provision already declares the Agent in this controller PCR. Reject the
    /// second provision with zero writes. Preserve the immutable birth binding; later explicit
    /// scope widening uses a new controller-signed key authorization on the same identity.
    AgentProvisioningAlreadyDeclared,
    /// An Agent attempted to author ak.message.create in a scope where current controller
    /// selection and current target policy do not both enable message_creation_allowed. See
    /// zh/authz/capabilities.md §5.4 and zh/models/private-objects.md §4.1.
    AgentReplyNotPermitted,
    /// Sub-reason for duplicate_conflict when a competing distinct approval arrives for an Agent
    /// action request whose (controller_actor_id, realm_id, request_event_id) decision ledger is
    /// already approved.
    AgentRequestAlreadyApproved,
    /// No terminal decision exists and the trusted governor clock has not passed the attested
    /// expiry. Home owns one retry after retry_after_ms and a fresh exact read.
    AgentRequestNotExpired,
    /// Late approval of a request already settled as closed_expired. A competing approval of an
    /// occupied slot instead uses agent_request_already_approved.
    AgentRequestTerminalClosed,
    /// The complete immutable Agent requested_scope commitment is missing from accepted-at Agent
    /// DID history, differs from the service projection, or its domain-separated digest does not
    /// verify. Pairing, Realm grant admission and agent session issuance MUST fail closed and
    /// MUST NOT treat a service-local Agent row as the authority source. See
    /// zh/identity/agent-key-lifecycle.md section 1.1.
    AgentRequestedScopeCommitmentInvalid,
    /// The accepted key contains the required operation, but the requested/current session omits
    /// it. Reject with failed_precondition; use fresh issue within that exact key ceiling.
    /// Refresh only preserves or narrows its predecessor.
    AgentSessionScopeRefreshRequired,
    /// An Applet, bot actor, or Applet-managed Ghost Actor attempted to join an E2EE Realm / MLS
    /// group without the independent E2EE join authorization required by
    /// ak.profile.applet_e2ee_join.v1. Ordinary message/write capability grants do not imply MLS
    /// join authority. See zh/extensions/applet-integration.md §12.
    AppletE2eeJoinUnauthorized,
    /// ak.self.applet.command.install.v1 recomputed the canonical InstallPlan from the submitted
    /// Applet Package, caller-signed registration/capability-grant Events, effective_scope, and
    /// current Realm policy, and the recomputed plan_digest did not exactly match the submitted
    /// plan_digest. Server MUST fail closed and require a fresh preview/approval before formal
    /// Event admission. See zh/extensions/applet-integration.md §4b.
    AppletInstallPlanMismatch,
    /// The applet namespace conflicts with an existing registration.
    AppletNamespaceConflict,
    /// Realm/portal or handle routing target does not match the applicable namespace. This is
    /// not an Actor identity or delegation check; managed Actor provenance failures use
    /// applet_registration_unauthorized or capability_denied.
    AppletNamespaceMismatch,
    /// A Realm/portal or handle namespace pattern violates the registered segment, wildcard or
    /// escaping grammar. Preview and commit fail closed. Actor DID namespaces are not supported.
    /// See zh/extensions/applet-schema.md section 2.
    AppletNamespacePatternInvalid,
    /// The exact DID method version pinned by the Applet registration epoch evidence resolves
    /// successfully but is deactivated. Preview and authoring fail closed without unversioned
    /// refetch or service-local key fallback.
    AppletRegistrationEpochEvidenceDeactivated,
    /// An Applet registration or transaction attempted to enter a Realm without an explicit
    /// grant from the Realm owner, Realm admin, or Realm-policy-authorized administrator actor,
    /// as checked by the Station authorization capability. Namespace claims and self-signed
    /// applet registration are insufficient. See zh/extensions/applet-integration.md §4.
    AppletRegistrationUnauthorized,
    /// A revoked effective Applet install attempted a future write, transaction push side
    /// effect, delegated action, widget token use, or E2EE join. Reducers and service-call
    /// handlers MUST fail closed after ak.self.applet.command.revoke.v1 / ak.capability.revoke
    /// has taken effect. See zh/extensions/applet-integration.md §4b. Inbound transaction with
    /// a matching revoked install returns this code; never-authorized, absent or mismatched
    /// installs return applet_registration_unauthorized.
    AppletRevoked,
    /// An agent draft/action approval has already been consumed by a successful publish attempt.
    /// Replaying the same approval MUST fail closed instead of publishing twice. See
    /// zh/conformance/conformance-vectors.md.
    ApprovalAlreadyConsumed,
    /// A grant approval constraint or ak.policy.action approval requirement targets a capability
    /// action whose approval_requirement_eligibility is ineligible_no_registered_carrier. The
    /// governance Station rejects the authoring Event at write admission with top-level
    /// schema_violation (HTTP 422), this reason_code, and zero Event/StreamCommit/current-state
    /// effects. The canonical eligibility registry is capability-action-registry.json; the
    /// direct producers are ak.self.events.command.submit.v1 and
    /// ak.peer.events.command.submit.v1 authority_forward, with
    /// ak.self.applet.command.install.v1 covering its grant Event. See
    /// zh/authz/constraint-schema.md section 9.1 and zh/models/governance-objects.md section 3.4.
    ApprovalCarrierUnregistered,
    /// An approval signature whose (approval_context, approver_did, nonce) triple was already
    /// consumed by a successfully accepted target was presented for a different target. The
    /// nonce namespace is (approval_context, approver_did) and the nonce is consumed only when
    /// the target is accepted, in that same transaction: an exact replay of the already accepted
    /// target returns the original outcome, and a failed verification or an unmet quorum MUST
    /// NOT consume it early, so normal retries that collect the remaining votes still work. See
    /// zh/authz/constraint-schema.md section 9.2.
    ApprovalNonceReused,
    /// The first failing approval layer has no eligible approver or cannot meet its threshold at
    /// the current authority cut. No vote counts or approval retry record are disclosed.
    ApprovalQuorumUnsatisfiable,
    /// Only a proven attainable approval layer lacks enough distinct eligible votes. Report the
    /// first such layer in grant, Realm policy_action, then local or managed constraint order.
    /// Supplying evidence through the registered carrier permits manual resubmission.
    ApprovalRequired,
    /// Session-grant rotation requested an audience different from the grant's bound audience.
    /// Audience MUST NOT change across rotation.
    AudienceMismatch,
    /// A token, invite, notification, or delivery request names an audience that is unknown or
    /// not visible to the caller.
    AudienceUnknown,
    /// A new authoring attempt arrived after its registered preparation expiry. Message prepare
    /// uses client created_at plus 300 seconds. The caller needs a new request identity;
    /// accepted Event validity and exact replay/recovery of an existing submission are
    /// unaffected.
    AuthoringRequestExpired,
    /// For an exact action-resource pair this grant claims, its effective window exceeds the
    /// union of the real windows supplied by its covering issuer authority sources. Gaps cannot
    /// be filled by a convex hull or another action/resource. A new explicit finite root
    /// authorization uses its own accepting StreamCommit.committed_at plus effective L; finite
    /// upstream windows do not renew. See zh/authz/capabilities.md section 10.
    AuthorityExpiryWidening,
    /// A grant was issued from a ref carrying authority_regrant_allowed=false, or declares a
    /// max_authority_depth above what its refs leave. With authority_regrant_allowed=false the
    /// child's max_authority_depth MUST be 0 and no further grant may name it. See
    /// zh/authz/capabilities.md §6 / §10.
    AuthorityRegrantDenied,
    /// `ak.self.events.command.submit.v1` received an `avatar_blob_ref` that is not a valid
    /// Arkret Blob reference, does not resolve under the caller's profile/avatar policy, or
    /// points to a blob the server cannot authorize for profile display. Protocol profile
    /// updates MUST use `avatar_blob_ref`; `avatar_url` is not a protocol field.
    AvatarBlobRefInvalid,
    /// Sub-reason for failed_precondition when deleting a key backup would drop live key
    /// coverage required by Gates A/B/C. See zh/identity/key-backup.md §1.8.
    BackupDeleteBreaksLiveKeyCoverage,
    /// Sub-reason for failed_precondition when replacing a core key backup omits an in-use
    /// secret still required by live account state. See zh/identity/key-backup.md §1.2.
    BackupOmitsInUseSecret,
    /// `ak.schema.key_backup.v1.source_commit_ref.stream_commit_id` does not resolve to an
    /// accepted StreamCommit on the principal control stream, or `device_generation` does not
    /// equal the active `current_device_generation`. A later StreamCommit on the same stream
    /// does not by itself make the envelope stale. Receivers MUST refuse to use the envelope as
    /// the primary recovery source. See zh/identity/key-backup.md §1.6. For
    /// ak.key_backup.active_series, a valid previous_series_ids list differing from the complete
    /// retained superseded inventory at superseded_retention_revision (within 64 entries) also
    /// fails with zero writes. An authorized device rereads the pointer and signs again without
    /// erasing another series or re-uploading the replacement.
    BackupRevisionStale,
    /// Sub-reason for conflict when attempting to mutate or delete a key backup that has already
    /// been superseded by a replacement backup. See zh/identity/key-backup.md §1.6.
    BackupSupersededByReplacement,
    /// Blob upload, head, download, or presign verification found that the transferred content
    /// digest does not match the declared digest.
    BlobDigestMismatch,
    /// The referenced blob, upload slot, or presigned blob authority has expired.
    BlobExpired,
    /// A presign issuance request has invalid parameters. Never expose an invalid bearer on GET
    /// or HEAD.
    BlobPresignInvalid,
    /// The blob operation exceeds actor, Realm, organization, or deployment storage/bandwidth
    /// quota.
    BlobQuotaExceeded,
    /// Blob has been redacted (ak.redaction accepted) or hard-erased (ak.audit.erasure_receipt
    /// published) and is no longer fetchable. Both new presign requests and in-flight
    /// (not-yet-expired) presign URLs MUST be rejected with this code. See
    /// zh/crypto-media/media-and-blob.md §5.4.4.1.
    BlobRedacted,
    /// Sub-reason for schema_violation when Strand.schema_refs and the matching metadata.fields
    /// profile subtree do not co-occur on the post-patch object, in either direction. Applies to
    /// ak.schema.calendar_event.v1 with metadata.fields.calendar. See
    /// zh/models/calendar-event.md.
    CalendarActivationMismatch,
    /// A new RSVP targets a Calendar Strand whose schedule status is cancelled. Historical RSVP
    /// projection is retained; new responses are refused. The generic Strand stage axis MUST NOT
    /// be reinterpreted as calendar status. See zh/models/calendar-event.md. This is an
    /// authoring-side and projection-side code for the same reason as
    /// calendar_schedule_unavailable: the cancelled status lives in the Calendar subtree
    /// plaintext.
    CalendarEventCancelled,
    /// An RSVP or occurrence expansion was attempted while the deterministic Calendar schedule
    /// winner is encrypted_unresolved rather than available. See zh/models/calendar-event.md.
    /// This is an authoring-side and projection-side code, never a server admission gate:
    /// deciding readability requires the Calendar subtree plaintext, so gating admission on it
    /// would fork the accepted set between e2ee and plaintext Realms.
    CalendarScheduleUnavailable,
    /// The signed schedule tzdb_version is outside the receiver's executable release set
    /// declared in ServiceDescribe.calendar_tzdb_versions. The receiver MUST fail closed or mark
    /// instant projection unresolved and MUST NOT substitute a nearby or newer release. See
    /// zh/models/calendar-event.md.
    CalendarTzdbMismatch,
    /// Call answer was already accepted and the operation is not idempotent for this participant.
    CallAlreadyAnswered,
    /// Call exists but its signaling window has expired.
    CallExpired,
    /// A v1 moderator action (kick / ban / end-for-all, via `ak.call.signal{moderation}` or a
    /// `ak.call.state` moderation field) was attempted by an actor lacking `ak.call.moderate`.
    /// Reducer / receiver MUST reject. Moderator force-mute is deferred in v1:
    /// mute_state{by=moderator} is unsupported_feature before this authorization check.
    CallModerationUnauthorised,
    /// Call does not exist or is not visible to the caller.
    CallNotFound,
    /// A participant whose `(actor_id, device_id)` has an effective kick in `call_moderation`,
    /// or whose actor has an effective ban there, attempted to re-establish a media leg or
    /// re-issue a join token. Token issuer / SFU MUST refuse; a banned actor MUST NOT rejoin
    /// until the ban is lifted. See zh/crypto-media/webrtc-signaling.md §3a.
    CallParticipantRemoved,
    /// An `ak.call.state` event attempted to transition `state_transition.from` out of a
    /// terminal value (`ended` / `missed` / `failed` / `cancelled`). Call lifecycle is
    /// monotonic; the reducer MUST `failed_precondition`. Capture lifecycles use orthogonal
    /// per-segment transition typed results. See zh/crypto-media/call-state.md §4.2.
    CallStateTerminal,
    /// A `ak.call.state` event requested a `state` transition from a non-terminal state that is
    /// not listed in the legal-successor table (transitions out of a terminal state use
    /// `call_state_terminal` instead). The reducer MUST `failed_precondition`. See
    /// zh/crypto-media/call-state.md §4.2.
    CallStateTransitionInvalid,
    /// A hand-written deterministic CBOR structure (e.g. the mls_governance_binding GroupContext
    /// extension) violates v1 decode bounds: a single array/map declares or contains more than
    /// 65536 items, or a string / byte string / array / map header declares a length or item
    /// count exceeding the remaining input bytes (capacity bomb). Decoder MUST reject (top-level
    /// schema_violation) before allocating buffers sized from the declared length. See
    /// zh/conformance/scalability-constraints.md section 2.
    CborBoundsInvalid,
    /// A hand-written CBOR structure violates RFC 8949 section 4.2 deterministic encoding
    /// requirements: indefinite-length items (map 0xbf, array 0x9f, string 0x5f/0x7f),
    /// non-minimal length encoding, or unsorted map keys. Receiver MUST reject (top-level
    /// schema_violation) instead of normalising. See zh/conformance/scalability-constraints.md
    /// section 2 and zh/crypto-media/encryption-and-audit.md section 2.5.3.
    CborNotDeterministic,
    /// The authenticated recovery scope confirmation lacks a complete staged census before first
    /// acceptance. Restage the frozen pages and confirm with a fresh challenge. Never request
    /// pages for a durably accepted intent.
    CensusPageMissing,
    /// The signed recovery census lower bound or staged cumulative canonical byte count exceeds
    /// the single-census capacity. Clear the entire unconfirmed lease. Retry the same frozen
    /// intent from offset zero only after capacity expansion or lawful handoff to a capable
    /// governor.
    CensusStagingCapacityExceeded,
    /// A challenge proof was submitted whose issuance is older than `max_proof_age_ms`. The
    /// reducer MUST reject with failed_precondition and MUST NOT auto-renew; the applicant must
    /// obtain a fresh challenge_token. See zh/governance/join-policy.md §3.1 and §4.
    ChallengeExpired,
    /// A join-policy challenge gate answer (e.g. CAPTCHA / proof-of-work / knowledge challenge)
    /// carried by a membership admission request failed verification.
    ChallengeFailed,
    /// A runtime challenge proof attached to `ak.member.state{join}.gate_proofs[]` fails
    /// verification (signature / freshness / verifier domain). Freshness here is the
    /// replay/binding freshness carried by the proof itself; a proof issued beyond
    /// max_proof_age_ms is challenge_expired instead, and the two reasons are mutually
    /// exclusive. See zh/governance/join-policy.md §4.
    ChallengeProofInvalid,
    /// A WebSocket open attempted to reuse a key already reserved on this physical connection.
    /// Only the new attempt fails.
    ChannelKeyReused,
    /// An atomic one-time key, pre-key, or KeyPackage claim failed. On privacy-sensitive claim
    /// surfaces this code deliberately collapses target absence, visibility, inventory, consent,
    /// policy, capability, freshness, and abuse-control failures into one non-enumerable outward
    /// result.
    ClaimFailed,
    /// A claim, attestation, or invite / binding proof submitted for membership or invitation
    /// admission is malformed, unverifiable, or fails policy checks.
    ClaimInvalid,
    /// At first admission the signed Commit guard mismatches the locked shared or PCR row and no
    /// domain-specific reason applies. No current state disclosure. Read the authorized exact
    /// row and confirm intent before signing a new Event.
    CommitRevisionMismatch,
    /// Authorization outcome when a cached consent decision is re-evaluated and the underlying
    /// consent has been revoked; the stale cache entry MUST NOT authorize the action. See
    /// zh/conformance/conformance-vectors.md §3.5 (ak.vector.consent.cache_invalidation.v1).
    ConsentRevoke,
    /// A Contact fact forks an issuer-local version, skips a version, references a non-current
    /// predecessor, reuses a consumed request ref, or attempts to revive a tombstoned
    /// generation. The conflicting fact is quarantined.
    ContactLineageConflict,
    /// An existing Contact binding is discoverable but the source-signed issuer head
    /// checkpoint/current lease is stale, unknown or incomplete. Contact-based create/send fails
    /// closed while coordinates remain visible to authorized participants.
    ContactScopeStale,
    /// The signed proof audience, origin or trust_domain does not match the current request
    /// context; the verifier rejects it before any state transition.
    CrossDomainReplayRejected,
    /// A structural `contains` Relation was submitted that would cross Realm boundaries.
    /// Structural containment (Board â†’ List â†’ Strand / Space hierarchy) MUST stay
    /// within a single Realm; cross-Realm links use the dedicated `ak.relation.*` non-structural
    /// kinds. See zh/models/relation.md §4.
    CrossRealmStructuralRelation,
    /// A call site explicitly registered as current-DID-dependent cannot obtain fresh current
    /// authority. Unrelated human PCR operations remain available.
    CurrentDidAuthorityUnavailable,
    /// A valid cursor has now &gt;= expires_at, regardless of handle or session. Rebuild only
    /// the affected baseline.
    CursorExpired,
    /// Cursor integrity check failed for the v1 stateful opaque handle (client-sync §12.1,
    /// canonical body `{v, cursor_kind, issued_at, expires_at, h}`): the h handle is unknown,
    /// its stored binding has expired, or the binding (including the private issuing-session
    /// identity for standard SessionGrant self continuation/pagination) does not match the
    /// authenticated account/device/service/operation/filter/cursor_kind. A fresh cursor issued
    /// by another service and an unknown tampered handle are indistinguishable at this service
    /// and MUST both fail with this code. Syntax failures use invalid_request with
    /// reason_code=cursor_invalid; wire expires_at expiry uses cursor_expired. Before any
    /// server-side advancement, reject and rebuild only the affected surface baseline without
    /// deleting verified Commits, MLS private state or delivery ACKs.
    CursorIntegrityInvalid,
    /// A supplied cursor fails lexical, canonical JSON, closed schema, version, time order,
    /// issuance skew, TTL bound or cursor_kind placement checks. Reject before testing expiry or
    /// looking up the handle.
    CursorInvalid,
    /// Recipient cannot decrypt the targeted MLS epoch yet; client MUST surface a placeholder
    /// and continue retrying within the configured window.
    DecryptionPending,
    /// One or more exact Event, StreamCommit, predecessor, proof, or other signed dependencies
    /// are absent. The response MUST identify the bounded missing set in the operation's closed
    /// details/item shape. This is recoverable only through bounded canonical backfill/resolve
    /// followed by a new evaluation; it is not authorization denial or service unavailability.
    DependencyMissing,
    /// The receiver knows an authenticated device-generation revocation or the security command
    /// fails the current generation revision check. New affected live submissions are fenced;
    /// ordinary historical eligibility is recomputed from the signed authority context and
    /// authenticated closures, not the receiver arrival time.
    DeviceGenerationFenced,
    /// A to-device retry reused the same device_message_id with different canonical target
    /// content. The queue service MUST return duplicate_conflict with this reason_code and MUST
    /// NOT enqueue a replacement message. Scheduled-send plan convergence is keyed independently
    /// by scheduled_send_id and account-data CAS; durable ak.message.create identity conflicts
    /// are keyed only by the content-bound Event.event_id.
    DeviceMessageIdConflict,
    /// A device re-anchor receipt scope, recovery session or transaction snapshot selects an
    /// account-local lineage or device generation that does not exactly match the covered
    /// ak.device.reanchor payload.
    DeviceReanchorAuthorityMismatch,
    /// A device re-anchor completion authorization does not match the expected re-anchor
    /// authorization.
    DeviceReanchorAuthorizeMismatch,
    /// The device has been revoked.
    DeviceRevoked,
    /// The device is not authorized for the requested operation. This is the typed
    /// local/self-surface outcome when no complete current accepted device authorization can be
    /// derived; anti-enumerating peer device-revocation checks instead return a signed
    /// authority_mismatch decision. A malformed row that claims current verified authorization
    /// while omitting its required Event/generation binding is an internal projection-integrity
    /// failure, not this ordinary authorization outcome.
    DeviceUnauthorized,
    /// A DID operation attempted to create or register a DID that already exists under the
    /// registry's uniqueness rules.
    DidAlreadyExists,
    /// The proposed current resolution is not a valid method-native same-core successor. A valid
    /// PCR author proof alone cannot advance it.
    DidMethodSuccessorInvalid,
    /// The requested DID cannot be found under the active identity registry and anti-enumeration
    /// policy.
    DidNotFound,
    /// An explicitly selected DID-root authentication factor or sensitive account-control
    /// transition requires its operation-specific fresh DID proof. Soft logout does not use this
    /// code as a refresh challenge: it requires full reauthentication to a fresh AccountHandoff
    /// or an explicit account-control action.
    DidProofRequired,
    /// The requested DID exists in historical registry state but has been deactivated, revoked,
    /// or superseded.
    DidRevoked,
    /// A declared digest does not match the transferred content.
    DigestMismatch,
    /// The ak.self.events.command.submit.v1 Direct Conversation binding-integrity stage rejected
    /// a first exact-pair ak.mls.commit Event because its issuer, pair key, authorization basis,
    /// Realm role, exact two-member set, main Strand, founding unit digest, or founding MLS
    /// references did not match accepted authoritative facts. The rejection occurs before result
    /// application, is atomic, and writes nothing; see contract-registry.json
    /// operation_registry.direct_conversation_admission_mappings.
    DirectConversationBindingInvalid,
    /// A Direct Conversation founding unit is not the closed caller-authored five-Event unit.
    /// Causes include a count other than five, wrong wire order, a missing peer or founder
    /// ak.member.state{join}, a missing ak.strand.create, a missing single-leaf Genesis or a
    /// sixth Event, a mixed actor/pair/profile/Realm, an unregistered predecessor reference, a
    /// scope_ref.realm_id that is not retype(events[0] event_id), a main_strand_id that is not
    /// retype(events[3] event_id), a founding_unit_digest that does not match the recomputed
    /// value, or any request field asserting a service-allocated identifier, reservation handle
    /// or materialization draft, or a genesis whose initial_join_rule, initial_discoverability
    /// or initial_history_access is not the create-locked closed, invite_only or since_join.
    /// Carried under failed_precondition on both the self and the peer path; the whole unit is
    /// rejected with zero writes. See zh/identity/contact-and-direct-conversation.md sections
    /// 5.5 and 6.1.
    DirectConversationFoundingUnitInvalid,
    /// The ak.self.events.command.submit.v1 active-profile invite guard rejected an
    /// ak.invite.create Event targeting a Direct Conversation. A pair-external candidate is
    /// classified earlier as direct_conversation_third_party_member_forbidden; the atomic
    /// founding peer join is not an invite. Realm invite links are restricted to ordinary
    /// Collaboration Realms by their independent admission contract. The rejection writes
    /// nothing; see contract-registry.json
    /// operation_registry.direct_conversation_admission_mappings and
    /// zh/sync/realm-invite-links.md.
    DirectConversationInviteForbidden,
    /// The ak.self.events.command.submit.v1 exact-two profile gate rejected a new write because
    /// the Direct Conversation binding or authoritative membership projection did not resolve to
    /// exactly two distinct principal participants. Existing stable conversations are returned
    /// read-only by ak.self.direct_conversation.read.resolve.v1 as suspended with blocker
    /// member_count_invalid, never as a write rejection. The rejection writes nothing; see
    /// contract-registry.json operation_registry.direct_conversation_admission_mappings.
    DirectConversationMemberCountInvalid,
    /// A second accepted Direct Conversation Realm was observed for the same pair_key while both
    /// carried apparently valid founder admission, five exact Events, five consecutive source
    /// StreamCommits and founding-authority evidence, indicating slot, cutover-fence or
    /// signature equivocation by a trusted current Station. Both Realms freeze new Message,
    /// membership, policy, MLS and binding writes and all evidence is retained; implementations
    /// MUST NOT pick a winner by Realm-token lexical order or arrival order, tombstone either
    /// Realm, or migrate history. See zh/identity/contact-and-direct-conversation.md §5.7.
    DirectConversationPairMaterializationConflict,
    /// The current governance Station's active ak.authority.direct_conversation_participant.v1
    /// evaluator rejected an Event-mapped allowlisted action because it could not establish
    /// every required immutable binding, exact participant, active membership,
    /// Realm/Strand/current scope-derived MLS group-and-epoch cross-binding, lifecycle,
    /// resource, directional Contact, device, or Agent input. The
    /// ak.self.events.command.submit.v1 rejection exposes only this non-enumerating reason and
    /// writes nothing. Encrypted Signal product actions use their own outer admission carrier
    /// and recipient policy, never this Event reason. Consent, created_by, a local projection
    /// row, Realm owner aggregation, or an arbitrary Event/current state cannot substitute; see
    /// contract-registry.json operation_registry.direct_conversation_admission_mappings.
    DirectConversationParticipantAuthorityDenied,
    /// The ak.self.events.command.submit.v1 technical-root phase-mask stage rejected an
    /// operational, grant, member-governance, policy, or terminal action outside the exact
    /// active Direct Conversation founding/materialization mask. Root owner aggregation cannot
    /// bypass participant authority or target the other participant. The rejection writes
    /// nothing; see contract-registry.json
    /// operation_registry.direct_conversation_admission_mappings.
    DirectConversationRootMaskViolation,
    /// The unique founding Station already closed its local (trust_domain_id, pair_key) founding
    /// slot with a different unit, so this unit is refused with zero writes. Carried under
    /// conflict. The caller MUST re-resolve the existing coordinates through
    /// ak.self.direct_conversation.read.resolve.v1 instead of authoring another unit; the
    /// service MUST NOT accept a second unit, degrade it to a partial acceptance or quarantine
    /// it. A byte-identical replay of the committed unit is not this code: it returns the same
    /// five byte-identical source StreamCommits without changing the fifth committed_at. See
    /// zh/identity/contact-and-direct-conversation.md section 5.5.
    DirectConversationSlotAlreadyCommitted,
    /// A Space create/update/parent/archive/restore/tombstone operation targeted a Realm
    /// carrying ak.profile.direct_conversation_realm.v1. Space containers are not permitted in
    /// this constrained Realm role.
    DirectConversationSpaceForbidden,
    /// The ak.self.events.command.submit.v1 profile terminal guard rejected ak.realm.tombstone
    /// against the canonical Direct Conversation Realm. DM coordinates are permanent and
    /// successor-free. Reversible archive/freeze and their reverse transitions remain subject to
    /// ordinary authority and do not match this reason. The rejection writes nothing; see
    /// zh/identity/contact-and-direct-conversation.md §8.1 and contract-registry.json
    /// operation_registry.direct_conversation_admission_mappings.
    DirectConversationTerminalForbidden,
    /// The ak.self.events.command.submit.v1 candidate-pair membership stage rejected an invite
    /// or join whose candidate ActorId was not one of the immutable Direct Conversation
    /// binding's two exact ActorIds. This reason has precedence over
    /// direct_conversation_invite_forbidden when both predicates match. Group expansion requires
    /// a new ordinary Collaboration Realm. The rejection writes nothing; see
    /// contract-registry.json operation_registry.direct_conversation_admission_mappings.
    DirectConversationThirdPartyMemberForbidden,
    /// Opaque failed_precondition sub-reason for direct-conversation resolution when the peer,
    /// either directional Contact head/scope, trust-domain binding, or no-create binding state
    /// cannot be disclosed. Consent is not queried. Requester-visible status, body and timing
    /// MUST NOT distinguish those causes; detail is holder-private audit only.
    DirectConversationUnavailable,
    /// A presigned blob URL was requested for a Realm-owned blob whose current effective asset
    /// policy does not explicitly set direct_download_allowed=true. Missing, unverifiable,
    /// non-effective, omitted, or false policy state all fail closed. The service MUST deny
    /// presign and require authenticated fetch or an authorized proxy path.
    DirectDownloadDisallowedPresignForbidden,
    /// The active Strand discussion track is absent or disabled. Reject message creation,
    /// revision, redaction and attached reaction addition or removal after visibility and
    /// authorization checks.
    DiscussionTrackDisabled,
    /// A backend media SDK supplied an SFrame / frame encryption key from a source other than
    /// the Arkret MLS exporter (label `ak.rtc.frame_key.v1`). Clients MUST reject and refuse to
    /// publish / subscribe media. Closes the attack where backend cloud key escrow could
    /// intercept ostensibly-E2EE media. See zh/crypto-media/media-service-binding.md §8.1.
    E2eeKeySourceUnauthorised,
    /// Sub-reason for schema_violation when an actor-supplied payload illegally carries
    /// `effective_scope` where the object schema reserves that name for a read-only materialized
    /// projection. Both surfaces are decided by schema: the create shape bans the member
    /// (event-payload.schema.json#/$defs/relation_create_object), and the update shape bans the
    /// `effective_scope` / `effective_scope.*` patch paths (#/$defs/relation_update_payload),
    /// registered in registry/reducer-managed-path-registry.json. The Event envelope instead
    /// requires producer-signed `scope_ref`; the receiver derives the scope from payload and
    /// frozen pre-state, verifies exact equality, and only then may copy it into the object's
    /// effective_scope projection. See zh/models/relation.md.
    EffectiveScopeReducerManaged,
    /// An outbound Applet, MIMI, or federation transfer would emit plaintext or derived content
    /// without the egress grant, data-class allowance, or destination policy required for that
    /// transfer. It also covers SSRF address-class denial: a server-side fetch whose resolved
    /// target (after redirect / Alt-Svc) hits a forbidden address class such as cloud metadata,
    /// internal, or loopback is rejected with this reason, for example MIMI proxy_download. The
    /// sender MUST reject the transfer before releasing content. See zh/sync/api-conventions.md
    /// §11.2 and zh/extensions/mimi-interop.md §11.
    EgressPolicyDenied,
    /// Server-side content search (ak.self.realm.content.read.search.v1) was invoked against an
    /// encrypted Realm, Direct Conversation, or Sidecar where the executing Station service
    /// identity is not currently authorized for plaintext search in the Realm's committed
    /// realm_settings.plaintext_visible_services. The service MUST perform zero plaintext
    /// indexing and deterministically reject with HTTP 403 capability_denied and this
    /// reason_code.
    EncryptedScopeServerSearchForbidden,
    /// Reject without state advancement. Endpoint authorization failure:
    /// endpoint_authorization_invalid. See device-key-directory.md section 1.2.
    EndpointAuthorizationInvalid,
    /// Reject without state advancement. Endpoint authorization failure:
    /// endpoint_delegation_parent_revoked. See device-key-directory.md section 1.2.
    EndpointDelegationParentRevoked,
    /// An encrypted authoring request references an epoch, group_state_event_id or
    /// key_access_revision that differs from the ready current MLS group. HTTP 409. After
    /// verifying and acquiring current local MLS state, the sender re-encrypts into a new
    /// request; an exact retry of the old request does not re-encrypt. If the current scope
    /// itself awaits a winning Commit, failed_precondition with epoch_update_required takes
    /// precedence. Historical accepted Event replay and peer committed replication use their
    /// accepted historical binding.
    EpochMismatch,
    /// The governor has a qualified scope-local key exclusion. An exposed leaf or an unfenced
    /// old admission remains, or the current winning epoch does not yet cover the membership
    /// exclusion revision. Pause this scope's new ciphertext until safe repair. A pure join or a
    /// pending personal backup cannot produce this reason. Endpoint authorization alone does not
    /// advance the revision. See zh/crypto-media/encryption-and-audit.md §2.4.1.
    EpochUpdateRequired,
    /// An event-branch single-hop erasure feedback receipt was submitted to a former or
    /// non-governing Station after governance handoff activation and was not accepted before
    /// freeze. Re-resolve the current governing Station via RealmAuthorityBundle and deliver the
    /// unchanged original signed receipt there.
    ErasureFeedbackOriginSuperseded,
    /// An Account Authority issuer-ledger mutation attempted to create a successor after
    /// `erasure_pending`. The state is terminal because erasure physically destroys data; the
    /// current-head transaction and every receiver MUST reject the successor and retain the
    /// terminal record. See zh/identity/account-lifecycle.md §3.
    ErasurePendingIsTerminal,
    /// Transport source, signer authorization or issuer participation for the exact trigger,
    /// subject and any claimed boundary is invalid. Freeze rejection before accepted receipt
    /// lookup.
    ErasureReceiptAuthorityInvalid,
    /// Receipt signature, trigger binding, inline evidence, mandatory custody lower bound,
    /// signed manifest or winner history is invalid, including competing empty proofs. Freeze
    /// rejection without accepting evidence or advancing propagation.
    ErasureReceiptProofInvalid,
    /// Sub-reason for failed_precondition on ak.gate.account.erasure_request.command.create.v1:
    /// the account already holds a live self-initiated erasure intent whose erasure_pending
    /// AccountStatusRecord has not yet been signed. The client MUST NOT submit a second distinct
    /// request; it either awaits the recorded intent or withdraws it inside the
    /// deployment-granted withdrawal window. Once the record is signed, requests fail at
    /// authentication with account_erased instead. See zh/identity/account-lifecycle.md section
    /// 8.1.
    ErasureRequestAlreadyPending,
    /// An authenticated erasure read grant expired. Recover once using the original holder key
    /// and request identity. Never submit a second application.
    ErasureStatusTokenExpired,
    /// Sub-reason for schema_violation when the carried event_id does not equal the value
    /// re-derived from the Event's own canonical content per zh/conformance/encoding.md section
    /// 4.0. Receivers MUST re-derive and compare before using event_id for deduplication,
    /// indexing, routing, idempotency or authorization, and MUST NOT report this as
    /// proof_invalid: the distinct code is what localises cross-implementation canonical-JSON
    /// divergence and what prevents a forged event_id from entering the duplicate_conflict
    /// quarantine path.
    EventIdDigestMismatch,
    /// Bridge / applet transaction failed because the external upstream service rate-limited the
    /// request, distinct from the local `rate_limited` (this service's own limit). Carried as a
    /// bridge_error error_code with error_class=rate_limit; the caller MAY retry after
    /// retry_after_ms. See zh/extensions/applet-schema.md §7.
    ExternalRateLimited,
    /// Media token exchange (ak.self.call.media_token.exchange.issue.v1) requested a `focus_id`
    /// different from the already-committed `ak.call.state.session_focus`. Token issuer MUST
    /// reject; clients MUST re-target the established focus rather than retrying with the
    /// original preference. See zh/crypto-media/media-service-binding.md §3 and §5.
    FocusMismatch,
    /// Client cannot use the committed `session_focus` (e.g. focus not in local
    /// `foci_preferred[]`, region restricted, capability mismatch). Client MAY fail closed
    /// without joining the call rather than silently degrading; clients MUST NOT pick a
    /// different focus to bypass `session_focus_no_split_brain`. See
    /// zh/crypto-media/media-service-binding.md §5.
    FocusUnavailableForClient,
    /// The FoundingDeviceDescriptor, authorize payload, device/HPKE digests, algorithms or root
    /// creation transcript are not byte-for-byte consistent.
    FoundingDeviceCommitmentMismatch,
    /// External applicant-facing generic join gate failure. Wire response MUST NOT reveal
    /// whether a claim was absent, revoked, issuer-unreachable, parent-membership-missing, or
    /// challenge-invalid; detailed diagnostics are audit/reviewer-only. See
    /// zh/governance/join-policy.md §5.
    GateCheckFailed,
    /// An MLS Commit's mls_governance_binding GroupContext extension does not match the accepted
    /// key-access state, Event payload or active epoch chain: scope/base/epoch fields disagree,
    /// the unsigned monotonic key_access_revision counter differs from the Station's accepted
    /// key-access revision, or extension bytes differ from the Event payload. The receiver MUST
    /// reject the Commit - and, on a federation push, the batch - rather than advance an epoch
    /// under a forged or stale binding. See zh/crypto-media/encryption-and-audit.md §2.5.
    GovernanceBindingMismatch,
    /// Session-grant rotation targeted a grant that was already single-use consumed (rotated).
    /// Treated as a credential-compromise signal; the rotation chain MUST be atomically revoked.
    /// See account-lifecycle §4.1.
    GrantAlreadyConsumed,
    /// The requested grant exceeds the issuer authority proven at the admission cut. Static
    /// action or resource schema errors use schema_violation without this reason.
    GrantExceedsIssuerAuthority,
    /// A ak.capability.relinquish named a grant whose subject is not the actor. Relinquish is
    /// subject-only precisely so it needs no revoke capability; allowing any other actor would
    /// turn it into an unauthorized revocation. The authority-root current state is not a grant
    /// and can never be a relinquish target. The rejection MUST NOT disclose whether the target
    /// exists.
    GrantRelinquishNotSubject,
    /// A capability grant's normalized effective validity window is empty: effective_not_before
    /// &gt;= effective_expires_at after intersecting its temporal constraints. Reducer MUST
    /// reject the grant. See zh/authz/capabilities.md §6.1.
    GrantValidityWindowEmpty,
    /// A restricted HandleClaim status view was presented as status=verified while its immutable
    /// claim core omitted or invalidated the required holder_acceptance proof over the exact
    /// claim_digest (including claim.subject_account_id, claim.handle and claim.audience).
    /// Verifiers MUST reject the entire status view: it MUST NOT enter the verified candidate
    /// set, be displayed as verified, or drive grant conditions, roster strong attribution or
    /// AccountId targeting. This closes issuer-unilateral impersonation within the issuer's
    /// audience. See zh/identity/identity-handles.md §6.
    HandleHolderAcceptanceMissing,
    /// Handle registration collided with the same authority-local handle-namespace UTS #39
    /// skeleton index or failed the authority's declared Highly Restrictive registration policy.
    /// This is registration policy, not canonical equality; the skeleton never enters wire or
    /// proof bytes. See zh/identity/identity-handles.md §17.
    HandleHomographForbidden,
    /// Frozen registration-time or Event accepted-at DID evidence could not be replayed. The
    /// verifier never substitutes current DID state.
    HistoricalDidEvidenceInvalid,
    /// The requested Event range, backfill window, or preview field is not visible to the caller
    /// under the target Event's T0 history_access and the current safety policy. Non-enumerating
    /// surfaces MAY map this to not_found. See zh/governance/history-visibility.md.
    HistoryNotVisible,
    /// A local HLC allocator reached ffff without an advance of the physical clock. No signed
    /// bytes may be emitted with a wrapped counter.
    HlcLogicalOverflow,
    /// A per-delivery RFC 9421 HTTP Message Signature failed verification; the Content-Digest
    /// header profile, exact-content digest, or canonical-JSON wire check failed; or source_id
    /// disagreed with the Source-Service-ID header / signature transcript. Applies to Applet
    /// transaction push and to MIMI provider-to-provider writes (zh/extensions/mimi-interop.md
    /// §5). See zh/extensions/applet-integration.md §7.3.1.
    HttpSignatureInvalid,
    /// A service-to-service request that MUST carry a per-delivery RFC 9421 HTTP Message
    /// Signature presented only Authorization: Bearer with no Signature. Applies to Applet
    /// transaction push in both directions (node-&gt;Applet and app/bridge-&gt;arkret edge
    /// inbound) and to MIMI provider-to-provider writes (zh/extensions/mimi-interop.md §5). See
    /// zh/extensions/applet-integration.md §7.3.1.
    HttpSignatureRequired,
    /// The sole missing explicit owned-Agent content grant can be supplied by the controller
    /// while all other current gates are satisfied. The top-level service error is HTTP403
    /// claim_required; RFC9457 direct extensions carry reason_code=human_approval_required and
    /// an opaque approval_request_handle. The identifier is correlation only, not a bearer,
    /// authority source or private-intent lookup. The controller supplies an accepted
    /// capability/delegation Event and the runtime retries with signed accepted Event
    /// references. No CAPTCHA, OTP, browser challenge or independent approval permission system
    /// is introduced. See zh/authz/owned-agent-authority.md section 2.
    HumanApprovalRequired,
    /// Service refused to issue ICE configuration for this call or participant.
    IceConfigDenied,
    /// The exact Principal Control Realm genesis for this provisional identity has already been
    /// accepted and MUST NOT be abandoned. The Account Authority checks the frozen identity
    /// creation operation and durable PCR submission/result evidence. An uncertain dispatch is
    /// not evidence of non-acceptance. Return the stable terminal result without creating an
    /// orphan anchor tombstone, suppressing the checkpoint or releasing the lease. Established
    /// identities use the account deletion / erasure path. See zh/identity/key-management.md
    /// §5.0.2.
    IdentityCreationAlreadyAccepted,
    /// Registration failed_precondition (409): missing or expired execution lease before freeze,
    /// lease identity mismatch, stale fence or displaced holder. Expiry alone does not
    /// invalidate a frozen reservation.
    IdentityCreationLeaseFenced,
    /// Submitted method_history_evidence fails independent verification: broken
    /// inception/current hash chain, SCID mismatch, invalid controller proof, unmet witness
    /// threshold, or stale evidence. An Applet-managed principal MUST carry a complete
    /// webvh_log; did:web snapshots, did:key expansion and service attestation are not
    /// substitutes. See zh/extensions/applet-integration.md.
    IdentityMethodEvidenceInvalid,
    /// The InitialSessionGrantRequest digest, device id, audience, scope ceiling, or RFC 7638
    /// thumbprint does not match the frozen registration and handoff holder binding.
    InitialSessionRequestMismatch,
    /// Reason on 400 invalid_request for an unknown or expired page token, a different endpoint
    /// authorization instance or a selection outside the frozen page. Zero writes. See
    /// client-sync.md §10.1.
    InvalidAckToken,
    /// Bytes are not valid Arkret canonical JSON (sorted keys, integer-only numbers, escape
    /// rules per encoding.md §1).
    InvalidCanonicalJson,
    /// Generic encoding violation (HLC format, UUIDv7 format, base64url alphabet, etc.) not
    /// otherwise classified.
    InvalidEncoding,
    /// Realm membership admission rejects an illegal FSM edge with failed_precondition and zero
    /// writes; see models/common-fields.md section 4.5.
    InvalidMembershipTransition,
    /// An Invite state transition is rejected because the target Invite is already in a terminal
    /// flow state (`accepted` / `rejected` / `revoked` / `expired`). Note the Invite `state` is
    /// the invite flow axis (not the generic object lifecycle axis); see
    /// zh/models/governance-objects.md §5.3.
    InviteAlreadyTerminal,
    /// The invitee account carried by an ak.invite.accept / cancel / revoke payload and the
    /// invite_directed_invitee record stored for that InviteId are not both absent and not both
    /// present and byte-equal. It closes both directions of zh/models/governance-objects.md
    /// section 5.3: a third-party Invite cannot release another account's directed slot with a
    /// forged invitee, and a directed Invite cannot hold its slot forever by omitting the field.
    InviteDirectedInviteeMismatch,
    /// Sub-reason for failed_precondition when ak.invite.create targets an account whose Realm
    /// live-target slot invite_live_target is already claimed by another live directed Invite.
    /// The Event is not accepted, enters no canonical history and derives no current state
    /// write; the closed top-level Problem extensions is
    /// InviteLiveTargetOccupiedProblemExtensions carrying the occupying invite_id and
    /// create_event_id. See zh/models/governance-objects.md section 5.3.
    InviteLiveTargetOccupied,
    /// Sub-reason for a schema_violation on the join_policy component of
    /// ak.realm.settings.update where gates[] contains duplicate gate_id values. gate_id MUST be
    /// stable and unique within the policy so that audit refs in
    /// ak.member.state{gate_proofs[gate_id=â€¦]} are unambiguous. Wire response uses
    /// code=schema_violation with reason_code=join_policy_duplicate_gate_id. See
    /// zh/governance/join-policy.md §3.1.
    JoinPolicyDuplicateGateId,
    /// Realm settings fields `join_rule` and `policy_components.join_policy` declare conflicting
    /// join modes (e.g., `restricted` with no gate configuration, or `knock_restricted` with
    /// all-auto gates degrading to `restricted`). See zh/governance/join-policy.md §2.
    JoinRulePolicyMismatch,
    /// JSON body cannot be parsed.
    JsonInvalid,
    /// Station device/key surface received a `ak.keys.backups.*` request body that does not
    /// validate as `ak.schema.key_backup.v1`. Wire backups MUST carry the dedicated key-backup
    /// envelope with `series_id` and `series_sequence`; client-local secret-storage envelopes
    /// are not accepted on wire endpoints. See zh/crypto-media/device-trust-and-recovery.md §3.
    KeyBackupWireSchemaRequired,
    /// An MLS KeyPackage claim/consume/revoke operation targeted a KeyPackage that has already
    /// been consumed by a Welcome.
    KeypackageAlreadyConsumed,
    /// Internal server-side audit reason recorded when an MLS KeyPackage claim exceeds the
    /// per-(requester_id, target_principal_id) rate limit. The outward response MUST stay
    /// anti-enumeration (generic `claim_failed` or rate-limited envelope) and MUST NOT leak
    /// target existence; this reason is the canonical audit-log token only. See
    /// zh/conformance/scalability-constraints.md §6 and zh/crypto-media/mls-keypackage-claim.md.
    KeypackageClaimRateLimited,
    /// A reusable last-resort KeyPackage was revoked because its expires_at deadline elapsed. It
    /// MUST NOT be returned by a later claim. This is a revocation reason, not a KeyPackage
    /// lifecycle state. See zh/crypto-media/encryption-and-audit.md §2.6.2.
    KeypackageExpired,
    /// A reusable last-resort KeyPackage was revoked because its holder came online and rotated
    /// it to fresh init / encryption key material. This is a revocation reason, not a KeyPackage
    /// lifecycle state. See zh/crypto-media/encryption-and-audit.md §2.6.2.
    KeypackageRotated,
    /// The referenced MLS KeyPackage is unknown, expired, revoked, or not visible to the caller
    /// under the active claim policy.
    KeypackageUnknown,
    /// The unconsumed claim has a static coordinate mismatch, a negative terminal or a
    /// contradictory winning Welcome binding. Quarantine the intent without authorizing key
    /// disposal.
    KeypackageWelcomeBindingMismatch,
    /// The eligible unconsumed claim has matching static coordinates and no negative terminal
    /// but no winning Welcome binding yet. Preserve the signed intent for deferred retry.
    KeypackageWelcomeBindingPending,
    /// A KeyPackage claim requested a last-resort fallback from a server that does not advertise
    /// `ak.feature.mls_last_resort_keypackage.v1`. The server MUST continue to fail closed on an
    /// empty single-use pool and MUST NOT return a `last_resort_only=true` package. See
    /// zh/crypto-media/encryption-and-audit.md §2.6.2.
    LastResortNotSupported,
    /// An attempt to reuse a last-resort KeyPackage outside its `intended_scope` Realm-scoped
    /// last-resort pool. Servers MUST reject. See zh/crypto-media/encryption-and-audit.md
    /// §2.6.2.
    LastResortRealmAffinityViolation,
    /// A holder that joined groups via a last-resort KeyPackage came online but has not rotated
    /// the package and performed the required group self-updates. Those updates do not
    /// retroactively restore old Welcome confidentiality. See
    /// zh/crypto-media/encryption-and-audit.md §2.6.2.
    LastResortRotationRequired,
    /// Requested operation targets a blob / object currently under legal hold.
    /// ak.self.blob.command.presign.v1 / ak.blob.delete / redaction-equivalent operations MUST
    /// be rejected with this code; legal hold takes precedence over capability and TTL. See
    /// zh/crypto-media/media-and-blob.md §5.4.4.1.
    LegalHoldActive,
    /// A semantic protocol limit was exceeded even though the request body itself may be
    /// well-formed, such as a bounded recurrence expansion that cannot be returned within the v1
    /// maximum result count.
    LimitExceeded,
    /// Call connection or capture media negotiation exceeded the registered timeout.
    MediaNegotiationTimeout,
    /// Caller lacks permission to create, join, answer, or modify the media session.
    MediaPermissionDenied,
    /// An SFU / MCU attempted to negotiate plaintext-decrypting media role without a matching
    /// Realm policy plaintext_visible_services[] entry whose data_classes[] contains
    /// media_plaintext, OR without the active media key-access revision covering
    /// media_service_decryption_allowed=true. Free-text purposes do not grant authority. MUST be
    /// rejected; the SFU may still act as opaque RTP relay. See
    /// zh/crypto-media/media-service-binding.md §8.2.
    MediaPlaintextServiceNotAuthorised,
    /// A client attempted to join a call where media_service_decryption_allowed=true without
    /// first displaying the required prominent plaintext-service warning and obtaining explicit
    /// second confirmation. The client MUST reject the join before releasing a token or media
    /// key. See zh/crypto-media/media-service-binding.md §8.2.
    MediaPlaintextWarningRequired,
    /// A media token / focus join was presented but the current MLS epoch governance binding
    /// does not cover the `realm_settings.media_service` binding the token relies on (token
    /// issuer trust-root sealing is unverifiable). The verifier MUST fail closed instead of
    /// trusting an uncovered media binding. See zh/crypto-media/media-service-binding.md §2.1.
    MediaServiceBindingUncovered,
    /// `realm_settings.media_service` is missing the required non-empty `foci[]` list. Services
    /// MUST reject payloads that do not declare explicit media foci and MUST NOT infer a focus
    /// from unrelated endpoint fields. See zh/crypto-media/media-service-binding.md §2.
    MediaServiceFociRequired,
    /// The MemberIdentity object carried by ak.member.identity.update failed proof validation:
    /// proof.payload_digest does not equal the sha256 of the proof-less MemberIdentity RFC 8785
    /// JCS canonical bytes, the signature does not verify under proof.verification_method, or
    /// the method is not controlled by the disclosed subject_actor_id. The event MUST NOT be
    /// promoted to a verified display identity. See zh/sync/client-sync.md §8.1.
    MemberIdentityProofInvalid,
    /// The signed expected_commit_id does not match the locked revision of the member identity
    /// row.
    MemberIdentityStateMismatch,
    /// An ak.member.identity_update plaintext segment key or structure violates the closed
    /// member-identity.schema.json segment contract.
    MemberIdentityUnknownSegment,
    /// The path exists but the HTTP method is not supported.
    MethodNotAllowed,
    /// Counterparty declared a MIMI Internet-Draft version not supported by this interop
    /// profile. Facade MUST reject instead of guessing a nearby draft shape. See
    /// zh/extensions/mimi-interop.md §4.1.
    MimiDraftUnsupported,
    /// The MIMI payload crosses the E2EE boundary without being marked.
    MimiE2eeBoundaryUnmarked,
    /// A MIMI facade found a governance binding, but its authenticated GroupInfo/GroupContext
    /// group id, room-binding group id, group id derived from current accepted
    /// MlsGroupValue.effective_scope, fixed binding fields, provider DID or target Realm/Strand
    /// do not agree. Receiver MUST quarantine or reject with zero projection writes. See
    /// zh/extensions/mimi-interop.md §4.1.
    MimiGovernanceBindingMismatch,
    /// A MIMI facade attempted to project room state, groupInfo, key material, or message data
    /// into a Arkret Realm without a verifiable Arkret MLS governance binding. Receiver MUST
    /// quarantine or reject fail-closed instead of accepting unauthenticated MIMI state as Realm
    /// authority. See zh/extensions/mimi-interop.md §4.
    MimiGovernanceBindingMissing,
    /// The current accepted MIMI room binding has local_provider_role=observer during
    /// ak.peer.mimi.message.command.submit.v1. The registered observer_role_guard rejects the
    /// whole request before Event construction, persistence, receipt or fanout, with zero write
    /// effect. Producer path: contract-registry.json operation_registry admission_guards. See
    /// zh/extensions/mimi-interop.md §7.
    MimiObserverWriteForbidden,
    /// A MIMI room policy component does not match the accepted Arkret ak.realm.settings.update
    /// revision. Facade MUST reject the update until a fresh policy projection is available. See
    /// zh/extensions/mimi-interop.md §4.1.
    MimiPolicyRevisionMismatch,
    /// The caller-authored room binding Event is missing, unexpected, semantically inconsistent,
    /// or does not exactly bind the authenticated MIMI room update. These pre-admission causes
    /// deliberately share one outward envelope; the precise reason is audit-only.
    MimiRoomBindingEventInvalid,
    /// A structurally valid ak.mimi.room_binding Event carries migration fields on another
    /// transition, its committed Event/StreamCommit lineage is not the same-room adjacent
    /// accepted-&gt;migrating current source, its asserted topology conflicts with the selected
    /// outcome, or its target MLS group conflicts with current accepted authenticated public
    /// state. Authority Event admission MUST reject with zero durable effects; missing or
    /// unpaired fields fail schema_violation first. See zh/extensions/mimi-interop.md §4.2.
    MimiRoomBindingMigrationProofInvalid,
    /// A ak.mimi.room_binding Event declared a payload.status value that is not a legal
    /// transition from the binding's current status (including an illegal initial status or any
    /// write after the terminal revoked state). Reducer MUST reject; the room binding status
    /// lifecycle is defined in zh/extensions/mimi-interop.md §4.2.
    MimiRoomBindingStatusTransitionInvalid,
    /// Incoming MIMI room state uses lifecycle, membership, policy, or extension shape not
    /// supported by the declared Arkret MIMI interop profile. Facade MUST reject or require a
    /// newer profile. See zh/extensions/mimi-interop.md §4.1.
    MimiRoomStateIncompatible,
    /// Sub-reason for failed_precondition when an Event would deactivate, replace or re-run the
    /// accepted ak.mls.genesis of an already activated Realm or Sidecar scope. Activation is a
    /// one-way transition. See zh/models/realm-and-space.md section 2.5.1.
    MlsActivationIrreversible,
    /// Sub-reason for failed_precondition when a Strand, Message or Blob content or metadata
    /// write, or a plaintext ak.rsvp.set entry.response, is submitted to a scope whose
    /// ak.mls.genesis is already accepted. Never reused for the opposite pre-genesis
    /// encrypted_response rejection. See zh/models/realm-and-space.md section 2.5.1,
    /// zh/models/calendar-event.md section 8.2 and zh/crypto-media/encryption-and-audit.md.
    MlsActivationRequired,
    /// A decrypting media service token request, join, media admission, or capture Start found
    /// an applicable MLS coverage barrier unsatisfied: either an activated parent-scope chat MLS
    /// group has not yet covered its current key_access_revision, or (outside exact
    /// creator-endpoint voluntary first-leg token bootstrap on a ringing never-admitted Call)
    /// the Call-dedicated MLS group {kind:'call',parent_scope,call_id} is not yet created on
    /// token/join or has not yet covered its current call_key_access_revision (for capture
    /// Start, a confirmed uncreated Call group fails with failed_precondition while lagging
    /// coverage on either applicable axis fails with mls_governance_binding_stale). Neither
    /// axis's coverage proves the other. Media policy fields such as
    /// media_service_decryption_allowed and plaintext_visible_services are authorized from the
    /// current accepted policy projection and never advance key_access_revision. Receivers MUST
    /// refuse to act until winning Commits cover all applicable revisions. See
    /// zh/crypto-media/media-service-binding.md §3/§8.2, zh/crypto-media/call-state.md §5,
    /// and zh/crypto-media/encryption-and-audit.md §2.4.1.
    MlsGovernanceBindingStale,
    /// A visible eligible knock or non-MLS join cannot use a grant.
    MlsJoinGrantNotApplicable,
    /// A visible eligible join now requires a signed MLS grant. Repeat recovery checks and
    /// confirmation before signing again.
    MlsJoinGrantRequired,
    /// Committed moderation control evidence is internally inconsistent or cannot be verified;
    /// downstream decisions depending on it fail closed until a complete valid state is
    /// available.
    ModerationControlSplit,
    /// The referenced moderation state cannot be verified as a complete valid projection. Read,
    /// write, and distribute paths MUST fail closed. See zh/governance/content-moderation.md.
    ModerationStateConflict,
    /// The operation is registered but this deployment has not implemented the endpoint or
    /// binding.
    NotImplemented,
    /// The actor is not a joined Realm member for the evaluated action. Where revealing
    /// membership is forbidden, the endpoint uses its ordinary opaque refusal.
    NotMember,
    /// Sub-reason for schema_violation when a create Event carries an object identifier in its
    /// payload for an object kind whose id MUST be derived from the create Event's event_id.
    /// Create payloads MUST omit the id; the reducer materialises it by retyping the complete
    /// event-derived EventId token. See zh/models/common-fields.md.
    ObjectIdNotEventDerived,
    /// Sentinel value indicating an item or decision succeeded with no further reason.
    Ok,
    /// A WebSocket open frame lacks the required exact operation_id.
    OperationSelectorRequired,
    /// Recovery-session `rejection_reason_code` value: an operator / admin surface explicitly
    /// rejected the session. Closed value set defined in
    /// artifacts/schemas/recovery-session.schema.json; completion ownership is defined in
    /// zh/identity/security-transactions.md §2.
    OperatorRejected,
    /// The referenced organization registration challenge is unknown, expired, already consumed
    /// without an exact successful-replay ledger match, or its purpose / audience / origin /
    /// trust_domain / local_admin_subject / requested_scopes binding does not match the
    /// submitted request. On first success the registry atomically records (challenge_id,
    /// canonical_request_digest, outcome): a byte-identical retry returns that outcome, while
    /// the same challenge with a different digest fails here rather than authorising a second
    /// intent.
    OrganizationRegistrationChallengeInvalid,
    /// The method-native control proof fails verification, was produced under a different
    /// signing context, does not bind the submitted challenge / organization / version_id, or
    /// its signer is not in the organization DID's control relationship at the pinned version.
    /// Resolvability of the DID is never accepted in place of this proof.
    OrganizationRegistrationControlProofInvalid,
    /// proof_kind=governance_quorum but fewer than min_signature_count distinct valid governance
    /// signatures were supplied, or two signatures resolve to the same verification method. JSON
    /// Schema cannot compare the array length against the declared threshold, so the receiver
    /// enforces it and fails closed rather than accepting a partial quorum.
    OrganizationRegistrationQuorumNotMet,
    /// The local organization binding generation is revoked, which is terminal. This also covers
    /// an older generation atomically terminated with reason
    /// organization_registration_superseded when a new current generation was opened. Refresh
    /// MUST NOT revive it, and a receipt from it MUST NOT authorize after the current-generation
    /// pointer advances: a binding withdrawn locally, superseded by changed admin/scopes, or
    /// forced to revoked because the external DID was deactivated can only be replaced by a
    /// fresh registration with a new challenge and proof.
    OrganizationRegistrationRevoked,
    /// The organization binding is stale â€” the pinned version no longer reflects current
    /// control after a controller rotation, or the receipt has passed expires_at â€” and
    /// the attempted operation is on a high-risk path. Low-risk reads may still proceed;
    /// high-risk paths MUST fail closed until a successful refresh, so that one first-time proof
    /// cannot authorise the relationship indefinitely.
    OrganizationRegistrationStale,
    /// A higher-priority outgoing contact request is active.
    OutgoingHigherPriorityRequestActive,
    /// A parameter value is syntactically or semantically invalid.
    ParamInvalid,
    /// A required parameter is missing.
    ParamMissing,
    /// A `ak.call.state` participant's `participant_binding` failed one of: (a) issuer_kid
    /// resolution against current `realm_settings.media_service.service_id`; (b) field
    /// consistency with the participant entry (`realm_id` / `call_id` / `focus_id` / `actor_id`
    /// / `device_id` / `participant_id`); (c) both Event `created_at` and covering
    /// `committed_at` strictly before `expires_at` on admission or replacement; (d) signature
    /// verification. Reducer MUST `failed_precondition`. See zh/crypto-media/call-state.md §4.1.
    ParticipantBindingInvalid,
    /// Backend (LiveKit / SFU / etc.) signalled `ParticipantConnected` with a `participant_id`
    /// that has no matching value in the accepted call roster effective authority-ordered keyed
    /// set (or matches a value whose `participant_binding` fails verification). Client MUST
    /// refuse to establish media streams for that participant â€” this closes the attack
    /// where a compromised backend tries to inject unauthorized participants into the
    /// conference. See zh/crypto-media/media-service-binding.md §7.
    ParticipantIdUnrecognised,
    /// A single payload.patch contains parent/child writes, duplicate target paths,
    /// selector-affecting writes, or another multi-path combination that cannot be applied as
    /// one deterministic atomic Event. Reducer MUST reject the whole patch rather than partially
    /// applying paths. See zh/models/event-and-patch.md §4.3.1.
    PatchAtomicConflict,
    /// An `ak.schema.patch.v1` patch path violates the ABNF grammar in
    /// zh/models/event-and-patch.md §4.2.1 (malformed identifier, quoted identifier, selector
    /// or numeric-index form, path &gt; 1024 bytes, or nesting &gt; 16 segments). Parser MUST
    /// NOT attempt fallback recovery; reducer rejects with this reason.
    PatchPathInvalid,
    /// An `ak.schema.patch.v1` patch path addresses a field the generic update surface does not
    /// own. The normative per-object path set is registry/reducer-managed-path-registry.json
    /// (universal minimum set plus per-object-kind additions, minus the named View `state`
    /// exemption); the description here is not the criterion and MUST NOT be read as one. The
    /// forbidden path and every dotted descendant of it are rejected together. See
    /// zh/models/event-and-patch.md §4.2.5.
    PatchPathReducerManaged,
    /// An `ak.schema.patch.v1` `$op="unset"` addressed a redactable content-carrier slot. The
    /// normative path set is registry/redactable-field-registry.json (Message content pairs;
    /// Strand Description and synthesis content pairs) plus any Realm-schema field marked
    /// `redactable: true`; the description here is not the criterion. Absence of a content slot
    /// on the materialized object is reserved for `never authored` and `cleared by redaction`,
    /// so an ordinary update MUST NOT remove it. This is a slot-existence rule, not a capability
    /// boundary: `$op="set"` on the same path is ordinary authoring and MUST be accepted even
    /// when the new value carries an empty body, and no patch op can reproduce the whole-object,
    /// terminal, audit-committed effect of redaction. `metadata`, `encrypted_metadata`,
    /// `metadata.title`, `metadata.summary` and paths under `metadata.fields` are NOT covered
    /// and MUST accept `$op="unset"`. See zh/models/event-and-patch.md §4.2.4.
    PatchUnsetRedactableField,
    /// The local verifier recomputed a different digest for the ciphertext bytes before
    /// attempting decryption.
    PayloadDigestMismatch,
    /// The deterministic Principal Control Realm already has a different authoritative genesis
    /// unit. The receiver MUST perform zero writes and MUST NOT replace the accepted founding
    /// device.
    PcrGenesisConflict,
    /// The closed ordered pair is not exactly one root-signed ak.realm.create followed by one
    /// founding-device-signed ak.device.authorize, or atomic validation failed. No partial write
    /// is permitted.
    PcrGenesisUnitInvalid,
    /// Sub-reason for failed_precondition when the target is absent from the pin_scope roster
    /// immediately before ak.pin.reorder in authority Commit order. The rejected reorder leaves
    /// the current roster and revision unchanged. See zh/models/pins.md section 4.
    PinTargetNotPinned,
    /// A Realm, organization, account, holder-disclosure, agent, or deployment policy explicitly
    /// denied the requested operation after syntactic validation and authentication succeeded.
    /// Use a narrower code when a more specific registry entry applies.
    PolicyDenied,
    /// A ak.realm.settings.update update skipped one or more monotonic policy_revision values.
    /// Reducer MUST reject instead of accepting a discontinuous policy_components revision.
    PolicyRevisionGap,
    /// A reducer rejected a Realm policy update because policy_revision is older than the
    /// current accepted revision.
    PolicyRevisionRollback,
    /// The Realm policy authorizing capture was revoked while the capture lifecycle was active.
    PolicyRevoked,
    /// A realm-level policy refuses the requested write or fanout (read-receipts §2.5:
    /// ak.receipt.read drops when disclosure='disabled'; retry_after_ms is null because retry
    /// will not change the outcome).
    PolicyViolation,
    /// Sub-reason for failed_precondition when a plaintext poll vote (create, revise, or own
    /// redact) is submitted after an active ak.poll.close or after process_monotonic_utc_ms &gt;
    /// p_0_poll.closes_at. See zh/models/content-types.md §4.9.
    PollAlreadyClosed,
    /// Sub-reason for capability_denied when the full actor identity of a plaintext
    /// ak.poll.close differs from the original poll creator. See zh/models/content-types.md
    /// §4.9.
    PollCloseNotCreator,
    /// Sub-reason for failed_precondition when ak.redaction targets an ak:event:&lt;id&gt; whose
    /// kind is ak.poll.close. See zh/models/event-and-patch.md §4.2.4 and
    /// zh/models/content-types.md §4.9.
    PollCloseRedactionForbidden,
    /// Sub-reason for failed_precondition when a plaintext ak.message.revise attempts to modify
    /// any byte of the original ak.content.poll block frozen at p_0. See
    /// zh/models/content-types.md §4.9.
    PollImmutableFieldModified,
    /// A ak.self.blob.command.presign.v1 bearer URL was presented outside its nbf / exp window
    /// or after its nonce was revoked. Wire response remains non-enumerating not_found where
    /// required; audit logs may record this reason. See zh/crypto-media/media-and-blob.md §5.4.
    PresignExpired,
    /// A ak.self.blob.command.presign.v1 bearer envelope is syntactically invalid, has an
    /// unrecognised scheme, fails signature verification, mixes with Authorization header auth,
    /// or otherwise cannot be validated. Wire response remains non-enumerating not_found where
    /// required; audit logs may record this reason. See zh/crypto-media/media-and-blob.md §5.4.
    PresignInvalid,
    /// A ak.self.blob.command.presign.v1 envelope scope does not match the requested blob_ref,
    /// method, byte range, purpose, Realm, issuer trust state, or current blob visibility. Wire
    /// response remains non-enumerating not_found where required; audit logs may record this
    /// reason. See zh/crypto-media/media-and-blob.md §5.4.
    PresignScopeMismatch,
    /// An ak.strand.tracks.update patch attempted to disable or remove the current primary track
    /// without atomically transferring primary status to another active track. Carried under
    /// failed_precondition; the patch is rejected atomically. See
    /// zh/models/strand-and-message.md section 4.7.
    PrimaryTrackRequired,
    /// A Realm claiming ak.profile.principal_control_realm.v1 received a collaboration / media /
    /// content event kind outside its allowlist-only control-plane event policy. Reducers MUST
    /// reject instead of treating the Realm as ordinary collaboration history. See
    /// zh/models/realm-and-space.md §2.8.1 and
    /// artifacts/profiles/conformance-profiles.json#profile_requirements.
    PrincipalControlEventKindForbidden,
    /// The account status checkpoint contains a deactivation for the exact AccountId acting as
    /// actor, subject, issuer, recipient, or device owner. New device/session grants, KeyPackage
    /// operations, capability delegation, membership writes targeting that account, push routes,
    /// and to-device enqueue MUST fail closed. See zh/identity/account-lifecycle.md §7.1 and
    /// the federation propagation rules of zh/identity/account-lifecycle.md §7.
    PrincipalDeactivated,
    /// The referenced principal DID or account principal is unknown or not visible to the caller.
    PrincipalUnknown,
    /// The target blob is actor_private / private attachment material and MUST NOT be exposed
    /// through a bearer presign URL. It remains fetchable only through header-authenticated
    /// actor-bound access. See zh/crypto-media/media-and-blob.md §5.4.4.1.
    PrivateAttachment,
    /// Per-actor outcome of ak.self.actor_profile.read.resolve.v1. Unknown actor, actor without
    /// an accepted global profile, actor that is not an effective joined member of the request
    /// realm_id, and a caller not authorized for that actor MUST all report this single value,
    /// so the only outward carrier for PCR-resident ak.actor_profile.create /
    /// ak.actor_profile.update cannot be used to probe membership or account existence. See
    /// zh/discovery/profiles-presence.md §2.3.
    ProfileUnavailable,
    /// Projection cannot be materialized because of missing reducer inputs, decryption_pending
    /// epochs, or out-of-window backfill.
    ProjectionIncomplete,
    /// Recovery-session `rejection_reason_code` value: proof verification failures reached the
    /// server-side policy limit, so the session transitioned to `rejected`. Closed value set
    /// defined in artifacts/schemas/recovery-session.schema.json; completion ownership is
    /// defined in zh/identity/security-transactions.md §2.
    ProofFailed,
    /// Holder or controller proof verification failed. Only the registered recovery completion
    /// grant outcome for expired frozen proof after excluding accepted and pending results uses
    /// unauthenticated and reauthenticate_or_recover.
    ProofInvalid,
    /// The push gateway or downstream push provider could not be reached or is unavailable for
    /// this route.
    PushGatewayUnreachable,
    /// Per-device rejection reason in ak.edge.push.command.notify.v1: the notification exceeds
    /// the push profile, provider, or deployment size limit. Target-level, so the gateway MUST
    /// expand it into one same-reason rejected outcome per input device. Terminal until the
    /// caller shrinks the payload; MUST NOT carry retry_after_ms. See
    /// zh/discovery/push-notifications.md §5.2.
    PushPayloadTooLarge,
    /// A private push route Event cannot replace the authenticated registration or
    /// unregistration operation. Require explicit caller intent.
    PushRouteInlineRegistrationRequired,
    /// A `ak.device.push_route` registration would exceed the v1 wire limit of 16 active
    /// push_route entries per `(recipient_id, principal_id, device_id)`. The server MUST reject
    /// the new registration. See zh/crypto-media/device-lifecycle.md §5.6.2 and
    /// zh/conformance/scalability-constraints.md §6.1.
    PushRouteLimitExceeded,
    /// Internal audit reason recorded when push-route registration / rotation writes for a
    /// `(recipient_id, principal_id, device_id)` exceed the default rate (8 writes per 60s). The
    /// outward response uses a generic rate-limited envelope; this reason is for server-side
    /// abuse detection only. See zh/crypto-media/device-lifecycle.md §5.6.2 and
    /// zh/conformance/scalability-constraints.md §6.1.
    PushRouteRegistrationRateLimited,
    /// Per-device rejection reason in ak.edge.push.command.notify.v1: the push target is unknown
    /// or no longer visible. Target-level, so the gateway MUST expand it into one same-reason
    /// rejected outcome per input device. Terminal; not caller-retryable and MUST NOT carry
    /// retry_after_ms. See zh/discovery/push-notifications.md §5.2.
    PushTargetUnknown,
    /// The supplied push token is malformed, fails provider validation, or is not bound to the
    /// authenticated principal/device.
    PushTokenInvalid,
    /// Per-installation rejection reason in ak.edge.push.command.notify.v1. No current
    /// registration matches (push_target_id, registration_id) for the authenticated source. The
    /// caller SHOULD remove only this exact installation and MUST preserve any successor. The
    /// response never returns push_key. See zh/discovery/push-notifications.md §5.2.
    PushTokenUnknown,
    /// The submitted item or operation result was quarantined by moderation, abuse, fork,
    /// policy, or risk handling and is not accepted as ordinary visible state.
    Quarantine,
    /// Item was placed in quarantine pending operator decision (state_conflict_resolution); not
    /// finalized.
    Quarantined,
    /// Query parameters cannot be parsed or violate endpoint rules.
    QueryInvalid,
    /// Per-event rejection reason in an Applet edge transaction response
    /// (rejected[].reason_code) when the receiving side's inbound processing queue is saturated
    /// (backpressure) -- the Applet for node-to-Applet pushes, the Arkret edge for
    /// Applet-to-node pushes. The push sender MAY re-deliver the rejected events later under the
    /// same idempotency identity. See zh/extensions/applet-integration.md §7.3.
    QueueFull,
    /// Sub-reason for failed_precondition when ak.space.rebalance_ranks is submitted for a list
    /// whose ordered snapshot O_before does not satisfy any exhaustion, collision, or &gt;=
    /// 64-char length necessity condition. See zh/models/realm-and-space.md §3.6.1.
    RankRebalanceNotNeeded,
    /// Sub-reason for failed_precondition when ak.space.rebalance_ranks fails exact CAS against
    /// the ordered list snapshot (expected_card_count or expected_list_snapshot_digest
    /// mismatch). See zh/models/realm-and-space.md §3.6.1.
    RankRebalanceStaleSnapshot,
    /// An ak.realm.alias declaration carried an alias whose &lt;domain&gt; is not an authority
    /// domain of this Realm's trust_domain, so the StreamCommit signature from the governance
    /// Station is not evidence that the domain's alias issuer authorized the claim. Domain
    /// reducers and directories MUST fail closed instead of registering a foreign-domain alias.
    /// See zh/discovery/object-addressing.md §3.3.
    RealmAliasAuthorityMismatch,
    /// Realm alias registration collided with the same authority-local realm-alias-namespace UTS
    /// #39 skeleton index or failed its declared Highly Restrictive registration policy.
    /// Skeletons do not define canonical equality; cross-namespace handle/realm-alias homographs
    /// are disambiguated by sigil and type context. See zh/discovery/object-addressing.md §3.3.
    RealmAliasHomographForbidden,
    /// An ak.realm.alias declaration requested a canonical alias already held by a different
    /// Realm in the same issuing authority's realm-alias namespace. The alias registrar MUST
    /// reject the later claim rather than re-pointing the alias; releasing an alias requires the
    /// holding Realm to publish an ak.realm.alias tombstone first. Handle namespace occupancy is
    /// NOT a collision (the two namespaces are disjoint). See zh/discovery/object-addressing.md
    /// §3.3.
    RealmAliasTaken,
    /// A ak.realm.create event attempted to create a Realm id whose genesis current state is
    /// already set. Reducer MUST reject the duplicate create without rewriting create-locked
    /// fields.
    RealmAlreadyExists,
    /// An Event presented ak:result:realm_authority_root:null as its authorization_ref but the
    /// current state's current controller_actor_id is not the authorizing ActorId, or the epoch
    /// / authority_generation bound at issuance no longer matches the current state in that
    /// basis. Includes replaying a staged genesis-batch root proof outside its atomic bootstrap
    /// unit. See zh/authz/capabilities.md section 3.2.
    RealmAuthorityControllerMismatch,
    /// The authority-root current state value was author-supplied or otherwise diverges from the
    /// registered value_projection: controller_actor_id not equal to the create envelope
    /// actor_id, a non-zero controller_epoch or authority_generation at genesis, or members
    /// beyond the closed three-field shape. Reducer MUST reject the whole unit. See
    /// zh/models/realm-and-space.md section 2.5.
    RealmAuthorityRootConflict,
    /// The Realm has no registered realm_authority_root current state in the authorization
    /// basis, or an ak.realm.create bootstrap unit failed to materialize it. Reducer MUST reject
    /// the entire bootstrap unit atomically without leaving genesis, profile, policy, or
    /// membership facets, and MUST NOT fall back to membership or a realm_state.owner projection
    /// mirror. See zh/models/realm-and-space.md section 2.5.
    RealmAuthorityRootMissing,
    /// The target Realm is reversibly frozen or archived and the attempted write is outside the
    /// closed exemption set in zh/models/realm-and-space.md §2.6.0. A tombstoned Realm rejects
    /// ordinary writes with active failed_precondition; realm_terminal_state remains a reserved
    /// reason.
    RealmFrozen,
    /// Sub-reason for schema_violation when ak.realm.create carries a forbidden envelope
    /// realm_id instead of the realm_genesis shape, when a Collaboration Realm does not retype
    /// the full 33-byte create Event token, when a Principal Control Realm does not match the
    /// 0x11 subject transcript, or when payload.object still carries an id field. See
    /// zh/models/realm-and-space.md section 2.5.
    RealmIdNotEventDerived,
    /// An ak.realm.link status transition is absent from the canonical domain-transition
    /// contract, including any non-byte-identical attempt to leave terminal tombstoned state.
    /// The reducer MUST reject with top-level failed_precondition. See zh/models/realm-links.md
    /// §4.
    RealmLinkInvalidTransition,
    /// An ak.realm.link targets its own enclosing Realm. Self-links have no cross-boundary
    /// meaning and MUST be rejected with top-level schema_violation. General directed cycles
    /// remain valid. See zh/models/realm-links.md §2.
    RealmLinkSelfReference,
    /// A ak.realm.organization statement failed organization-side authorization:
    /// payload.authorization.proof did not verify against the organization DID control state,
    /// threshold governance quorum, or the verification_method, or issuer_role is not allowed
    /// for the relationship. This is the generic organization-consent failure used when no more
    /// specific realm_organization_* reason applies. Downstream implementations MUST emit this
    /// exact code rather than inventing a bare string.
    RealmOrganizationAuthorizationInvalid,
    /// A ak.realm.organization statement is outside its validity window: the evaluation time is
    /// before payload.not_before, after payload.expires_at, or outside the referenced
    /// delegation's validity period. Schema validation passes; the reducer MUST reject the
    /// statement as expired or not-yet-valid.
    RealmOrganizationExpired,
    /// The snapshot issuer, witness quorum, or signing authority cannot be verified for the
    /// requested Realm and manifest time.
    RealmStateSnapshotAuthorityUnverified,
    /// The requested snapshot head or snapshot artifact is not currently available from this
    /// service.
    RealmStateSnapshotUnavailable,
    /// A high-risk self-service action (for example
    /// ak.gate.account.erasure_request.command.create.v1) requires fresh high-risk action
    /// authentication â€” recent login, WebAuthn, recovery key or a deployment equivalent
    /// â€” and the presented session does not satisfy the deployment policy. The caller
    /// MUST re-authenticate and retry with new request material; the strength of the required
    /// proof is deployment governance. See zh/identity/account-lifecycle.md section 8.1 and
    /// section 10. In ak.gate.account.recovery_completion_grant.command.issue.v1, HTTP 401 with
    /// the registered reason_code=proof_invalid has the exclusive same-business-key serialized
    /// expired-frozen-PoP denial semantics specified in zh/identity/security-transactions.md
    /// section 2.3; generic authentication failures must not emit that combination.
    ReauthenticationRequired,
    /// A backend (LiveKit Egress / Janus recording plugin / etc.) attempted to deliver a
    /// recording artifact outside the Arkret-side blob pipeline â€” e.g. an Egress
    /// destination pointing to LiveKit Cloud / S3 / GCS direct, instead of the Arkret media
    /// service authenticated upload endpoint. Clients MUST fail closed. See
    /// zh/crypto-media/call-state.md §5 and zh/crypto-media/media-service-binding.md §8.1.
    RecordingArtifactPipelineBypassed,
    /// After authentication and disclosure checks, capture blob upload or capture media token
    /// exchange lacks the matching accepted Start segment. Return HTTP 409 failed_precondition.
    /// An absent or false visible_notice or consent_confirmed on Start fails earlier with HTTP
    /// 422 schema_violation.
    RecordingConsentRequired,
    /// Recording capture is refused because the producer lacks ak.call.record or Realm policy
    /// denies capture. This is the authorization reason on the capture-start Event admission
    /// surface.
    RecordingDenied,
    /// An `ak.call.state` event requested a `recording_transition` or `transcript_transition`
    /// not listed in the per-capture controlled state machine (e.g. transitioning out of
    /// terminal `ready` / `failed`, `stopped â†’ failed`, or attempting to enter a
    /// capturing state without a new `ak.call.recording.start`). The reducer MUST
    /// `failed_precondition`. The same code covers both orthogonal capture dimensions. See
    /// zh/crypto-media/call-state.md §4.2. Duplicate Start on the same call and recording id or
    /// a stale from state also fails with zero writes. Refresh the capture state and allocate a
    /// fresh recording_id for a new segment.
    RecordingStateTransitionInvalid,
    /// Recovery evidence does not bind the current transaction, recovery session, principal,
    /// Account PCR, replacement device or prepared-plan digest. An Account Authority PCR
    /// mismatch is a 409 with no writes.
    RecoveryEvidenceUnbound,
    /// The device is not authorized under the recovery policy.
    RecoveryPolicyDeviceUnauthorized,
    /// Reject without state advancement. Endpoint authorization failure:
    /// recovery_policy_equivocation. See device-key-directory.md section 1.2.
    RecoveryPolicyEquivocation,
    /// A recovery policy publish is the first accepted policy for the exact account_id but does
    /// not use `policy_revision=1`. Genesis recovery policies MUST start at policy_revision 1.
    RecoveryPolicyGenesisNotV1,
    /// A recovery session or proof does not satisfy the principal's declared recovery policy.
    /// See zh/identity/recovery-policy.md §1.
    RecoveryPolicyMismatch,
    /// A recovery policy publish or rotation uses a `policy_revision` that is not strictly
    /// greater than the currently accepted policy_revision in the exact account_id's accepted
    /// recovery policy history (even when superseding with a new policy_id). Servers MUST reject
    /// with 409 Conflict.
    RecoveryPolicyRevisionNotMonotonic,
    /// The recovery policy has been revoked.
    RecoveryPolicyRevoked,
    /// A non-genesis recovery policy rotation omits `supersedes_id` or names a predecessor other
    /// than the currently accepted policy_id for the exact account_id. Servers MUST reject with
    /// 409 Conflict.
    RecoveryPolicySupersedesInvalid,
    /// The authenticated principal cannot act on behalf of the requested recovery principal. Do
    /// not disclose hidden read targets. Creation with mismatched home Station or candidate
    /// device uses recovery_evidence_unbound.
    RecoveryPrincipalIsolation,
    /// The recovery proof kind is not allowed.
    RecoveryProofKindNotAllowed,
    /// The recovery proof kind is not implemented.
    RecoveryProofKindUnimplemented,
    /// A recovery policy, receipt, or proof names a proof kind outside the
    /// ak.schema.recovery_policy.v1 methods kind union. Producers MUST use one of did_root,
    /// recovery_unlock, device_quorum, or trusted_recovery_service.
    RecoveryProofKindUnknown,
    /// No executable publication authority rule remains at the recovery session creation cut.
    /// See zh/identity/recovery-policy.md §1.1.
    RecoveryPublicationAuthorityInvalid,
    /// A RecoveryTerminalCommit carries a recovery_receipt whose completed_at is later than the
    /// Station's own linearized commit time for commit_recovery_unit. The receipt's completed_at
    /// is the replacement device's authoring time for "completed if every check passes", so it
    /// can never be later than the commit that would make it true. The Station MUST reject the
    /// whole submission with this deterministic reason and perform zero authoritative writes: no
    /// accepted step, no terminal result, no accepted Event, no committed StreamCommit, no
    /// generation advance, no activated device and no consumed recovery session. v1 defines no
    /// skew allowance, the Station MUST NOT sign a future-dated completion attestation and MUST
    /// NOT block waiting for the client clock. The rejected request was never accepted, so a
    /// corrected submission MUST use a new receipt; bytes already frozen as a step outcome still
    /// return duplicate_conflict. See zh/identity/security-transactions.md section 2.2.
    RecoveryReceiptCompletedAtAfterCommit,
    /// An existing account endpoint lacks the durable account MLS root, dependent
    /// snapshot/reference unit, or material claimed by its emitted marker. Ordinary feature APIs
    /// MUST stop and enter the existing recovery/pairing path; they MUST NOT mint a replacement
    /// root or tree. See zh/identity/key-backup.md section 1.3.1.
    RecoveryRequired,
    /// A recovery proof echoes a challenge value that does not exactly match the server-issued
    /// challenge for the referenced recovery_session_id. Servers MUST reject the proof before
    /// completing device recovery. See artifacts/schemas/recovery-session.schema.json and
    /// zh/identity/security-transactions.md §2.
    RecoverySessionChallengeMismatch,
    /// The recovery session is not in a pending state.
    RecoverySessionNotPending,
    /// Static preserve path ineligibility. An active profile veto at the accepted cut instead
    /// uses redaction_preserve_not_strict_subset.
    RedactionPreserveInvalidPath,
    /// A subsequent preserve list is not a strict subset of the last effective set. No writes.
    RedactionPreserveNotStrictSubset,
    /// The reducer projection required by the registered contract cannot be derived uniquely
    /// from `kind`, signed envelope fields, schema-validated payload, and frozen pre-state.
    /// Receiver MUST reject the entire Event; projected writes are reducer output and never
    /// producer-selected Event fields. See zh/models/event-and-patch.md §4.3.1.
    ReducerProjectionFailed,
    /// Sub-reason for schema_violation when a direct ak.relation.create / update / delete
    /// targets a derived-projection contains shape (Space(board) -&gt; Space(list) or
    /// Space(list) -&gt; Strand). Truth sources are the space_parent and strand_position typed
    /// results written via ak.space.parent / ak.strand.move / ak.strand.reorder Events; only the
    /// non-derived object-composition contains form is directly writable. See
    /// zh/models/relation.md §3.2 and zh/models/realm-and-space.md §3.5-§3.6.
    RelationKindContainsDerived,
    /// Sub-reason for schema_violation when a direct ak.relation.create / update / delete
    /// targets relation_kind=watches. The watches Relation is a derived projection only: its
    /// truth source is the strand_watch current state written via the ak.strand.watch.set
    /// durable event, never a direct Relation write. See zh/models/relation.md §3.2 and
    /// zh/models/strand-and-message.md §8.
    RelationKindWatchesDerived,
    /// Sub-reason for failed_precondition when ak.relation.replace references an endpoint
    /// outside the current realm_id (except full ActorId endpoints). Cross-realm references MUST
    /// use separate ak.relation.tombstone and ak.relation.create submissions. See
    /// zh/models/relation.md §6.3.
    RelationReplaceCrossRealmForbidden,
    /// Sub-reason for schema_violation when ak.relation.replace specifies
    /// payload.relation.to_ref equal to the old active relation's to_ref. See
    /// zh/models/relation.md §6.3.
    RelationReplaceSameTarget,
    /// Sub-reason for invalid_request when ak.self.identity.resolution_audit.read.list.v1
    /// receives an after_resolution_event_id that is neither the genesis Event nor an accepted
    /// ak.identity.resolution.update in this account's current resolution lineage. The audit
    /// surface is already exact-current-holder authorized, so a stale or foreign cursor is
    /// reported as an invalid parameter rather than folded into the anti-enumeration outcome.
    /// See zh/identity/identity-did.md §4.2.
    ResolutionHistoryAncestorUnknown,
    /// The service's verified authority-stream head is behind the StreamCommit position required
    /// by the request.
    RevisionStale,
    /// The service cannot currently produce the requested checkpoint because required authority
    /// commit, reducer, or witness state is unavailable. Includes unavailable matched policy or
    /// authoritative eligibility evidence during approval admission.
    RevisionUnavailable,
    /// Recovery-session `rejection_reason_code` value: a server-side risk policy rejected the
    /// session. Closed value set defined in artifacts/schemas/recovery-session.schema.json;
    /// completion ownership is defined in zh/identity/security-transactions.md §2.
    RiskPolicy,
    /// A presigned blob URL was requested for a Realm whose asset policy declares
    /// routing_unlinkability_required=true. The service MUST deny presign and require an
    /// authenticated proxy, OHTTP relay, or equivalent non-bearer direct download path.
    RoutingUnlinkabilityPresignForbidden,
    /// entry.schedule_basis_event_ids does not carry exactly one well-formed ak:event: typed id:
    /// it is empty, holds more than one item, repeats an item, or the item is not a valid typed
    /// Event id. This shape admission is decidable from the payload field alone, without
    /// resolving the referenced Event, and MUST reject rather than pend. See
    /// zh/models/calendar-event.md section 8.1.
    RsvpBasisMalformed,
    /// payload.occurrence is neither JSON null nor a canonical instance key (YYYY-MM-DD for
    /// all-day, YYYY-MM-DDTHH:MM:SS[Zone] for timed), including when its date component is not a
    /// real proleptic-Gregorian date. Receivers MUST reject instead of rewriting the key, since
    /// the current state subject derives from the signed value. See zh/models/calendar-event.md.
    RsvpOccurrenceNotCanonical,
    /// The signed Event `scope_ref` does not equal the security scope deterministically resolved
    /// from the target or referenced accepted object state. Receiver MUST reject the Event and
    /// MUST NOT rewrite or reducer-stamp the signed scope. See zh/models/event-and-patch.md. No
    /// writes. Terminal no_retry for this signed EventId, including forwarding. Resolve the real
    /// scope and sign a new Event.
    ScopeRefMismatch,
    /// Sub-reason for failed_precondition when a core key backup reuses an existing secret_id
    /// for a different key_ref or key material. See zh/identity/key-backup.md §1.2.
    SecretIdReusedForDifferentKey,
    /// Streaming-chunked AEAD attachment: a per-segment AEAD tag fails to verify. Receivers MUST
    /// reject the segment and abort the stream. See zh/crypto-media/media-and-blob.md §3.3.6.
    SegmentAeadFailed,
    /// Streaming-chunked AEAD attachment: a segment index is out of range, a segment length
    /// violates `segment_bytes`, or `segment_count` disagrees with the observed stream.
    /// Receivers MUST reject. See zh/crypto-media/media-and-blob.md §3.3.
    SegmentBoundsInvalid,
    /// Streaming-chunked AEAD attachment: a segment index appears more than once in the stream.
    /// Receivers MUST reject. See zh/crypto-media/media-and-blob.md §3.3.6.
    SegmentReplay,
    /// Streaming-chunked AEAD attachment (`ak.blob.stream_aead.v1`): segment indices arrive out
    /// of order, skip a value, or leave a gap. Receivers MUST reject. See
    /// zh/crypto-media/media-and-blob.md §3.3.6.
    SegmentSequenceInvalid,
    /// Streaming-chunked AEAD attachment: the stream ended without a valid final segment
    /// (last_segment_flag never observed, or fewer segments than `segment_count`). Receivers
    /// MUST reject to resist truncation. See zh/crypto-media/media-and-blob.md §3.3.6.
    SegmentStreamTruncated,
    /// The resource selector attempted to use actor:*. Actor selectors require a complete tagged
    /// ActorId.
    SelectorActorWildcardForbidden,
    /// The selector parser refused a resource selector or constraint for exceeding a registered
    /// byte, token, field or nesting bound. Local validation reports this reason directly. HTTP
    /// validation carries it in reason_code under schema_violation.
    SelectorTooComplex,
    /// ak.schema.key_backup.v1 envelope chain failed verification: a `supersedes_digest` does
    /// not match the canonical_json digest of its predecessor, or a non-genesis envelope is
    /// missing a predecessor accessible to the caller. See zh/identity/key-backup.md §1.6 and
    /// zh/crypto-media/device-trust-and-recovery.md §4 / §4.1.
    SeriesChainBroken,
    /// `ak.schema.key_backup.v1.supersedes` references a backup_id that is unknown to the
    /// server, deleted, or owned by a different actor / series. Wire endpoint returns 409
    /// Conflict; receivers MUST treat the chain as broken. See
    /// zh/crypto-media/device-trust-and-recovery.md §4.1.
    SeriesPredecessorNotFound,
    /// A PUT /_arkret/self/keys/backups/{backup_id} request whose `series_sequence` is not
    /// strictly greater than the current maximum sequence within the same (actor_id, series_id),
    /// or whose genesis envelope sets series_sequence != 0. See
    /// zh/crypto-media/device-trust-and-recovery.md §4.1.
    SeriesSeqNotMonotonic,
    /// The service registration key or declared public base is already bound to a different DID,
    /// inception operation, or control root. Providers MUST return this error instead of minting
    /// a fork.
    ServiceIdentityConflict,
    /// The configured Service Identity Provider is temporarily unreachable or unavailable.
    /// Callers may retry without changing the registration request.
    ServiceIdentityProviderUnavailable,
    /// Service is not in the Realm's plaintext_visible_services policy; plaintext-bound
    /// operation refused.
    ServiceNotPlaintextVisible,
    /// A service did:webvh inception or rotation omitted the sole next-key commitment, supplied
    /// more than one update/next key, or failed to open the previous nextKeyHashes commitment.
    /// Providers and resolvers MUST fail closed as service_registration_denied.
    ServicePrerotationInvalid,
    /// A service-registration request is well formed but its signed inception, service type,
    /// canonical public base, or control proof violates the Provider profile.
    ServiceRegistrationDenied,
    /// The method-native service evidence conflicts with the durable accepted DID history prefix.
    ServiceRouteFork,
    /// The service or a required upstream dependency is unavailable; callers MAY retry according
    /// to Retry-After / next_retry_at when provided.
    ServiceUnavailable,
    /// A subsequent `ak.call.state` event attempted to write a `session_focus` value different
    /// from the already-committed one. The reducer MUST `failed_precondition` â€”
    /// `session_focus` is write-once per call lifecycle; in-session focus migration is not
    /// supported in v1. See zh/crypto-media/call-state.md §4.1.
    SessionFocusAlreadyCommitted,
    /// The committed `ak.call.state.session_focus` is authoritative and write-once: once it
    /// exists, a connect / token-exchange failure against that focus MUST be surfaced as
    /// focus-unavailable (`focus_unavailable_for_client`) and clients MUST NOT silently fall
    /// back to a different focus to keep the media path up. Naming the invariant explicitly
    /// closes the split-brain attack where two subsets of a conference converge on different
    /// SFUs. See zh/crypto-media/media-service-binding.md §5 and §2 (`foci[].health_url`).
    SessionFocusNoSplitBrain,
    /// `ak.gate.account.session_grant.command.revoke.v1` targeted a session grant that is
    /// unknown, already inactive, or not owned by the current principal. Implementations SHOULD
    /// use a uniform response shape that does not disclose another principal's session grant
    /// existence.
    SessionGrantNotFound,
    /// A durable exact-replay lookup found the original SessionGrant issuance outcome, but its
    /// immutable expires_at is past. The response details MUST include grant_id and
    /// state=expired. The issuer MUST NOT return the expired credential as success or issue a
    /// replacement under the same request identity; the client must perform full authentication
    /// with a new one-shot proof and request identity.
    SessionGrantReplayExpired,
    /// The stable SessionGrant request identity is older than the issuer's durable replay-record
    /// retention window, so the issuer cannot prove whether the one-shot request previously
    /// committed. It MUST fail closed and MUST NOT treat the request as first issuance; the
    /// client must obtain a new one-shot proof and request identity.
    SessionGrantReplayIndeterminate,
    /// A durable exact-replay lookup found the original SessionGrant issuance outcome in revoked
    /// or superseded state. The response details MUST include grant_id and the exact terminal
    /// state. The issuer MUST NOT return the credential as success or issue a replacement under
    /// the same request identity; the client must perform full authentication with a new
    /// one-shot proof and request identity.
    SessionGrantReplayTerminal,
    /// Session-grant rotation refused because the underlying Auth Server browser session has
    /// been logged out (finished). The rotation chain cannot be resumed; full re-authentication
    /// is required. See account-lifecycle §4.1.
    SessionLoggedOut,
    /// `ak.gate.account.session_grant.command.revoke.v1` supplied more than one mutually
    /// exclusive selector (`target_session_grant_id`, `target_device_id`, `all_sessions=true`)
    /// or otherwise failed selector closure. Receivers MUST reject instead of choosing one
    /// selector implicitly.
    SessionRevokeSelectorConflict,
    /// Requested SFU or media focus is not allowed by Realm policy or media service binding.
    SfuNotAllowed,
    /// Sidecar ensure was denied without revealing whether the controller's native Sidecar or
    /// requested source-context mapping already exists. Returned as a generic
    /// failed_precondition sub-reason to avoid existence side channels. See zh/models/sidecar.md
    /// §3 and §7.
    SidecarCreateDenied,
    /// ak.self.signal.command.send.v1 rejected the envelope because an outer-visible
    /// signal_class, current participant/membership/scope authority, or Realm policy gate
    /// failed. The Station cannot inspect encrypted product kind or target; all such outer
    /// admission failures use this non-enumerating code without naming the failed input.
    SignalClassDenied,
    /// The authorized scope projection or individual local fanout is unavailable.
    SignalDeliveryUnavailable,
    /// The visible target lacks an accepted MLS genesis. Missing ciphertext is a request schema
    /// violation.
    SignalPlaintextForbidden,
    /// ak.self.signal.command.send.v1 could not enqueue or fan out the transient signal because
    /// the signal channel is temporarily unavailable; durable Event history is not affected.
    SignalRailUnavailable,
    /// Outer per-sender, endpoint and scope limit rejected one envelope.
    SignalScopeRateLimited,
    /// ak.self.signal.command.send.v1 rejected the outer envelope lifetime because it is absent
    /// when required or outside the service's advertised signal_class-specific range.
    SignalTtlOutOfRange,
    /// An RFC 9421 HTTP Message Signature failed the freshness window: created/expires missing
    /// or not integers, the claimed lifetime outside the registered ceiling, created outside the
    /// registered receiver skew, or expires already reached. It also covers byte-identical
    /// replays after the bounded replay cache evicted the entry. The window algorithm and its
    /// numerals are owned by http_signature_contract_registry in registry/contract-registry.json
    /// and stated in zh/sync/service-http-binding.md section 8.3; no other page or artifact
    /// carries those numerals. Scenario-specific tightening is registered as a freshness profile
    /// there, currently only for ak.peer.signal.command.relay.v1. Applies to every registered
    /// signing scenario, including Applet transaction push (zh/extensions/applet-integration.md
    /// section 7.3.1) and MIMI provider-to-provider writes (zh/extensions/mimi-interop.md
    /// section 5).
    SignatureWindowInvalid,
    /// Candidate atomic charged snapshot weight or required first response exceeds the admission
    /// budget. HTTP 409 failed_precondition with this reason and zero writes. See
    /// scalability-constraints section 4.1.
    SnapshotCapacityExceeded,
    /// Session was soft-logged-out and must be refreshed.
    SoftLoggedOut,
    /// A registered cross-service operation could not verify its source references against the
    /// authoritative Station, resource source, or signed projection checkpoint. This code does
    /// not register Directory ingest or authorize Directory results as source evidence.
    SourceRefsUnverifiable,
    /// `ak.space.tombstone` rejected because the target Space is already `tombstoned`.
    SpaceAlreadyTerminal,
    /// Space tombstone is blocked by a non-tombstoned child Space or an effective canonical
    /// placement of a non-redacted Strand. Archived dependents still count. See
    /// zh/models/realm-and-space.md section 3.4.
    SpaceHasLiveDependents,
    /// `ak.space.archive` rejected because the target Space is not in `active` state (per
    /// zh/models/realm-and-space.md §3.3).
    SpaceNotActive,
    /// `ak.space.restore` rejected because the target Space is not in `archived` state;
    /// `tombstoned` is a terminal state and MUST NOT be restored.
    SpaceNotArchived,
    /// `ak.space.parent` would create a cycle in the Space ancestor chain (self-loop or chain
    /// loop). Reducer MUST reject (zh/models/realm-and-space.md §3.5).
    SpaceParentCycle,
    /// The expected_parent_space_id declared by an ak.space.parent payload and the
    /// parent_space_id stored in that Space's space_parent register are not byte-equal. Both are
    /// always present -- the payload member is required and the register is written for every
    /// Space by the ak.space.create genesis write -- so this is a two-valued equality, not the
    /// three-valued stored_field_matches_payload the directed-invite slot needs. Reducer MUST
    /// reject with zero writes (zh/models/realm-and-space.md section 3.5).
    SpaceParentMismatch,
    /// Canonical parent or placement structural facts cannot be read or verified at the
    /// operation basis. Structural validation and subtree authorization MUST fail closed,
    /// without disclosing hidden target Realm identity.
    SpaceParentUnreadable,
    /// A verified canonical Space parent or Board/List/Strand placement crosses actual Realm
    /// identities. Reject with failed_precondition after target readability and evidence checks;
    /// no profile exception or automatic Realm rewrite.
    SpaceRealmMismatch,
    /// Candidate current row exceeds a row or call admission bound. HTTP 409 failed_precondition
    /// with this reason and zero writes.
    StateEntryLimitExceeded,
    /// Replication read cannot verify the public MLS group-state binding against accepted state.
    /// Isolate this scope without installing partial material or inferring permanent
    /// equivocation. Actor-bound reads use not_found or revision_unavailable.
    StateMismatch,
    /// A `ak.redaction` event targeting a Strand is rejected because the target Strand is
    /// already in terminal state `redacted`. Strand terminal state is reached via ak.redaction.
    StrandAlreadyTerminal,
    /// The target Strand is not active. Reject archive or update, message writes and attached
    /// reaction changes. For visible authorized message and reaction writes this precondition
    /// precedes the discussion-track gate.
    StrandNotActive,
    /// `ak.strand.restore` rejected because the target Strand is not in `archived` state.
    StrandNotArchived,
    /// A subscription stream dropped events or account updates and the client must follow the
    /// server-directed recovery path.
    StreamDropped,
    /// One authorized commit stream cannot be continued from the caller's durable cursor: the
    /// tail range between that cursor and the stream's current head is unavailable to this
    /// service (retention or history floor reached, or the durable range is otherwise not
    /// servable). It is per-stream and scoped to exactly one stream_ref, so the client
    /// re-acquires the snapshot and tail for that stream alone and MUST NOT reset other Realm /
    /// Sidecar streams, the account baseline or to-device ACKs. It is NOT the same as an empty
    /// tail: an authorized stream that is simply at its head returns zero items and `accepted`.
    /// emitting this code for a stream the caller may not read, or for one that does not exist,
    /// would turn that anti-enumeration bucket into an oracle. Only a stream the caller is
    /// currently authorized to read may be reported with it. See zh/sync/client-sync.md section
    /// 3.
    StreamTailMissing,
    /// A canonical JSON or deterministic CBOR structure exceeds the v1 maximum nesting depth of
    /// 64 (objects and arrays combined, top-level container = depth 1). Receiver MUST reject
    /// (top-level schema_violation) before recursive descent can exhaust the stack, and MUST NOT
    /// truncate or partially parse. See zh/conformance/scalability-constraints.md section 2.
    StructureDepthExceeded,
    /// Recovery-session `rejection_reason_code` value: the session was superseded by a newer
    /// recovery session for the same principal / device. Closed value set defined in
    /// artifacts/schemas/recovery-session.schema.json; completion ownership is defined in
    /// zh/identity/security-transactions.md §2.
    Superseded,
    /// A valid ak.key_backup.active_series switch would retain more than 64 superseded
    /// secret_storage series. HTTP 409 failed_precondition, zero writes. Erase at least one
    /// retained series, reread the pointer and sign again. Reuse the uploaded replacement.
    SupersededSeriesLimitExceeded,
    /// The presented signing material or identifier is registered in
    /// artifacts/registry/test-material-registry.json as published test material or as a
    /// reserved test identifier, so it MUST NOT be admitted on a formal verification,
    /// authorization or trust-admission path even when the signature verifies: its private key
    /// ships with the specification. The refusal is fail-closed and MUST NOT leave a verified
    /// binding, a resolution cache entry or accepted auth state behind, MUST NOT degrade to a
    /// weaker evidence class, a limited_trust pin or a retryable unavailable, and MUST NOT be
    /// reachable through a configuration switch on the formal API. See
    /// zh/identity/did-usage-and-verification.md §8.
    TestSigningMaterialDenied,
    /// A media token's `service_signature.kid` or `participant_binding.issuer_kid` resolves to a
    /// service DID that does NOT appear in the current epoch
    /// `realm_settings.media_service.service_id` (or the foci[]-aligned token endpoint authority
    /// commit). Clients MUST reject â€” this closes the attack where any service can forge
    /// a focus join token. See zh/crypto-media/media-service-binding.md §3.
    TokenIssuerUnauthorised,
    /// The target Strand track has enabled=false and does not accept new writes (synthesis edits
    /// or track-scoped patches). Generic freeze code for any track; discussion_track_disabled is
    /// the discussion-track-specific specialization for ak.message.* writes. See
    /// zh/models/strand-and-message.md §4.1 / §4.7.
    TrackDisabled,
    /// A backend attempted to deliver a transcription artifact outside the Arkret-side blob
    /// pipeline, or used a key not derived from the MLS-Exporter label
    /// `ak.rtc.transcript_key.v1` (e.g. reused the SFrame / recording label or an empty
    /// Context). Clients MUST fail closed. See zh/crypto-media/call-state.md §5.1 and
    /// zh/crypto-media/media-service-binding.md §8.1.
    TranscriptionArtifactPipelineBypassed,
    /// Call transcription was requested without `ak.call.transcribe` capability, or the Realm
    /// policy forbids transcription. Issuer / reducer MUST reject; parallels `recording_denied`
    /// for the transcribe dimension. See zh/crypto-media/call-state.md §5.1.
    TranscriptionDenied,
    /// TURN REST-style ephemeral credential is past its TTL; client MUST request a fresh
    /// credential. See zh/crypto-media/webrtc-signaling.md §4.1.
    TurnCredentialExpired,
    /// Event kind does not appear in the current registry. Fail closed; an unknown kind is not a
    /// non-critical extension and current-v1 has no generic critical_extensions carrier that can
    /// make it admissible.
    UnknownEventKind,
    /// Current parser rejected an Event carrying a top-level or payload field not declared by
    /// the closed schema for its kind. Distinct from `schema_violation` in that it pinpoints an
    /// unrecognized field rather than a constraint violation on a known field. See
    /// zh/overview/current-contract.md §1.
    UnknownField,
    /// A `realm_settings.media_service.foci[].focus_kind` value is not in the v1 registered set
    /// (`livekit` / `mediasoup` / `janus` / `arkret_native` / `moq_relay`) or is registered but
    /// not supported by this client / issuer. Clients MUST fail closed instead of forwarding the
    /// token to an arbitrary SDK. See zh/crypto-media/media-service-binding.md §2.
    UnknownFocusType,
    /// The path is inside the protocol namespace but not implemented by the service.
    UnrecognizedEndpoint,
    /// A projected RSVP head references a schedule basis that cannot be resolved, is invisible,
    /// or is not on the target Strand's schedule revision DAG. The head is retained for audit,
    /// excluded from the effective response, and MUST NOT be guessed into currency. See
    /// zh/models/calendar-event.md.
    UnresolvedBasis,
    /// Receiver does not recognise `encryption.aead.aead_profile` (or sees a
    /// reserved-but-unpublished profile such as `ak.aead.hybrid_kem.*`). Receivers MUST fail
    /// closed; inferring parameters from `aead.name` alone is forbidden. See
    /// zh/identity/key-backup.md §1.9.
    UnsupportedAeadProfile,
    /// An encrypted-attachment envelope carries a `scheme` value the receiver does not
    /// recognise. Receivers MUST fail closed rather than guess a decryption form. See
    /// zh/crypto-media/media-and-blob.md §3.2/§3.3.
    UnsupportedAttachmentScheme,
    /// An MLS ciphersuite selector is not an active row of
    /// artifacts/registry/mls-ciphersuite-registry.json (unknown, inactive, or
    /// reserved-but-not-activated) during KeyPackage publish, claim or Commit submission.
    /// Receivers MUST fail closed even if the underlying MLS library supports the suite. See
    /// zh/crypto-media/encryption-and-audit.md §2.1.
    UnsupportedCiphersuite,
    /// A canonical non-streaming JSON operation carried a Content-Encoding header. Canonical
    /// JSON bindings MUST reject the request before reading or decompressing the body; see
    /// zh/conformance/scalability-constraints.md section 2.1.4.
    UnsupportedContentEncoding,
    /// The DID method is syntactically valid but not supported by the active identity registry
    /// or resolver policy.
    UnsupportedDidMethod,
    /// Per-item algorithm-agility failure: a critical digest prefix is not an active
    /// digest-suite registry row. Receiver MUST fail closed.
    UnsupportedDigestAlgorithm,
    /// The service does not accept the requested active standard Event kind.
    UnsupportedEventKind,
    /// A required protocol feature is not supported. It also carries the per-item rejection for
    /// a structurally valid Event whose producer class or wire feature has no admissible v1
    /// form, such as a referenced rather than inline Proposal in an MLS Commit; that case MUST
    /// NOT be reported as schema_violation.
    UnsupportedFeature,
    /// HPKE suite id on an application-layer committed surface is not an active row of
    /// artifacts/registry/hpke-suite-registry.json (unknown, inactive, or
    /// reserved-but-not-activated). One of the four algorithm-agility fail-closed errors;
    /// Receivers MUST fail closed rather than infer suite parameters from the AEAD name. See
    /// zh/identity/key-backup.md §1.5.2.
    UnsupportedHpkeSuite,
    /// The requested media, call, recording, or SFU policy is not supported by the service or
    /// negotiated media profile.
    UnsupportedMediaPolicy,
    /// The WebSocket open frame names an unknown operation_id or an operation not advertised for
    /// the WebSocket binding.
    UnsupportedOperationVersion,
    /// A requested delegated scope is outside the closed organization registration scope set, or
    /// this deployment does not offer it. The scope vocabulary is closed so that a deployment
    /// cannot mint administrative authority the organization never consented to.
    UnsupportedOrganizationRegistrationScope,
    /// The target device has not opted into the selected notification profile. Return this
    /// rejection only in the per-device notify outcome.
    UnsupportedProfile,
    /// `ak.self.events.command.submit.v1` received a patch path outside the account self-service
    /// allowlist (`display_name`, `avatar_blob_ref`, `profile_fields.&lt;key&gt;`). Handle,
    /// lifecycle, principal, actor_kind, accountability, authorization, and handle-claim paths
    /// MUST be rejected instead of silently ignored.
    UnsupportedProfilePatchPath,
    /// A syntactically well-formed protocol-family bootstrap discriminator is not supported by
    /// the receiver. For v1 ServiceDescribe and equivalent ping surfaces, a protocol_version
    /// string other than the canonical value 1.0 makes the complete service unusable before
    /// capability intersection or route caching. Missing or non-string values remain
    /// schema_violation. A binding that implements Arkret-Protocol-Version header or equivalent
    /// media-type negotiation returns this code for an unsupported requested version. See
    /// zh/overview/current-contract.md §1 and §4.
    UnsupportedProtocolVersion,
    /// Proof / event signature `alg` is not in the conformance signature-algorithm allowlist.
    /// See zh/conformance/encoding.md.
    UnsupportedSignatureAlgorithm,
    /// A key-backup envelope signature verifies cryptographically but the signer is not an
    /// active accepted device in the current generation, or is revoked, unauthorized, or
    /// generation-mismatched. Receivers MUST reject it even if the series chain and
    /// ciphertext_digest are self-consistent. See zh/identity/key-backup.md §1.4.1.
    UntrustedBackupSignature,
    /// The verification method does not belong to the exact target principal. Agent authorize
    /// admission verifies the method and the same target-bound runtime key; the agent
    /// SessionGrant proof binds its method to the requested principal. See
    /// zh/identity/agent-key-lifecycle.md §1.
    VerificationMethodPrincipalMismatch,
    /// Watch writes require watcher_actor_id equal to the complete Event actor_id. Cross-actor
    /// writes are rejected after authenticated scope checks; no delegated others branch.
    WatchMustBeSelf,
    /// A did:webvh resolver cache entry exceeded the per-entry maximum evidence age, even if the
    /// global cache-only outage window has not expired. High-risk writes, service delegation,
    /// capability reconstruction, and snapshot witness acceptance MUST fail closed. See
    /// zh/identity/identity-did.md §5.
    WebvhCacheTooStale,
    /// The applicable overlay requires more distinct independently verified controlling
    /// organizations than the cumulative eligible approvers establish. See
    /// zh/identity/identity-did.md §3.4.1.
    WebvhWitnessControllingOrganizationUnverified,
    /// A current-authority call exceeds maximum age from the verified log and witness pair
    /// observation. Frozen accepted historical evidence does not expire on offline replay. See
    /// zh/identity/identity-did.md §3.4.1.
    WebvhWitnessEvidenceStale,
    /// Invalid native witness declaration, alias, overlay parameter, threshold or incompatible
    /// or duplicate did:key. Empty object disables witnessing from the next entry, or
    /// immediately at inception. See zh/identity/identity-did.md §3.4.1.
    WebvhWitnessParameterMalformed,
    /// Invalid record structure, duplicate version, invalid or duplicate signer at its signed
    /// version, bad signature or surplus frozen record. See zh/identity/identity-did.md §3.4.1.
    WebvhWitnessProofInvalid,
    /// Witnesses are required but the separate file is unavailable or invalid JSON, or no
    /// matching record exists from a required entry through the evidence cutoff. See
    /// zh/identity/identity-did.md §3.4.1.
    WebvhWitnessProofsUnavailable,
    /// Matching records exist but distinct cumulative approvers in the historical roster do not
    /// meet the effective threshold. See zh/identity/identity-did.md §3.4.1.
    WebvhWitnessThresholdNotMet,
    /// An MlsWelcomeDelivery claim reference does not match the claimed KeyPackage capabilities.
    /// The recipient MUST reject the delivery before decrypting it.
    WelcomeCapabilityMismatch,
    /// Confirmed fork evidence: two byte-distinct canonical Event preimages pass structure,
    /// suite and proof prerequisites and independently recompute to the same complete
    /// suite-tagged event_id (full-hash collision evidence); two byte-distinct signed
    /// StreamCommit objects name the same (stream_ref, stream_position); or a profile declares
    /// the observed combination non-joinable. A carried event_id whose recomputed digest differs
    /// is only event_id_digest_mismatch and MUST be rejected before quarantine. Two different
    /// accepted Events by one actor are not by themselves disagreement: an actor may author any
    /// number of Events and event-and-patch.md section 2.6 gives ordering precedence to the
    /// StreamCommit alone, so only one stream position carrying two distinct commits is
    /// equivocation. Raw stream head differences observed across different replication or
    /// disclosure scopes also are not disagreement: a consumer only ever observes the heads of
    /// the streams it is granted. The verifier MUST quarantine only the affected evidence scope
    /// and fail closed; recovery requires raw replay plus an accepted operator-approved fork
    /// resolution. See zh/sync/operations-sync.md §12 and zh/sync/federation.md §4.5.1.
    WitnessDisagreement,
    Unknown(String),
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct ReasonCodeDescriptor {
    pub code: &'static str,
    pub applies_to: &'static [&'static str],
}

impl ReasonCode {
    pub const AAD_DIGEST_MISMATCH: &'static str = "aad_digest_mismatch";
    pub const ACCOUNT_BINDING_PRINCIPAL_MISMATCH: &'static str =
        "account_binding_principal_mismatch";
    pub const ACCOUNT_DATA_KEY_NOT_BACKED_UP: &'static str = "account_data_key_not_backed_up";
    pub const ACCOUNT_DEACTIVATED: &'static str = "account_deactivated";
    pub const ACCOUNT_ERASED: &'static str = "account_erased";
    pub const ACCOUNT_GENERATION_EQUIVOCATION: &'static str = "account_generation_equivocation";
    pub const ACCOUNT_LOCKED: &'static str = "account_locked";
    pub const ACCOUNT_STATUS_BINDING_ROLLBACK: &'static str = "account_status_binding_rollback";
    pub const ACCOUNT_STATUS_RECORD_FORK: &'static str = "account_status_record_fork";
    pub const ACCOUNT_STATUS_RECORD_STALE: &'static str = "account_status_record_stale";
    pub const ACCOUNT_STATUS_TRANSITION_INVALID: &'static str = "account_status_transition_invalid";
    pub const ACCOUNT_SUSPENDED: &'static str = "account_suspended";
    pub const ACCOUNTABILITY_GRANT_MISSING: &'static str = "accountability_grant_missing";
    pub const AEAD_NONCE_COUNTER_REPLAY: &'static str = "aead_nonce_counter_replay";
    pub const AGENT_DEACTIVATED: &'static str = "agent_deactivated";
    pub const AGENT_GRANT_EXCEEDS_KEY_SCOPE: &'static str = "agent_grant_exceeds_key_scope";
    pub const AGENT_KEY_AUTHORIZATION_EXPIRED: &'static str = "agent_key_authorization_expired";
    pub const AGENT_KEY_SCOPE_REAUTHORIZATION_REQUIRED: &'static str =
        "agent_key_scope_reauthorization_required";
    pub const AGENT_PARTICIPATION_CEILING_UNRESOLVED: &'static str =
        "agent_participation_ceiling_unresolved";
    pub const AGENT_PARTICIPATION_CEILING_WIDEN: &'static str = "agent_participation_ceiling_widen";
    pub const AGENT_PAUSED: &'static str = "agent_paused";
    pub const AGENT_PCR_GENESIS_DECLARATION_CONFLICT: &'static str =
        "agent_pcr_genesis_declaration_conflict";
    pub const AGENT_PCR_GENESIS_DECLARATION_MISSING: &'static str =
        "agent_pcr_genesis_declaration_missing";
    pub const AGENT_PROVISIONING_ALREADY_DECLARED: &'static str =
        "agent_provisioning_already_declared";
    pub const AGENT_REPLY_NOT_PERMITTED: &'static str = "agent_reply_not_permitted";
    pub const AGENT_REQUEST_ALREADY_APPROVED: &'static str = "agent_request_already_approved";
    pub const AGENT_REQUEST_NOT_EXPIRED: &'static str = "agent_request_not_expired";
    pub const AGENT_REQUEST_TERMINAL_CLOSED: &'static str = "agent_request_terminal_closed";
    pub const AGENT_REQUESTED_SCOPE_COMMITMENT_INVALID: &'static str =
        "agent_requested_scope_commitment_invalid";
    pub const AGENT_SESSION_SCOPE_REFRESH_REQUIRED: &'static str =
        "agent_session_scope_refresh_required";
    pub const APPLET_E2EE_JOIN_UNAUTHORIZED: &'static str = "applet_e2ee_join_unauthorized";
    pub const APPLET_INSTALL_PLAN_MISMATCH: &'static str = "applet_install_plan_mismatch";
    pub const APPLET_NAMESPACE_CONFLICT: &'static str = "applet_namespace_conflict";
    pub const APPLET_NAMESPACE_MISMATCH: &'static str = "applet_namespace_mismatch";
    pub const APPLET_NAMESPACE_PATTERN_INVALID: &'static str = "applet_namespace_pattern_invalid";
    pub const APPLET_REGISTRATION_EPOCH_EVIDENCE_DEACTIVATED: &'static str =
        "applet_registration_epoch_evidence_deactivated";
    pub const APPLET_REGISTRATION_UNAUTHORIZED: &'static str = "applet_registration_unauthorized";
    pub const APPLET_REVOKED: &'static str = "applet_revoked";
    pub const APPROVAL_ALREADY_CONSUMED: &'static str = "approval_already_consumed";
    pub const APPROVAL_CARRIER_UNREGISTERED: &'static str = "approval_carrier_unregistered";
    pub const APPROVAL_NONCE_REUSED: &'static str = "approval_nonce_reused";
    pub const APPROVAL_QUORUM_UNSATISFIABLE: &'static str = "approval_quorum_unsatisfiable";
    pub const APPROVAL_REQUIRED: &'static str = "approval_required";
    pub const AUDIENCE_MISMATCH: &'static str = "audience_mismatch";
    pub const AUDIENCE_UNKNOWN: &'static str = "audience_unknown";
    pub const AUTHORING_REQUEST_EXPIRED: &'static str = "authoring_request_expired";
    pub const AUTHORITY_EXPIRY_WIDENING: &'static str = "authority_expiry_widening";
    pub const AUTHORITY_REGRANT_DENIED: &'static str = "authority_regrant_denied";
    pub const AVATAR_BLOB_REF_INVALID: &'static str = "avatar_blob_ref_invalid";
    pub const BACKUP_DELETE_BREAKS_LIVE_KEY_COVERAGE: &'static str =
        "backup_delete_breaks_live_key_coverage";
    pub const BACKUP_OMITS_IN_USE_SECRET: &'static str = "backup_omits_in_use_secret";
    pub const BACKUP_REVISION_STALE: &'static str = "backup_revision_stale";
    pub const BACKUP_SUPERSEDED_BY_REPLACEMENT: &'static str = "backup_superseded_by_replacement";
    pub const BLOB_DIGEST_MISMATCH: &'static str = "blob_digest_mismatch";
    pub const BLOB_EXPIRED: &'static str = "blob_expired";
    pub const BLOB_PRESIGN_INVALID: &'static str = "blob_presign_invalid";
    pub const BLOB_QUOTA_EXCEEDED: &'static str = "blob_quota_exceeded";
    pub const BLOB_REDACTED: &'static str = "blob_redacted";
    pub const CALENDAR_ACTIVATION_MISMATCH: &'static str = "calendar_activation_mismatch";
    pub const CALENDAR_EVENT_CANCELLED: &'static str = "calendar_event_cancelled";
    pub const CALENDAR_SCHEDULE_UNAVAILABLE: &'static str = "calendar_schedule_unavailable";
    pub const CALENDAR_TZDB_MISMATCH: &'static str = "calendar_tzdb_mismatch";
    pub const CALL_ALREADY_ANSWERED: &'static str = "call_already_answered";
    pub const CALL_EXPIRED: &'static str = "call_expired";
    pub const CALL_MODERATION_UNAUTHORISED: &'static str = "call_moderation_unauthorised";
    pub const CALL_NOT_FOUND: &'static str = "call_not_found";
    pub const CALL_PARTICIPANT_REMOVED: &'static str = "call_participant_removed";
    pub const CALL_STATE_TERMINAL: &'static str = "call_state_terminal";
    pub const CALL_STATE_TRANSITION_INVALID: &'static str = "call_state_transition_invalid";
    pub const CBOR_BOUNDS_INVALID: &'static str = "cbor_bounds_invalid";
    pub const CBOR_NOT_DETERMINISTIC: &'static str = "cbor_not_deterministic";
    pub const CENSUS_PAGE_MISSING: &'static str = "census_page_missing";
    pub const CENSUS_STAGING_CAPACITY_EXCEEDED: &'static str = "census_staging_capacity_exceeded";
    pub const CHALLENGE_EXPIRED: &'static str = "challenge_expired";
    pub const CHALLENGE_FAILED: &'static str = "challenge_failed";
    pub const CHALLENGE_PROOF_INVALID: &'static str = "challenge_proof_invalid";
    pub const CHANNEL_KEY_REUSED: &'static str = "channel_key_reused";
    pub const CLAIM_FAILED: &'static str = "claim_failed";
    pub const CLAIM_INVALID: &'static str = "claim_invalid";
    pub const COMMIT_REVISION_MISMATCH: &'static str = "commit_revision_mismatch";
    pub const CONSENT_REVOKE: &'static str = "consent_revoke";
    pub const CONTACT_LINEAGE_CONFLICT: &'static str = "contact_lineage_conflict";
    pub const CONTACT_SCOPE_STALE: &'static str = "contact_scope_stale";
    pub const CROSS_DOMAIN_REPLAY_REJECTED: &'static str = "cross_domain_replay_rejected";
    pub const CROSS_REALM_STRUCTURAL_RELATION: &'static str = "cross_realm_structural_relation";
    pub const CURRENT_DID_AUTHORITY_UNAVAILABLE: &'static str = "current_did_authority_unavailable";
    pub const CURSOR_EXPIRED: &'static str = "cursor_expired";
    pub const CURSOR_INTEGRITY_INVALID: &'static str = "cursor_integrity_invalid";
    pub const CURSOR_INVALID: &'static str = "cursor_invalid";
    pub const DECRYPTION_PENDING: &'static str = "decryption_pending";
    pub const DEPENDENCY_MISSING: &'static str = "dependency_missing";
    pub const DEVICE_GENERATION_FENCED: &'static str = "device_generation_fenced";
    pub const DEVICE_MESSAGE_ID_CONFLICT: &'static str = "device_message_id_conflict";
    pub const DEVICE_REANCHOR_AUTHORITY_MISMATCH: &'static str =
        "device_reanchor_authority_mismatch";
    pub const DEVICE_REANCHOR_AUTHORIZE_MISMATCH: &'static str =
        "device_reanchor_authorize_mismatch";
    pub const DEVICE_REVOKED: &'static str = "device_revoked";
    pub const DEVICE_UNAUTHORIZED: &'static str = "device_unauthorized";
    pub const DID_ALREADY_EXISTS: &'static str = "did_already_exists";
    pub const DID_METHOD_SUCCESSOR_INVALID: &'static str = "did_method_successor_invalid";
    pub const DID_NOT_FOUND: &'static str = "did_not_found";
    pub const DID_PROOF_REQUIRED: &'static str = "did_proof_required";
    pub const DID_REVOKED: &'static str = "did_revoked";
    pub const DIGEST_MISMATCH: &'static str = "digest_mismatch";
    pub const DIRECT_CONVERSATION_BINDING_INVALID: &'static str =
        "direct_conversation_binding_invalid";
    pub const DIRECT_CONVERSATION_FOUNDING_UNIT_INVALID: &'static str =
        "direct_conversation_founding_unit_invalid";
    pub const DIRECT_CONVERSATION_INVITE_FORBIDDEN: &'static str =
        "direct_conversation_invite_forbidden";
    pub const DIRECT_CONVERSATION_MEMBER_COUNT_INVALID: &'static str =
        "direct_conversation_member_count_invalid";
    pub const DIRECT_CONVERSATION_PAIR_MATERIALIZATION_CONFLICT: &'static str =
        "direct_conversation_pair_materialization_conflict";
    pub const DIRECT_CONVERSATION_PARTICIPANT_AUTHORITY_DENIED: &'static str =
        "direct_conversation_participant_authority_denied";
    pub const DIRECT_CONVERSATION_ROOT_MASK_VIOLATION: &'static str =
        "direct_conversation_root_mask_violation";
    pub const DIRECT_CONVERSATION_SLOT_ALREADY_COMMITTED: &'static str =
        "direct_conversation_slot_already_committed";
    pub const DIRECT_CONVERSATION_SPACE_FORBIDDEN: &'static str =
        "direct_conversation_space_forbidden";
    pub const DIRECT_CONVERSATION_TERMINAL_FORBIDDEN: &'static str =
        "direct_conversation_terminal_forbidden";
    pub const DIRECT_CONVERSATION_THIRD_PARTY_MEMBER_FORBIDDEN: &'static str =
        "direct_conversation_third_party_member_forbidden";
    pub const DIRECT_CONVERSATION_UNAVAILABLE: &'static str = "direct_conversation_unavailable";
    pub const DIRECT_DOWNLOAD_DISALLOWED_PRESIGN_FORBIDDEN: &'static str =
        "direct_download_disallowed_presign_forbidden";
    pub const DISCUSSION_TRACK_DISABLED: &'static str = "discussion_track_disabled";
    pub const E2EE_KEY_SOURCE_UNAUTHORISED: &'static str = "e2ee_key_source_unauthorised";
    pub const EFFECTIVE_SCOPE_REDUCER_MANAGED: &'static str = "effective_scope_reducer_managed";
    pub const EGRESS_POLICY_DENIED: &'static str = "egress_policy_denied";
    pub const ENCRYPTED_SCOPE_SERVER_SEARCH_FORBIDDEN: &'static str =
        "encrypted_scope_server_search_forbidden";
    pub const ENDPOINT_AUTHORIZATION_INVALID: &'static str = "endpoint_authorization_invalid";
    pub const ENDPOINT_DELEGATION_PARENT_REVOKED: &'static str =
        "endpoint_delegation_parent_revoked";
    pub const EPOCH_MISMATCH: &'static str = "epoch_mismatch";
    pub const EPOCH_UPDATE_REQUIRED: &'static str = "epoch_update_required";
    pub const ERASURE_FEEDBACK_ORIGIN_SUPERSEDED: &'static str =
        "erasure_feedback_origin_superseded";
    pub const ERASURE_PENDING_IS_TERMINAL: &'static str = "erasure_pending_is_terminal";
    pub const ERASURE_RECEIPT_AUTHORITY_INVALID: &'static str = "erasure_receipt_authority_invalid";
    pub const ERASURE_RECEIPT_PROOF_INVALID: &'static str = "erasure_receipt_proof_invalid";
    pub const ERASURE_REQUEST_ALREADY_PENDING: &'static str = "erasure_request_already_pending";
    pub const ERASURE_STATUS_TOKEN_EXPIRED: &'static str = "erasure_status_token_expired";
    pub const EVENT_ID_DIGEST_MISMATCH: &'static str = "event_id_digest_mismatch";
    pub const EXTERNAL_RATE_LIMITED: &'static str = "external_rate_limited";
    pub const FOCUS_MISMATCH: &'static str = "focus_mismatch";
    pub const FOCUS_UNAVAILABLE_FOR_CLIENT: &'static str = "focus_unavailable_for_client";
    pub const FOUNDING_DEVICE_COMMITMENT_MISMATCH: &'static str =
        "founding_device_commitment_mismatch";
    pub const GATE_CHECK_FAILED: &'static str = "gate_check_failed";
    pub const GOVERNANCE_BINDING_MISMATCH: &'static str = "governance_binding_mismatch";
    pub const GRANT_ALREADY_CONSUMED: &'static str = "grant_already_consumed";
    pub const GRANT_EXCEEDS_ISSUER_AUTHORITY: &'static str = "grant_exceeds_issuer_authority";
    pub const GRANT_RELINQUISH_NOT_SUBJECT: &'static str = "grant_relinquish_not_subject";
    pub const GRANT_VALIDITY_WINDOW_EMPTY: &'static str = "grant_validity_window_empty";
    pub const HANDLE_HOLDER_ACCEPTANCE_MISSING: &'static str = "handle_holder_acceptance_missing";
    pub const HANDLE_HOMOGRAPH_FORBIDDEN: &'static str = "handle_homograph_forbidden";
    pub const HISTORICAL_DID_EVIDENCE_INVALID: &'static str = "historical_did_evidence_invalid";
    pub const HISTORY_NOT_VISIBLE: &'static str = "history_not_visible";
    pub const HLC_LOGICAL_OVERFLOW: &'static str = "hlc_logical_overflow";
    pub const HTTP_SIGNATURE_INVALID: &'static str = "http_signature_invalid";
    pub const HTTP_SIGNATURE_REQUIRED: &'static str = "http_signature_required";
    pub const HUMAN_APPROVAL_REQUIRED: &'static str = "human_approval_required";
    pub const ICE_CONFIG_DENIED: &'static str = "ice_config_denied";
    pub const IDENTITY_CREATION_ALREADY_ACCEPTED: &'static str =
        "identity_creation_already_accepted";
    pub const IDENTITY_CREATION_LEASE_FENCED: &'static str = "identity_creation_lease_fenced";
    pub const IDENTITY_METHOD_EVIDENCE_INVALID: &'static str = "identity_method_evidence_invalid";
    pub const INITIAL_SESSION_REQUEST_MISMATCH: &'static str = "initial_session_request_mismatch";
    pub const INVALID_ACK_TOKEN: &'static str = "invalid_ack_token";
    pub const INVALID_CANONICAL_JSON: &'static str = "invalid_canonical_json";
    pub const INVALID_ENCODING: &'static str = "invalid_encoding";
    pub const INVALID_MEMBERSHIP_TRANSITION: &'static str = "invalid_membership_transition";
    pub const INVITE_ALREADY_TERMINAL: &'static str = "invite_already_terminal";
    pub const INVITE_DIRECTED_INVITEE_MISMATCH: &'static str = "invite_directed_invitee_mismatch";
    pub const INVITE_LIVE_TARGET_OCCUPIED: &'static str = "invite_live_target_occupied";
    pub const JOIN_POLICY_DUPLICATE_GATE_ID: &'static str = "join_policy_duplicate_gate_id";
    pub const JOIN_RULE_POLICY_MISMATCH: &'static str = "join_rule_policy_mismatch";
    pub const JSON_INVALID: &'static str = "json_invalid";
    pub const KEY_BACKUP_WIRE_SCHEMA_REQUIRED: &'static str = "key_backup_wire_schema_required";
    pub const KEYPACKAGE_ALREADY_CONSUMED: &'static str = "keypackage_already_consumed";
    pub const KEYPACKAGE_CLAIM_RATE_LIMITED: &'static str = "keypackage_claim_rate_limited";
    pub const KEYPACKAGE_EXPIRED: &'static str = "keypackage_expired";
    pub const KEYPACKAGE_ROTATED: &'static str = "keypackage_rotated";
    pub const KEYPACKAGE_UNKNOWN: &'static str = "keypackage_unknown";
    pub const KEYPACKAGE_WELCOME_BINDING_MISMATCH: &'static str =
        "keypackage_welcome_binding_mismatch";
    pub const KEYPACKAGE_WELCOME_BINDING_PENDING: &'static str =
        "keypackage_welcome_binding_pending";
    pub const LAST_RESORT_NOT_SUPPORTED: &'static str = "last_resort_not_supported";
    pub const LAST_RESORT_REALM_AFFINITY_VIOLATION: &'static str =
        "last_resort_realm_affinity_violation";
    pub const LAST_RESORT_ROTATION_REQUIRED: &'static str = "last_resort_rotation_required";
    pub const LEGAL_HOLD_ACTIVE: &'static str = "legal_hold_active";
    pub const LIMIT_EXCEEDED: &'static str = "limit_exceeded";
    pub const MEDIA_NEGOTIATION_TIMEOUT: &'static str = "media_negotiation_timeout";
    pub const MEDIA_PERMISSION_DENIED: &'static str = "media_permission_denied";
    pub const MEDIA_PLAINTEXT_SERVICE_NOT_AUTHORISED: &'static str =
        "media_plaintext_service_not_authorised";
    pub const MEDIA_PLAINTEXT_WARNING_REQUIRED: &'static str = "media_plaintext_warning_required";
    pub const MEDIA_SERVICE_BINDING_UNCOVERED: &'static str = "media_service_binding_uncovered";
    pub const MEDIA_SERVICE_FOCI_REQUIRED: &'static str = "media_service_foci_required";
    pub const MEMBER_IDENTITY_PROOF_INVALID: &'static str = "member_identity_proof_invalid";
    pub const MEMBER_IDENTITY_STATE_MISMATCH: &'static str = "member_identity_state_mismatch";
    pub const MEMBER_IDENTITY_UNKNOWN_SEGMENT: &'static str = "member_identity_unknown_segment";
    pub const METHOD_NOT_ALLOWED: &'static str = "method_not_allowed";
    pub const MIMI_DRAFT_UNSUPPORTED: &'static str = "mimi_draft_unsupported";
    pub const MIMI_E2EE_BOUNDARY_UNMARKED: &'static str = "mimi_e2ee_boundary_unmarked";
    pub const MIMI_GOVERNANCE_BINDING_MISMATCH: &'static str = "mimi_governance_binding_mismatch";
    pub const MIMI_GOVERNANCE_BINDING_MISSING: &'static str = "mimi_governance_binding_missing";
    pub const MIMI_OBSERVER_WRITE_FORBIDDEN: &'static str = "mimi_observer_write_forbidden";
    pub const MIMI_POLICY_REVISION_MISMATCH: &'static str = "mimi_policy_revision_mismatch";
    pub const MIMI_ROOM_BINDING_EVENT_INVALID: &'static str = "mimi_room_binding_event_invalid";
    pub const MIMI_ROOM_BINDING_MIGRATION_PROOF_INVALID: &'static str =
        "mimi_room_binding_migration_proof_invalid";
    pub const MIMI_ROOM_BINDING_STATUS_TRANSITION_INVALID: &'static str =
        "mimi_room_binding_status_transition_invalid";
    pub const MIMI_ROOM_STATE_INCOMPATIBLE: &'static str = "mimi_room_state_incompatible";
    pub const MLS_ACTIVATION_IRREVERSIBLE: &'static str = "mls_activation_irreversible";
    pub const MLS_ACTIVATION_REQUIRED: &'static str = "mls_activation_required";
    pub const MLS_GOVERNANCE_BINDING_STALE: &'static str = "mls_governance_binding_stale";
    pub const MLS_JOIN_GRANT_NOT_APPLICABLE: &'static str = "mls_join_grant_not_applicable";
    pub const MLS_JOIN_GRANT_REQUIRED: &'static str = "mls_join_grant_required";
    pub const MODERATION_CONTROL_SPLIT: &'static str = "moderation_control_split";
    pub const MODERATION_STATE_CONFLICT: &'static str = "moderation_state_conflict";
    pub const NOT_IMPLEMENTED: &'static str = "not_implemented";
    pub const NOT_MEMBER: &'static str = "not_member";
    pub const OBJECT_ID_NOT_EVENT_DERIVED: &'static str = "object_id_not_event_derived";
    pub const OK: &'static str = "ok";
    pub const OPERATION_SELECTOR_REQUIRED: &'static str = "operation_selector_required";
    pub const OPERATOR_REJECTED: &'static str = "operator_rejected";
    pub const ORGANIZATION_REGISTRATION_CHALLENGE_INVALID: &'static str =
        "organization_registration_challenge_invalid";
    pub const ORGANIZATION_REGISTRATION_CONTROL_PROOF_INVALID: &'static str =
        "organization_registration_control_proof_invalid";
    pub const ORGANIZATION_REGISTRATION_QUORUM_NOT_MET: &'static str =
        "organization_registration_quorum_not_met";
    pub const ORGANIZATION_REGISTRATION_REVOKED: &'static str = "organization_registration_revoked";
    pub const ORGANIZATION_REGISTRATION_STALE: &'static str = "organization_registration_stale";
    pub const OUTGOING_HIGHER_PRIORITY_REQUEST_ACTIVE: &'static str =
        "outgoing_higher_priority_request_active";
    pub const PARAM_INVALID: &'static str = "param_invalid";
    pub const PARAM_MISSING: &'static str = "param_missing";
    pub const PARTICIPANT_BINDING_INVALID: &'static str = "participant_binding_invalid";
    pub const PARTICIPANT_ID_UNRECOGNISED: &'static str = "participant_id_unrecognised";
    pub const PATCH_ATOMIC_CONFLICT: &'static str = "patch_atomic_conflict";
    pub const PATCH_PATH_INVALID: &'static str = "patch_path_invalid";
    pub const PATCH_PATH_REDUCER_MANAGED: &'static str = "patch_path_reducer_managed";
    pub const PATCH_UNSET_REDACTABLE_FIELD: &'static str = "patch_unset_redactable_field";
    pub const PAYLOAD_DIGEST_MISMATCH: &'static str = "payload_digest_mismatch";
    pub const PCR_GENESIS_CONFLICT: &'static str = "pcr_genesis_conflict";
    pub const PCR_GENESIS_UNIT_INVALID: &'static str = "pcr_genesis_unit_invalid";
    pub const PIN_TARGET_NOT_PINNED: &'static str = "pin_target_not_pinned";
    pub const POLICY_DENIED: &'static str = "policy_denied";
    pub const POLICY_REVISION_GAP: &'static str = "policy_revision_gap";
    pub const POLICY_REVISION_ROLLBACK: &'static str = "policy_revision_rollback";
    pub const POLICY_REVOKED: &'static str = "policy_revoked";
    pub const POLICY_VIOLATION: &'static str = "policy_violation";
    pub const POLL_ALREADY_CLOSED: &'static str = "poll_already_closed";
    pub const POLL_CLOSE_NOT_CREATOR: &'static str = "poll_close_not_creator";
    pub const POLL_CLOSE_REDACTION_FORBIDDEN: &'static str = "poll_close_redaction_forbidden";
    pub const POLL_IMMUTABLE_FIELD_MODIFIED: &'static str = "poll_immutable_field_modified";
    pub const PRESIGN_EXPIRED: &'static str = "presign_expired";
    pub const PRESIGN_INVALID: &'static str = "presign_invalid";
    pub const PRESIGN_SCOPE_MISMATCH: &'static str = "presign_scope_mismatch";
    pub const PRIMARY_TRACK_REQUIRED: &'static str = "primary_track_required";
    pub const PRINCIPAL_CONTROL_EVENT_KIND_FORBIDDEN: &'static str =
        "principal_control_event_kind_forbidden";
    pub const PRINCIPAL_DEACTIVATED: &'static str = "principal_deactivated";
    pub const PRINCIPAL_UNKNOWN: &'static str = "principal_unknown";
    pub const PRIVATE_ATTACHMENT: &'static str = "private_attachment";
    pub const PROFILE_UNAVAILABLE: &'static str = "profile_unavailable";
    pub const PROJECTION_INCOMPLETE: &'static str = "projection_incomplete";
    pub const PROOF_FAILED: &'static str = "proof_failed";
    pub const PROOF_INVALID: &'static str = "proof_invalid";
    pub const PUSH_GATEWAY_UNREACHABLE: &'static str = "push_gateway_unreachable";
    pub const PUSH_PAYLOAD_TOO_LARGE: &'static str = "push_payload_too_large";
    pub const PUSH_ROUTE_INLINE_REGISTRATION_REQUIRED: &'static str =
        "push_route_inline_registration_required";
    pub const PUSH_ROUTE_LIMIT_EXCEEDED: &'static str = "push_route_limit_exceeded";
    pub const PUSH_ROUTE_REGISTRATION_RATE_LIMITED: &'static str =
        "push_route_registration_rate_limited";
    pub const PUSH_TARGET_UNKNOWN: &'static str = "push_target_unknown";
    pub const PUSH_TOKEN_INVALID: &'static str = "push_token_invalid";
    pub const PUSH_TOKEN_UNKNOWN: &'static str = "push_token_unknown";
    pub const QUARANTINE: &'static str = "quarantine";
    pub const QUARANTINED: &'static str = "quarantined";
    pub const QUERY_INVALID: &'static str = "query_invalid";
    pub const QUEUE_FULL: &'static str = "queue_full";
    pub const RANK_REBALANCE_NOT_NEEDED: &'static str = "rank_rebalance_not_needed";
    pub const RANK_REBALANCE_STALE_SNAPSHOT: &'static str = "rank_rebalance_stale_snapshot";
    pub const REALM_ALIAS_AUTHORITY_MISMATCH: &'static str = "realm_alias_authority_mismatch";
    pub const REALM_ALIAS_HOMOGRAPH_FORBIDDEN: &'static str = "realm_alias_homograph_forbidden";
    pub const REALM_ALIAS_TAKEN: &'static str = "realm_alias_taken";
    pub const REALM_ALREADY_EXISTS: &'static str = "realm_already_exists";
    pub const REALM_AUTHORITY_CONTROLLER_MISMATCH: &'static str =
        "realm_authority_controller_mismatch";
    pub const REALM_AUTHORITY_ROOT_CONFLICT: &'static str = "realm_authority_root_conflict";
    pub const REALM_AUTHORITY_ROOT_MISSING: &'static str = "realm_authority_root_missing";
    pub const REALM_FROZEN: &'static str = "realm_frozen";
    pub const REALM_ID_NOT_EVENT_DERIVED: &'static str = "realm_id_not_event_derived";
    pub const REALM_LINK_INVALID_TRANSITION: &'static str = "realm_link_invalid_transition";
    pub const REALM_LINK_SELF_REFERENCE: &'static str = "realm_link_self_reference";
    pub const REALM_ORGANIZATION_AUTHORIZATION_INVALID: &'static str =
        "realm_organization_authorization_invalid";
    pub const REALM_ORGANIZATION_EXPIRED: &'static str = "realm_organization_expired";
    pub const REALM_STATE_SNAPSHOT_AUTHORITY_UNVERIFIED: &'static str =
        "realm_state_snapshot_authority_unverified";
    pub const REALM_STATE_SNAPSHOT_UNAVAILABLE: &'static str = "realm_state_snapshot_unavailable";
    pub const REAUTHENTICATION_REQUIRED: &'static str = "reauthentication_required";
    pub const RECORDING_ARTIFACT_PIPELINE_BYPASSED: &'static str =
        "recording_artifact_pipeline_bypassed";
    pub const RECORDING_CONSENT_REQUIRED: &'static str = "recording_consent_required";
    pub const RECORDING_DENIED: &'static str = "recording_denied";
    pub const RECORDING_STATE_TRANSITION_INVALID: &'static str =
        "recording_state_transition_invalid";
    pub const RECOVERY_EVIDENCE_UNBOUND: &'static str = "recovery_evidence_unbound";
    pub const RECOVERY_POLICY_DEVICE_UNAUTHORIZED: &'static str =
        "recovery_policy_device_unauthorized";
    pub const RECOVERY_POLICY_EQUIVOCATION: &'static str = "recovery_policy_equivocation";
    pub const RECOVERY_POLICY_GENESIS_NOT_V1: &'static str = "recovery_policy_genesis_not_v1";
    pub const RECOVERY_POLICY_MISMATCH: &'static str = "recovery_policy_mismatch";
    pub const RECOVERY_POLICY_REVISION_NOT_MONOTONIC: &'static str =
        "recovery_policy_revision_not_monotonic";
    pub const RECOVERY_POLICY_REVOKED: &'static str = "recovery_policy_revoked";
    pub const RECOVERY_POLICY_SUPERSEDES_INVALID: &'static str =
        "recovery_policy_supersedes_invalid";
    pub const RECOVERY_PRINCIPAL_ISOLATION: &'static str = "recovery_principal_isolation";
    pub const RECOVERY_PROOF_KIND_NOT_ALLOWED: &'static str = "recovery_proof_kind_not_allowed";
    pub const RECOVERY_PROOF_KIND_UNIMPLEMENTED: &'static str = "recovery_proof_kind_unimplemented";
    pub const RECOVERY_PROOF_KIND_UNKNOWN: &'static str = "recovery_proof_kind_unknown";
    pub const RECOVERY_PUBLICATION_AUTHORITY_INVALID: &'static str =
        "recovery_publication_authority_invalid";
    pub const RECOVERY_RECEIPT_COMPLETED_AT_AFTER_COMMIT: &'static str =
        "recovery_receipt_completed_at_after_commit";
    pub const RECOVERY_REQUIRED: &'static str = "recovery_required";
    pub const RECOVERY_SESSION_CHALLENGE_MISMATCH: &'static str =
        "recovery_session_challenge_mismatch";
    pub const RECOVERY_SESSION_NOT_PENDING: &'static str = "recovery_session_not_pending";
    pub const REDACTION_PRESERVE_INVALID_PATH: &'static str = "redaction_preserve_invalid_path";
    pub const REDACTION_PRESERVE_NOT_STRICT_SUBSET: &'static str =
        "redaction_preserve_not_strict_subset";
    pub const REDUCER_PROJECTION_FAILED: &'static str = "reducer_projection_failed";
    pub const RELATION_KIND_CONTAINS_DERIVED: &'static str = "relation_kind_contains_derived";
    pub const RELATION_KIND_WATCHES_DERIVED: &'static str = "relation_kind_watches_derived";
    pub const RELATION_REPLACE_CROSS_REALM_FORBIDDEN: &'static str =
        "relation_replace_cross_realm_forbidden";
    pub const RELATION_REPLACE_SAME_TARGET: &'static str = "relation_replace_same_target";
    pub const RESOLUTION_HISTORY_ANCESTOR_UNKNOWN: &'static str =
        "resolution_history_ancestor_unknown";
    pub const REVISION_STALE: &'static str = "revision_stale";
    pub const REVISION_UNAVAILABLE: &'static str = "revision_unavailable";
    pub const RISK_POLICY: &'static str = "risk_policy";
    pub const ROUTING_UNLINKABILITY_PRESIGN_FORBIDDEN: &'static str =
        "routing_unlinkability_presign_forbidden";
    pub const RSVP_BASIS_MALFORMED: &'static str = "rsvp_basis_malformed";
    pub const RSVP_OCCURRENCE_NOT_CANONICAL: &'static str = "rsvp_occurrence_not_canonical";
    pub const SCOPE_REF_MISMATCH: &'static str = "scope_ref_mismatch";
    pub const SECRET_ID_REUSED_FOR_DIFFERENT_KEY: &'static str =
        "secret_id_reused_for_different_key";
    pub const SEGMENT_AEAD_FAILED: &'static str = "segment_aead_failed";
    pub const SEGMENT_BOUNDS_INVALID: &'static str = "segment_bounds_invalid";
    pub const SEGMENT_REPLAY: &'static str = "segment_replay";
    pub const SEGMENT_SEQUENCE_INVALID: &'static str = "segment_sequence_invalid";
    pub const SEGMENT_STREAM_TRUNCATED: &'static str = "segment_stream_truncated";
    pub const SELECTOR_ACTOR_WILDCARD_FORBIDDEN: &'static str = "selector_actor_wildcard_forbidden";
    pub const SELECTOR_TOO_COMPLEX: &'static str = "selector_too_complex";
    pub const SERIES_CHAIN_BROKEN: &'static str = "series_chain_broken";
    pub const SERIES_PREDECESSOR_NOT_FOUND: &'static str = "series_predecessor_not_found";
    pub const SERIES_SEQ_NOT_MONOTONIC: &'static str = "series_seq_not_monotonic";
    pub const SERVICE_IDENTITY_CONFLICT: &'static str = "service_identity_conflict";
    pub const SERVICE_IDENTITY_PROVIDER_UNAVAILABLE: &'static str =
        "service_identity_provider_unavailable";
    pub const SERVICE_NOT_PLAINTEXT_VISIBLE: &'static str = "service_not_plaintext_visible";
    pub const SERVICE_PREROTATION_INVALID: &'static str = "service_prerotation_invalid";
    pub const SERVICE_REGISTRATION_DENIED: &'static str = "service_registration_denied";
    pub const SERVICE_ROUTE_FORK: &'static str = "service_route_fork";
    pub const SERVICE_UNAVAILABLE: &'static str = "service_unavailable";
    pub const SESSION_FOCUS_ALREADY_COMMITTED: &'static str = "session_focus_already_committed";
    pub const SESSION_FOCUS_NO_SPLIT_BRAIN: &'static str = "session_focus_no_split_brain";
    pub const SESSION_GRANT_NOT_FOUND: &'static str = "session_grant_not_found";
    pub const SESSION_GRANT_REPLAY_EXPIRED: &'static str = "session_grant_replay_expired";
    pub const SESSION_GRANT_REPLAY_INDETERMINATE: &'static str =
        "session_grant_replay_indeterminate";
    pub const SESSION_GRANT_REPLAY_TERMINAL: &'static str = "session_grant_replay_terminal";
    pub const SESSION_LOGGED_OUT: &'static str = "session_logged_out";
    pub const SESSION_REVOKE_SELECTOR_CONFLICT: &'static str = "session_revoke_selector_conflict";
    pub const SFU_NOT_ALLOWED: &'static str = "sfu_not_allowed";
    pub const SIDECAR_CREATE_DENIED: &'static str = "sidecar_create_denied";
    pub const SIGNAL_CLASS_DENIED: &'static str = "signal_class_denied";
    pub const SIGNAL_DELIVERY_UNAVAILABLE: &'static str = "signal_delivery_unavailable";
    pub const SIGNAL_PLAINTEXT_FORBIDDEN: &'static str = "signal_plaintext_forbidden";
    pub const SIGNAL_RAIL_UNAVAILABLE: &'static str = "signal_rail_unavailable";
    pub const SIGNAL_SCOPE_RATE_LIMITED: &'static str = "signal_scope_rate_limited";
    pub const SIGNAL_TTL_OUT_OF_RANGE: &'static str = "signal_ttl_out_of_range";
    pub const SIGNATURE_WINDOW_INVALID: &'static str = "signature_window_invalid";
    pub const SNAPSHOT_CAPACITY_EXCEEDED: &'static str = "snapshot_capacity_exceeded";
    pub const SOFT_LOGGED_OUT: &'static str = "soft_logged_out";
    pub const SOURCE_REFS_UNVERIFIABLE: &'static str = "source_refs_unverifiable";
    pub const SPACE_ALREADY_TERMINAL: &'static str = "space_already_terminal";
    pub const SPACE_HAS_LIVE_DEPENDENTS: &'static str = "space_has_live_dependents";
    pub const SPACE_NOT_ACTIVE: &'static str = "space_not_active";
    pub const SPACE_NOT_ARCHIVED: &'static str = "space_not_archived";
    pub const SPACE_PARENT_CYCLE: &'static str = "space_parent_cycle";
    pub const SPACE_PARENT_MISMATCH: &'static str = "space_parent_mismatch";
    pub const SPACE_PARENT_UNREADABLE: &'static str = "space_parent_unreadable";
    pub const SPACE_REALM_MISMATCH: &'static str = "space_realm_mismatch";
    pub const STATE_ENTRY_LIMIT_EXCEEDED: &'static str = "state_entry_limit_exceeded";
    pub const STATE_MISMATCH: &'static str = "state_mismatch";
    pub const STRAND_ALREADY_TERMINAL: &'static str = "strand_already_terminal";
    pub const STRAND_NOT_ACTIVE: &'static str = "strand_not_active";
    pub const STRAND_NOT_ARCHIVED: &'static str = "strand_not_archived";
    pub const STREAM_DROPPED: &'static str = "stream_dropped";
    pub const STREAM_TAIL_MISSING: &'static str = "stream_tail_missing";
    pub const STRUCTURE_DEPTH_EXCEEDED: &'static str = "structure_depth_exceeded";
    pub const SUPERSEDED: &'static str = "superseded";
    pub const SUPERSEDED_SERIES_LIMIT_EXCEEDED: &'static str = "superseded_series_limit_exceeded";
    pub const TEST_SIGNING_MATERIAL_DENIED: &'static str = "test_signing_material_denied";
    pub const TOKEN_ISSUER_UNAUTHORISED: &'static str = "token_issuer_unauthorised";
    pub const TRACK_DISABLED: &'static str = "track_disabled";
    pub const TRANSCRIPTION_ARTIFACT_PIPELINE_BYPASSED: &'static str =
        "transcription_artifact_pipeline_bypassed";
    pub const TRANSCRIPTION_DENIED: &'static str = "transcription_denied";
    pub const TURN_CREDENTIAL_EXPIRED: &'static str = "turn_credential_expired";
    pub const UNKNOWN_EVENT_KIND: &'static str = "unknown_event_kind";
    pub const UNKNOWN_FIELD: &'static str = "unknown_field";
    pub const UNKNOWN_FOCUS_TYPE: &'static str = "unknown_focus_type";
    pub const UNRECOGNIZED_ENDPOINT: &'static str = "unrecognized_endpoint";
    pub const UNRESOLVED_BASIS: &'static str = "unresolved_basis";
    pub const UNSUPPORTED_AEAD_PROFILE: &'static str = "unsupported_aead_profile";
    pub const UNSUPPORTED_ATTACHMENT_SCHEME: &'static str = "unsupported_attachment_scheme";
    pub const UNSUPPORTED_CIPHERSUITE: &'static str = "unsupported_ciphersuite";
    pub const UNSUPPORTED_CONTENT_ENCODING: &'static str = "unsupported_content_encoding";
    pub const UNSUPPORTED_DID_METHOD: &'static str = "unsupported_did_method";
    pub const UNSUPPORTED_DIGEST_ALGORITHM: &'static str = "unsupported_digest_algorithm";
    pub const UNSUPPORTED_EVENT_KIND: &'static str = "unsupported_event_kind";
    pub const UNSUPPORTED_FEATURE: &'static str = "unsupported_feature";
    pub const UNSUPPORTED_HPKE_SUITE: &'static str = "unsupported_hpke_suite";
    pub const UNSUPPORTED_MEDIA_POLICY: &'static str = "unsupported_media_policy";
    pub const UNSUPPORTED_OPERATION_VERSION: &'static str = "unsupported_operation_version";
    pub const UNSUPPORTED_ORGANIZATION_REGISTRATION_SCOPE: &'static str =
        "unsupported_organization_registration_scope";
    pub const UNSUPPORTED_PROFILE: &'static str = "unsupported_profile";
    pub const UNSUPPORTED_PROFILE_PATCH_PATH: &'static str = "unsupported_profile_patch_path";
    pub const UNSUPPORTED_PROTOCOL_VERSION: &'static str = "unsupported_protocol_version";
    pub const UNSUPPORTED_SIGNATURE_ALGORITHM: &'static str = "unsupported_signature_algorithm";
    pub const UNTRUSTED_BACKUP_SIGNATURE: &'static str = "untrusted_backup_signature";
    pub const VERIFICATION_METHOD_PRINCIPAL_MISMATCH: &'static str =
        "verification_method_principal_mismatch";
    pub const WATCH_MUST_BE_SELF: &'static str = "watch_must_be_self";
    pub const WEBVH_CACHE_TOO_STALE: &'static str = "webvh_cache_too_stale";
    pub const WEBVH_WITNESS_CONTROLLING_ORGANIZATION_UNVERIFIED: &'static str =
        "webvh_witness_controlling_organization_unverified";
    pub const WEBVH_WITNESS_EVIDENCE_STALE: &'static str = "webvh_witness_evidence_stale";
    pub const WEBVH_WITNESS_PARAMETER_MALFORMED: &'static str = "webvh_witness_parameter_malformed";
    pub const WEBVH_WITNESS_PROOF_INVALID: &'static str = "webvh_witness_proof_invalid";
    pub const WEBVH_WITNESS_PROOFS_UNAVAILABLE: &'static str = "webvh_witness_proofs_unavailable";
    pub const WEBVH_WITNESS_THRESHOLD_NOT_MET: &'static str = "webvh_witness_threshold_not_met";
    pub const WELCOME_CAPABILITY_MISMATCH: &'static str = "welcome_capability_mismatch";
    pub const WITNESS_DISAGREEMENT: &'static str = "witness_disagreement";

    pub fn as_str(&self) -> &str {
        match self {
            Self::AadDigestMismatch => Self::AAD_DIGEST_MISMATCH,
            Self::AccountBindingPrincipalMismatch => Self::ACCOUNT_BINDING_PRINCIPAL_MISMATCH,
            Self::AccountDataKeyNotBackedUp => Self::ACCOUNT_DATA_KEY_NOT_BACKED_UP,
            Self::AccountDeactivated => Self::ACCOUNT_DEACTIVATED,
            Self::AccountErased => Self::ACCOUNT_ERASED,
            Self::AccountGenerationEquivocation => Self::ACCOUNT_GENERATION_EQUIVOCATION,
            Self::AccountLocked => Self::ACCOUNT_LOCKED,
            Self::AccountStatusBindingRollback => Self::ACCOUNT_STATUS_BINDING_ROLLBACK,
            Self::AccountStatusRecordFork => Self::ACCOUNT_STATUS_RECORD_FORK,
            Self::AccountStatusRecordStale => Self::ACCOUNT_STATUS_RECORD_STALE,
            Self::AccountStatusTransitionInvalid => Self::ACCOUNT_STATUS_TRANSITION_INVALID,
            Self::AccountSuspended => Self::ACCOUNT_SUSPENDED,
            Self::AccountabilityGrantMissing => Self::ACCOUNTABILITY_GRANT_MISSING,
            Self::AeadNonceCounterReplay => Self::AEAD_NONCE_COUNTER_REPLAY,
            Self::AgentDeactivated => Self::AGENT_DEACTIVATED,
            Self::AgentGrantExceedsKeyScope => Self::AGENT_GRANT_EXCEEDS_KEY_SCOPE,
            Self::AgentKeyAuthorizationExpired => Self::AGENT_KEY_AUTHORIZATION_EXPIRED,
            Self::AgentKeyScopeReauthorizationRequired => {
                Self::AGENT_KEY_SCOPE_REAUTHORIZATION_REQUIRED
            }
            Self::AgentParticipationCeilingUnresolved => {
                Self::AGENT_PARTICIPATION_CEILING_UNRESOLVED
            }
            Self::AgentParticipationCeilingWiden => Self::AGENT_PARTICIPATION_CEILING_WIDEN,
            Self::AgentPaused => Self::AGENT_PAUSED,
            Self::AgentPcrGenesisDeclarationConflict => {
                Self::AGENT_PCR_GENESIS_DECLARATION_CONFLICT
            }
            Self::AgentPcrGenesisDeclarationMissing => Self::AGENT_PCR_GENESIS_DECLARATION_MISSING,
            Self::AgentProvisioningAlreadyDeclared => Self::AGENT_PROVISIONING_ALREADY_DECLARED,
            Self::AgentReplyNotPermitted => Self::AGENT_REPLY_NOT_PERMITTED,
            Self::AgentRequestAlreadyApproved => Self::AGENT_REQUEST_ALREADY_APPROVED,
            Self::AgentRequestNotExpired => Self::AGENT_REQUEST_NOT_EXPIRED,
            Self::AgentRequestTerminalClosed => Self::AGENT_REQUEST_TERMINAL_CLOSED,
            Self::AgentRequestedScopeCommitmentInvalid => {
                Self::AGENT_REQUESTED_SCOPE_COMMITMENT_INVALID
            }
            Self::AgentSessionScopeRefreshRequired => Self::AGENT_SESSION_SCOPE_REFRESH_REQUIRED,
            Self::AppletE2eeJoinUnauthorized => Self::APPLET_E2EE_JOIN_UNAUTHORIZED,
            Self::AppletInstallPlanMismatch => Self::APPLET_INSTALL_PLAN_MISMATCH,
            Self::AppletNamespaceConflict => Self::APPLET_NAMESPACE_CONFLICT,
            Self::AppletNamespaceMismatch => Self::APPLET_NAMESPACE_MISMATCH,
            Self::AppletNamespacePatternInvalid => Self::APPLET_NAMESPACE_PATTERN_INVALID,
            Self::AppletRegistrationEpochEvidenceDeactivated => {
                Self::APPLET_REGISTRATION_EPOCH_EVIDENCE_DEACTIVATED
            }
            Self::AppletRegistrationUnauthorized => Self::APPLET_REGISTRATION_UNAUTHORIZED,
            Self::AppletRevoked => Self::APPLET_REVOKED,
            Self::ApprovalAlreadyConsumed => Self::APPROVAL_ALREADY_CONSUMED,
            Self::ApprovalCarrierUnregistered => Self::APPROVAL_CARRIER_UNREGISTERED,
            Self::ApprovalNonceReused => Self::APPROVAL_NONCE_REUSED,
            Self::ApprovalQuorumUnsatisfiable => Self::APPROVAL_QUORUM_UNSATISFIABLE,
            Self::ApprovalRequired => Self::APPROVAL_REQUIRED,
            Self::AudienceMismatch => Self::AUDIENCE_MISMATCH,
            Self::AudienceUnknown => Self::AUDIENCE_UNKNOWN,
            Self::AuthoringRequestExpired => Self::AUTHORING_REQUEST_EXPIRED,
            Self::AuthorityExpiryWidening => Self::AUTHORITY_EXPIRY_WIDENING,
            Self::AuthorityRegrantDenied => Self::AUTHORITY_REGRANT_DENIED,
            Self::AvatarBlobRefInvalid => Self::AVATAR_BLOB_REF_INVALID,
            Self::BackupDeleteBreaksLiveKeyCoverage => Self::BACKUP_DELETE_BREAKS_LIVE_KEY_COVERAGE,
            Self::BackupOmitsInUseSecret => Self::BACKUP_OMITS_IN_USE_SECRET,
            Self::BackupRevisionStale => Self::BACKUP_REVISION_STALE,
            Self::BackupSupersededByReplacement => Self::BACKUP_SUPERSEDED_BY_REPLACEMENT,
            Self::BlobDigestMismatch => Self::BLOB_DIGEST_MISMATCH,
            Self::BlobExpired => Self::BLOB_EXPIRED,
            Self::BlobPresignInvalid => Self::BLOB_PRESIGN_INVALID,
            Self::BlobQuotaExceeded => Self::BLOB_QUOTA_EXCEEDED,
            Self::BlobRedacted => Self::BLOB_REDACTED,
            Self::CalendarActivationMismatch => Self::CALENDAR_ACTIVATION_MISMATCH,
            Self::CalendarEventCancelled => Self::CALENDAR_EVENT_CANCELLED,
            Self::CalendarScheduleUnavailable => Self::CALENDAR_SCHEDULE_UNAVAILABLE,
            Self::CalendarTzdbMismatch => Self::CALENDAR_TZDB_MISMATCH,
            Self::CallAlreadyAnswered => Self::CALL_ALREADY_ANSWERED,
            Self::CallExpired => Self::CALL_EXPIRED,
            Self::CallModerationUnauthorised => Self::CALL_MODERATION_UNAUTHORISED,
            Self::CallNotFound => Self::CALL_NOT_FOUND,
            Self::CallParticipantRemoved => Self::CALL_PARTICIPANT_REMOVED,
            Self::CallStateTerminal => Self::CALL_STATE_TERMINAL,
            Self::CallStateTransitionInvalid => Self::CALL_STATE_TRANSITION_INVALID,
            Self::CborBoundsInvalid => Self::CBOR_BOUNDS_INVALID,
            Self::CborNotDeterministic => Self::CBOR_NOT_DETERMINISTIC,
            Self::CensusPageMissing => Self::CENSUS_PAGE_MISSING,
            Self::CensusStagingCapacityExceeded => Self::CENSUS_STAGING_CAPACITY_EXCEEDED,
            Self::ChallengeExpired => Self::CHALLENGE_EXPIRED,
            Self::ChallengeFailed => Self::CHALLENGE_FAILED,
            Self::ChallengeProofInvalid => Self::CHALLENGE_PROOF_INVALID,
            Self::ChannelKeyReused => Self::CHANNEL_KEY_REUSED,
            Self::ClaimFailed => Self::CLAIM_FAILED,
            Self::ClaimInvalid => Self::CLAIM_INVALID,
            Self::CommitRevisionMismatch => Self::COMMIT_REVISION_MISMATCH,
            Self::ConsentRevoke => Self::CONSENT_REVOKE,
            Self::ContactLineageConflict => Self::CONTACT_LINEAGE_CONFLICT,
            Self::ContactScopeStale => Self::CONTACT_SCOPE_STALE,
            Self::CrossDomainReplayRejected => Self::CROSS_DOMAIN_REPLAY_REJECTED,
            Self::CrossRealmStructuralRelation => Self::CROSS_REALM_STRUCTURAL_RELATION,
            Self::CurrentDidAuthorityUnavailable => Self::CURRENT_DID_AUTHORITY_UNAVAILABLE,
            Self::CursorExpired => Self::CURSOR_EXPIRED,
            Self::CursorIntegrityInvalid => Self::CURSOR_INTEGRITY_INVALID,
            Self::CursorInvalid => Self::CURSOR_INVALID,
            Self::DecryptionPending => Self::DECRYPTION_PENDING,
            Self::DependencyMissing => Self::DEPENDENCY_MISSING,
            Self::DeviceGenerationFenced => Self::DEVICE_GENERATION_FENCED,
            Self::DeviceMessageIdConflict => Self::DEVICE_MESSAGE_ID_CONFLICT,
            Self::DeviceReanchorAuthorityMismatch => Self::DEVICE_REANCHOR_AUTHORITY_MISMATCH,
            Self::DeviceReanchorAuthorizeMismatch => Self::DEVICE_REANCHOR_AUTHORIZE_MISMATCH,
            Self::DeviceRevoked => Self::DEVICE_REVOKED,
            Self::DeviceUnauthorized => Self::DEVICE_UNAUTHORIZED,
            Self::DidAlreadyExists => Self::DID_ALREADY_EXISTS,
            Self::DidMethodSuccessorInvalid => Self::DID_METHOD_SUCCESSOR_INVALID,
            Self::DidNotFound => Self::DID_NOT_FOUND,
            Self::DidProofRequired => Self::DID_PROOF_REQUIRED,
            Self::DidRevoked => Self::DID_REVOKED,
            Self::DigestMismatch => Self::DIGEST_MISMATCH,
            Self::DirectConversationBindingInvalid => Self::DIRECT_CONVERSATION_BINDING_INVALID,
            Self::DirectConversationFoundingUnitInvalid => {
                Self::DIRECT_CONVERSATION_FOUNDING_UNIT_INVALID
            }
            Self::DirectConversationInviteForbidden => Self::DIRECT_CONVERSATION_INVITE_FORBIDDEN,
            Self::DirectConversationMemberCountInvalid => {
                Self::DIRECT_CONVERSATION_MEMBER_COUNT_INVALID
            }
            Self::DirectConversationPairMaterializationConflict => {
                Self::DIRECT_CONVERSATION_PAIR_MATERIALIZATION_CONFLICT
            }
            Self::DirectConversationParticipantAuthorityDenied => {
                Self::DIRECT_CONVERSATION_PARTICIPANT_AUTHORITY_DENIED
            }
            Self::DirectConversationRootMaskViolation => {
                Self::DIRECT_CONVERSATION_ROOT_MASK_VIOLATION
            }
            Self::DirectConversationSlotAlreadyCommitted => {
                Self::DIRECT_CONVERSATION_SLOT_ALREADY_COMMITTED
            }
            Self::DirectConversationSpaceForbidden => Self::DIRECT_CONVERSATION_SPACE_FORBIDDEN,
            Self::DirectConversationTerminalForbidden => {
                Self::DIRECT_CONVERSATION_TERMINAL_FORBIDDEN
            }
            Self::DirectConversationThirdPartyMemberForbidden => {
                Self::DIRECT_CONVERSATION_THIRD_PARTY_MEMBER_FORBIDDEN
            }
            Self::DirectConversationUnavailable => Self::DIRECT_CONVERSATION_UNAVAILABLE,
            Self::DirectDownloadDisallowedPresignForbidden => {
                Self::DIRECT_DOWNLOAD_DISALLOWED_PRESIGN_FORBIDDEN
            }
            Self::DiscussionTrackDisabled => Self::DISCUSSION_TRACK_DISABLED,
            Self::E2eeKeySourceUnauthorised => Self::E2EE_KEY_SOURCE_UNAUTHORISED,
            Self::EffectiveScopeReducerManaged => Self::EFFECTIVE_SCOPE_REDUCER_MANAGED,
            Self::EgressPolicyDenied => Self::EGRESS_POLICY_DENIED,
            Self::EncryptedScopeServerSearchForbidden => {
                Self::ENCRYPTED_SCOPE_SERVER_SEARCH_FORBIDDEN
            }
            Self::EndpointAuthorizationInvalid => Self::ENDPOINT_AUTHORIZATION_INVALID,
            Self::EndpointDelegationParentRevoked => Self::ENDPOINT_DELEGATION_PARENT_REVOKED,
            Self::EpochMismatch => Self::EPOCH_MISMATCH,
            Self::EpochUpdateRequired => Self::EPOCH_UPDATE_REQUIRED,
            Self::ErasureFeedbackOriginSuperseded => Self::ERASURE_FEEDBACK_ORIGIN_SUPERSEDED,
            Self::ErasurePendingIsTerminal => Self::ERASURE_PENDING_IS_TERMINAL,
            Self::ErasureReceiptAuthorityInvalid => Self::ERASURE_RECEIPT_AUTHORITY_INVALID,
            Self::ErasureReceiptProofInvalid => Self::ERASURE_RECEIPT_PROOF_INVALID,
            Self::ErasureRequestAlreadyPending => Self::ERASURE_REQUEST_ALREADY_PENDING,
            Self::ErasureStatusTokenExpired => Self::ERASURE_STATUS_TOKEN_EXPIRED,
            Self::EventIdDigestMismatch => Self::EVENT_ID_DIGEST_MISMATCH,
            Self::ExternalRateLimited => Self::EXTERNAL_RATE_LIMITED,
            Self::FocusMismatch => Self::FOCUS_MISMATCH,
            Self::FocusUnavailableForClient => Self::FOCUS_UNAVAILABLE_FOR_CLIENT,
            Self::FoundingDeviceCommitmentMismatch => Self::FOUNDING_DEVICE_COMMITMENT_MISMATCH,
            Self::GateCheckFailed => Self::GATE_CHECK_FAILED,
            Self::GovernanceBindingMismatch => Self::GOVERNANCE_BINDING_MISMATCH,
            Self::GrantAlreadyConsumed => Self::GRANT_ALREADY_CONSUMED,
            Self::GrantExceedsIssuerAuthority => Self::GRANT_EXCEEDS_ISSUER_AUTHORITY,
            Self::GrantRelinquishNotSubject => Self::GRANT_RELINQUISH_NOT_SUBJECT,
            Self::GrantValidityWindowEmpty => Self::GRANT_VALIDITY_WINDOW_EMPTY,
            Self::HandleHolderAcceptanceMissing => Self::HANDLE_HOLDER_ACCEPTANCE_MISSING,
            Self::HandleHomographForbidden => Self::HANDLE_HOMOGRAPH_FORBIDDEN,
            Self::HistoricalDidEvidenceInvalid => Self::HISTORICAL_DID_EVIDENCE_INVALID,
            Self::HistoryNotVisible => Self::HISTORY_NOT_VISIBLE,
            Self::HlcLogicalOverflow => Self::HLC_LOGICAL_OVERFLOW,
            Self::HttpSignatureInvalid => Self::HTTP_SIGNATURE_INVALID,
            Self::HttpSignatureRequired => Self::HTTP_SIGNATURE_REQUIRED,
            Self::HumanApprovalRequired => Self::HUMAN_APPROVAL_REQUIRED,
            Self::IceConfigDenied => Self::ICE_CONFIG_DENIED,
            Self::IdentityCreationAlreadyAccepted => Self::IDENTITY_CREATION_ALREADY_ACCEPTED,
            Self::IdentityCreationLeaseFenced => Self::IDENTITY_CREATION_LEASE_FENCED,
            Self::IdentityMethodEvidenceInvalid => Self::IDENTITY_METHOD_EVIDENCE_INVALID,
            Self::InitialSessionRequestMismatch => Self::INITIAL_SESSION_REQUEST_MISMATCH,
            Self::InvalidAckToken => Self::INVALID_ACK_TOKEN,
            Self::InvalidCanonicalJson => Self::INVALID_CANONICAL_JSON,
            Self::InvalidEncoding => Self::INVALID_ENCODING,
            Self::InvalidMembershipTransition => Self::INVALID_MEMBERSHIP_TRANSITION,
            Self::InviteAlreadyTerminal => Self::INVITE_ALREADY_TERMINAL,
            Self::InviteDirectedInviteeMismatch => Self::INVITE_DIRECTED_INVITEE_MISMATCH,
            Self::InviteLiveTargetOccupied => Self::INVITE_LIVE_TARGET_OCCUPIED,
            Self::JoinPolicyDuplicateGateId => Self::JOIN_POLICY_DUPLICATE_GATE_ID,
            Self::JoinRulePolicyMismatch => Self::JOIN_RULE_POLICY_MISMATCH,
            Self::JsonInvalid => Self::JSON_INVALID,
            Self::KeyBackupWireSchemaRequired => Self::KEY_BACKUP_WIRE_SCHEMA_REQUIRED,
            Self::KeypackageAlreadyConsumed => Self::KEYPACKAGE_ALREADY_CONSUMED,
            Self::KeypackageClaimRateLimited => Self::KEYPACKAGE_CLAIM_RATE_LIMITED,
            Self::KeypackageExpired => Self::KEYPACKAGE_EXPIRED,
            Self::KeypackageRotated => Self::KEYPACKAGE_ROTATED,
            Self::KeypackageUnknown => Self::KEYPACKAGE_UNKNOWN,
            Self::KeypackageWelcomeBindingMismatch => Self::KEYPACKAGE_WELCOME_BINDING_MISMATCH,
            Self::KeypackageWelcomeBindingPending => Self::KEYPACKAGE_WELCOME_BINDING_PENDING,
            Self::LastResortNotSupported => Self::LAST_RESORT_NOT_SUPPORTED,
            Self::LastResortRealmAffinityViolation => Self::LAST_RESORT_REALM_AFFINITY_VIOLATION,
            Self::LastResortRotationRequired => Self::LAST_RESORT_ROTATION_REQUIRED,
            Self::LegalHoldActive => Self::LEGAL_HOLD_ACTIVE,
            Self::LimitExceeded => Self::LIMIT_EXCEEDED,
            Self::MediaNegotiationTimeout => Self::MEDIA_NEGOTIATION_TIMEOUT,
            Self::MediaPermissionDenied => Self::MEDIA_PERMISSION_DENIED,
            Self::MediaPlaintextServiceNotAuthorised => {
                Self::MEDIA_PLAINTEXT_SERVICE_NOT_AUTHORISED
            }
            Self::MediaPlaintextWarningRequired => Self::MEDIA_PLAINTEXT_WARNING_REQUIRED,
            Self::MediaServiceBindingUncovered => Self::MEDIA_SERVICE_BINDING_UNCOVERED,
            Self::MediaServiceFociRequired => Self::MEDIA_SERVICE_FOCI_REQUIRED,
            Self::MemberIdentityProofInvalid => Self::MEMBER_IDENTITY_PROOF_INVALID,
            Self::MemberIdentityStateMismatch => Self::MEMBER_IDENTITY_STATE_MISMATCH,
            Self::MemberIdentityUnknownSegment => Self::MEMBER_IDENTITY_UNKNOWN_SEGMENT,
            Self::MethodNotAllowed => Self::METHOD_NOT_ALLOWED,
            Self::MimiDraftUnsupported => Self::MIMI_DRAFT_UNSUPPORTED,
            Self::MimiE2eeBoundaryUnmarked => Self::MIMI_E2EE_BOUNDARY_UNMARKED,
            Self::MimiGovernanceBindingMismatch => Self::MIMI_GOVERNANCE_BINDING_MISMATCH,
            Self::MimiGovernanceBindingMissing => Self::MIMI_GOVERNANCE_BINDING_MISSING,
            Self::MimiObserverWriteForbidden => Self::MIMI_OBSERVER_WRITE_FORBIDDEN,
            Self::MimiPolicyRevisionMismatch => Self::MIMI_POLICY_REVISION_MISMATCH,
            Self::MimiRoomBindingEventInvalid => Self::MIMI_ROOM_BINDING_EVENT_INVALID,
            Self::MimiRoomBindingMigrationProofInvalid => {
                Self::MIMI_ROOM_BINDING_MIGRATION_PROOF_INVALID
            }
            Self::MimiRoomBindingStatusTransitionInvalid => {
                Self::MIMI_ROOM_BINDING_STATUS_TRANSITION_INVALID
            }
            Self::MimiRoomStateIncompatible => Self::MIMI_ROOM_STATE_INCOMPATIBLE,
            Self::MlsActivationIrreversible => Self::MLS_ACTIVATION_IRREVERSIBLE,
            Self::MlsActivationRequired => Self::MLS_ACTIVATION_REQUIRED,
            Self::MlsGovernanceBindingStale => Self::MLS_GOVERNANCE_BINDING_STALE,
            Self::MlsJoinGrantNotApplicable => Self::MLS_JOIN_GRANT_NOT_APPLICABLE,
            Self::MlsJoinGrantRequired => Self::MLS_JOIN_GRANT_REQUIRED,
            Self::ModerationControlSplit => Self::MODERATION_CONTROL_SPLIT,
            Self::ModerationStateConflict => Self::MODERATION_STATE_CONFLICT,
            Self::NotImplemented => Self::NOT_IMPLEMENTED,
            Self::NotMember => Self::NOT_MEMBER,
            Self::ObjectIdNotEventDerived => Self::OBJECT_ID_NOT_EVENT_DERIVED,
            Self::Ok => Self::OK,
            Self::OperationSelectorRequired => Self::OPERATION_SELECTOR_REQUIRED,
            Self::OperatorRejected => Self::OPERATOR_REJECTED,
            Self::OrganizationRegistrationChallengeInvalid => {
                Self::ORGANIZATION_REGISTRATION_CHALLENGE_INVALID
            }
            Self::OrganizationRegistrationControlProofInvalid => {
                Self::ORGANIZATION_REGISTRATION_CONTROL_PROOF_INVALID
            }
            Self::OrganizationRegistrationQuorumNotMet => {
                Self::ORGANIZATION_REGISTRATION_QUORUM_NOT_MET
            }
            Self::OrganizationRegistrationRevoked => Self::ORGANIZATION_REGISTRATION_REVOKED,
            Self::OrganizationRegistrationStale => Self::ORGANIZATION_REGISTRATION_STALE,
            Self::OutgoingHigherPriorityRequestActive => {
                Self::OUTGOING_HIGHER_PRIORITY_REQUEST_ACTIVE
            }
            Self::ParamInvalid => Self::PARAM_INVALID,
            Self::ParamMissing => Self::PARAM_MISSING,
            Self::ParticipantBindingInvalid => Self::PARTICIPANT_BINDING_INVALID,
            Self::ParticipantIdUnrecognised => Self::PARTICIPANT_ID_UNRECOGNISED,
            Self::PatchAtomicConflict => Self::PATCH_ATOMIC_CONFLICT,
            Self::PatchPathInvalid => Self::PATCH_PATH_INVALID,
            Self::PatchPathReducerManaged => Self::PATCH_PATH_REDUCER_MANAGED,
            Self::PatchUnsetRedactableField => Self::PATCH_UNSET_REDACTABLE_FIELD,
            Self::PayloadDigestMismatch => Self::PAYLOAD_DIGEST_MISMATCH,
            Self::PcrGenesisConflict => Self::PCR_GENESIS_CONFLICT,
            Self::PcrGenesisUnitInvalid => Self::PCR_GENESIS_UNIT_INVALID,
            Self::PinTargetNotPinned => Self::PIN_TARGET_NOT_PINNED,
            Self::PolicyDenied => Self::POLICY_DENIED,
            Self::PolicyRevisionGap => Self::POLICY_REVISION_GAP,
            Self::PolicyRevisionRollback => Self::POLICY_REVISION_ROLLBACK,
            Self::PolicyRevoked => Self::POLICY_REVOKED,
            Self::PolicyViolation => Self::POLICY_VIOLATION,
            Self::PollAlreadyClosed => Self::POLL_ALREADY_CLOSED,
            Self::PollCloseNotCreator => Self::POLL_CLOSE_NOT_CREATOR,
            Self::PollCloseRedactionForbidden => Self::POLL_CLOSE_REDACTION_FORBIDDEN,
            Self::PollImmutableFieldModified => Self::POLL_IMMUTABLE_FIELD_MODIFIED,
            Self::PresignExpired => Self::PRESIGN_EXPIRED,
            Self::PresignInvalid => Self::PRESIGN_INVALID,
            Self::PresignScopeMismatch => Self::PRESIGN_SCOPE_MISMATCH,
            Self::PrimaryTrackRequired => Self::PRIMARY_TRACK_REQUIRED,
            Self::PrincipalControlEventKindForbidden => {
                Self::PRINCIPAL_CONTROL_EVENT_KIND_FORBIDDEN
            }
            Self::PrincipalDeactivated => Self::PRINCIPAL_DEACTIVATED,
            Self::PrincipalUnknown => Self::PRINCIPAL_UNKNOWN,
            Self::PrivateAttachment => Self::PRIVATE_ATTACHMENT,
            Self::ProfileUnavailable => Self::PROFILE_UNAVAILABLE,
            Self::ProjectionIncomplete => Self::PROJECTION_INCOMPLETE,
            Self::ProofFailed => Self::PROOF_FAILED,
            Self::ProofInvalid => Self::PROOF_INVALID,
            Self::PushGatewayUnreachable => Self::PUSH_GATEWAY_UNREACHABLE,
            Self::PushPayloadTooLarge => Self::PUSH_PAYLOAD_TOO_LARGE,
            Self::PushRouteInlineRegistrationRequired => {
                Self::PUSH_ROUTE_INLINE_REGISTRATION_REQUIRED
            }
            Self::PushRouteLimitExceeded => Self::PUSH_ROUTE_LIMIT_EXCEEDED,
            Self::PushRouteRegistrationRateLimited => Self::PUSH_ROUTE_REGISTRATION_RATE_LIMITED,
            Self::PushTargetUnknown => Self::PUSH_TARGET_UNKNOWN,
            Self::PushTokenInvalid => Self::PUSH_TOKEN_INVALID,
            Self::PushTokenUnknown => Self::PUSH_TOKEN_UNKNOWN,
            Self::Quarantine => Self::QUARANTINE,
            Self::Quarantined => Self::QUARANTINED,
            Self::QueryInvalid => Self::QUERY_INVALID,
            Self::QueueFull => Self::QUEUE_FULL,
            Self::RankRebalanceNotNeeded => Self::RANK_REBALANCE_NOT_NEEDED,
            Self::RankRebalanceStaleSnapshot => Self::RANK_REBALANCE_STALE_SNAPSHOT,
            Self::RealmAliasAuthorityMismatch => Self::REALM_ALIAS_AUTHORITY_MISMATCH,
            Self::RealmAliasHomographForbidden => Self::REALM_ALIAS_HOMOGRAPH_FORBIDDEN,
            Self::RealmAliasTaken => Self::REALM_ALIAS_TAKEN,
            Self::RealmAlreadyExists => Self::REALM_ALREADY_EXISTS,
            Self::RealmAuthorityControllerMismatch => Self::REALM_AUTHORITY_CONTROLLER_MISMATCH,
            Self::RealmAuthorityRootConflict => Self::REALM_AUTHORITY_ROOT_CONFLICT,
            Self::RealmAuthorityRootMissing => Self::REALM_AUTHORITY_ROOT_MISSING,
            Self::RealmFrozen => Self::REALM_FROZEN,
            Self::RealmIdNotEventDerived => Self::REALM_ID_NOT_EVENT_DERIVED,
            Self::RealmLinkInvalidTransition => Self::REALM_LINK_INVALID_TRANSITION,
            Self::RealmLinkSelfReference => Self::REALM_LINK_SELF_REFERENCE,
            Self::RealmOrganizationAuthorizationInvalid => {
                Self::REALM_ORGANIZATION_AUTHORIZATION_INVALID
            }
            Self::RealmOrganizationExpired => Self::REALM_ORGANIZATION_EXPIRED,
            Self::RealmStateSnapshotAuthorityUnverified => {
                Self::REALM_STATE_SNAPSHOT_AUTHORITY_UNVERIFIED
            }
            Self::RealmStateSnapshotUnavailable => Self::REALM_STATE_SNAPSHOT_UNAVAILABLE,
            Self::ReauthenticationRequired => Self::REAUTHENTICATION_REQUIRED,
            Self::RecordingArtifactPipelineBypassed => Self::RECORDING_ARTIFACT_PIPELINE_BYPASSED,
            Self::RecordingConsentRequired => Self::RECORDING_CONSENT_REQUIRED,
            Self::RecordingDenied => Self::RECORDING_DENIED,
            Self::RecordingStateTransitionInvalid => Self::RECORDING_STATE_TRANSITION_INVALID,
            Self::RecoveryEvidenceUnbound => Self::RECOVERY_EVIDENCE_UNBOUND,
            Self::RecoveryPolicyDeviceUnauthorized => Self::RECOVERY_POLICY_DEVICE_UNAUTHORIZED,
            Self::RecoveryPolicyEquivocation => Self::RECOVERY_POLICY_EQUIVOCATION,
            Self::RecoveryPolicyGenesisNotV1 => Self::RECOVERY_POLICY_GENESIS_NOT_V1,
            Self::RecoveryPolicyMismatch => Self::RECOVERY_POLICY_MISMATCH,
            Self::RecoveryPolicyRevisionNotMonotonic => {
                Self::RECOVERY_POLICY_REVISION_NOT_MONOTONIC
            }
            Self::RecoveryPolicyRevoked => Self::RECOVERY_POLICY_REVOKED,
            Self::RecoveryPolicySupersedesInvalid => Self::RECOVERY_POLICY_SUPERSEDES_INVALID,
            Self::RecoveryPrincipalIsolation => Self::RECOVERY_PRINCIPAL_ISOLATION,
            Self::RecoveryProofKindNotAllowed => Self::RECOVERY_PROOF_KIND_NOT_ALLOWED,
            Self::RecoveryProofKindUnimplemented => Self::RECOVERY_PROOF_KIND_UNIMPLEMENTED,
            Self::RecoveryProofKindUnknown => Self::RECOVERY_PROOF_KIND_UNKNOWN,
            Self::RecoveryPublicationAuthorityInvalid => {
                Self::RECOVERY_PUBLICATION_AUTHORITY_INVALID
            }
            Self::RecoveryReceiptCompletedAtAfterCommit => {
                Self::RECOVERY_RECEIPT_COMPLETED_AT_AFTER_COMMIT
            }
            Self::RecoveryRequired => Self::RECOVERY_REQUIRED,
            Self::RecoverySessionChallengeMismatch => Self::RECOVERY_SESSION_CHALLENGE_MISMATCH,
            Self::RecoverySessionNotPending => Self::RECOVERY_SESSION_NOT_PENDING,
            Self::RedactionPreserveInvalidPath => Self::REDACTION_PRESERVE_INVALID_PATH,
            Self::RedactionPreserveNotStrictSubset => Self::REDACTION_PRESERVE_NOT_STRICT_SUBSET,
            Self::ReducerProjectionFailed => Self::REDUCER_PROJECTION_FAILED,
            Self::RelationKindContainsDerived => Self::RELATION_KIND_CONTAINS_DERIVED,
            Self::RelationKindWatchesDerived => Self::RELATION_KIND_WATCHES_DERIVED,
            Self::RelationReplaceCrossRealmForbidden => {
                Self::RELATION_REPLACE_CROSS_REALM_FORBIDDEN
            }
            Self::RelationReplaceSameTarget => Self::RELATION_REPLACE_SAME_TARGET,
            Self::ResolutionHistoryAncestorUnknown => Self::RESOLUTION_HISTORY_ANCESTOR_UNKNOWN,
            Self::RevisionStale => Self::REVISION_STALE,
            Self::RevisionUnavailable => Self::REVISION_UNAVAILABLE,
            Self::RiskPolicy => Self::RISK_POLICY,
            Self::RoutingUnlinkabilityPresignForbidden => {
                Self::ROUTING_UNLINKABILITY_PRESIGN_FORBIDDEN
            }
            Self::RsvpBasisMalformed => Self::RSVP_BASIS_MALFORMED,
            Self::RsvpOccurrenceNotCanonical => Self::RSVP_OCCURRENCE_NOT_CANONICAL,
            Self::ScopeRefMismatch => Self::SCOPE_REF_MISMATCH,
            Self::SecretIdReusedForDifferentKey => Self::SECRET_ID_REUSED_FOR_DIFFERENT_KEY,
            Self::SegmentAeadFailed => Self::SEGMENT_AEAD_FAILED,
            Self::SegmentBoundsInvalid => Self::SEGMENT_BOUNDS_INVALID,
            Self::SegmentReplay => Self::SEGMENT_REPLAY,
            Self::SegmentSequenceInvalid => Self::SEGMENT_SEQUENCE_INVALID,
            Self::SegmentStreamTruncated => Self::SEGMENT_STREAM_TRUNCATED,
            Self::SelectorActorWildcardForbidden => Self::SELECTOR_ACTOR_WILDCARD_FORBIDDEN,
            Self::SelectorTooComplex => Self::SELECTOR_TOO_COMPLEX,
            Self::SeriesChainBroken => Self::SERIES_CHAIN_BROKEN,
            Self::SeriesPredecessorNotFound => Self::SERIES_PREDECESSOR_NOT_FOUND,
            Self::SeriesSeqNotMonotonic => Self::SERIES_SEQ_NOT_MONOTONIC,
            Self::ServiceIdentityConflict => Self::SERVICE_IDENTITY_CONFLICT,
            Self::ServiceIdentityProviderUnavailable => Self::SERVICE_IDENTITY_PROVIDER_UNAVAILABLE,
            Self::ServiceNotPlaintextVisible => Self::SERVICE_NOT_PLAINTEXT_VISIBLE,
            Self::ServicePrerotationInvalid => Self::SERVICE_PREROTATION_INVALID,
            Self::ServiceRegistrationDenied => Self::SERVICE_REGISTRATION_DENIED,
            Self::ServiceRouteFork => Self::SERVICE_ROUTE_FORK,
            Self::ServiceUnavailable => Self::SERVICE_UNAVAILABLE,
            Self::SessionFocusAlreadyCommitted => Self::SESSION_FOCUS_ALREADY_COMMITTED,
            Self::SessionFocusNoSplitBrain => Self::SESSION_FOCUS_NO_SPLIT_BRAIN,
            Self::SessionGrantNotFound => Self::SESSION_GRANT_NOT_FOUND,
            Self::SessionGrantReplayExpired => Self::SESSION_GRANT_REPLAY_EXPIRED,
            Self::SessionGrantReplayIndeterminate => Self::SESSION_GRANT_REPLAY_INDETERMINATE,
            Self::SessionGrantReplayTerminal => Self::SESSION_GRANT_REPLAY_TERMINAL,
            Self::SessionLoggedOut => Self::SESSION_LOGGED_OUT,
            Self::SessionRevokeSelectorConflict => Self::SESSION_REVOKE_SELECTOR_CONFLICT,
            Self::SfuNotAllowed => Self::SFU_NOT_ALLOWED,
            Self::SidecarCreateDenied => Self::SIDECAR_CREATE_DENIED,
            Self::SignalClassDenied => Self::SIGNAL_CLASS_DENIED,
            Self::SignalDeliveryUnavailable => Self::SIGNAL_DELIVERY_UNAVAILABLE,
            Self::SignalPlaintextForbidden => Self::SIGNAL_PLAINTEXT_FORBIDDEN,
            Self::SignalRailUnavailable => Self::SIGNAL_RAIL_UNAVAILABLE,
            Self::SignalScopeRateLimited => Self::SIGNAL_SCOPE_RATE_LIMITED,
            Self::SignalTtlOutOfRange => Self::SIGNAL_TTL_OUT_OF_RANGE,
            Self::SignatureWindowInvalid => Self::SIGNATURE_WINDOW_INVALID,
            Self::SnapshotCapacityExceeded => Self::SNAPSHOT_CAPACITY_EXCEEDED,
            Self::SoftLoggedOut => Self::SOFT_LOGGED_OUT,
            Self::SourceRefsUnverifiable => Self::SOURCE_REFS_UNVERIFIABLE,
            Self::SpaceAlreadyTerminal => Self::SPACE_ALREADY_TERMINAL,
            Self::SpaceHasLiveDependents => Self::SPACE_HAS_LIVE_DEPENDENTS,
            Self::SpaceNotActive => Self::SPACE_NOT_ACTIVE,
            Self::SpaceNotArchived => Self::SPACE_NOT_ARCHIVED,
            Self::SpaceParentCycle => Self::SPACE_PARENT_CYCLE,
            Self::SpaceParentMismatch => Self::SPACE_PARENT_MISMATCH,
            Self::SpaceParentUnreadable => Self::SPACE_PARENT_UNREADABLE,
            Self::SpaceRealmMismatch => Self::SPACE_REALM_MISMATCH,
            Self::StateEntryLimitExceeded => Self::STATE_ENTRY_LIMIT_EXCEEDED,
            Self::StateMismatch => Self::STATE_MISMATCH,
            Self::StrandAlreadyTerminal => Self::STRAND_ALREADY_TERMINAL,
            Self::StrandNotActive => Self::STRAND_NOT_ACTIVE,
            Self::StrandNotArchived => Self::STRAND_NOT_ARCHIVED,
            Self::StreamDropped => Self::STREAM_DROPPED,
            Self::StreamTailMissing => Self::STREAM_TAIL_MISSING,
            Self::StructureDepthExceeded => Self::STRUCTURE_DEPTH_EXCEEDED,
            Self::Superseded => Self::SUPERSEDED,
            Self::SupersededSeriesLimitExceeded => Self::SUPERSEDED_SERIES_LIMIT_EXCEEDED,
            Self::TestSigningMaterialDenied => Self::TEST_SIGNING_MATERIAL_DENIED,
            Self::TokenIssuerUnauthorised => Self::TOKEN_ISSUER_UNAUTHORISED,
            Self::TrackDisabled => Self::TRACK_DISABLED,
            Self::TranscriptionArtifactPipelineBypassed => {
                Self::TRANSCRIPTION_ARTIFACT_PIPELINE_BYPASSED
            }
            Self::TranscriptionDenied => Self::TRANSCRIPTION_DENIED,
            Self::TurnCredentialExpired => Self::TURN_CREDENTIAL_EXPIRED,
            Self::UnknownEventKind => Self::UNKNOWN_EVENT_KIND,
            Self::UnknownField => Self::UNKNOWN_FIELD,
            Self::UnknownFocusType => Self::UNKNOWN_FOCUS_TYPE,
            Self::UnrecognizedEndpoint => Self::UNRECOGNIZED_ENDPOINT,
            Self::UnresolvedBasis => Self::UNRESOLVED_BASIS,
            Self::UnsupportedAeadProfile => Self::UNSUPPORTED_AEAD_PROFILE,
            Self::UnsupportedAttachmentScheme => Self::UNSUPPORTED_ATTACHMENT_SCHEME,
            Self::UnsupportedCiphersuite => Self::UNSUPPORTED_CIPHERSUITE,
            Self::UnsupportedContentEncoding => Self::UNSUPPORTED_CONTENT_ENCODING,
            Self::UnsupportedDidMethod => Self::UNSUPPORTED_DID_METHOD,
            Self::UnsupportedDigestAlgorithm => Self::UNSUPPORTED_DIGEST_ALGORITHM,
            Self::UnsupportedEventKind => Self::UNSUPPORTED_EVENT_KIND,
            Self::UnsupportedFeature => Self::UNSUPPORTED_FEATURE,
            Self::UnsupportedHpkeSuite => Self::UNSUPPORTED_HPKE_SUITE,
            Self::UnsupportedMediaPolicy => Self::UNSUPPORTED_MEDIA_POLICY,
            Self::UnsupportedOperationVersion => Self::UNSUPPORTED_OPERATION_VERSION,
            Self::UnsupportedOrganizationRegistrationScope => {
                Self::UNSUPPORTED_ORGANIZATION_REGISTRATION_SCOPE
            }
            Self::UnsupportedProfile => Self::UNSUPPORTED_PROFILE,
            Self::UnsupportedProfilePatchPath => Self::UNSUPPORTED_PROFILE_PATCH_PATH,
            Self::UnsupportedProtocolVersion => Self::UNSUPPORTED_PROTOCOL_VERSION,
            Self::UnsupportedSignatureAlgorithm => Self::UNSUPPORTED_SIGNATURE_ALGORITHM,
            Self::UntrustedBackupSignature => Self::UNTRUSTED_BACKUP_SIGNATURE,
            Self::VerificationMethodPrincipalMismatch => {
                Self::VERIFICATION_METHOD_PRINCIPAL_MISMATCH
            }
            Self::WatchMustBeSelf => Self::WATCH_MUST_BE_SELF,
            Self::WebvhCacheTooStale => Self::WEBVH_CACHE_TOO_STALE,
            Self::WebvhWitnessControllingOrganizationUnverified => {
                Self::WEBVH_WITNESS_CONTROLLING_ORGANIZATION_UNVERIFIED
            }
            Self::WebvhWitnessEvidenceStale => Self::WEBVH_WITNESS_EVIDENCE_STALE,
            Self::WebvhWitnessParameterMalformed => Self::WEBVH_WITNESS_PARAMETER_MALFORMED,
            Self::WebvhWitnessProofInvalid => Self::WEBVH_WITNESS_PROOF_INVALID,
            Self::WebvhWitnessProofsUnavailable => Self::WEBVH_WITNESS_PROOFS_UNAVAILABLE,
            Self::WebvhWitnessThresholdNotMet => Self::WEBVH_WITNESS_THRESHOLD_NOT_MET,
            Self::WelcomeCapabilityMismatch => Self::WELCOME_CAPABILITY_MISMATCH,
            Self::WitnessDisagreement => Self::WITNESS_DISAGREEMENT,
            Self::Unknown(value) => value,
        }
    }

    pub fn from_wire(value: &str) -> Self {
        match value {
            Self::AAD_DIGEST_MISMATCH => Self::AadDigestMismatch,
            Self::ACCOUNT_BINDING_PRINCIPAL_MISMATCH => Self::AccountBindingPrincipalMismatch,
            Self::ACCOUNT_DATA_KEY_NOT_BACKED_UP => Self::AccountDataKeyNotBackedUp,
            Self::ACCOUNT_DEACTIVATED => Self::AccountDeactivated,
            Self::ACCOUNT_ERASED => Self::AccountErased,
            Self::ACCOUNT_GENERATION_EQUIVOCATION => Self::AccountGenerationEquivocation,
            Self::ACCOUNT_LOCKED => Self::AccountLocked,
            Self::ACCOUNT_STATUS_BINDING_ROLLBACK => Self::AccountStatusBindingRollback,
            Self::ACCOUNT_STATUS_RECORD_FORK => Self::AccountStatusRecordFork,
            Self::ACCOUNT_STATUS_RECORD_STALE => Self::AccountStatusRecordStale,
            Self::ACCOUNT_STATUS_TRANSITION_INVALID => Self::AccountStatusTransitionInvalid,
            Self::ACCOUNT_SUSPENDED => Self::AccountSuspended,
            Self::ACCOUNTABILITY_GRANT_MISSING => Self::AccountabilityGrantMissing,
            Self::AEAD_NONCE_COUNTER_REPLAY => Self::AeadNonceCounterReplay,
            Self::AGENT_DEACTIVATED => Self::AgentDeactivated,
            Self::AGENT_GRANT_EXCEEDS_KEY_SCOPE => Self::AgentGrantExceedsKeyScope,
            Self::AGENT_KEY_AUTHORIZATION_EXPIRED => Self::AgentKeyAuthorizationExpired,
            Self::AGENT_KEY_SCOPE_REAUTHORIZATION_REQUIRED => {
                Self::AgentKeyScopeReauthorizationRequired
            }
            Self::AGENT_PARTICIPATION_CEILING_UNRESOLVED => {
                Self::AgentParticipationCeilingUnresolved
            }
            Self::AGENT_PARTICIPATION_CEILING_WIDEN => Self::AgentParticipationCeilingWiden,
            Self::AGENT_PAUSED => Self::AgentPaused,
            Self::AGENT_PCR_GENESIS_DECLARATION_CONFLICT => {
                Self::AgentPcrGenesisDeclarationConflict
            }
            Self::AGENT_PCR_GENESIS_DECLARATION_MISSING => Self::AgentPcrGenesisDeclarationMissing,
            Self::AGENT_PROVISIONING_ALREADY_DECLARED => Self::AgentProvisioningAlreadyDeclared,
            Self::AGENT_REPLY_NOT_PERMITTED => Self::AgentReplyNotPermitted,
            Self::AGENT_REQUEST_ALREADY_APPROVED => Self::AgentRequestAlreadyApproved,
            Self::AGENT_REQUEST_NOT_EXPIRED => Self::AgentRequestNotExpired,
            Self::AGENT_REQUEST_TERMINAL_CLOSED => Self::AgentRequestTerminalClosed,
            Self::AGENT_REQUESTED_SCOPE_COMMITMENT_INVALID => {
                Self::AgentRequestedScopeCommitmentInvalid
            }
            Self::AGENT_SESSION_SCOPE_REFRESH_REQUIRED => Self::AgentSessionScopeRefreshRequired,
            Self::APPLET_E2EE_JOIN_UNAUTHORIZED => Self::AppletE2eeJoinUnauthorized,
            Self::APPLET_INSTALL_PLAN_MISMATCH => Self::AppletInstallPlanMismatch,
            Self::APPLET_NAMESPACE_CONFLICT => Self::AppletNamespaceConflict,
            Self::APPLET_NAMESPACE_MISMATCH => Self::AppletNamespaceMismatch,
            Self::APPLET_NAMESPACE_PATTERN_INVALID => Self::AppletNamespacePatternInvalid,
            Self::APPLET_REGISTRATION_EPOCH_EVIDENCE_DEACTIVATED => {
                Self::AppletRegistrationEpochEvidenceDeactivated
            }
            Self::APPLET_REGISTRATION_UNAUTHORIZED => Self::AppletRegistrationUnauthorized,
            Self::APPLET_REVOKED => Self::AppletRevoked,
            Self::APPROVAL_ALREADY_CONSUMED => Self::ApprovalAlreadyConsumed,
            Self::APPROVAL_CARRIER_UNREGISTERED => Self::ApprovalCarrierUnregistered,
            Self::APPROVAL_NONCE_REUSED => Self::ApprovalNonceReused,
            Self::APPROVAL_QUORUM_UNSATISFIABLE => Self::ApprovalQuorumUnsatisfiable,
            Self::APPROVAL_REQUIRED => Self::ApprovalRequired,
            Self::AUDIENCE_MISMATCH => Self::AudienceMismatch,
            Self::AUDIENCE_UNKNOWN => Self::AudienceUnknown,
            Self::AUTHORING_REQUEST_EXPIRED => Self::AuthoringRequestExpired,
            Self::AUTHORITY_EXPIRY_WIDENING => Self::AuthorityExpiryWidening,
            Self::AUTHORITY_REGRANT_DENIED => Self::AuthorityRegrantDenied,
            Self::AVATAR_BLOB_REF_INVALID => Self::AvatarBlobRefInvalid,
            Self::BACKUP_DELETE_BREAKS_LIVE_KEY_COVERAGE => Self::BackupDeleteBreaksLiveKeyCoverage,
            Self::BACKUP_OMITS_IN_USE_SECRET => Self::BackupOmitsInUseSecret,
            Self::BACKUP_REVISION_STALE => Self::BackupRevisionStale,
            Self::BACKUP_SUPERSEDED_BY_REPLACEMENT => Self::BackupSupersededByReplacement,
            Self::BLOB_DIGEST_MISMATCH => Self::BlobDigestMismatch,
            Self::BLOB_EXPIRED => Self::BlobExpired,
            Self::BLOB_PRESIGN_INVALID => Self::BlobPresignInvalid,
            Self::BLOB_QUOTA_EXCEEDED => Self::BlobQuotaExceeded,
            Self::BLOB_REDACTED => Self::BlobRedacted,
            Self::CALENDAR_ACTIVATION_MISMATCH => Self::CalendarActivationMismatch,
            Self::CALENDAR_EVENT_CANCELLED => Self::CalendarEventCancelled,
            Self::CALENDAR_SCHEDULE_UNAVAILABLE => Self::CalendarScheduleUnavailable,
            Self::CALENDAR_TZDB_MISMATCH => Self::CalendarTzdbMismatch,
            Self::CALL_ALREADY_ANSWERED => Self::CallAlreadyAnswered,
            Self::CALL_EXPIRED => Self::CallExpired,
            Self::CALL_MODERATION_UNAUTHORISED => Self::CallModerationUnauthorised,
            Self::CALL_NOT_FOUND => Self::CallNotFound,
            Self::CALL_PARTICIPANT_REMOVED => Self::CallParticipantRemoved,
            Self::CALL_STATE_TERMINAL => Self::CallStateTerminal,
            Self::CALL_STATE_TRANSITION_INVALID => Self::CallStateTransitionInvalid,
            Self::CBOR_BOUNDS_INVALID => Self::CborBoundsInvalid,
            Self::CBOR_NOT_DETERMINISTIC => Self::CborNotDeterministic,
            Self::CENSUS_PAGE_MISSING => Self::CensusPageMissing,
            Self::CENSUS_STAGING_CAPACITY_EXCEEDED => Self::CensusStagingCapacityExceeded,
            Self::CHALLENGE_EXPIRED => Self::ChallengeExpired,
            Self::CHALLENGE_FAILED => Self::ChallengeFailed,
            Self::CHALLENGE_PROOF_INVALID => Self::ChallengeProofInvalid,
            Self::CHANNEL_KEY_REUSED => Self::ChannelKeyReused,
            Self::CLAIM_FAILED => Self::ClaimFailed,
            Self::CLAIM_INVALID => Self::ClaimInvalid,
            Self::COMMIT_REVISION_MISMATCH => Self::CommitRevisionMismatch,
            Self::CONSENT_REVOKE => Self::ConsentRevoke,
            Self::CONTACT_LINEAGE_CONFLICT => Self::ContactLineageConflict,
            Self::CONTACT_SCOPE_STALE => Self::ContactScopeStale,
            Self::CROSS_DOMAIN_REPLAY_REJECTED => Self::CrossDomainReplayRejected,
            Self::CROSS_REALM_STRUCTURAL_RELATION => Self::CrossRealmStructuralRelation,
            Self::CURRENT_DID_AUTHORITY_UNAVAILABLE => Self::CurrentDidAuthorityUnavailable,
            Self::CURSOR_EXPIRED => Self::CursorExpired,
            Self::CURSOR_INTEGRITY_INVALID => Self::CursorIntegrityInvalid,
            Self::CURSOR_INVALID => Self::CursorInvalid,
            Self::DECRYPTION_PENDING => Self::DecryptionPending,
            Self::DEPENDENCY_MISSING => Self::DependencyMissing,
            Self::DEVICE_GENERATION_FENCED => Self::DeviceGenerationFenced,
            Self::DEVICE_MESSAGE_ID_CONFLICT => Self::DeviceMessageIdConflict,
            Self::DEVICE_REANCHOR_AUTHORITY_MISMATCH => Self::DeviceReanchorAuthorityMismatch,
            Self::DEVICE_REANCHOR_AUTHORIZE_MISMATCH => Self::DeviceReanchorAuthorizeMismatch,
            Self::DEVICE_REVOKED => Self::DeviceRevoked,
            Self::DEVICE_UNAUTHORIZED => Self::DeviceUnauthorized,
            Self::DID_ALREADY_EXISTS => Self::DidAlreadyExists,
            Self::DID_METHOD_SUCCESSOR_INVALID => Self::DidMethodSuccessorInvalid,
            Self::DID_NOT_FOUND => Self::DidNotFound,
            Self::DID_PROOF_REQUIRED => Self::DidProofRequired,
            Self::DID_REVOKED => Self::DidRevoked,
            Self::DIGEST_MISMATCH => Self::DigestMismatch,
            Self::DIRECT_CONVERSATION_BINDING_INVALID => Self::DirectConversationBindingInvalid,
            Self::DIRECT_CONVERSATION_FOUNDING_UNIT_INVALID => {
                Self::DirectConversationFoundingUnitInvalid
            }
            Self::DIRECT_CONVERSATION_INVITE_FORBIDDEN => Self::DirectConversationInviteForbidden,
            Self::DIRECT_CONVERSATION_MEMBER_COUNT_INVALID => {
                Self::DirectConversationMemberCountInvalid
            }
            Self::DIRECT_CONVERSATION_PAIR_MATERIALIZATION_CONFLICT => {
                Self::DirectConversationPairMaterializationConflict
            }
            Self::DIRECT_CONVERSATION_PARTICIPANT_AUTHORITY_DENIED => {
                Self::DirectConversationParticipantAuthorityDenied
            }
            Self::DIRECT_CONVERSATION_ROOT_MASK_VIOLATION => {
                Self::DirectConversationRootMaskViolation
            }
            Self::DIRECT_CONVERSATION_SLOT_ALREADY_COMMITTED => {
                Self::DirectConversationSlotAlreadyCommitted
            }
            Self::DIRECT_CONVERSATION_SPACE_FORBIDDEN => Self::DirectConversationSpaceForbidden,
            Self::DIRECT_CONVERSATION_TERMINAL_FORBIDDEN => {
                Self::DirectConversationTerminalForbidden
            }
            Self::DIRECT_CONVERSATION_THIRD_PARTY_MEMBER_FORBIDDEN => {
                Self::DirectConversationThirdPartyMemberForbidden
            }
            Self::DIRECT_CONVERSATION_UNAVAILABLE => Self::DirectConversationUnavailable,
            Self::DIRECT_DOWNLOAD_DISALLOWED_PRESIGN_FORBIDDEN => {
                Self::DirectDownloadDisallowedPresignForbidden
            }
            Self::DISCUSSION_TRACK_DISABLED => Self::DiscussionTrackDisabled,
            Self::E2EE_KEY_SOURCE_UNAUTHORISED => Self::E2eeKeySourceUnauthorised,
            Self::EFFECTIVE_SCOPE_REDUCER_MANAGED => Self::EffectiveScopeReducerManaged,
            Self::EGRESS_POLICY_DENIED => Self::EgressPolicyDenied,
            Self::ENCRYPTED_SCOPE_SERVER_SEARCH_FORBIDDEN => {
                Self::EncryptedScopeServerSearchForbidden
            }
            Self::ENDPOINT_AUTHORIZATION_INVALID => Self::EndpointAuthorizationInvalid,
            Self::ENDPOINT_DELEGATION_PARENT_REVOKED => Self::EndpointDelegationParentRevoked,
            Self::EPOCH_MISMATCH => Self::EpochMismatch,
            Self::EPOCH_UPDATE_REQUIRED => Self::EpochUpdateRequired,
            Self::ERASURE_FEEDBACK_ORIGIN_SUPERSEDED => Self::ErasureFeedbackOriginSuperseded,
            Self::ERASURE_PENDING_IS_TERMINAL => Self::ErasurePendingIsTerminal,
            Self::ERASURE_RECEIPT_AUTHORITY_INVALID => Self::ErasureReceiptAuthorityInvalid,
            Self::ERASURE_RECEIPT_PROOF_INVALID => Self::ErasureReceiptProofInvalid,
            Self::ERASURE_REQUEST_ALREADY_PENDING => Self::ErasureRequestAlreadyPending,
            Self::ERASURE_STATUS_TOKEN_EXPIRED => Self::ErasureStatusTokenExpired,
            Self::EVENT_ID_DIGEST_MISMATCH => Self::EventIdDigestMismatch,
            Self::EXTERNAL_RATE_LIMITED => Self::ExternalRateLimited,
            Self::FOCUS_MISMATCH => Self::FocusMismatch,
            Self::FOCUS_UNAVAILABLE_FOR_CLIENT => Self::FocusUnavailableForClient,
            Self::FOUNDING_DEVICE_COMMITMENT_MISMATCH => Self::FoundingDeviceCommitmentMismatch,
            Self::GATE_CHECK_FAILED => Self::GateCheckFailed,
            Self::GOVERNANCE_BINDING_MISMATCH => Self::GovernanceBindingMismatch,
            Self::GRANT_ALREADY_CONSUMED => Self::GrantAlreadyConsumed,
            Self::GRANT_EXCEEDS_ISSUER_AUTHORITY => Self::GrantExceedsIssuerAuthority,
            Self::GRANT_RELINQUISH_NOT_SUBJECT => Self::GrantRelinquishNotSubject,
            Self::GRANT_VALIDITY_WINDOW_EMPTY => Self::GrantValidityWindowEmpty,
            Self::HANDLE_HOLDER_ACCEPTANCE_MISSING => Self::HandleHolderAcceptanceMissing,
            Self::HANDLE_HOMOGRAPH_FORBIDDEN => Self::HandleHomographForbidden,
            Self::HISTORICAL_DID_EVIDENCE_INVALID => Self::HistoricalDidEvidenceInvalid,
            Self::HISTORY_NOT_VISIBLE => Self::HistoryNotVisible,
            Self::HLC_LOGICAL_OVERFLOW => Self::HlcLogicalOverflow,
            Self::HTTP_SIGNATURE_INVALID => Self::HttpSignatureInvalid,
            Self::HTTP_SIGNATURE_REQUIRED => Self::HttpSignatureRequired,
            Self::HUMAN_APPROVAL_REQUIRED => Self::HumanApprovalRequired,
            Self::ICE_CONFIG_DENIED => Self::IceConfigDenied,
            Self::IDENTITY_CREATION_ALREADY_ACCEPTED => Self::IdentityCreationAlreadyAccepted,
            Self::IDENTITY_CREATION_LEASE_FENCED => Self::IdentityCreationLeaseFenced,
            Self::IDENTITY_METHOD_EVIDENCE_INVALID => Self::IdentityMethodEvidenceInvalid,
            Self::INITIAL_SESSION_REQUEST_MISMATCH => Self::InitialSessionRequestMismatch,
            Self::INVALID_ACK_TOKEN => Self::InvalidAckToken,
            Self::INVALID_CANONICAL_JSON => Self::InvalidCanonicalJson,
            Self::INVALID_ENCODING => Self::InvalidEncoding,
            Self::INVALID_MEMBERSHIP_TRANSITION => Self::InvalidMembershipTransition,
            Self::INVITE_ALREADY_TERMINAL => Self::InviteAlreadyTerminal,
            Self::INVITE_DIRECTED_INVITEE_MISMATCH => Self::InviteDirectedInviteeMismatch,
            Self::INVITE_LIVE_TARGET_OCCUPIED => Self::InviteLiveTargetOccupied,
            Self::JOIN_POLICY_DUPLICATE_GATE_ID => Self::JoinPolicyDuplicateGateId,
            Self::JOIN_RULE_POLICY_MISMATCH => Self::JoinRulePolicyMismatch,
            Self::JSON_INVALID => Self::JsonInvalid,
            Self::KEY_BACKUP_WIRE_SCHEMA_REQUIRED => Self::KeyBackupWireSchemaRequired,
            Self::KEYPACKAGE_ALREADY_CONSUMED => Self::KeypackageAlreadyConsumed,
            Self::KEYPACKAGE_CLAIM_RATE_LIMITED => Self::KeypackageClaimRateLimited,
            Self::KEYPACKAGE_EXPIRED => Self::KeypackageExpired,
            Self::KEYPACKAGE_ROTATED => Self::KeypackageRotated,
            Self::KEYPACKAGE_UNKNOWN => Self::KeypackageUnknown,
            Self::KEYPACKAGE_WELCOME_BINDING_MISMATCH => Self::KeypackageWelcomeBindingMismatch,
            Self::KEYPACKAGE_WELCOME_BINDING_PENDING => Self::KeypackageWelcomeBindingPending,
            Self::LAST_RESORT_NOT_SUPPORTED => Self::LastResortNotSupported,
            Self::LAST_RESORT_REALM_AFFINITY_VIOLATION => Self::LastResortRealmAffinityViolation,
            Self::LAST_RESORT_ROTATION_REQUIRED => Self::LastResortRotationRequired,
            Self::LEGAL_HOLD_ACTIVE => Self::LegalHoldActive,
            Self::LIMIT_EXCEEDED => Self::LimitExceeded,
            Self::MEDIA_NEGOTIATION_TIMEOUT => Self::MediaNegotiationTimeout,
            Self::MEDIA_PERMISSION_DENIED => Self::MediaPermissionDenied,
            Self::MEDIA_PLAINTEXT_SERVICE_NOT_AUTHORISED => {
                Self::MediaPlaintextServiceNotAuthorised
            }
            Self::MEDIA_PLAINTEXT_WARNING_REQUIRED => Self::MediaPlaintextWarningRequired,
            Self::MEDIA_SERVICE_BINDING_UNCOVERED => Self::MediaServiceBindingUncovered,
            Self::MEDIA_SERVICE_FOCI_REQUIRED => Self::MediaServiceFociRequired,
            Self::MEMBER_IDENTITY_PROOF_INVALID => Self::MemberIdentityProofInvalid,
            Self::MEMBER_IDENTITY_STATE_MISMATCH => Self::MemberIdentityStateMismatch,
            Self::MEMBER_IDENTITY_UNKNOWN_SEGMENT => Self::MemberIdentityUnknownSegment,
            Self::METHOD_NOT_ALLOWED => Self::MethodNotAllowed,
            Self::MIMI_DRAFT_UNSUPPORTED => Self::MimiDraftUnsupported,
            Self::MIMI_E2EE_BOUNDARY_UNMARKED => Self::MimiE2eeBoundaryUnmarked,
            Self::MIMI_GOVERNANCE_BINDING_MISMATCH => Self::MimiGovernanceBindingMismatch,
            Self::MIMI_GOVERNANCE_BINDING_MISSING => Self::MimiGovernanceBindingMissing,
            Self::MIMI_OBSERVER_WRITE_FORBIDDEN => Self::MimiObserverWriteForbidden,
            Self::MIMI_POLICY_REVISION_MISMATCH => Self::MimiPolicyRevisionMismatch,
            Self::MIMI_ROOM_BINDING_EVENT_INVALID => Self::MimiRoomBindingEventInvalid,
            Self::MIMI_ROOM_BINDING_MIGRATION_PROOF_INVALID => {
                Self::MimiRoomBindingMigrationProofInvalid
            }
            Self::MIMI_ROOM_BINDING_STATUS_TRANSITION_INVALID => {
                Self::MimiRoomBindingStatusTransitionInvalid
            }
            Self::MIMI_ROOM_STATE_INCOMPATIBLE => Self::MimiRoomStateIncompatible,
            Self::MLS_ACTIVATION_IRREVERSIBLE => Self::MlsActivationIrreversible,
            Self::MLS_ACTIVATION_REQUIRED => Self::MlsActivationRequired,
            Self::MLS_GOVERNANCE_BINDING_STALE => Self::MlsGovernanceBindingStale,
            Self::MLS_JOIN_GRANT_NOT_APPLICABLE => Self::MlsJoinGrantNotApplicable,
            Self::MLS_JOIN_GRANT_REQUIRED => Self::MlsJoinGrantRequired,
            Self::MODERATION_CONTROL_SPLIT => Self::ModerationControlSplit,
            Self::MODERATION_STATE_CONFLICT => Self::ModerationStateConflict,
            Self::NOT_IMPLEMENTED => Self::NotImplemented,
            Self::NOT_MEMBER => Self::NotMember,
            Self::OBJECT_ID_NOT_EVENT_DERIVED => Self::ObjectIdNotEventDerived,
            Self::OK => Self::Ok,
            Self::OPERATION_SELECTOR_REQUIRED => Self::OperationSelectorRequired,
            Self::OPERATOR_REJECTED => Self::OperatorRejected,
            Self::ORGANIZATION_REGISTRATION_CHALLENGE_INVALID => {
                Self::OrganizationRegistrationChallengeInvalid
            }
            Self::ORGANIZATION_REGISTRATION_CONTROL_PROOF_INVALID => {
                Self::OrganizationRegistrationControlProofInvalid
            }
            Self::ORGANIZATION_REGISTRATION_QUORUM_NOT_MET => {
                Self::OrganizationRegistrationQuorumNotMet
            }
            Self::ORGANIZATION_REGISTRATION_REVOKED => Self::OrganizationRegistrationRevoked,
            Self::ORGANIZATION_REGISTRATION_STALE => Self::OrganizationRegistrationStale,
            Self::OUTGOING_HIGHER_PRIORITY_REQUEST_ACTIVE => {
                Self::OutgoingHigherPriorityRequestActive
            }
            Self::PARAM_INVALID => Self::ParamInvalid,
            Self::PARAM_MISSING => Self::ParamMissing,
            Self::PARTICIPANT_BINDING_INVALID => Self::ParticipantBindingInvalid,
            Self::PARTICIPANT_ID_UNRECOGNISED => Self::ParticipantIdUnrecognised,
            Self::PATCH_ATOMIC_CONFLICT => Self::PatchAtomicConflict,
            Self::PATCH_PATH_INVALID => Self::PatchPathInvalid,
            Self::PATCH_PATH_REDUCER_MANAGED => Self::PatchPathReducerManaged,
            Self::PATCH_UNSET_REDACTABLE_FIELD => Self::PatchUnsetRedactableField,
            Self::PAYLOAD_DIGEST_MISMATCH => Self::PayloadDigestMismatch,
            Self::PCR_GENESIS_CONFLICT => Self::PcrGenesisConflict,
            Self::PCR_GENESIS_UNIT_INVALID => Self::PcrGenesisUnitInvalid,
            Self::PIN_TARGET_NOT_PINNED => Self::PinTargetNotPinned,
            Self::POLICY_DENIED => Self::PolicyDenied,
            Self::POLICY_REVISION_GAP => Self::PolicyRevisionGap,
            Self::POLICY_REVISION_ROLLBACK => Self::PolicyRevisionRollback,
            Self::POLICY_REVOKED => Self::PolicyRevoked,
            Self::POLICY_VIOLATION => Self::PolicyViolation,
            Self::POLL_ALREADY_CLOSED => Self::PollAlreadyClosed,
            Self::POLL_CLOSE_NOT_CREATOR => Self::PollCloseNotCreator,
            Self::POLL_CLOSE_REDACTION_FORBIDDEN => Self::PollCloseRedactionForbidden,
            Self::POLL_IMMUTABLE_FIELD_MODIFIED => Self::PollImmutableFieldModified,
            Self::PRESIGN_EXPIRED => Self::PresignExpired,
            Self::PRESIGN_INVALID => Self::PresignInvalid,
            Self::PRESIGN_SCOPE_MISMATCH => Self::PresignScopeMismatch,
            Self::PRIMARY_TRACK_REQUIRED => Self::PrimaryTrackRequired,
            Self::PRINCIPAL_CONTROL_EVENT_KIND_FORBIDDEN => {
                Self::PrincipalControlEventKindForbidden
            }
            Self::PRINCIPAL_DEACTIVATED => Self::PrincipalDeactivated,
            Self::PRINCIPAL_UNKNOWN => Self::PrincipalUnknown,
            Self::PRIVATE_ATTACHMENT => Self::PrivateAttachment,
            Self::PROFILE_UNAVAILABLE => Self::ProfileUnavailable,
            Self::PROJECTION_INCOMPLETE => Self::ProjectionIncomplete,
            Self::PROOF_FAILED => Self::ProofFailed,
            Self::PROOF_INVALID => Self::ProofInvalid,
            Self::PUSH_GATEWAY_UNREACHABLE => Self::PushGatewayUnreachable,
            Self::PUSH_PAYLOAD_TOO_LARGE => Self::PushPayloadTooLarge,
            Self::PUSH_ROUTE_INLINE_REGISTRATION_REQUIRED => {
                Self::PushRouteInlineRegistrationRequired
            }
            Self::PUSH_ROUTE_LIMIT_EXCEEDED => Self::PushRouteLimitExceeded,
            Self::PUSH_ROUTE_REGISTRATION_RATE_LIMITED => Self::PushRouteRegistrationRateLimited,
            Self::PUSH_TARGET_UNKNOWN => Self::PushTargetUnknown,
            Self::PUSH_TOKEN_INVALID => Self::PushTokenInvalid,
            Self::PUSH_TOKEN_UNKNOWN => Self::PushTokenUnknown,
            Self::QUARANTINE => Self::Quarantine,
            Self::QUARANTINED => Self::Quarantined,
            Self::QUERY_INVALID => Self::QueryInvalid,
            Self::QUEUE_FULL => Self::QueueFull,
            Self::RANK_REBALANCE_NOT_NEEDED => Self::RankRebalanceNotNeeded,
            Self::RANK_REBALANCE_STALE_SNAPSHOT => Self::RankRebalanceStaleSnapshot,
            Self::REALM_ALIAS_AUTHORITY_MISMATCH => Self::RealmAliasAuthorityMismatch,
            Self::REALM_ALIAS_HOMOGRAPH_FORBIDDEN => Self::RealmAliasHomographForbidden,
            Self::REALM_ALIAS_TAKEN => Self::RealmAliasTaken,
            Self::REALM_ALREADY_EXISTS => Self::RealmAlreadyExists,
            Self::REALM_AUTHORITY_CONTROLLER_MISMATCH => Self::RealmAuthorityControllerMismatch,
            Self::REALM_AUTHORITY_ROOT_CONFLICT => Self::RealmAuthorityRootConflict,
            Self::REALM_AUTHORITY_ROOT_MISSING => Self::RealmAuthorityRootMissing,
            Self::REALM_FROZEN => Self::RealmFrozen,
            Self::REALM_ID_NOT_EVENT_DERIVED => Self::RealmIdNotEventDerived,
            Self::REALM_LINK_INVALID_TRANSITION => Self::RealmLinkInvalidTransition,
            Self::REALM_LINK_SELF_REFERENCE => Self::RealmLinkSelfReference,
            Self::REALM_ORGANIZATION_AUTHORIZATION_INVALID => {
                Self::RealmOrganizationAuthorizationInvalid
            }
            Self::REALM_ORGANIZATION_EXPIRED => Self::RealmOrganizationExpired,
            Self::REALM_STATE_SNAPSHOT_AUTHORITY_UNVERIFIED => {
                Self::RealmStateSnapshotAuthorityUnverified
            }
            Self::REALM_STATE_SNAPSHOT_UNAVAILABLE => Self::RealmStateSnapshotUnavailable,
            Self::REAUTHENTICATION_REQUIRED => Self::ReauthenticationRequired,
            Self::RECORDING_ARTIFACT_PIPELINE_BYPASSED => Self::RecordingArtifactPipelineBypassed,
            Self::RECORDING_CONSENT_REQUIRED => Self::RecordingConsentRequired,
            Self::RECORDING_DENIED => Self::RecordingDenied,
            Self::RECORDING_STATE_TRANSITION_INVALID => Self::RecordingStateTransitionInvalid,
            Self::RECOVERY_EVIDENCE_UNBOUND => Self::RecoveryEvidenceUnbound,
            Self::RECOVERY_POLICY_DEVICE_UNAUTHORIZED => Self::RecoveryPolicyDeviceUnauthorized,
            Self::RECOVERY_POLICY_EQUIVOCATION => Self::RecoveryPolicyEquivocation,
            Self::RECOVERY_POLICY_GENESIS_NOT_V1 => Self::RecoveryPolicyGenesisNotV1,
            Self::RECOVERY_POLICY_MISMATCH => Self::RecoveryPolicyMismatch,
            Self::RECOVERY_POLICY_REVISION_NOT_MONOTONIC => {
                Self::RecoveryPolicyRevisionNotMonotonic
            }
            Self::RECOVERY_POLICY_REVOKED => Self::RecoveryPolicyRevoked,
            Self::RECOVERY_POLICY_SUPERSEDES_INVALID => Self::RecoveryPolicySupersedesInvalid,
            Self::RECOVERY_PRINCIPAL_ISOLATION => Self::RecoveryPrincipalIsolation,
            Self::RECOVERY_PROOF_KIND_NOT_ALLOWED => Self::RecoveryProofKindNotAllowed,
            Self::RECOVERY_PROOF_KIND_UNIMPLEMENTED => Self::RecoveryProofKindUnimplemented,
            Self::RECOVERY_PROOF_KIND_UNKNOWN => Self::RecoveryProofKindUnknown,
            Self::RECOVERY_PUBLICATION_AUTHORITY_INVALID => {
                Self::RecoveryPublicationAuthorityInvalid
            }
            Self::RECOVERY_RECEIPT_COMPLETED_AT_AFTER_COMMIT => {
                Self::RecoveryReceiptCompletedAtAfterCommit
            }
            Self::RECOVERY_REQUIRED => Self::RecoveryRequired,
            Self::RECOVERY_SESSION_CHALLENGE_MISMATCH => Self::RecoverySessionChallengeMismatch,
            Self::RECOVERY_SESSION_NOT_PENDING => Self::RecoverySessionNotPending,
            Self::REDACTION_PRESERVE_INVALID_PATH => Self::RedactionPreserveInvalidPath,
            Self::REDACTION_PRESERVE_NOT_STRICT_SUBSET => Self::RedactionPreserveNotStrictSubset,
            Self::REDUCER_PROJECTION_FAILED => Self::ReducerProjectionFailed,
            Self::RELATION_KIND_CONTAINS_DERIVED => Self::RelationKindContainsDerived,
            Self::RELATION_KIND_WATCHES_DERIVED => Self::RelationKindWatchesDerived,
            Self::RELATION_REPLACE_CROSS_REALM_FORBIDDEN => {
                Self::RelationReplaceCrossRealmForbidden
            }
            Self::RELATION_REPLACE_SAME_TARGET => Self::RelationReplaceSameTarget,
            Self::RESOLUTION_HISTORY_ANCESTOR_UNKNOWN => Self::ResolutionHistoryAncestorUnknown,
            Self::REVISION_STALE => Self::RevisionStale,
            Self::REVISION_UNAVAILABLE => Self::RevisionUnavailable,
            Self::RISK_POLICY => Self::RiskPolicy,
            Self::ROUTING_UNLINKABILITY_PRESIGN_FORBIDDEN => {
                Self::RoutingUnlinkabilityPresignForbidden
            }
            Self::RSVP_BASIS_MALFORMED => Self::RsvpBasisMalformed,
            Self::RSVP_OCCURRENCE_NOT_CANONICAL => Self::RsvpOccurrenceNotCanonical,
            Self::SCOPE_REF_MISMATCH => Self::ScopeRefMismatch,
            Self::SECRET_ID_REUSED_FOR_DIFFERENT_KEY => Self::SecretIdReusedForDifferentKey,
            Self::SEGMENT_AEAD_FAILED => Self::SegmentAeadFailed,
            Self::SEGMENT_BOUNDS_INVALID => Self::SegmentBoundsInvalid,
            Self::SEGMENT_REPLAY => Self::SegmentReplay,
            Self::SEGMENT_SEQUENCE_INVALID => Self::SegmentSequenceInvalid,
            Self::SEGMENT_STREAM_TRUNCATED => Self::SegmentStreamTruncated,
            Self::SELECTOR_ACTOR_WILDCARD_FORBIDDEN => Self::SelectorActorWildcardForbidden,
            Self::SELECTOR_TOO_COMPLEX => Self::SelectorTooComplex,
            Self::SERIES_CHAIN_BROKEN => Self::SeriesChainBroken,
            Self::SERIES_PREDECESSOR_NOT_FOUND => Self::SeriesPredecessorNotFound,
            Self::SERIES_SEQ_NOT_MONOTONIC => Self::SeriesSeqNotMonotonic,
            Self::SERVICE_IDENTITY_CONFLICT => Self::ServiceIdentityConflict,
            Self::SERVICE_IDENTITY_PROVIDER_UNAVAILABLE => Self::ServiceIdentityProviderUnavailable,
            Self::SERVICE_NOT_PLAINTEXT_VISIBLE => Self::ServiceNotPlaintextVisible,
            Self::SERVICE_PREROTATION_INVALID => Self::ServicePrerotationInvalid,
            Self::SERVICE_REGISTRATION_DENIED => Self::ServiceRegistrationDenied,
            Self::SERVICE_ROUTE_FORK => Self::ServiceRouteFork,
            Self::SERVICE_UNAVAILABLE => Self::ServiceUnavailable,
            Self::SESSION_FOCUS_ALREADY_COMMITTED => Self::SessionFocusAlreadyCommitted,
            Self::SESSION_FOCUS_NO_SPLIT_BRAIN => Self::SessionFocusNoSplitBrain,
            Self::SESSION_GRANT_NOT_FOUND => Self::SessionGrantNotFound,
            Self::SESSION_GRANT_REPLAY_EXPIRED => Self::SessionGrantReplayExpired,
            Self::SESSION_GRANT_REPLAY_INDETERMINATE => Self::SessionGrantReplayIndeterminate,
            Self::SESSION_GRANT_REPLAY_TERMINAL => Self::SessionGrantReplayTerminal,
            Self::SESSION_LOGGED_OUT => Self::SessionLoggedOut,
            Self::SESSION_REVOKE_SELECTOR_CONFLICT => Self::SessionRevokeSelectorConflict,
            Self::SFU_NOT_ALLOWED => Self::SfuNotAllowed,
            Self::SIDECAR_CREATE_DENIED => Self::SidecarCreateDenied,
            Self::SIGNAL_CLASS_DENIED => Self::SignalClassDenied,
            Self::SIGNAL_DELIVERY_UNAVAILABLE => Self::SignalDeliveryUnavailable,
            Self::SIGNAL_PLAINTEXT_FORBIDDEN => Self::SignalPlaintextForbidden,
            Self::SIGNAL_RAIL_UNAVAILABLE => Self::SignalRailUnavailable,
            Self::SIGNAL_SCOPE_RATE_LIMITED => Self::SignalScopeRateLimited,
            Self::SIGNAL_TTL_OUT_OF_RANGE => Self::SignalTtlOutOfRange,
            Self::SIGNATURE_WINDOW_INVALID => Self::SignatureWindowInvalid,
            Self::SNAPSHOT_CAPACITY_EXCEEDED => Self::SnapshotCapacityExceeded,
            Self::SOFT_LOGGED_OUT => Self::SoftLoggedOut,
            Self::SOURCE_REFS_UNVERIFIABLE => Self::SourceRefsUnverifiable,
            Self::SPACE_ALREADY_TERMINAL => Self::SpaceAlreadyTerminal,
            Self::SPACE_HAS_LIVE_DEPENDENTS => Self::SpaceHasLiveDependents,
            Self::SPACE_NOT_ACTIVE => Self::SpaceNotActive,
            Self::SPACE_NOT_ARCHIVED => Self::SpaceNotArchived,
            Self::SPACE_PARENT_CYCLE => Self::SpaceParentCycle,
            Self::SPACE_PARENT_MISMATCH => Self::SpaceParentMismatch,
            Self::SPACE_PARENT_UNREADABLE => Self::SpaceParentUnreadable,
            Self::SPACE_REALM_MISMATCH => Self::SpaceRealmMismatch,
            Self::STATE_ENTRY_LIMIT_EXCEEDED => Self::StateEntryLimitExceeded,
            Self::STATE_MISMATCH => Self::StateMismatch,
            Self::STRAND_ALREADY_TERMINAL => Self::StrandAlreadyTerminal,
            Self::STRAND_NOT_ACTIVE => Self::StrandNotActive,
            Self::STRAND_NOT_ARCHIVED => Self::StrandNotArchived,
            Self::STREAM_DROPPED => Self::StreamDropped,
            Self::STREAM_TAIL_MISSING => Self::StreamTailMissing,
            Self::STRUCTURE_DEPTH_EXCEEDED => Self::StructureDepthExceeded,
            Self::SUPERSEDED => Self::Superseded,
            Self::SUPERSEDED_SERIES_LIMIT_EXCEEDED => Self::SupersededSeriesLimitExceeded,
            Self::TEST_SIGNING_MATERIAL_DENIED => Self::TestSigningMaterialDenied,
            Self::TOKEN_ISSUER_UNAUTHORISED => Self::TokenIssuerUnauthorised,
            Self::TRACK_DISABLED => Self::TrackDisabled,
            Self::TRANSCRIPTION_ARTIFACT_PIPELINE_BYPASSED => {
                Self::TranscriptionArtifactPipelineBypassed
            }
            Self::TRANSCRIPTION_DENIED => Self::TranscriptionDenied,
            Self::TURN_CREDENTIAL_EXPIRED => Self::TurnCredentialExpired,
            Self::UNKNOWN_EVENT_KIND => Self::UnknownEventKind,
            Self::UNKNOWN_FIELD => Self::UnknownField,
            Self::UNKNOWN_FOCUS_TYPE => Self::UnknownFocusType,
            Self::UNRECOGNIZED_ENDPOINT => Self::UnrecognizedEndpoint,
            Self::UNRESOLVED_BASIS => Self::UnresolvedBasis,
            Self::UNSUPPORTED_AEAD_PROFILE => Self::UnsupportedAeadProfile,
            Self::UNSUPPORTED_ATTACHMENT_SCHEME => Self::UnsupportedAttachmentScheme,
            Self::UNSUPPORTED_CIPHERSUITE => Self::UnsupportedCiphersuite,
            Self::UNSUPPORTED_CONTENT_ENCODING => Self::UnsupportedContentEncoding,
            Self::UNSUPPORTED_DID_METHOD => Self::UnsupportedDidMethod,
            Self::UNSUPPORTED_DIGEST_ALGORITHM => Self::UnsupportedDigestAlgorithm,
            Self::UNSUPPORTED_EVENT_KIND => Self::UnsupportedEventKind,
            Self::UNSUPPORTED_FEATURE => Self::UnsupportedFeature,
            Self::UNSUPPORTED_HPKE_SUITE => Self::UnsupportedHpkeSuite,
            Self::UNSUPPORTED_MEDIA_POLICY => Self::UnsupportedMediaPolicy,
            Self::UNSUPPORTED_OPERATION_VERSION => Self::UnsupportedOperationVersion,
            Self::UNSUPPORTED_ORGANIZATION_REGISTRATION_SCOPE => {
                Self::UnsupportedOrganizationRegistrationScope
            }
            Self::UNSUPPORTED_PROFILE => Self::UnsupportedProfile,
            Self::UNSUPPORTED_PROFILE_PATCH_PATH => Self::UnsupportedProfilePatchPath,
            Self::UNSUPPORTED_PROTOCOL_VERSION => Self::UnsupportedProtocolVersion,
            Self::UNSUPPORTED_SIGNATURE_ALGORITHM => Self::UnsupportedSignatureAlgorithm,
            Self::UNTRUSTED_BACKUP_SIGNATURE => Self::UntrustedBackupSignature,
            Self::VERIFICATION_METHOD_PRINCIPAL_MISMATCH => {
                Self::VerificationMethodPrincipalMismatch
            }
            Self::WATCH_MUST_BE_SELF => Self::WatchMustBeSelf,
            Self::WEBVH_CACHE_TOO_STALE => Self::WebvhCacheTooStale,
            Self::WEBVH_WITNESS_CONTROLLING_ORGANIZATION_UNVERIFIED => {
                Self::WebvhWitnessControllingOrganizationUnverified
            }
            Self::WEBVH_WITNESS_EVIDENCE_STALE => Self::WebvhWitnessEvidenceStale,
            Self::WEBVH_WITNESS_PARAMETER_MALFORMED => Self::WebvhWitnessParameterMalformed,
            Self::WEBVH_WITNESS_PROOF_INVALID => Self::WebvhWitnessProofInvalid,
            Self::WEBVH_WITNESS_PROOFS_UNAVAILABLE => Self::WebvhWitnessProofsUnavailable,
            Self::WEBVH_WITNESS_THRESHOLD_NOT_MET => Self::WebvhWitnessThresholdNotMet,
            Self::WELCOME_CAPABILITY_MISMATCH => Self::WelcomeCapabilityMismatch,
            Self::WITNESS_DISAGREEMENT => Self::WitnessDisagreement,
            _ => Self::Unknown(value.to_owned()),
        }
    }

    /// Whether `value` is a reason code registered in
    /// `registry/error-code-registry.json` (as opposed to merely well-formed,
    /// which [`Self::is_valid_wire`] checks).
    pub fn is_registered(value: &str) -> bool {
        !matches!(Self::from_wire(value), Self::Unknown(_))
    }

    pub fn is_valid_wire(value: &str) -> bool {
        let mut characters = value.chars();
        matches!(characters.next(), Some('a'..='z'))
            && value.len() <= 64
            && characters.all(|character| {
                character.is_ascii_lowercase() || character.is_ascii_digit() || character == '_'
            })
    }

    pub fn descriptor(&self) -> Option<&'static ReasonCodeDescriptor> {
        REASON_CODE_DESCRIPTORS
            .iter()
            .find(|row| row.code == self.as_str())
    }
}

impl Serialize for ReasonCode {
    fn serialize<S: Serializer>(&self, serializer: S) -> Result<S::Ok, S::Error> {
        if !Self::is_valid_wire(self.as_str()) {
            return Err(serde::ser::Error::custom("invalid reason code"));
        }
        serializer.serialize_str(self.as_str())
    }
}

impl<'de> Deserialize<'de> for ReasonCode {
    fn deserialize<D: Deserializer<'de>>(deserializer: D) -> Result<Self, D::Error> {
        let value = String::deserialize(deserializer)?;
        if !Self::is_valid_wire(&value) {
            return Err(serde::de::Error::custom("invalid reason code"));
        }
        Ok(Self::from_wire(&value))
    }
}

#[cfg(feature = "openapi")]
impl salvo_oapi::ToSchema for ReasonCode {
    fn to_schema(
        _components: &mut salvo_oapi::Components,
    ) -> salvo_oapi::RefOr<salvo_oapi::schema::Schema> {
        salvo_oapi::schema::Object::new()
            .schema_type(salvo_oapi::schema::BasicType::String)
            .pattern("^[a-z][a-z0-9_]{0,63}$")
            .max_length(64)
            .into()
    }
}

#[cfg(feature = "openapi")]
impl salvo_oapi::ComposeSchema for ReasonCode {
    fn compose(
        components: &mut salvo_oapi::Components,
        generics: Vec<salvo_oapi::RefOr<salvo_oapi::schema::Schema>>,
    ) -> salvo_oapi::RefOr<salvo_oapi::schema::Schema> {
        let _ = generics;
        <Self as salvo_oapi::ToSchema>::to_schema(components)
    }
}

pub const REASON_CODE_DESCRIPTORS: &[ReasonCodeDescriptor] = &[
    ReasonCodeDescriptor {
        code: ReasonCode::AAD_DIGEST_MISMATCH,
        applies_to: &["crypto"],
    },
    ReasonCodeDescriptor {
        code: ReasonCode::ACCOUNT_BINDING_PRINCIPAL_MISMATCH,
        applies_to: &["client_validation"],
    },
    ReasonCodeDescriptor {
        code: ReasonCode::ACCOUNT_DATA_KEY_NOT_BACKED_UP,
        applies_to: &["event_envelope", "auth_decision", "http"],
    },
    ReasonCodeDescriptor {
        code: ReasonCode::ACCOUNT_DEACTIVATED,
        applies_to: &["http"],
    },
    ReasonCodeDescriptor {
        code: ReasonCode::ACCOUNT_ERASED,
        applies_to: &["http"],
    },
    ReasonCodeDescriptor {
        code: ReasonCode::ACCOUNT_GENERATION_EQUIVOCATION,
        applies_to: &["http"],
    },
    ReasonCodeDescriptor {
        code: ReasonCode::ACCOUNT_LOCKED,
        applies_to: &["http"],
    },
    ReasonCodeDescriptor {
        code: ReasonCode::ACCOUNT_STATUS_BINDING_ROLLBACK,
        applies_to: &["account_status", "service_call", "state_resolution", "http"],
    },
    ReasonCodeDescriptor {
        code: ReasonCode::ACCOUNT_STATUS_RECORD_FORK,
        applies_to: &["account_status", "service_call", "state_resolution", "http"],
    },
    ReasonCodeDescriptor {
        code: ReasonCode::ACCOUNT_STATUS_RECORD_STALE,
        applies_to: &["account_status", "service_call", "state_resolution", "http"],
    },
    ReasonCodeDescriptor {
        code: ReasonCode::ACCOUNT_STATUS_TRANSITION_INVALID,
        applies_to: &[
            "account_status",
            "event_envelope",
            "state_resolution",
            "http",
        ],
    },
    ReasonCodeDescriptor {
        code: ReasonCode::ACCOUNT_SUSPENDED,
        applies_to: &["http"],
    },
    ReasonCodeDescriptor {
        code: ReasonCode::ACCOUNTABILITY_GRANT_MISSING,
        applies_to: &["event_envelope", "auth_decision", "service_call", "http"],
    },
    ReasonCodeDescriptor {
        code: ReasonCode::AEAD_NONCE_COUNTER_REPLAY,
        applies_to: &["event_envelope", "encoding", "http"],
    },
    ReasonCodeDescriptor {
        code: ReasonCode::AGENT_DEACTIVATED,
        applies_to: &["auth_decision", "service_call", "event_envelope", "http"],
    },
    ReasonCodeDescriptor {
        code: ReasonCode::AGENT_GRANT_EXCEEDS_KEY_SCOPE,
        applies_to: &["event_envelope", "auth_decision", "service_call", "http"],
    },
    ReasonCodeDescriptor {
        code: ReasonCode::AGENT_KEY_AUTHORIZATION_EXPIRED,
        applies_to: &["auth_decision", "service_call", "event_envelope", "http"],
    },
    ReasonCodeDescriptor {
        code: ReasonCode::AGENT_KEY_SCOPE_REAUTHORIZATION_REQUIRED,
        applies_to: &["auth_decision", "service_call", "http"],
    },
    ReasonCodeDescriptor {
        code: ReasonCode::AGENT_PARTICIPATION_CEILING_UNRESOLVED,
        applies_to: &["event_envelope", "auth_decision", "service_call", "http"],
    },
    ReasonCodeDescriptor {
        code: ReasonCode::AGENT_PARTICIPATION_CEILING_WIDEN,
        applies_to: &["state_resolution", "http"],
    },
    ReasonCodeDescriptor {
        code: ReasonCode::AGENT_PAUSED,
        applies_to: &["auth_decision", "service_call", "event_envelope", "http"],
    },
    ReasonCodeDescriptor {
        code: ReasonCode::AGENT_PCR_GENESIS_DECLARATION_CONFLICT,
        applies_to: &["service_call", "event_envelope", "http"],
    },
    ReasonCodeDescriptor {
        code: ReasonCode::AGENT_PCR_GENESIS_DECLARATION_MISSING,
        applies_to: &["pcr_genesis", "event_envelope", "http"],
    },
    ReasonCodeDescriptor {
        code: ReasonCode::AGENT_PROVISIONING_ALREADY_DECLARED,
        applies_to: &["event_envelope", "service_call", "http"],
    },
    ReasonCodeDescriptor {
        code: ReasonCode::AGENT_REPLY_NOT_PERMITTED,
        applies_to: &["state_resolution", "http"],
    },
    ReasonCodeDescriptor {
        code: ReasonCode::AGENT_REQUEST_ALREADY_APPROVED,
        applies_to: &["auth_decision", "event_envelope", "service_call", "http"],
    },
    ReasonCodeDescriptor {
        code: ReasonCode::AGENT_REQUEST_NOT_EXPIRED,
        applies_to: &["http"],
    },
    ReasonCodeDescriptor {
        code: ReasonCode::AGENT_REQUEST_TERMINAL_CLOSED,
        applies_to: &["auth_decision", "event_envelope", "service_call", "http"],
    },
    ReasonCodeDescriptor {
        code: ReasonCode::AGENT_REQUESTED_SCOPE_COMMITMENT_INVALID,
        applies_to: &["event_envelope", "auth_decision", "service_call", "http"],
    },
    ReasonCodeDescriptor {
        code: ReasonCode::AGENT_SESSION_SCOPE_REFRESH_REQUIRED,
        applies_to: &["auth_decision", "service_call", "http"],
    },
    ReasonCodeDescriptor {
        code: ReasonCode::APPLET_E2EE_JOIN_UNAUTHORIZED,
        applies_to: &["service_call", "auth_decision", "state_resolution", "http"],
    },
    ReasonCodeDescriptor {
        code: ReasonCode::APPLET_INSTALL_PLAN_MISMATCH,
        applies_to: &["service_call", "http"],
    },
    ReasonCodeDescriptor {
        code: ReasonCode::APPLET_NAMESPACE_CONFLICT,
        applies_to: &["http"],
    },
    ReasonCodeDescriptor {
        code: ReasonCode::APPLET_NAMESPACE_MISMATCH,
        applies_to: &["state_resolution", "auth_decision", "http"],
    },
    ReasonCodeDescriptor {
        code: ReasonCode::APPLET_NAMESPACE_PATTERN_INVALID,
        applies_to: &["http"],
    },
    ReasonCodeDescriptor {
        code: ReasonCode::APPLET_REGISTRATION_EPOCH_EVIDENCE_DEACTIVATED,
        applies_to: &["http"],
    },
    ReasonCodeDescriptor {
        code: ReasonCode::APPLET_REGISTRATION_UNAUTHORIZED,
        applies_to: &["service_call", "auth_decision", "http"],
    },
    ReasonCodeDescriptor {
        code: ReasonCode::APPLET_REVOKED,
        applies_to: &["service_call", "auth_decision", "http"],
    },
    ReasonCodeDescriptor {
        code: ReasonCode::APPROVAL_ALREADY_CONSUMED,
        applies_to: &["event_envelope", "auth_decision", "http"],
    },
    ReasonCodeDescriptor {
        code: ReasonCode::APPROVAL_CARRIER_UNREGISTERED,
        applies_to: &["auth_decision", "event_envelope", "http"],
    },
    ReasonCodeDescriptor {
        code: ReasonCode::APPROVAL_NONCE_REUSED,
        applies_to: &["event_envelope", "auth_decision", "http"],
    },
    ReasonCodeDescriptor {
        code: ReasonCode::APPROVAL_QUORUM_UNSATISFIABLE,
        applies_to: &["event_envelope", "auth_decision", "http"],
    },
    ReasonCodeDescriptor {
        code: ReasonCode::APPROVAL_REQUIRED,
        applies_to: &["event_envelope", "auth_decision", "http"],
    },
    ReasonCodeDescriptor {
        code: ReasonCode::AUDIENCE_MISMATCH,
        applies_to: &["http"],
    },
    ReasonCodeDescriptor {
        code: ReasonCode::AUDIENCE_UNKNOWN,
        applies_to: &["http"],
    },
    ReasonCodeDescriptor {
        code: ReasonCode::AUTHORING_REQUEST_EXPIRED,
        applies_to: &["http"],
    },
    ReasonCodeDescriptor {
        code: ReasonCode::AUTHORITY_EXPIRY_WIDENING,
        applies_to: &["event_envelope", "auth_decision", "http"],
    },
    ReasonCodeDescriptor {
        code: ReasonCode::AUTHORITY_REGRANT_DENIED,
        applies_to: &["event_envelope", "auth_decision", "http"],
    },
    ReasonCodeDescriptor {
        code: ReasonCode::AVATAR_BLOB_REF_INVALID,
        applies_to: &["schema_validation", "service_call", "http"],
    },
    ReasonCodeDescriptor {
        code: ReasonCode::BACKUP_DELETE_BREAKS_LIVE_KEY_COVERAGE,
        applies_to: &["auth_decision", "http"],
    },
    ReasonCodeDescriptor {
        code: ReasonCode::BACKUP_OMITS_IN_USE_SECRET,
        applies_to: &["auth_decision", "http"],
    },
    ReasonCodeDescriptor {
        code: ReasonCode::BACKUP_REVISION_STALE,
        applies_to: &[
            "device_recovery",
            "state_resolution",
            "event_envelope",
            "http",
        ],
    },
    ReasonCodeDescriptor {
        code: ReasonCode::BACKUP_SUPERSEDED_BY_REPLACEMENT,
        applies_to: &["auth_decision", "http"],
    },
    ReasonCodeDescriptor {
        code: ReasonCode::BLOB_DIGEST_MISMATCH,
        applies_to: &["http"],
    },
    ReasonCodeDescriptor {
        code: ReasonCode::BLOB_EXPIRED,
        applies_to: &["http"],
    },
    ReasonCodeDescriptor {
        code: ReasonCode::BLOB_PRESIGN_INVALID,
        applies_to: &["http"],
    },
    ReasonCodeDescriptor {
        code: ReasonCode::BLOB_QUOTA_EXCEEDED,
        applies_to: &["http"],
    },
    ReasonCodeDescriptor {
        code: ReasonCode::BLOB_REDACTED,
        applies_to: &["state_resolution", "http"],
    },
    ReasonCodeDescriptor {
        code: ReasonCode::CALENDAR_ACTIVATION_MISMATCH,
        applies_to: &["event_envelope", "schema_validation", "http"],
    },
    ReasonCodeDescriptor {
        code: ReasonCode::CALENDAR_EVENT_CANCELLED,
        applies_to: &["view_projection"],
    },
    ReasonCodeDescriptor {
        code: ReasonCode::CALENDAR_SCHEDULE_UNAVAILABLE,
        applies_to: &["view_projection"],
    },
    ReasonCodeDescriptor {
        code: ReasonCode::CALENDAR_TZDB_MISMATCH,
        applies_to: &["event_envelope", "service_call", "projection", "http"],
    },
    ReasonCodeDescriptor {
        code: ReasonCode::CALL_ALREADY_ANSWERED,
        applies_to: &["service_call", "http"],
    },
    ReasonCodeDescriptor {
        code: ReasonCode::CALL_EXPIRED,
        applies_to: &["service_call", "http"],
    },
    ReasonCodeDescriptor {
        code: ReasonCode::CALL_MODERATION_UNAUTHORISED,
        applies_to: &["service_call", "event_envelope", "http"],
    },
    ReasonCodeDescriptor {
        code: ReasonCode::CALL_NOT_FOUND,
        applies_to: &["service_call", "http"],
    },
    ReasonCodeDescriptor {
        code: ReasonCode::CALL_PARTICIPANT_REMOVED,
        applies_to: &["service_call", "http"],
    },
    ReasonCodeDescriptor {
        code: ReasonCode::CALL_STATE_TERMINAL,
        applies_to: &["event_envelope", "http"],
    },
    ReasonCodeDescriptor {
        code: ReasonCode::CALL_STATE_TRANSITION_INVALID,
        applies_to: &["event_envelope", "http"],
    },
    ReasonCodeDescriptor {
        code: ReasonCode::CBOR_BOUNDS_INVALID,
        applies_to: &["encoding", "schema_validation", "http"],
    },
    ReasonCodeDescriptor {
        code: ReasonCode::CBOR_NOT_DETERMINISTIC,
        applies_to: &["encoding", "schema_validation", "http"],
    },
    ReasonCodeDescriptor {
        code: ReasonCode::CENSUS_PAGE_MISSING,
        applies_to: &["http"],
    },
    ReasonCodeDescriptor {
        code: ReasonCode::CENSUS_STAGING_CAPACITY_EXCEEDED,
        applies_to: &["http"],
    },
    ReasonCodeDescriptor {
        code: ReasonCode::CHALLENGE_EXPIRED,
        applies_to: &["event_envelope", "auth_decision", "http"],
    },
    ReasonCodeDescriptor {
        code: ReasonCode::CHALLENGE_FAILED,
        applies_to: &["event_envelope", "auth_decision", "http"],
    },
    ReasonCodeDescriptor {
        code: ReasonCode::CHALLENGE_PROOF_INVALID,
        applies_to: &["auth_decision", "service_call", "http"],
    },
    ReasonCodeDescriptor {
        code: ReasonCode::CHANNEL_KEY_REUSED,
        applies_to: &["client_sync"],
    },
    ReasonCodeDescriptor {
        code: ReasonCode::CLAIM_FAILED,
        applies_to: &["http"],
    },
    ReasonCodeDescriptor {
        code: ReasonCode::CLAIM_INVALID,
        applies_to: &["event_envelope", "auth_decision", "http"],
    },
    ReasonCodeDescriptor {
        code: ReasonCode::COMMIT_REVISION_MISMATCH,
        applies_to: &["http"],
    },
    ReasonCodeDescriptor {
        code: ReasonCode::CONSENT_REVOKE,
        applies_to: &["auth_decision"],
    },
    ReasonCodeDescriptor {
        code: ReasonCode::CONTACT_LINEAGE_CONFLICT,
        applies_to: &["http"],
    },
    ReasonCodeDescriptor {
        code: ReasonCode::CONTACT_SCOPE_STALE,
        applies_to: &["http"],
    },
    ReasonCodeDescriptor {
        code: ReasonCode::CROSS_DOMAIN_REPLAY_REJECTED,
        applies_to: &["identity_creation", "proof_verification", "http"],
    },
    ReasonCodeDescriptor {
        code: ReasonCode::CROSS_REALM_STRUCTURAL_RELATION,
        applies_to: &["event_envelope", "auth_decision", "http"],
    },
    ReasonCodeDescriptor {
        code: ReasonCode::CURRENT_DID_AUTHORITY_UNAVAILABLE,
        applies_to: &["http"],
    },
    ReasonCodeDescriptor {
        code: ReasonCode::CURSOR_EXPIRED,
        applies_to: &["http"],
    },
    ReasonCodeDescriptor {
        code: ReasonCode::CURSOR_INTEGRITY_INVALID,
        applies_to: &["http"],
    },
    ReasonCodeDescriptor {
        code: ReasonCode::CURSOR_INVALID,
        applies_to: &["http"],
    },
    ReasonCodeDescriptor {
        code: ReasonCode::DECRYPTION_PENDING,
        applies_to: &["client_sync"],
    },
    ReasonCodeDescriptor {
        code: ReasonCode::DEPENDENCY_MISSING,
        applies_to: &["http"],
    },
    ReasonCodeDescriptor {
        code: ReasonCode::DEVICE_GENERATION_FENCED,
        applies_to: &["http"],
    },
    ReasonCodeDescriptor {
        code: ReasonCode::DEVICE_MESSAGE_ID_CONFLICT,
        applies_to: &["event_envelope", "client_sync", "http"],
    },
    ReasonCodeDescriptor {
        code: ReasonCode::DEVICE_REANCHOR_AUTHORITY_MISMATCH,
        applies_to: &["service_call", "delivery", "http"],
    },
    ReasonCodeDescriptor {
        code: ReasonCode::DEVICE_REANCHOR_AUTHORIZE_MISMATCH,
        applies_to: &["http"],
    },
    ReasonCodeDescriptor {
        code: ReasonCode::DEVICE_REVOKED,
        applies_to: &["http"],
    },
    ReasonCodeDescriptor {
        code: ReasonCode::DEVICE_UNAUTHORIZED,
        applies_to: &["http"],
    },
    ReasonCodeDescriptor {
        code: ReasonCode::DID_ALREADY_EXISTS,
        applies_to: &["http"],
    },
    ReasonCodeDescriptor {
        code: ReasonCode::DID_METHOD_SUCCESSOR_INVALID,
        applies_to: &["http"],
    },
    ReasonCodeDescriptor {
        code: ReasonCode::DID_NOT_FOUND,
        applies_to: &["http"],
    },
    ReasonCodeDescriptor {
        code: ReasonCode::DID_PROOF_REQUIRED,
        applies_to: &["http"],
    },
    ReasonCodeDescriptor {
        code: ReasonCode::DID_REVOKED,
        applies_to: &["http"],
    },
    ReasonCodeDescriptor {
        code: ReasonCode::DIGEST_MISMATCH,
        applies_to: &["http"],
    },
    ReasonCodeDescriptor {
        code: ReasonCode::DIRECT_CONVERSATION_BINDING_INVALID,
        applies_to: &[
            "event_envelope",
            "auth_decision",
            "state_resolution",
            "http",
        ],
    },
    ReasonCodeDescriptor {
        code: ReasonCode::DIRECT_CONVERSATION_FOUNDING_UNIT_INVALID,
        applies_to: &[
            "event_envelope",
            "service_call",
            "federation_transaction",
            "http",
        ],
    },
    ReasonCodeDescriptor {
        code: ReasonCode::DIRECT_CONVERSATION_INVITE_FORBIDDEN,
        applies_to: &["event_envelope", "auth_decision", "http"],
    },
    ReasonCodeDescriptor {
        code: ReasonCode::DIRECT_CONVERSATION_MEMBER_COUNT_INVALID,
        applies_to: &[
            "event_envelope",
            "auth_decision",
            "state_resolution",
            "http",
        ],
    },
    ReasonCodeDescriptor {
        code: ReasonCode::DIRECT_CONVERSATION_PAIR_MATERIALIZATION_CONFLICT,
        applies_to: &[
            "event_envelope",
            "auth_decision",
            "state_resolution",
            "http",
        ],
    },
    ReasonCodeDescriptor {
        code: ReasonCode::DIRECT_CONVERSATION_PARTICIPANT_AUTHORITY_DENIED,
        applies_to: &["event_envelope", "auth_decision", "service_call", "http"],
    },
    ReasonCodeDescriptor {
        code: ReasonCode::DIRECT_CONVERSATION_ROOT_MASK_VIOLATION,
        applies_to: &["event_envelope", "auth_decision", "http"],
    },
    ReasonCodeDescriptor {
        code: ReasonCode::DIRECT_CONVERSATION_SLOT_ALREADY_COMMITTED,
        applies_to: &["service_call", "federation_transaction", "http"],
    },
    ReasonCodeDescriptor {
        code: ReasonCode::DIRECT_CONVERSATION_SPACE_FORBIDDEN,
        applies_to: &["event_envelope", "auth_decision", "http"],
    },
    ReasonCodeDescriptor {
        code: ReasonCode::DIRECT_CONVERSATION_TERMINAL_FORBIDDEN,
        applies_to: &[
            "event_envelope",
            "auth_decision",
            "state_resolution",
            "http",
        ],
    },
    ReasonCodeDescriptor {
        code: ReasonCode::DIRECT_CONVERSATION_THIRD_PARTY_MEMBER_FORBIDDEN,
        applies_to: &["event_envelope", "auth_decision", "http"],
    },
    ReasonCodeDescriptor {
        code: ReasonCode::DIRECT_CONVERSATION_UNAVAILABLE,
        applies_to: &["http"],
    },
    ReasonCodeDescriptor {
        code: ReasonCode::DIRECT_DOWNLOAD_DISALLOWED_PRESIGN_FORBIDDEN,
        applies_to: &["authz", "service_call", "http"],
    },
    ReasonCodeDescriptor {
        code: ReasonCode::DISCUSSION_TRACK_DISABLED,
        applies_to: &["service_call", "delivery", "http"],
    },
    ReasonCodeDescriptor {
        code: ReasonCode::E2EE_KEY_SOURCE_UNAUTHORISED,
        applies_to: &["client_validation"],
    },
    ReasonCodeDescriptor {
        code: ReasonCode::EFFECTIVE_SCOPE_REDUCER_MANAGED,
        applies_to: &["schema_validation", "http"],
    },
    ReasonCodeDescriptor {
        code: ReasonCode::EGRESS_POLICY_DENIED,
        applies_to: &["authz", "federation_transaction", "service_call", "http"],
    },
    ReasonCodeDescriptor {
        code: ReasonCode::ENCRYPTED_SCOPE_SERVER_SEARCH_FORBIDDEN,
        applies_to: &["service_call", "auth_decision", "http"],
    },
    ReasonCodeDescriptor {
        code: ReasonCode::ENDPOINT_AUTHORIZATION_INVALID,
        applies_to: &["http"],
    },
    ReasonCodeDescriptor {
        code: ReasonCode::ENDPOINT_DELEGATION_PARENT_REVOKED,
        applies_to: &["http"],
    },
    ReasonCodeDescriptor {
        code: ReasonCode::EPOCH_MISMATCH,
        applies_to: &["http"],
    },
    ReasonCodeDescriptor {
        code: ReasonCode::EPOCH_UPDATE_REQUIRED,
        applies_to: &["crypto", "service_call", "state_resolution", "http"],
    },
    ReasonCodeDescriptor {
        code: ReasonCode::ERASURE_FEEDBACK_ORIGIN_SUPERSEDED,
        applies_to: &["http"],
    },
    ReasonCodeDescriptor {
        code: ReasonCode::ERASURE_PENDING_IS_TERMINAL,
        applies_to: &[
            "account_status",
            "event_envelope",
            "state_resolution",
            "http",
        ],
    },
    ReasonCodeDescriptor {
        code: ReasonCode::ERASURE_RECEIPT_AUTHORITY_INVALID,
        applies_to: &["response_body"],
    },
    ReasonCodeDescriptor {
        code: ReasonCode::ERASURE_RECEIPT_PROOF_INVALID,
        applies_to: &["response_body"],
    },
    ReasonCodeDescriptor {
        code: ReasonCode::ERASURE_REQUEST_ALREADY_PENDING,
        applies_to: &["account_status", "http"],
    },
    ReasonCodeDescriptor {
        code: ReasonCode::ERASURE_STATUS_TOKEN_EXPIRED,
        applies_to: &["account_status", "http"],
    },
    ReasonCodeDescriptor {
        code: ReasonCode::EVENT_ID_DIGEST_MISMATCH,
        applies_to: &["event_envelope", "http"],
    },
    ReasonCodeDescriptor {
        code: ReasonCode::EXTERNAL_RATE_LIMITED,
        applies_to: &["response_body"],
    },
    ReasonCodeDescriptor {
        code: ReasonCode::FOCUS_MISMATCH,
        applies_to: &["service_call", "auth_decision", "http"],
    },
    ReasonCodeDescriptor {
        code: ReasonCode::FOCUS_UNAVAILABLE_FOR_CLIENT,
        applies_to: &["client_validation"],
    },
    ReasonCodeDescriptor {
        code: ReasonCode::FOUNDING_DEVICE_COMMITMENT_MISMATCH,
        applies_to: &["pcr_genesis", "http"],
    },
    ReasonCodeDescriptor {
        code: ReasonCode::GATE_CHECK_FAILED,
        applies_to: &["auth_decision", "state_resolution", "http"],
    },
    ReasonCodeDescriptor {
        code: ReasonCode::GOVERNANCE_BINDING_MISMATCH,
        applies_to: &[
            "event_envelope",
            "state_resolution",
            "federation_transaction",
            "http",
        ],
    },
    ReasonCodeDescriptor {
        code: ReasonCode::GRANT_ALREADY_CONSUMED,
        applies_to: &["http"],
    },
    ReasonCodeDescriptor {
        code: ReasonCode::GRANT_EXCEEDS_ISSUER_AUTHORITY,
        applies_to: &["event_envelope", "auth_decision", "http"],
    },
    ReasonCodeDescriptor {
        code: ReasonCode::GRANT_RELINQUISH_NOT_SUBJECT,
        applies_to: &["event_envelope", "auth_decision", "http"],
    },
    ReasonCodeDescriptor {
        code: ReasonCode::GRANT_VALIDITY_WINDOW_EMPTY,
        applies_to: &["auth_decision", "event_envelope", "http"],
    },
    ReasonCodeDescriptor {
        code: ReasonCode::HANDLE_HOLDER_ACCEPTANCE_MISSING,
        applies_to: &["client_validation"],
    },
    ReasonCodeDescriptor {
        code: ReasonCode::HANDLE_HOMOGRAPH_FORBIDDEN,
        applies_to: &["namespace_registration"],
    },
    ReasonCodeDescriptor {
        code: ReasonCode::HISTORICAL_DID_EVIDENCE_INVALID,
        applies_to: &["identity_resolution", "event_envelope", "http"],
    },
    ReasonCodeDescriptor {
        code: ReasonCode::HISTORY_NOT_VISIBLE,
        applies_to: &["http"],
    },
    ReasonCodeDescriptor {
        code: ReasonCode::HLC_LOGICAL_OVERFLOW,
        applies_to: &["local_clock"],
    },
    ReasonCodeDescriptor {
        code: ReasonCode::HTTP_SIGNATURE_INVALID,
        applies_to: &["service_call", "auth_decision", "http"],
    },
    ReasonCodeDescriptor {
        code: ReasonCode::HTTP_SIGNATURE_REQUIRED,
        applies_to: &["service_call", "auth_decision", "http"],
    },
    ReasonCodeDescriptor {
        code: ReasonCode::HUMAN_APPROVAL_REQUIRED,
        applies_to: &["auth_decision", "service_call", "http"],
    },
    ReasonCodeDescriptor {
        code: ReasonCode::ICE_CONFIG_DENIED,
        applies_to: &["http"],
    },
    ReasonCodeDescriptor {
        code: ReasonCode::IDENTITY_CREATION_ALREADY_ACCEPTED,
        applies_to: &["identity_creation", "service_call", "http"],
    },
    ReasonCodeDescriptor {
        code: ReasonCode::IDENTITY_CREATION_LEASE_FENCED,
        applies_to: &["identity_creation", "http"],
    },
    ReasonCodeDescriptor {
        code: ReasonCode::IDENTITY_METHOD_EVIDENCE_INVALID,
        applies_to: &["identity_resolution", "auth_decision", "http"],
    },
    ReasonCodeDescriptor {
        code: ReasonCode::INITIAL_SESSION_REQUEST_MISMATCH,
        applies_to: &["identity_creation", "http"],
    },
    ReasonCodeDescriptor {
        code: ReasonCode::INVALID_ACK_TOKEN,
        applies_to: &["service_call", "http"],
    },
    ReasonCodeDescriptor {
        code: ReasonCode::INVALID_CANONICAL_JSON,
        applies_to: &["encoding"],
    },
    ReasonCodeDescriptor {
        code: ReasonCode::INVALID_ENCODING,
        applies_to: &["encoding"],
    },
    ReasonCodeDescriptor {
        code: ReasonCode::INVALID_MEMBERSHIP_TRANSITION,
        applies_to: &["authz", "state_resolution", "http"],
    },
    ReasonCodeDescriptor {
        code: ReasonCode::INVITE_ALREADY_TERMINAL,
        applies_to: &["event_envelope", "auth_decision", "http"],
    },
    ReasonCodeDescriptor {
        code: ReasonCode::INVITE_DIRECTED_INVITEE_MISMATCH,
        applies_to: &["event_envelope", "state_resolution", "http"],
    },
    ReasonCodeDescriptor {
        code: ReasonCode::INVITE_LIVE_TARGET_OCCUPIED,
        applies_to: &["event_envelope", "auth_decision", "http"],
    },
    ReasonCodeDescriptor {
        code: ReasonCode::JOIN_POLICY_DUPLICATE_GATE_ID,
        applies_to: &["schema_validation", "state_resolution", "http"],
    },
    ReasonCodeDescriptor {
        code: ReasonCode::JOIN_RULE_POLICY_MISMATCH,
        applies_to: &["event_envelope", "auth_decision", "http"],
    },
    ReasonCodeDescriptor {
        code: ReasonCode::JSON_INVALID,
        applies_to: &["http"],
    },
    ReasonCodeDescriptor {
        code: ReasonCode::KEY_BACKUP_WIRE_SCHEMA_REQUIRED,
        applies_to: &["schema_validation", "http"],
    },
    ReasonCodeDescriptor {
        code: ReasonCode::KEYPACKAGE_ALREADY_CONSUMED,
        applies_to: &["http"],
    },
    ReasonCodeDescriptor {
        code: ReasonCode::KEYPACKAGE_CLAIM_RATE_LIMITED,
        applies_to: &["audit_log"],
    },
    ReasonCodeDescriptor {
        code: ReasonCode::KEYPACKAGE_EXPIRED,
        applies_to: &["keypackage_lifecycle"],
    },
    ReasonCodeDescriptor {
        code: ReasonCode::KEYPACKAGE_ROTATED,
        applies_to: &["keypackage_lifecycle"],
    },
    ReasonCodeDescriptor {
        code: ReasonCode::KEYPACKAGE_UNKNOWN,
        applies_to: &["http"],
    },
    ReasonCodeDescriptor {
        code: ReasonCode::KEYPACKAGE_WELCOME_BINDING_MISMATCH,
        applies_to: &["http"],
    },
    ReasonCodeDescriptor {
        code: ReasonCode::KEYPACKAGE_WELCOME_BINDING_PENDING,
        applies_to: &["http"],
    },
    ReasonCodeDescriptor {
        code: ReasonCode::LAST_RESORT_NOT_SUPPORTED,
        applies_to: &["service_call", "feature_discovery", "http"],
    },
    ReasonCodeDescriptor {
        code: ReasonCode::LAST_RESORT_REALM_AFFINITY_VIOLATION,
        applies_to: &["keypackage_lifecycle"],
    },
    ReasonCodeDescriptor {
        code: ReasonCode::LAST_RESORT_ROTATION_REQUIRED,
        applies_to: &["keypackage_lifecycle"],
    },
    ReasonCodeDescriptor {
        code: ReasonCode::LEGAL_HOLD_ACTIVE,
        applies_to: &["auth_decision", "http"],
    },
    ReasonCodeDescriptor {
        code: ReasonCode::LIMIT_EXCEEDED,
        applies_to: &["http"],
    },
    ReasonCodeDescriptor {
        code: ReasonCode::MEDIA_NEGOTIATION_TIMEOUT,
        applies_to: &["event_envelope", "state_resolution", "http"],
    },
    ReasonCodeDescriptor {
        code: ReasonCode::MEDIA_PERMISSION_DENIED,
        applies_to: &["service_call", "http"],
    },
    ReasonCodeDescriptor {
        code: ReasonCode::MEDIA_PLAINTEXT_SERVICE_NOT_AUTHORISED,
        applies_to: &["auth_decision", "http"],
    },
    ReasonCodeDescriptor {
        code: ReasonCode::MEDIA_PLAINTEXT_WARNING_REQUIRED,
        applies_to: &["client_validation"],
    },
    ReasonCodeDescriptor {
        code: ReasonCode::MEDIA_SERVICE_BINDING_UNCOVERED,
        applies_to: &["service_call", "state_resolution", "http"],
    },
    ReasonCodeDescriptor {
        code: ReasonCode::MEDIA_SERVICE_FOCI_REQUIRED,
        applies_to: &["service_call", "schema_validation", "http"],
    },
    ReasonCodeDescriptor {
        code: ReasonCode::MEMBER_IDENTITY_PROOF_INVALID,
        applies_to: &["event_envelope", "state_resolution", "http"],
    },
    ReasonCodeDescriptor {
        code: ReasonCode::MEMBER_IDENTITY_STATE_MISMATCH,
        applies_to: &["event_envelope", "state_resolution", "http"],
    },
    ReasonCodeDescriptor {
        code: ReasonCode::MEMBER_IDENTITY_UNKNOWN_SEGMENT,
        applies_to: &["event_envelope", "schema_validation", "http"],
    },
    ReasonCodeDescriptor {
        code: ReasonCode::METHOD_NOT_ALLOWED,
        applies_to: &["endpoint"],
    },
    ReasonCodeDescriptor {
        code: ReasonCode::MIMI_DRAFT_UNSUPPORTED,
        applies_to: &["service_call", "schema_validation", "http"],
    },
    ReasonCodeDescriptor {
        code: ReasonCode::MIMI_E2EE_BOUNDARY_UNMARKED,
        applies_to: &["http"],
    },
    ReasonCodeDescriptor {
        code: ReasonCode::MIMI_GOVERNANCE_BINDING_MISMATCH,
        applies_to: &["service_call", "state_resolution", "http"],
    },
    ReasonCodeDescriptor {
        code: ReasonCode::MIMI_GOVERNANCE_BINDING_MISSING,
        applies_to: &["service_call", "state_resolution", "http"],
    },
    ReasonCodeDescriptor {
        code: ReasonCode::MIMI_OBSERVER_WRITE_FORBIDDEN,
        applies_to: &["service_call", "authz", "http"],
    },
    ReasonCodeDescriptor {
        code: ReasonCode::MIMI_POLICY_REVISION_MISMATCH,
        applies_to: &["service_call", "state_resolution", "http"],
    },
    ReasonCodeDescriptor {
        code: ReasonCode::MIMI_ROOM_BINDING_EVENT_INVALID,
        applies_to: &["http"],
    },
    ReasonCodeDescriptor {
        code: ReasonCode::MIMI_ROOM_BINDING_MIGRATION_PROOF_INVALID,
        applies_to: &["state_resolution", "http"],
    },
    ReasonCodeDescriptor {
        code: ReasonCode::MIMI_ROOM_BINDING_STATUS_TRANSITION_INVALID,
        applies_to: &["state_resolution", "http"],
    },
    ReasonCodeDescriptor {
        code: ReasonCode::MIMI_ROOM_STATE_INCOMPATIBLE,
        applies_to: &["service_call", "schema_validation", "http"],
    },
    ReasonCodeDescriptor {
        code: ReasonCode::MLS_ACTIVATION_IRREVERSIBLE,
        applies_to: &["state_resolution", "http"],
    },
    ReasonCodeDescriptor {
        code: ReasonCode::MLS_ACTIVATION_REQUIRED,
        applies_to: &["state_resolution", "http"],
    },
    ReasonCodeDescriptor {
        code: ReasonCode::MLS_GOVERNANCE_BINDING_STALE,
        applies_to: &["state_resolution", "auth_decision", "http", "response_body"],
    },
    ReasonCodeDescriptor {
        code: ReasonCode::MLS_JOIN_GRANT_NOT_APPLICABLE,
        applies_to: &["http"],
    },
    ReasonCodeDescriptor {
        code: ReasonCode::MLS_JOIN_GRANT_REQUIRED,
        applies_to: &["http"],
    },
    ReasonCodeDescriptor {
        code: ReasonCode::MODERATION_CONTROL_SPLIT,
        applies_to: &["policy_decision", "state_resolution", "http"],
    },
    ReasonCodeDescriptor {
        code: ReasonCode::MODERATION_STATE_CONFLICT,
        applies_to: &["auth_decision", "state_resolution", "http"],
    },
    ReasonCodeDescriptor {
        code: ReasonCode::NOT_IMPLEMENTED,
        applies_to: &["http"],
    },
    ReasonCodeDescriptor {
        code: ReasonCode::NOT_MEMBER,
        applies_to: &["auth_decision", "http"],
    },
    ReasonCodeDescriptor {
        code: ReasonCode::OBJECT_ID_NOT_EVENT_DERIVED,
        applies_to: &["event_envelope", "http"],
    },
    ReasonCodeDescriptor {
        code: ReasonCode::OK,
        applies_to: &["batch_item", "auth_decision", "policy_decision"],
    },
    ReasonCodeDescriptor {
        code: ReasonCode::OPERATION_SELECTOR_REQUIRED,
        applies_to: &["http"],
    },
    ReasonCodeDescriptor {
        code: ReasonCode::OPERATOR_REJECTED,
        applies_to: &["device_recovery"],
    },
    ReasonCodeDescriptor {
        code: ReasonCode::ORGANIZATION_REGISTRATION_CHALLENGE_INVALID,
        applies_to: &["http"],
    },
    ReasonCodeDescriptor {
        code: ReasonCode::ORGANIZATION_REGISTRATION_CONTROL_PROOF_INVALID,
        applies_to: &["http"],
    },
    ReasonCodeDescriptor {
        code: ReasonCode::ORGANIZATION_REGISTRATION_QUORUM_NOT_MET,
        applies_to: &["http"],
    },
    ReasonCodeDescriptor {
        code: ReasonCode::ORGANIZATION_REGISTRATION_REVOKED,
        applies_to: &["http"],
    },
    ReasonCodeDescriptor {
        code: ReasonCode::ORGANIZATION_REGISTRATION_STALE,
        applies_to: &["http"],
    },
    ReasonCodeDescriptor {
        code: ReasonCode::OUTGOING_HIGHER_PRIORITY_REQUEST_ACTIVE,
        applies_to: &["http"],
    },
    ReasonCodeDescriptor {
        code: ReasonCode::PARAM_INVALID,
        applies_to: &["http", "response_body"],
    },
    ReasonCodeDescriptor {
        code: ReasonCode::PARAM_MISSING,
        applies_to: &["http"],
    },
    ReasonCodeDescriptor {
        code: ReasonCode::PARTICIPANT_BINDING_INVALID,
        applies_to: &["event_envelope", "service_call", "http"],
    },
    ReasonCodeDescriptor {
        code: ReasonCode::PARTICIPANT_ID_UNRECOGNISED,
        applies_to: &["client_validation"],
    },
    ReasonCodeDescriptor {
        code: ReasonCode::PATCH_ATOMIC_CONFLICT,
        applies_to: &["event_envelope", "state_resolution", "http"],
    },
    ReasonCodeDescriptor {
        code: ReasonCode::PATCH_PATH_INVALID,
        applies_to: &["event_envelope", "http"],
    },
    ReasonCodeDescriptor {
        code: ReasonCode::PATCH_PATH_REDUCER_MANAGED,
        applies_to: &["event_envelope", "http"],
    },
    ReasonCodeDescriptor {
        code: ReasonCode::PATCH_UNSET_REDACTABLE_FIELD,
        applies_to: &["event_envelope", "http"],
    },
    ReasonCodeDescriptor {
        code: ReasonCode::PAYLOAD_DIGEST_MISMATCH,
        applies_to: &["crypto"],
    },
    ReasonCodeDescriptor {
        code: ReasonCode::PCR_GENESIS_CONFLICT,
        applies_to: &["pcr_genesis", "http"],
    },
    ReasonCodeDescriptor {
        code: ReasonCode::PCR_GENESIS_UNIT_INVALID,
        applies_to: &["pcr_genesis", "http"],
    },
    ReasonCodeDescriptor {
        code: ReasonCode::PIN_TARGET_NOT_PINNED,
        applies_to: &["event_envelope", "state_resolution", "http"],
    },
    ReasonCodeDescriptor {
        code: ReasonCode::POLICY_DENIED,
        applies_to: &["http"],
    },
    ReasonCodeDescriptor {
        code: ReasonCode::POLICY_REVISION_GAP,
        applies_to: &["event_envelope", "state_resolution", "http"],
    },
    ReasonCodeDescriptor {
        code: ReasonCode::POLICY_REVISION_ROLLBACK,
        applies_to: &["http"],
    },
    ReasonCodeDescriptor {
        code: ReasonCode::POLICY_REVOKED,
        applies_to: &["event_envelope", "state_resolution", "http"],
    },
    ReasonCodeDescriptor {
        code: ReasonCode::POLICY_VIOLATION,
        applies_to: &["http"],
    },
    ReasonCodeDescriptor {
        code: ReasonCode::POLL_ALREADY_CLOSED,
        applies_to: &["event_envelope", "auth_decision", "http"],
    },
    ReasonCodeDescriptor {
        code: ReasonCode::POLL_CLOSE_NOT_CREATOR,
        applies_to: &["event_envelope", "auth_decision", "http"],
    },
    ReasonCodeDescriptor {
        code: ReasonCode::POLL_CLOSE_REDACTION_FORBIDDEN,
        applies_to: &["event_envelope", "auth_decision", "http"],
    },
    ReasonCodeDescriptor {
        code: ReasonCode::POLL_IMMUTABLE_FIELD_MODIFIED,
        applies_to: &["event_envelope", "auth_decision", "http"],
    },
    ReasonCodeDescriptor {
        code: ReasonCode::PRESIGN_EXPIRED,
        applies_to: &["audit_log"],
    },
    ReasonCodeDescriptor {
        code: ReasonCode::PRESIGN_INVALID,
        applies_to: &["audit_log"],
    },
    ReasonCodeDescriptor {
        code: ReasonCode::PRESIGN_SCOPE_MISMATCH,
        applies_to: &["audit_log"],
    },
    ReasonCodeDescriptor {
        code: ReasonCode::PRIMARY_TRACK_REQUIRED,
        applies_to: &["event_envelope", "state_resolution", "http"],
    },
    ReasonCodeDescriptor {
        code: ReasonCode::PRINCIPAL_CONTROL_EVENT_KIND_FORBIDDEN,
        applies_to: &["event_envelope", "auth_decision", "http"],
    },
    ReasonCodeDescriptor {
        code: ReasonCode::PRINCIPAL_DEACTIVATED,
        applies_to: &[
            "auth_decision",
            "event_envelope",
            "service_call",
            "state_resolution",
            "http",
        ],
    },
    ReasonCodeDescriptor {
        code: ReasonCode::PRINCIPAL_UNKNOWN,
        applies_to: &["http"],
    },
    ReasonCodeDescriptor {
        code: ReasonCode::PRIVATE_ATTACHMENT,
        applies_to: &["service_call", "auth_decision", "http"],
    },
    ReasonCodeDescriptor {
        code: ReasonCode::PROFILE_UNAVAILABLE,
        applies_to: &["response_body"],
    },
    ReasonCodeDescriptor {
        code: ReasonCode::PROJECTION_INCOMPLETE,
        applies_to: &["client_sync", "view_projection"],
    },
    ReasonCodeDescriptor {
        code: ReasonCode::PROOF_FAILED,
        applies_to: &["device_recovery"],
    },
    ReasonCodeDescriptor {
        code: ReasonCode::PROOF_INVALID,
        applies_to: &["auth_decision", "service_call", "http", "response_body"],
    },
    ReasonCodeDescriptor {
        code: ReasonCode::PUSH_GATEWAY_UNREACHABLE,
        applies_to: &["http"],
    },
    ReasonCodeDescriptor {
        code: ReasonCode::PUSH_PAYLOAD_TOO_LARGE,
        applies_to: &["response_body"],
    },
    ReasonCodeDescriptor {
        code: ReasonCode::PUSH_ROUTE_INLINE_REGISTRATION_REQUIRED,
        applies_to: &["push", "http"],
    },
    ReasonCodeDescriptor {
        code: ReasonCode::PUSH_ROUTE_LIMIT_EXCEEDED,
        applies_to: &["event_envelope", "service_call", "http"],
    },
    ReasonCodeDescriptor {
        code: ReasonCode::PUSH_ROUTE_REGISTRATION_RATE_LIMITED,
        applies_to: &["audit_log"],
    },
    ReasonCodeDescriptor {
        code: ReasonCode::PUSH_TARGET_UNKNOWN,
        applies_to: &["response_body"],
    },
    ReasonCodeDescriptor {
        code: ReasonCode::PUSH_TOKEN_INVALID,
        applies_to: &["http"],
    },
    ReasonCodeDescriptor {
        code: ReasonCode::PUSH_TOKEN_UNKNOWN,
        applies_to: &["response_body"],
    },
    ReasonCodeDescriptor {
        code: ReasonCode::QUARANTINE,
        applies_to: &["http"],
    },
    ReasonCodeDescriptor {
        code: ReasonCode::QUARANTINED,
        applies_to: &["wire_status"],
    },
    ReasonCodeDescriptor {
        code: ReasonCode::QUERY_INVALID,
        applies_to: &["http"],
    },
    ReasonCodeDescriptor {
        code: ReasonCode::QUEUE_FULL,
        applies_to: &["response_body"],
    },
    ReasonCodeDescriptor {
        code: ReasonCode::RANK_REBALANCE_NOT_NEEDED,
        applies_to: &["event_envelope", "auth_decision", "http"],
    },
    ReasonCodeDescriptor {
        code: ReasonCode::RANK_REBALANCE_STALE_SNAPSHOT,
        applies_to: &["event_envelope", "auth_decision", "http"],
    },
    ReasonCodeDescriptor {
        code: ReasonCode::REALM_ALIAS_AUTHORITY_MISMATCH,
        applies_to: &["state_resolution", "service_call", "http"],
    },
    ReasonCodeDescriptor {
        code: ReasonCode::REALM_ALIAS_HOMOGRAPH_FORBIDDEN,
        applies_to: &["namespace_registration"],
    },
    ReasonCodeDescriptor {
        code: ReasonCode::REALM_ALIAS_TAKEN,
        applies_to: &["namespace_registration"],
    },
    ReasonCodeDescriptor {
        code: ReasonCode::REALM_ALREADY_EXISTS,
        applies_to: &["event_envelope", "state_resolution", "http"],
    },
    ReasonCodeDescriptor {
        code: ReasonCode::REALM_AUTHORITY_CONTROLLER_MISMATCH,
        applies_to: &[
            "event_envelope",
            "state_resolution",
            "auth_decision",
            "http",
        ],
    },
    ReasonCodeDescriptor {
        code: ReasonCode::REALM_AUTHORITY_ROOT_CONFLICT,
        applies_to: &["event_envelope", "state_resolution", "http"],
    },
    ReasonCodeDescriptor {
        code: ReasonCode::REALM_AUTHORITY_ROOT_MISSING,
        applies_to: &[
            "event_envelope",
            "state_resolution",
            "auth_decision",
            "http",
        ],
    },
    ReasonCodeDescriptor {
        code: ReasonCode::REALM_FROZEN,
        applies_to: &["http"],
    },
    ReasonCodeDescriptor {
        code: ReasonCode::REALM_ID_NOT_EVENT_DERIVED,
        applies_to: &["event_envelope", "http"],
    },
    ReasonCodeDescriptor {
        code: ReasonCode::REALM_LINK_INVALID_TRANSITION,
        applies_to: &["state_resolution", "http"],
    },
    ReasonCodeDescriptor {
        code: ReasonCode::REALM_LINK_SELF_REFERENCE,
        applies_to: &["schema_validation", "state_resolution", "http"],
    },
    ReasonCodeDescriptor {
        code: ReasonCode::REALM_ORGANIZATION_AUTHORIZATION_INVALID,
        applies_to: &["event_envelope", "state_resolution", "http"],
    },
    ReasonCodeDescriptor {
        code: ReasonCode::REALM_ORGANIZATION_EXPIRED,
        applies_to: &["event_envelope", "state_resolution", "http"],
    },
    ReasonCodeDescriptor {
        code: ReasonCode::REALM_STATE_SNAPSHOT_AUTHORITY_UNVERIFIED,
        applies_to: &["http"],
    },
    ReasonCodeDescriptor {
        code: ReasonCode::REALM_STATE_SNAPSHOT_UNAVAILABLE,
        applies_to: &["http"],
    },
    ReasonCodeDescriptor {
        code: ReasonCode::REAUTHENTICATION_REQUIRED,
        applies_to: &["http"],
    },
    ReasonCodeDescriptor {
        code: ReasonCode::RECORDING_ARTIFACT_PIPELINE_BYPASSED,
        applies_to: &["client_validation"],
    },
    ReasonCodeDescriptor {
        code: ReasonCode::RECORDING_CONSENT_REQUIRED,
        applies_to: &["service_call", "http"],
    },
    ReasonCodeDescriptor {
        code: ReasonCode::RECORDING_DENIED,
        applies_to: &["service_call", "auth_decision", "http"],
    },
    ReasonCodeDescriptor {
        code: ReasonCode::RECORDING_STATE_TRANSITION_INVALID,
        applies_to: &["event_envelope", "http"],
    },
    ReasonCodeDescriptor {
        code: ReasonCode::RECOVERY_EVIDENCE_UNBOUND,
        applies_to: &["recovery_transaction", "http"],
    },
    ReasonCodeDescriptor {
        code: ReasonCode::RECOVERY_POLICY_DEVICE_UNAUTHORIZED,
        applies_to: &["endpoint", "http"],
    },
    ReasonCodeDescriptor {
        code: ReasonCode::RECOVERY_POLICY_EQUIVOCATION,
        applies_to: &["http"],
    },
    ReasonCodeDescriptor {
        code: ReasonCode::RECOVERY_POLICY_GENESIS_NOT_V1,
        applies_to: &["schema_validation", "state_resolution", "http"],
    },
    ReasonCodeDescriptor {
        code: ReasonCode::RECOVERY_POLICY_MISMATCH,
        applies_to: &["http"],
    },
    ReasonCodeDescriptor {
        code: ReasonCode::RECOVERY_POLICY_REVISION_NOT_MONOTONIC,
        applies_to: &["schema_validation", "state_resolution", "http"],
    },
    ReasonCodeDescriptor {
        code: ReasonCode::RECOVERY_POLICY_REVOKED,
        applies_to: &["endpoint", "http"],
    },
    ReasonCodeDescriptor {
        code: ReasonCode::RECOVERY_POLICY_SUPERSEDES_INVALID,
        applies_to: &["schema_validation", "state_resolution", "http"],
    },
    ReasonCodeDescriptor {
        code: ReasonCode::RECOVERY_PRINCIPAL_ISOLATION,
        applies_to: &["authz", "device_recovery", "http"],
    },
    ReasonCodeDescriptor {
        code: ReasonCode::RECOVERY_PROOF_KIND_NOT_ALLOWED,
        applies_to: &["endpoint", "http"],
    },
    ReasonCodeDescriptor {
        code: ReasonCode::RECOVERY_PROOF_KIND_UNIMPLEMENTED,
        applies_to: &["endpoint", "http"],
    },
    ReasonCodeDescriptor {
        code: ReasonCode::RECOVERY_PROOF_KIND_UNKNOWN,
        applies_to: &["schema_validation", "device_recovery", "http"],
    },
    ReasonCodeDescriptor {
        code: ReasonCode::RECOVERY_PUBLICATION_AUTHORITY_INVALID,
        applies_to: &["http"],
    },
    ReasonCodeDescriptor {
        code: ReasonCode::RECOVERY_RECEIPT_COMPLETED_AT_AFTER_COMMIT,
        applies_to: &["recovery_transaction"],
    },
    ReasonCodeDescriptor {
        code: ReasonCode::RECOVERY_REQUIRED,
        applies_to: &["device_recovery", "state_resolution", "http"],
    },
    ReasonCodeDescriptor {
        code: ReasonCode::RECOVERY_SESSION_CHALLENGE_MISMATCH,
        applies_to: &["device_recovery", "schema_validation", "http"],
    },
    ReasonCodeDescriptor {
        code: ReasonCode::RECOVERY_SESSION_NOT_PENDING,
        applies_to: &["http"],
    },
    ReasonCodeDescriptor {
        code: ReasonCode::REDACTION_PRESERVE_INVALID_PATH,
        applies_to: &["event_envelope", "http"],
    },
    ReasonCodeDescriptor {
        code: ReasonCode::REDACTION_PRESERVE_NOT_STRICT_SUBSET,
        applies_to: &["event_envelope", "state_resolution", "http"],
    },
    ReasonCodeDescriptor {
        code: ReasonCode::REDUCER_PROJECTION_FAILED,
        applies_to: &["event_envelope", "state_resolution", "http"],
    },
    ReasonCodeDescriptor {
        code: ReasonCode::RELATION_KIND_CONTAINS_DERIVED,
        applies_to: &["event_envelope", "schema_validation", "http"],
    },
    ReasonCodeDescriptor {
        code: ReasonCode::RELATION_KIND_WATCHES_DERIVED,
        applies_to: &["event_envelope", "schema_validation", "http"],
    },
    ReasonCodeDescriptor {
        code: ReasonCode::RELATION_REPLACE_CROSS_REALM_FORBIDDEN,
        applies_to: &["event_envelope", "auth_decision", "http"],
    },
    ReasonCodeDescriptor {
        code: ReasonCode::RELATION_REPLACE_SAME_TARGET,
        applies_to: &["event_envelope", "schema_validation", "http"],
    },
    ReasonCodeDescriptor {
        code: ReasonCode::RESOLUTION_HISTORY_ANCESTOR_UNKNOWN,
        applies_to: &["service_call", "http"],
    },
    ReasonCodeDescriptor {
        code: ReasonCode::REVISION_STALE,
        applies_to: &["http"],
    },
    ReasonCodeDescriptor {
        code: ReasonCode::REVISION_UNAVAILABLE,
        applies_to: &["http"],
    },
    ReasonCodeDescriptor {
        code: ReasonCode::RISK_POLICY,
        applies_to: &["device_recovery"],
    },
    ReasonCodeDescriptor {
        code: ReasonCode::ROUTING_UNLINKABILITY_PRESIGN_FORBIDDEN,
        applies_to: &["authz", "service_call", "http"],
    },
    ReasonCodeDescriptor {
        code: ReasonCode::RSVP_BASIS_MALFORMED,
        applies_to: &["event_envelope", "schema_validation", "http"],
    },
    ReasonCodeDescriptor {
        code: ReasonCode::RSVP_OCCURRENCE_NOT_CANONICAL,
        applies_to: &["event_envelope", "schema_validation", "http"],
    },
    ReasonCodeDescriptor {
        code: ReasonCode::SCOPE_REF_MISMATCH,
        applies_to: &[
            "event_envelope",
            "auth_decision",
            "state_resolution",
            "http",
        ],
    },
    ReasonCodeDescriptor {
        code: ReasonCode::SECRET_ID_REUSED_FOR_DIFFERENT_KEY,
        applies_to: &["auth_decision", "http"],
    },
    ReasonCodeDescriptor {
        code: ReasonCode::SEGMENT_AEAD_FAILED,
        applies_to: &["crypto"],
    },
    ReasonCodeDescriptor {
        code: ReasonCode::SEGMENT_BOUNDS_INVALID,
        applies_to: &["schema_validation", "service_call", "http"],
    },
    ReasonCodeDescriptor {
        code: ReasonCode::SEGMENT_REPLAY,
        applies_to: &["crypto", "service_call", "http"],
    },
    ReasonCodeDescriptor {
        code: ReasonCode::SEGMENT_SEQUENCE_INVALID,
        applies_to: &["crypto", "service_call", "http"],
    },
    ReasonCodeDescriptor {
        code: ReasonCode::SEGMENT_STREAM_TRUNCATED,
        applies_to: &["crypto", "service_call", "http"],
    },
    ReasonCodeDescriptor {
        code: ReasonCode::SELECTOR_ACTOR_WILDCARD_FORBIDDEN,
        applies_to: &["auth_decision", "schema_validation", "http"],
    },
    ReasonCodeDescriptor {
        code: ReasonCode::SELECTOR_TOO_COMPLEX,
        applies_to: &["auth_decision", "service_call", "http"],
    },
    ReasonCodeDescriptor {
        code: ReasonCode::SERIES_CHAIN_BROKEN,
        applies_to: &[
            "schema_validation",
            "state_resolution",
            "device_recovery",
            "http",
        ],
    },
    ReasonCodeDescriptor {
        code: ReasonCode::SERIES_PREDECESSOR_NOT_FOUND,
        applies_to: &["schema_validation", "state_resolution", "http"],
    },
    ReasonCodeDescriptor {
        code: ReasonCode::SERIES_SEQ_NOT_MONOTONIC,
        applies_to: &["schema_validation", "state_resolution", "http"],
    },
    ReasonCodeDescriptor {
        code: ReasonCode::SERVICE_IDENTITY_CONFLICT,
        applies_to: &["http"],
    },
    ReasonCodeDescriptor {
        code: ReasonCode::SERVICE_IDENTITY_PROVIDER_UNAVAILABLE,
        applies_to: &["http"],
    },
    ReasonCodeDescriptor {
        code: ReasonCode::SERVICE_NOT_PLAINTEXT_VISIBLE,
        applies_to: &["service_call", "auth_decision", "http"],
    },
    ReasonCodeDescriptor {
        code: ReasonCode::SERVICE_PREROTATION_INVALID,
        applies_to: &["identity_resolution", "service_call", "http"],
    },
    ReasonCodeDescriptor {
        code: ReasonCode::SERVICE_REGISTRATION_DENIED,
        applies_to: &["http"],
    },
    ReasonCodeDescriptor {
        code: ReasonCode::SERVICE_ROUTE_FORK,
        applies_to: &["identity_resolution", "federation_transaction", "http"],
    },
    ReasonCodeDescriptor {
        code: ReasonCode::SERVICE_UNAVAILABLE,
        applies_to: &["http"],
    },
    ReasonCodeDescriptor {
        code: ReasonCode::SESSION_FOCUS_ALREADY_COMMITTED,
        applies_to: &["event_envelope", "http"],
    },
    ReasonCodeDescriptor {
        code: ReasonCode::SESSION_FOCUS_NO_SPLIT_BRAIN,
        applies_to: &["client_validation"],
    },
    ReasonCodeDescriptor {
        code: ReasonCode::SESSION_GRANT_NOT_FOUND,
        applies_to: &["auth_decision", "service_call", "http"],
    },
    ReasonCodeDescriptor {
        code: ReasonCode::SESSION_GRANT_REPLAY_EXPIRED,
        applies_to: &["http"],
    },
    ReasonCodeDescriptor {
        code: ReasonCode::SESSION_GRANT_REPLAY_INDETERMINATE,
        applies_to: &["http"],
    },
    ReasonCodeDescriptor {
        code: ReasonCode::SESSION_GRANT_REPLAY_TERMINAL,
        applies_to: &["http"],
    },
    ReasonCodeDescriptor {
        code: ReasonCode::SESSION_LOGGED_OUT,
        applies_to: &["http"],
    },
    ReasonCodeDescriptor {
        code: ReasonCode::SESSION_REVOKE_SELECTOR_CONFLICT,
        applies_to: &["schema_validation", "service_call", "http"],
    },
    ReasonCodeDescriptor {
        code: ReasonCode::SFU_NOT_ALLOWED,
        applies_to: &["service_call", "http"],
    },
    ReasonCodeDescriptor {
        code: ReasonCode::SIDECAR_CREATE_DENIED,
        applies_to: &["auth_decision", "state_resolution", "service_call", "http"],
    },
    ReasonCodeDescriptor {
        code: ReasonCode::SIGNAL_CLASS_DENIED,
        applies_to: &["response_body"],
    },
    ReasonCodeDescriptor {
        code: ReasonCode::SIGNAL_DELIVERY_UNAVAILABLE,
        applies_to: &["response_body"],
    },
    ReasonCodeDescriptor {
        code: ReasonCode::SIGNAL_PLAINTEXT_FORBIDDEN,
        applies_to: &["response_body"],
    },
    ReasonCodeDescriptor {
        code: ReasonCode::SIGNAL_RAIL_UNAVAILABLE,
        applies_to: &["http"],
    },
    ReasonCodeDescriptor {
        code: ReasonCode::SIGNAL_SCOPE_RATE_LIMITED,
        applies_to: &["response_body"],
    },
    ReasonCodeDescriptor {
        code: ReasonCode::SIGNAL_TTL_OUT_OF_RANGE,
        applies_to: &["response_body"],
    },
    ReasonCodeDescriptor {
        code: ReasonCode::SIGNATURE_WINDOW_INVALID,
        applies_to: &["service_call", "auth_decision", "http"],
    },
    ReasonCodeDescriptor {
        code: ReasonCode::SNAPSHOT_CAPACITY_EXCEEDED,
        applies_to: &["event_envelope", "auth_decision", "http"],
    },
    ReasonCodeDescriptor {
        code: ReasonCode::SOFT_LOGGED_OUT,
        applies_to: &["http"],
    },
    ReasonCodeDescriptor {
        code: ReasonCode::SOURCE_REFS_UNVERIFIABLE,
        applies_to: &["http"],
    },
    ReasonCodeDescriptor {
        code: ReasonCode::SPACE_ALREADY_TERMINAL,
        applies_to: &["event_envelope", "auth_decision", "http"],
    },
    ReasonCodeDescriptor {
        code: ReasonCode::SPACE_HAS_LIVE_DEPENDENTS,
        applies_to: &["event_envelope", "auth_decision", "http"],
    },
    ReasonCodeDescriptor {
        code: ReasonCode::SPACE_NOT_ACTIVE,
        applies_to: &["event_envelope", "auth_decision", "http"],
    },
    ReasonCodeDescriptor {
        code: ReasonCode::SPACE_NOT_ARCHIVED,
        applies_to: &["event_envelope", "auth_decision", "http"],
    },
    ReasonCodeDescriptor {
        code: ReasonCode::SPACE_PARENT_CYCLE,
        applies_to: &["event_envelope", "auth_decision", "http"],
    },
    ReasonCodeDescriptor {
        code: ReasonCode::SPACE_PARENT_MISMATCH,
        applies_to: &["event_envelope", "state_resolution", "http"],
    },
    ReasonCodeDescriptor {
        code: ReasonCode::SPACE_PARENT_UNREADABLE,
        applies_to: &["event_envelope", "auth_decision", "projection", "http"],
    },
    ReasonCodeDescriptor {
        code: ReasonCode::SPACE_REALM_MISMATCH,
        applies_to: &["event_envelope", "auth_decision", "http"],
    },
    ReasonCodeDescriptor {
        code: ReasonCode::STATE_ENTRY_LIMIT_EXCEEDED,
        applies_to: &["event_envelope", "auth_decision", "http"],
    },
    ReasonCodeDescriptor {
        code: ReasonCode::STATE_MISMATCH,
        applies_to: &["http"],
    },
    ReasonCodeDescriptor {
        code: ReasonCode::STRAND_ALREADY_TERMINAL,
        applies_to: &["event_envelope", "auth_decision", "http"],
    },
    ReasonCodeDescriptor {
        code: ReasonCode::STRAND_NOT_ACTIVE,
        applies_to: &["event_envelope", "auth_decision", "http"],
    },
    ReasonCodeDescriptor {
        code: ReasonCode::STRAND_NOT_ARCHIVED,
        applies_to: &["event_envelope", "auth_decision", "http"],
    },
    ReasonCodeDescriptor {
        code: ReasonCode::STREAM_DROPPED,
        applies_to: &["http"],
    },
    ReasonCodeDescriptor {
        code: ReasonCode::STREAM_TAIL_MISSING,
        applies_to: &["client_sync"],
    },
    ReasonCodeDescriptor {
        code: ReasonCode::STRUCTURE_DEPTH_EXCEEDED,
        applies_to: &["encoding", "schema_validation", "http"],
    },
    ReasonCodeDescriptor {
        code: ReasonCode::SUPERSEDED,
        applies_to: &["wire_status"],
    },
    ReasonCodeDescriptor {
        code: ReasonCode::SUPERSEDED_SERIES_LIMIT_EXCEEDED,
        applies_to: &[
            "event_envelope",
            "state_resolution",
            "device_recovery",
            "http",
        ],
    },
    ReasonCodeDescriptor {
        code: ReasonCode::TEST_SIGNING_MATERIAL_DENIED,
        applies_to: &[
            "auth_decision",
            "identity_resolution",
            "proof_verification",
            "crypto",
            "http",
        ],
    },
    ReasonCodeDescriptor {
        code: ReasonCode::TOKEN_ISSUER_UNAUTHORISED,
        applies_to: &["client_validation"],
    },
    ReasonCodeDescriptor {
        code: ReasonCode::TRACK_DISABLED,
        applies_to: &["http"],
    },
    ReasonCodeDescriptor {
        code: ReasonCode::TRANSCRIPTION_ARTIFACT_PIPELINE_BYPASSED,
        applies_to: &["client_validation"],
    },
    ReasonCodeDescriptor {
        code: ReasonCode::TRANSCRIPTION_DENIED,
        applies_to: &["service_call", "auth_decision", "http"],
    },
    ReasonCodeDescriptor {
        code: ReasonCode::TURN_CREDENTIAL_EXPIRED,
        applies_to: &["http"],
    },
    ReasonCodeDescriptor {
        code: ReasonCode::UNKNOWN_EVENT_KIND,
        applies_to: &["event_envelope", "http"],
    },
    ReasonCodeDescriptor {
        code: ReasonCode::UNKNOWN_FIELD,
        applies_to: &["event_envelope", "schema_validation", "http"],
    },
    ReasonCodeDescriptor {
        code: ReasonCode::UNKNOWN_FOCUS_TYPE,
        applies_to: &["service_call", "schema_validation", "http"],
    },
    ReasonCodeDescriptor {
        code: ReasonCode::UNRECOGNIZED_ENDPOINT,
        applies_to: &["endpoint"],
    },
    ReasonCodeDescriptor {
        code: ReasonCode::UNRESOLVED_BASIS,
        applies_to: &["view_projection"],
    },
    ReasonCodeDescriptor {
        code: ReasonCode::UNSUPPORTED_AEAD_PROFILE,
        applies_to: &["crypto", "schema_validation", "http"],
    },
    ReasonCodeDescriptor {
        code: ReasonCode::UNSUPPORTED_ATTACHMENT_SCHEME,
        applies_to: &["schema_validation", "service_call", "http"],
    },
    ReasonCodeDescriptor {
        code: ReasonCode::UNSUPPORTED_CIPHERSUITE,
        applies_to: &[
            "service_call",
            "auth_decision",
            "keypackage_lifecycle",
            "http",
        ],
    },
    ReasonCodeDescriptor {
        code: ReasonCode::UNSUPPORTED_CONTENT_ENCODING,
        applies_to: &["http"],
    },
    ReasonCodeDescriptor {
        code: ReasonCode::UNSUPPORTED_DID_METHOD,
        applies_to: &["http"],
    },
    ReasonCodeDescriptor {
        code: ReasonCode::UNSUPPORTED_DIGEST_ALGORITHM,
        applies_to: &["schema_validation", "batch_item", "event_envelope", "http"],
    },
    ReasonCodeDescriptor {
        code: ReasonCode::UNSUPPORTED_EVENT_KIND,
        applies_to: &["http"],
    },
    ReasonCodeDescriptor {
        code: ReasonCode::UNSUPPORTED_FEATURE,
        applies_to: &["http"],
    },
    ReasonCodeDescriptor {
        code: ReasonCode::UNSUPPORTED_HPKE_SUITE,
        applies_to: &["http"],
    },
    ReasonCodeDescriptor {
        code: ReasonCode::UNSUPPORTED_MEDIA_POLICY,
        applies_to: &["http"],
    },
    ReasonCodeDescriptor {
        code: ReasonCode::UNSUPPORTED_OPERATION_VERSION,
        applies_to: &["http"],
    },
    ReasonCodeDescriptor {
        code: ReasonCode::UNSUPPORTED_ORGANIZATION_REGISTRATION_SCOPE,
        applies_to: &["http"],
    },
    ReasonCodeDescriptor {
        code: ReasonCode::UNSUPPORTED_PROFILE,
        applies_to: &["response_body"],
    },
    ReasonCodeDescriptor {
        code: ReasonCode::UNSUPPORTED_PROFILE_PATCH_PATH,
        applies_to: &["schema_validation", "service_call", "http"],
    },
    ReasonCodeDescriptor {
        code: ReasonCode::UNSUPPORTED_PROTOCOL_VERSION,
        applies_to: &["http"],
    },
    ReasonCodeDescriptor {
        code: ReasonCode::UNSUPPORTED_SIGNATURE_ALGORITHM,
        applies_to: &["event_envelope", "auth_decision", "http"],
    },
    ReasonCodeDescriptor {
        code: ReasonCode::UNTRUSTED_BACKUP_SIGNATURE,
        applies_to: &["crypto", "device_recovery", "state_resolution", "http"],
    },
    ReasonCodeDescriptor {
        code: ReasonCode::VERIFICATION_METHOD_PRINCIPAL_MISMATCH,
        applies_to: &["auth_decision", "service_call", "http"],
    },
    ReasonCodeDescriptor {
        code: ReasonCode::WATCH_MUST_BE_SELF,
        applies_to: &["auth_decision", "http"],
    },
    ReasonCodeDescriptor {
        code: ReasonCode::WEBVH_CACHE_TOO_STALE,
        applies_to: &["auth_decision", "service_call", "http"],
    },
    ReasonCodeDescriptor {
        code: ReasonCode::WEBVH_WITNESS_CONTROLLING_ORGANIZATION_UNVERIFIED,
        applies_to: &["identity_resolution", "auth_decision", "http"],
    },
    ReasonCodeDescriptor {
        code: ReasonCode::WEBVH_WITNESS_EVIDENCE_STALE,
        applies_to: &["identity_resolution", "auth_decision", "http"],
    },
    ReasonCodeDescriptor {
        code: ReasonCode::WEBVH_WITNESS_PARAMETER_MALFORMED,
        applies_to: &["identity_resolution", "auth_decision", "http"],
    },
    ReasonCodeDescriptor {
        code: ReasonCode::WEBVH_WITNESS_PROOF_INVALID,
        applies_to: &["identity_resolution", "auth_decision", "http"],
    },
    ReasonCodeDescriptor {
        code: ReasonCode::WEBVH_WITNESS_PROOFS_UNAVAILABLE,
        applies_to: &["identity_resolution", "auth_decision", "http"],
    },
    ReasonCodeDescriptor {
        code: ReasonCode::WEBVH_WITNESS_THRESHOLD_NOT_MET,
        applies_to: &["identity_resolution", "auth_decision", "http"],
    },
    ReasonCodeDescriptor {
        code: ReasonCode::WELCOME_CAPABILITY_MISMATCH,
        applies_to: &["client_validation"],
    },
    ReasonCodeDescriptor {
        code: ReasonCode::WITNESS_DISAGREEMENT,
        applies_to: &["state_resolution", "federation_transaction", "http"],
    },
];

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn descriptor_and_wire_tables_are_bijective() {
        for (index, descriptor) in REASON_CODE_DESCRIPTORS.iter().enumerate() {
            assert!(index == 0 || REASON_CODE_DESCRIPTORS[index - 1].code < descriptor.code);
            let parsed = ReasonCode::from_wire(descriptor.code);
            assert_eq!(parsed.as_str(), descriptor.code);
            assert!(ReasonCode::is_registered(descriptor.code));
            assert_eq!(parsed.descriptor(), Some(descriptor));
        }
        let unknown = ReasonCode::from_wire("reserved_or_unknown");
        assert_eq!(
            unknown,
            ReasonCode::Unknown("reserved_or_unknown".to_owned())
        );
        assert!(!ReasonCode::is_registered(unknown.as_str()));
        assert_eq!(unknown.descriptor(), None);
    }
}
