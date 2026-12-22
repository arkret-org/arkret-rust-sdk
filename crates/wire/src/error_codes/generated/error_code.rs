// @generated; do not edit by hand.
// Generator: tools/spec-codegen
// Input: registry/error-code-registry.json
// Entries: error_codes=143, reserved_not_emitted=0

use serde::{Deserialize, Serialize};

#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum ErrorStatusContext {
    ProtectedResource,
    SessionIssuanceOrRefresh,
}

impl ErrorStatusContext {
    pub const ALL: &'static [Self] = &[Self::ProtectedResource, Self::SessionIssuanceOrRefresh];

    pub const fn as_str(self) -> &'static str {
        match self {
            Self::ProtectedResource => "protected_resource",
            Self::SessionIssuanceOrRefresh => "session_issuance_or_refresh",
        }
    }
}

impl std::fmt::Display for ErrorStatusContext {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str(self.as_str())
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
#[repr(usize)]
pub enum ErrorCode {
    /// The principal account is deactivated. Existing session grants are invalidated and
    /// protected requests MUST fail closed; new session issuance MAY surface the same code with
    /// a 403 policy-denial status.
    AccountDeactivated,
    /// The principal account is in terminal erasure_pending state. Existing session grants are
    /// invalidated and protected requests MUST fail closed with this code instead of a generic
    /// unauthenticated response.
    AccountErased,
    /// Reject without state advancement. Endpoint authorization failure:
    /// account_generation_equivocation. See device-lifecycle section 8.2.
    AccountGenerationEquivocation,
    /// The principal account is locked. Existing session grants are invalidated and protected
    /// requests MUST fail closed; new session issuance MAY surface the same code with a 403
    /// policy-denial status.
    AccountLocked,
    /// The principal account is suspended. Existing sessions may observe account state where
    /// permitted, but new session issuance and writes MUST fail closed with this code.
    AccountSuspended,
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
    /// Session-grant rotation requested an audience different from the grant's bound audience.
    /// Audience MUST NOT change across rotation.
    AudienceMismatch,
    /// A token, invite, notification, or delivery request names an audience that is unknown or
    /// not visible to the caller.
    AudienceUnknown,
    /// Session, token, or grant has expired.
    AuthExpired,
    /// A new authoring attempt arrived after its registered preparation expiry. Message prepare
    /// uses client created_at plus 300 seconds. The caller needs a new request identity;
    /// accepted Event validity and exact replay/recovery of an existing submission are
    /// unaffected.
    AuthoringRequestExpired,
    /// `ak.self.events.command.submit.v1` received an `avatar_blob_ref` that is not a valid
    /// Arkret Blob reference, does not resolve under the caller's profile/avatar policy, or
    /// points to a blob the server cannot authorize for profile display. Protocol profile
    /// updates MUST use `avatar_blob_ref`; `avatar_url` is not a protocol field.
    AvatarBlobRefInvalid,
    /// Blob upload, head, download, or presign verification found that the transferred content
    /// digest does not match the declared digest.
    BlobDigestMismatch,
    /// The referenced blob, upload slot, or presigned blob authority has expired.
    BlobExpired,
    /// A blob presign request or presigned URL token is malformed, out of policy, expired, or
    /// fails integrity checks.
    BlobPresignInvalid,
    /// The blob operation exceeds actor, Realm, organization, or deployment storage/bandwidth
    /// quota.
    BlobQuotaExceeded,
    /// Call answer was already accepted and the operation is not idempotent for this participant.
    CallAlreadyAnswered,
    /// Call exists but its signaling window has expired.
    CallExpired,
    /// Call does not exist or is not visible to the caller.
    CallNotFound,
    /// Capability, policy, or visibility rules deny the request.
    CapabilityDenied,
    /// Private CAS conflict for registered account data, push installation or Agent settlement
    /// operations. Only the corresponding account data contract may disclose current_entry to
    /// its authorized owner. Shared stream submissions use failed_precondition.
    CasConflict,
    /// An atomic one-time key, pre-key, or KeyPackage claim failed. On privacy-sensitive claim
    /// surfaces this code deliberately collapses target absence, visibility, inventory, consent,
    /// policy, capability, freshness, and abuse-control failures into one non-enumerable outward
    /// result.
    ClaimFailed,
    /// A required claim, attestation, or presentation is missing.
    ClaimRequired,
    /// A generic state conflict occurred.
    Conflict,
    /// A Contact fact forks an issuer-local version, skips a version, references a non-current
    /// predecessor, reuses a consumed request ref, or attempts to revive a tombstoned
    /// generation. The conflicting fact is quarantined.
    ContactLineageConflict,
    /// An existing Contact binding is discoverable but the source-signed issuer head
    /// checkpoint/current lease is stale, unknown or incomplete. Contact-based create/send fails
    /// closed while coordinates remain visible to authorized participants.
    ContactScopeStale,
    /// A call site explicitly registered as current-DID-dependent cannot obtain fresh current
    /// authority. Unrelated human PCR operations remain available.
    CurrentDidAuthorityUnavailable,
    /// The opaque cursor (ak:cursor:...) has a valid shape but its expires_at is in the past.
    /// Client MUST request a fresh cursor (initial /account/subscribe, /snapshot/head, or new
    /// write barrier).
    CursorExpired,
    /// Cursor integrity check failed for the v1 stateful opaque handle (client-sync §12.1,
    /// canonical body `{v, purpose, issued_at, expires_at, h}`): the h handle is unknown, its
    /// stored binding has expired, or the binding (including the private issuing-session
    /// identity for standard SessionGrant self continuation/pagination) does not match the
    /// authenticated account/device/service/operation/filter/purpose. A fresh cursor issued by
    /// another service and an unknown tampered handle are indistinguishable at this service and
    /// MUST both fail with this code. Syntax failures use param_invalid with cursor_invalid;
    /// wire expires_at expiry uses cursor_expired. Before any server-side advancement, reject
    /// and rebuild only the affected surface baseline without deleting verified Commits, MLS
    /// private state or delivery ACKs.
    CursorIntegrityInvalid,
    /// The supplied cursor fails syntax, schema, purpose, binding, or integrity validation
    /// before the operation can advance state. Welcome recipient discovery also uses this code
    /// when its bound current eligibility revision changed or its frozen window is no longer
    /// retained; unrelated StreamCommit advancement alone does not invalidate it.
    CursorInvalid,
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
    /// A device re-anchor receipt scope, recovery session or transaction snapshot selects an
    /// account-local lineage or device generation that does not exactly match the covered
    /// ak.device.reanchor payload.
    DeviceReanchorAuthorityMismatch,
    /// A device re-anchor completion authorization does not match the expected re-anchor
    /// authorization.
    DeviceReanchorAuthorizeMismatch,
    /// The exact device generation is blocked by one or more durable accepted ak.device.revoke
    /// proposals that have not been terminally rejected by a confirmed StreamCommit command
    /// result or covered by an accepted StreamCommit. Timeout and cache eviction do not clear
    /// this state.
    DeviceRevocationPending,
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
    /// Opaque failed_precondition sub-reason for direct-conversation resolution when the peer,
    /// either directional Contact head/scope, trust-domain binding, or no-create binding state
    /// cannot be disclosed. Consent is not queried. Requester-visible status, body and timing
    /// MUST NOT distinguish those causes; detail is holder-private audit only.
    DirectConversationUnavailable,
    /// The active Strand discussion track is absent or disabled. Reject message creation,
    /// revision, redaction and attached reaction addition or removal after visibility and
    /// authorization checks.
    DiscussionTrackDisabled,
    /// The same idempotency key, non-Event stable identifier or Event identity was reused with
    /// different canonical content or canonical Event bytes. An Event Envelope whose carried
    /// event_id does not match its own digest uses event_id_digest_mismatch; confirmed full-hash
    /// collision evidence uses witness_disagreement.
    DuplicateConflict,
    /// Reject without state advancement. Endpoint authorization failure:
    /// endpoint_authorization_invalid. See device-lifecycle section 8.2.
    EndpointAuthorizationInvalid,
    /// Reject without state advancement. Endpoint authorization failure:
    /// endpoint_delegation_parent_revoked. See device-lifecycle section 8.2.
    EndpointDelegationParentRevoked,
    /// An encrypted authoring request references an epoch, group_state_event_id or
    /// key_access_revision that differs from the ready current MLS group. HTTP 409. After
    /// verifying and acquiring current local MLS state, the sender re-encrypts into a new
    /// request; an exact retry of the old request does not re-encrypt. If the current scope
    /// itself awaits a winning Commit, failed_precondition with epoch_update_required takes
    /// precedence. Historical accepted Event replay and peer committed replication use their
    /// accepted historical binding.
    EpochMismatch,
    /// Reducer state-machine or typed CAS precondition failed. A stale typed revision writes
    /// nothing and does not carry a generic current/current_state Problem extension; authorized
    /// current is obtained only through a separately registered read. Other failures may carry a
    /// registered reason_code in the {strand,space}_not_active / _not_archived or
    /// {strand,space,message,relation}_already_terminal families, or an object-specific reason
    /// such as space_parent_cycle. See zh/models/common-fields.md §5.1 and
    /// zh/sync/current-state.md §2.
    FailedPrecondition,
    /// Session-grant rotation targeted a grant that was already single-use consumed (rotated).
    /// Treated as a credential-compromise signal; the rotation chain SHOULD be terminated. See
    /// account-lifecycle §4.1.
    GrantAlreadyConsumed,
    /// The requested Event range, backfill window, or preview field is not visible to the caller
    /// under the target Event's T0 history_access and the current safety policy. Non-enumerating
    /// surfaces MAY map this to not_found. See zh/governance/history-visibility.md.
    HistoryNotVisible,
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
    /// Service refused to issue ICE configuration for this call or participant.
    IceConfigDenied,
    /// An internal service error occurred.
    InternalError,
    /// JSON body cannot be parsed.
    JsonInvalid,
    /// A profile requiring log-backed key transparency omitted its inclusion proof, consistency
    /// proof, log head, or required witness evidence.
    KeyTransparencyProofMissing,
    /// An MLS KeyPackage claim/consume/revoke operation targeted a KeyPackage that has already
    /// been consumed by a Welcome.
    KeypackageAlreadyConsumed,
    /// The referenced MLS KeyPackage is unknown, expired, revoked, or not visible to the caller
    /// under the active claim policy.
    KeypackageUnknown,
    /// A semantic protocol limit was exceeded even though the request body itself may be
    /// well-formed, such as a bounded recurrence expansion that cannot be returned within the v1
    /// maximum result count.
    LimitExceeded,
    /// Caller lacks permission to create, join, answer, or modify the media session.
    MediaPermissionDenied,
    /// A compensation delegation/action/executor/admission/join binding is wrong, already
    /// consumed, absent, or conflicts with the current membership provenance. The operation
    /// performs no write on conflict and never removes a newer join Event.
    MembershipCompensationConflict,
    /// The path exists but the HTTP method is not supported.
    MethodNotAllowed,
    /// The MIMI payload crosses the E2EE boundary without being marked.
    MimiE2eeBoundaryUnmarked,
    /// The caller-authored room binding Event is missing, unexpected, semantically inconsistent,
    /// or does not exactly bind the authenticated MIMI room update. These pre-admission causes
    /// deliberately share one outward envelope; the precise reason is audit-only.
    MimiRoomBindingEventInvalid,
    /// The target does not exist or is not visible to the requester.
    NotFound,
    /// The operation is registered but this deployment has not implemented the endpoint or
    /// binding.
    NotImplemented,
    /// A WebSocket open frame lacks the required exact operation_id.
    OperationSelectorRequired,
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
    /// A parameter value is syntactically or semantically invalid.
    ParamInvalid,
    /// A required parameter is missing.
    ParamMissing,
    /// The request or blob exceeds declared size limits.
    PayloadTooLarge,
    /// A Realm, organization, account, holder-disclosure, agent, or deployment policy explicitly
    /// denied the requested operation after syntactic validation and authentication succeeded.
    /// Use a narrower code when a more specific registry entry applies.
    PolicyDenied,
    /// A reducer rejected a Realm policy update because policy_revision is older than the
    /// current accepted revision.
    PolicyRevisionRollback,
    /// A realm-level policy refuses the requested write or fanout (read-receipts §2.5:
    /// ak.receipt.read drops when disclosure='disabled'; retry_after_ms is null because retry
    /// will not change the outcome).
    PolicyViolation,
    /// The referenced principal DID or account principal is unknown or not visible to the caller.
    PrincipalUnknown,
    /// The push gateway or downstream push provider could not be reached or is unavailable for
    /// this route.edge.push.command.notify.v1 (see reason_codes[]).
    PushGatewayUnreachable,
    /// The supplied push token is malformed, fails provider validation, or is not bound to the
    /// authenticated principal/device.edge.push.command.notify.v1 (see reason_codes[]).
    PushTokenInvalid,
    /// The submitted item or operation result was quarantined by moderation, abuse, fork,
    /// policy, or risk handling and is not accepted as ordinary visible state.
    Quarantine,
    /// Query parameters cannot be parsed or violate endpoint rules.
    QueryInvalid,
    /// Storage, bandwidth, or compute quota was exceeded.
    QuotaExceeded,
    /// The caller exceeded the current rate limit policy.edge.push.command.notify.v1 (see
    /// reason_codes[]).
    RateLimited,
    /// The target Realm is reversibly frozen or archived and the attempted write is outside the
    /// closed exemption set in zh/models/realm-and-space.md §2.6.0. A tombstoned Realm rejects
    /// ordinary writes with active failed_precondition; realm_terminal_state remains a reserved
    /// reason.
    RealmFrozen,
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
    /// The device is not authorized under the recovery policy.
    RecoveryPolicyDeviceUnauthorized,
    /// Reject without state advancement. Endpoint authorization failure:
    /// recovery_policy_equivocation. See device-lifecycle section 8.2.
    RecoveryPolicyEquivocation,
    /// A recovery session or proof does not satisfy the principal's declared recovery policy.
    /// See zh/identity/key-management.md §8.
    RecoveryPolicyMismatch,
    /// The recovery policy has been revoked.
    RecoveryPolicyRevoked,
    /// The recovery proof kind is not allowed.
    RecoveryProofKindNotAllowed,
    /// The recovery proof kind is not implemented.
    RecoveryProofKindUnimplemented,
    /// The recovery session is not in a pending state.
    RecoverySessionNotPending,
    /// The service's verified authority-stream head is behind the StreamCommit position required
    /// by the request.
    RevisionStale,
    /// The service cannot currently produce the requested checkpoint because required authority
    /// commit, reducer, or witness state is unavailable.
    RevisionUnavailable,
    /// Parsed input does not satisfy the declared schema contract.
    SchemaViolation,
    /// The service registration key or declared public base is already bound to a different DID,
    /// inception operation, or control root. Providers MUST return this error instead of minting
    /// a fork.
    ServiceIdentityConflict,
    /// The configured Service Identity Provider is temporarily unreachable or unavailable.
    /// Callers may retry without changing the registration request.
    ServiceIdentityProviderUnavailable,
    /// A service-registration request is well formed but its signed inception, service type,
    /// canonical public base, or control proof violates the Provider profile.
    ServiceRegistrationDenied,
    /// The service or a required upstream dependency is unavailable; callers MAY retry according
    /// to Retry-After / next_retry_at when provided.
    ServiceUnavailable,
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
    /// ak.self.signal.command.send.v1 rejected the envelope because an outer-visible
    /// signal_class, current participant/membership/scope authority, or Realm policy gate
    /// failed. The Station cannot inspect encrypted product kind or target; all such outer
    /// admission failures use this non-enumerating code without naming the failed input.
    SignalClassDenied,
    /// ak.self.signal.command.send.v1 could not enqueue or fan out the transient signal because
    /// the signal channel is temporarily unavailable; durable Event history is not affected.
    SignalRailUnavailable,
    /// ak.self.signal.command.send.v1 rejected the outer envelope lifetime because it is absent
    /// when required or outside the service's advertised signal_class-specific range.
    SignalTtlOutOfRange,
    /// A required signature or proof does not verify.
    SignatureInvalid,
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
    /// Session was soft-logged-out and must be refreshed.
    SoftLoggedOut,
    /// A registered cross-service operation could not verify its source references against the
    /// authoritative Station, resource source, or signed projection checkpoint. This code does
    /// not register Directory ingest or authorize Directory results as source evidence.
    SourceRefsUnverifiable,
    /// Encrypted content or MLS epoch is bound to an application state root that cannot be
    /// verified against accepted state.
    StateMismatch,
    /// A subscription stream dropped events or account updates and the client must follow the
    /// server-directed recovery path.
    StreamDropped,
    /// A subscription stream cannot safely continue from the supplied cursor; the client must
    /// resync from a fresh cursor or snapshot.
    StreamResyncRequired,
    /// The service is temporarily unavailable or cannot currently satisfy the request.
    TemporarilyUnavailable,
    /// The target Strand track has enabled=false and does not accept new writes (synthesis edits
    /// or track-scoped patches). Generic freeze code for any track; discussion_track_disabled is
    /// the discussion-track-specific specialization for ak.message.* writes. See
    /// zh/models/strand-and-message.md §4.1 / §4.7.
    TrackDisabled,
    /// TURN REST-style ephemeral credential is past its TTL; client MUST request a fresh
    /// credential. See zh/crypto-media/webrtc-signaling.md §4.1.
    TurnCredentialExpired,
    /// Authentication material is missing or invalid.
    Unauthenticated,
    /// The path is inside the protocol namespace but not implemented by the service.
    UnrecognizedEndpoint,
    /// A canonical non-streaming JSON operation carried a Content-Encoding header. Canonical
    /// JSON bindings MUST reject the request before reading or decompressing the body; see
    /// zh/conformance/scalability-constraints.md section 2.1.4.
    UnsupportedContentEncoding,
    /// The DID method is syntactically valid but not supported by the active identity registry
    /// or resolver policy.
    UnsupportedDidMethod,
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
    /// zh/identity/key-management.md §7.5.2.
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
    /// The selected operation or portable artifact requires a profile or feature the service
    /// does not implement. Capabilities use supported_features / supported_profiles. The server
    /// MUST fail closed and MUST NOT substitute a local default or permissive
    /// interpretation.edge.push.command.notify.v1 (see reason_codes[]).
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
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct ErrorCodeDescriptor {
    pub code: ErrorCode,
    pub type_uri: &'static str,
    pub title: &'static str,
    pub http_status: u16,
    pub http_status_by_context: &'static [(ErrorStatusContext, u16)],
    pub scope: &'static str,
    pub applies_to: &'static [&'static str],
}

impl ErrorCode {
    pub const ALL: &'static [Self] = &[
        Self::AccountDeactivated,
        Self::AccountErased,
        Self::AccountGenerationEquivocation,
        Self::AccountLocked,
        Self::AccountSuspended,
        Self::AppletE2eeJoinUnauthorized,
        Self::AppletInstallPlanMismatch,
        Self::AppletNamespaceConflict,
        Self::AppletNamespacePatternInvalid,
        Self::AppletRegistrationEpochEvidenceDeactivated,
        Self::AppletRegistrationUnauthorized,
        Self::AppletRevoked,
        Self::AudienceMismatch,
        Self::AudienceUnknown,
        Self::AuthExpired,
        Self::AuthoringRequestExpired,
        Self::AvatarBlobRefInvalid,
        Self::BlobDigestMismatch,
        Self::BlobExpired,
        Self::BlobPresignInvalid,
        Self::BlobQuotaExceeded,
        Self::CallAlreadyAnswered,
        Self::CallExpired,
        Self::CallNotFound,
        Self::CapabilityDenied,
        Self::CasConflict,
        Self::ClaimFailed,
        Self::ClaimRequired,
        Self::Conflict,
        Self::ContactLineageConflict,
        Self::ContactScopeStale,
        Self::CurrentDidAuthorityUnavailable,
        Self::CursorExpired,
        Self::CursorIntegrityInvalid,
        Self::CursorInvalid,
        Self::DependencyMissing,
        Self::DeviceGenerationFenced,
        Self::DeviceReanchorAuthorityMismatch,
        Self::DeviceReanchorAuthorizeMismatch,
        Self::DeviceRevocationPending,
        Self::DeviceRevoked,
        Self::DeviceUnauthorized,
        Self::DidAlreadyExists,
        Self::DidMethodSuccessorInvalid,
        Self::DidNotFound,
        Self::DidProofRequired,
        Self::DidRevoked,
        Self::DigestMismatch,
        Self::DirectConversationUnavailable,
        Self::DiscussionTrackDisabled,
        Self::DuplicateConflict,
        Self::EndpointAuthorizationInvalid,
        Self::EndpointDelegationParentRevoked,
        Self::EpochMismatch,
        Self::FailedPrecondition,
        Self::GrantAlreadyConsumed,
        Self::HistoryNotVisible,
        Self::HttpSignatureInvalid,
        Self::HttpSignatureRequired,
        Self::IceConfigDenied,
        Self::InternalError,
        Self::JsonInvalid,
        Self::KeyTransparencyProofMissing,
        Self::KeypackageAlreadyConsumed,
        Self::KeypackageUnknown,
        Self::LimitExceeded,
        Self::MediaPermissionDenied,
        Self::MembershipCompensationConflict,
        Self::MethodNotAllowed,
        Self::MimiE2eeBoundaryUnmarked,
        Self::MimiRoomBindingEventInvalid,
        Self::NotFound,
        Self::NotImplemented,
        Self::OperationSelectorRequired,
        Self::OrganizationRegistrationChallengeInvalid,
        Self::OrganizationRegistrationControlProofInvalid,
        Self::OrganizationRegistrationQuorumNotMet,
        Self::OrganizationRegistrationRevoked,
        Self::OrganizationRegistrationStale,
        Self::ParamInvalid,
        Self::ParamMissing,
        Self::PayloadTooLarge,
        Self::PolicyDenied,
        Self::PolicyRevisionRollback,
        Self::PolicyViolation,
        Self::PrincipalUnknown,
        Self::PushGatewayUnreachable,
        Self::PushTokenInvalid,
        Self::Quarantine,
        Self::QueryInvalid,
        Self::QuotaExceeded,
        Self::RateLimited,
        Self::RealmFrozen,
        Self::RealmStateSnapshotAuthorityUnverified,
        Self::RealmStateSnapshotUnavailable,
        Self::ReauthenticationRequired,
        Self::RecoveryPolicyDeviceUnauthorized,
        Self::RecoveryPolicyEquivocation,
        Self::RecoveryPolicyMismatch,
        Self::RecoveryPolicyRevoked,
        Self::RecoveryProofKindNotAllowed,
        Self::RecoveryProofKindUnimplemented,
        Self::RecoverySessionNotPending,
        Self::RevisionStale,
        Self::RevisionUnavailable,
        Self::SchemaViolation,
        Self::ServiceIdentityConflict,
        Self::ServiceIdentityProviderUnavailable,
        Self::ServiceRegistrationDenied,
        Self::ServiceUnavailable,
        Self::SessionGrantNotFound,
        Self::SessionGrantReplayExpired,
        Self::SessionGrantReplayIndeterminate,
        Self::SessionGrantReplayTerminal,
        Self::SessionLoggedOut,
        Self::SessionRevokeSelectorConflict,
        Self::SfuNotAllowed,
        Self::SignalClassDenied,
        Self::SignalRailUnavailable,
        Self::SignalTtlOutOfRange,
        Self::SignatureInvalid,
        Self::SignatureWindowInvalid,
        Self::SoftLoggedOut,
        Self::SourceRefsUnverifiable,
        Self::StateMismatch,
        Self::StreamDropped,
        Self::StreamResyncRequired,
        Self::TemporarilyUnavailable,
        Self::TrackDisabled,
        Self::TurnCredentialExpired,
        Self::Unauthenticated,
        Self::UnrecognizedEndpoint,
        Self::UnsupportedContentEncoding,
        Self::UnsupportedDidMethod,
        Self::UnsupportedEventKind,
        Self::UnsupportedFeature,
        Self::UnsupportedHpkeSuite,
        Self::UnsupportedMediaPolicy,
        Self::UnsupportedOperationVersion,
        Self::UnsupportedOrganizationRegistrationScope,
        Self::UnsupportedProfile,
        Self::UnsupportedProfilePatchPath,
        Self::UnsupportedProtocolVersion,
    ];

    pub const ACCOUNT_DEACTIVATED: &'static str = "account_deactivated";
    pub const ACCOUNT_ERASED: &'static str = "account_erased";
    pub const ACCOUNT_GENERATION_EQUIVOCATION: &'static str = "account_generation_equivocation";
    pub const ACCOUNT_LOCKED: &'static str = "account_locked";
    pub const ACCOUNT_SUSPENDED: &'static str = "account_suspended";
    pub const APPLET_E2EE_JOIN_UNAUTHORIZED: &'static str = "applet_e2ee_join_unauthorized";
    pub const APPLET_INSTALL_PLAN_MISMATCH: &'static str = "applet_install_plan_mismatch";
    pub const APPLET_NAMESPACE_CONFLICT: &'static str = "applet_namespace_conflict";
    pub const APPLET_NAMESPACE_PATTERN_INVALID: &'static str = "applet_namespace_pattern_invalid";
    pub const APPLET_REGISTRATION_EPOCH_EVIDENCE_DEACTIVATED: &'static str =
        "applet_registration_epoch_evidence_deactivated";
    pub const APPLET_REGISTRATION_UNAUTHORIZED: &'static str = "applet_registration_unauthorized";
    pub const APPLET_REVOKED: &'static str = "applet_revoked";
    pub const AUDIENCE_MISMATCH: &'static str = "audience_mismatch";
    pub const AUDIENCE_UNKNOWN: &'static str = "audience_unknown";
    pub const AUTH_EXPIRED: &'static str = "auth_expired";
    pub const AUTHORING_REQUEST_EXPIRED: &'static str = "authoring_request_expired";
    pub const AVATAR_BLOB_REF_INVALID: &'static str = "avatar_blob_ref_invalid";
    pub const BLOB_DIGEST_MISMATCH: &'static str = "blob_digest_mismatch";
    pub const BLOB_EXPIRED: &'static str = "blob_expired";
    pub const BLOB_PRESIGN_INVALID: &'static str = "blob_presign_invalid";
    pub const BLOB_QUOTA_EXCEEDED: &'static str = "blob_quota_exceeded";
    pub const CALL_ALREADY_ANSWERED: &'static str = "call_already_answered";
    pub const CALL_EXPIRED: &'static str = "call_expired";
    pub const CALL_NOT_FOUND: &'static str = "call_not_found";
    pub const CAPABILITY_DENIED: &'static str = "capability_denied";
    pub const CAS_CONFLICT: &'static str = "cas_conflict";
    pub const CLAIM_FAILED: &'static str = "claim_failed";
    pub const CLAIM_REQUIRED: &'static str = "claim_required";
    pub const CONFLICT: &'static str = "conflict";
    pub const CONTACT_LINEAGE_CONFLICT: &'static str = "contact_lineage_conflict";
    pub const CONTACT_SCOPE_STALE: &'static str = "contact_scope_stale";
    pub const CURRENT_DID_AUTHORITY_UNAVAILABLE: &'static str = "current_did_authority_unavailable";
    pub const CURSOR_EXPIRED: &'static str = "cursor_expired";
    pub const CURSOR_INTEGRITY_INVALID: &'static str = "cursor_integrity_invalid";
    pub const CURSOR_INVALID: &'static str = "cursor_invalid";
    pub const DEPENDENCY_MISSING: &'static str = "dependency_missing";
    pub const DEVICE_GENERATION_FENCED: &'static str = "device_generation_fenced";
    pub const DEVICE_REANCHOR_AUTHORITY_MISMATCH: &'static str =
        "device_reanchor_authority_mismatch";
    pub const DEVICE_REANCHOR_AUTHORIZE_MISMATCH: &'static str =
        "device_reanchor_authorize_mismatch";
    pub const DEVICE_REVOCATION_PENDING: &'static str = "device_revocation_pending";
    pub const DEVICE_REVOKED: &'static str = "device_revoked";
    pub const DEVICE_UNAUTHORIZED: &'static str = "device_unauthorized";
    pub const DID_ALREADY_EXISTS: &'static str = "did_already_exists";
    pub const DID_METHOD_SUCCESSOR_INVALID: &'static str = "did_method_successor_invalid";
    pub const DID_NOT_FOUND: &'static str = "did_not_found";
    pub const DID_PROOF_REQUIRED: &'static str = "did_proof_required";
    pub const DID_REVOKED: &'static str = "did_revoked";
    pub const DIGEST_MISMATCH: &'static str = "digest_mismatch";
    pub const DIRECT_CONVERSATION_UNAVAILABLE: &'static str = "direct_conversation_unavailable";
    pub const DISCUSSION_TRACK_DISABLED: &'static str = "discussion_track_disabled";
    pub const DUPLICATE_CONFLICT: &'static str = "duplicate_conflict";
    pub const ENDPOINT_AUTHORIZATION_INVALID: &'static str = "endpoint_authorization_invalid";
    pub const ENDPOINT_DELEGATION_PARENT_REVOKED: &'static str =
        "endpoint_delegation_parent_revoked";
    pub const EPOCH_MISMATCH: &'static str = "epoch_mismatch";
    pub const FAILED_PRECONDITION: &'static str = "failed_precondition";
    pub const GRANT_ALREADY_CONSUMED: &'static str = "grant_already_consumed";
    pub const HISTORY_NOT_VISIBLE: &'static str = "history_not_visible";
    pub const HTTP_SIGNATURE_INVALID: &'static str = "http_signature_invalid";
    pub const HTTP_SIGNATURE_REQUIRED: &'static str = "http_signature_required";
    pub const ICE_CONFIG_DENIED: &'static str = "ice_config_denied";
    pub const INTERNAL_ERROR: &'static str = "internal_error";
    pub const JSON_INVALID: &'static str = "json_invalid";
    pub const KEY_TRANSPARENCY_PROOF_MISSING: &'static str = "key_transparency_proof_missing";
    pub const KEYPACKAGE_ALREADY_CONSUMED: &'static str = "keypackage_already_consumed";
    pub const KEYPACKAGE_UNKNOWN: &'static str = "keypackage_unknown";
    pub const LIMIT_EXCEEDED: &'static str = "limit_exceeded";
    pub const MEDIA_PERMISSION_DENIED: &'static str = "media_permission_denied";
    pub const MEMBERSHIP_COMPENSATION_CONFLICT: &'static str = "membership_compensation_conflict";
    pub const METHOD_NOT_ALLOWED: &'static str = "method_not_allowed";
    pub const MIMI_E2EE_BOUNDARY_UNMARKED: &'static str = "mimi_e2ee_boundary_unmarked";
    pub const MIMI_ROOM_BINDING_EVENT_INVALID: &'static str = "mimi_room_binding_event_invalid";
    pub const NOT_FOUND: &'static str = "not_found";
    pub const NOT_IMPLEMENTED: &'static str = "not_implemented";
    pub const OPERATION_SELECTOR_REQUIRED: &'static str = "operation_selector_required";
    pub const ORGANIZATION_REGISTRATION_CHALLENGE_INVALID: &'static str =
        "organization_registration_challenge_invalid";
    pub const ORGANIZATION_REGISTRATION_CONTROL_PROOF_INVALID: &'static str =
        "organization_registration_control_proof_invalid";
    pub const ORGANIZATION_REGISTRATION_QUORUM_NOT_MET: &'static str =
        "organization_registration_quorum_not_met";
    pub const ORGANIZATION_REGISTRATION_REVOKED: &'static str = "organization_registration_revoked";
    pub const ORGANIZATION_REGISTRATION_STALE: &'static str = "organization_registration_stale";
    pub const PARAM_INVALID: &'static str = "param_invalid";
    pub const PARAM_MISSING: &'static str = "param_missing";
    pub const PAYLOAD_TOO_LARGE: &'static str = "payload_too_large";
    pub const POLICY_DENIED: &'static str = "policy_denied";
    pub const POLICY_REVISION_ROLLBACK: &'static str = "policy_revision_rollback";
    pub const POLICY_VIOLATION: &'static str = "policy_violation";
    pub const PRINCIPAL_UNKNOWN: &'static str = "principal_unknown";
    pub const PUSH_GATEWAY_UNREACHABLE: &'static str = "push_gateway_unreachable";
    pub const PUSH_TOKEN_INVALID: &'static str = "push_token_invalid";
    pub const QUARANTINE: &'static str = "quarantine";
    pub const QUERY_INVALID: &'static str = "query_invalid";
    pub const QUOTA_EXCEEDED: &'static str = "quota_exceeded";
    pub const RATE_LIMITED: &'static str = "rate_limited";
    pub const REALM_FROZEN: &'static str = "realm_frozen";
    pub const REALM_STATE_SNAPSHOT_AUTHORITY_UNVERIFIED: &'static str =
        "realm_state_snapshot_authority_unverified";
    pub const REALM_STATE_SNAPSHOT_UNAVAILABLE: &'static str = "realm_state_snapshot_unavailable";
    pub const REAUTHENTICATION_REQUIRED: &'static str = "reauthentication_required";
    pub const RECOVERY_POLICY_DEVICE_UNAUTHORIZED: &'static str =
        "recovery_policy_device_unauthorized";
    pub const RECOVERY_POLICY_EQUIVOCATION: &'static str = "recovery_policy_equivocation";
    pub const RECOVERY_POLICY_MISMATCH: &'static str = "recovery_policy_mismatch";
    pub const RECOVERY_POLICY_REVOKED: &'static str = "recovery_policy_revoked";
    pub const RECOVERY_PROOF_KIND_NOT_ALLOWED: &'static str = "recovery_proof_kind_not_allowed";
    pub const RECOVERY_PROOF_KIND_UNIMPLEMENTED: &'static str = "recovery_proof_kind_unimplemented";
    pub const RECOVERY_SESSION_NOT_PENDING: &'static str = "recovery_session_not_pending";
    pub const REVISION_STALE: &'static str = "revision_stale";
    pub const REVISION_UNAVAILABLE: &'static str = "revision_unavailable";
    pub const SCHEMA_VIOLATION: &'static str = "schema_violation";
    pub const SERVICE_IDENTITY_CONFLICT: &'static str = "service_identity_conflict";
    pub const SERVICE_IDENTITY_PROVIDER_UNAVAILABLE: &'static str =
        "service_identity_provider_unavailable";
    pub const SERVICE_REGISTRATION_DENIED: &'static str = "service_registration_denied";
    pub const SERVICE_UNAVAILABLE: &'static str = "service_unavailable";
    pub const SESSION_GRANT_NOT_FOUND: &'static str = "session_grant_not_found";
    pub const SESSION_GRANT_REPLAY_EXPIRED: &'static str = "session_grant_replay_expired";
    pub const SESSION_GRANT_REPLAY_INDETERMINATE: &'static str =
        "session_grant_replay_indeterminate";
    pub const SESSION_GRANT_REPLAY_TERMINAL: &'static str = "session_grant_replay_terminal";
    pub const SESSION_LOGGED_OUT: &'static str = "session_logged_out";
    pub const SESSION_REVOKE_SELECTOR_CONFLICT: &'static str = "session_revoke_selector_conflict";
    pub const SFU_NOT_ALLOWED: &'static str = "sfu_not_allowed";
    pub const SIGNAL_CLASS_DENIED: &'static str = "signal_class_denied";
    pub const SIGNAL_RAIL_UNAVAILABLE: &'static str = "signal_rail_unavailable";
    pub const SIGNAL_TTL_OUT_OF_RANGE: &'static str = "signal_ttl_out_of_range";
    pub const SIGNATURE_INVALID: &'static str = "signature_invalid";
    pub const SIGNATURE_WINDOW_INVALID: &'static str = "signature_window_invalid";
    pub const SOFT_LOGGED_OUT: &'static str = "soft_logged_out";
    pub const SOURCE_REFS_UNVERIFIABLE: &'static str = "source_refs_unverifiable";
    pub const STATE_MISMATCH: &'static str = "state_mismatch";
    pub const STREAM_DROPPED: &'static str = "stream_dropped";
    pub const STREAM_RESYNC_REQUIRED: &'static str = "stream_resync_required";
    pub const TEMPORARILY_UNAVAILABLE: &'static str = "temporarily_unavailable";
    pub const TRACK_DISABLED: &'static str = "track_disabled";
    pub const TURN_CREDENTIAL_EXPIRED: &'static str = "turn_credential_expired";
    pub const UNAUTHENTICATED: &'static str = "unauthenticated";
    pub const UNRECOGNIZED_ENDPOINT: &'static str = "unrecognized_endpoint";
    pub const UNSUPPORTED_CONTENT_ENCODING: &'static str = "unsupported_content_encoding";
    pub const UNSUPPORTED_DID_METHOD: &'static str = "unsupported_did_method";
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

    pub const fn as_str(self) -> &'static str {
        match self {
            Self::AccountDeactivated => "account_deactivated",
            Self::AccountErased => "account_erased",
            Self::AccountGenerationEquivocation => "account_generation_equivocation",
            Self::AccountLocked => "account_locked",
            Self::AccountSuspended => "account_suspended",
            Self::AppletE2eeJoinUnauthorized => "applet_e2ee_join_unauthorized",
            Self::AppletInstallPlanMismatch => "applet_install_plan_mismatch",
            Self::AppletNamespaceConflict => "applet_namespace_conflict",
            Self::AppletNamespacePatternInvalid => "applet_namespace_pattern_invalid",
            Self::AppletRegistrationEpochEvidenceDeactivated => {
                "applet_registration_epoch_evidence_deactivated"
            }
            Self::AppletRegistrationUnauthorized => "applet_registration_unauthorized",
            Self::AppletRevoked => "applet_revoked",
            Self::AudienceMismatch => "audience_mismatch",
            Self::AudienceUnknown => "audience_unknown",
            Self::AuthExpired => "auth_expired",
            Self::AuthoringRequestExpired => "authoring_request_expired",
            Self::AvatarBlobRefInvalid => "avatar_blob_ref_invalid",
            Self::BlobDigestMismatch => "blob_digest_mismatch",
            Self::BlobExpired => "blob_expired",
            Self::BlobPresignInvalid => "blob_presign_invalid",
            Self::BlobQuotaExceeded => "blob_quota_exceeded",
            Self::CallAlreadyAnswered => "call_already_answered",
            Self::CallExpired => "call_expired",
            Self::CallNotFound => "call_not_found",
            Self::CapabilityDenied => "capability_denied",
            Self::CasConflict => "cas_conflict",
            Self::ClaimFailed => "claim_failed",
            Self::ClaimRequired => "claim_required",
            Self::Conflict => "conflict",
            Self::ContactLineageConflict => "contact_lineage_conflict",
            Self::ContactScopeStale => "contact_scope_stale",
            Self::CurrentDidAuthorityUnavailable => "current_did_authority_unavailable",
            Self::CursorExpired => "cursor_expired",
            Self::CursorIntegrityInvalid => "cursor_integrity_invalid",
            Self::CursorInvalid => "cursor_invalid",
            Self::DependencyMissing => "dependency_missing",
            Self::DeviceGenerationFenced => "device_generation_fenced",
            Self::DeviceReanchorAuthorityMismatch => "device_reanchor_authority_mismatch",
            Self::DeviceReanchorAuthorizeMismatch => "device_reanchor_authorize_mismatch",
            Self::DeviceRevocationPending => "device_revocation_pending",
            Self::DeviceRevoked => "device_revoked",
            Self::DeviceUnauthorized => "device_unauthorized",
            Self::DidAlreadyExists => "did_already_exists",
            Self::DidMethodSuccessorInvalid => "did_method_successor_invalid",
            Self::DidNotFound => "did_not_found",
            Self::DidProofRequired => "did_proof_required",
            Self::DidRevoked => "did_revoked",
            Self::DigestMismatch => "digest_mismatch",
            Self::DirectConversationUnavailable => "direct_conversation_unavailable",
            Self::DiscussionTrackDisabled => "discussion_track_disabled",
            Self::DuplicateConflict => "duplicate_conflict",
            Self::EndpointAuthorizationInvalid => "endpoint_authorization_invalid",
            Self::EndpointDelegationParentRevoked => "endpoint_delegation_parent_revoked",
            Self::EpochMismatch => "epoch_mismatch",
            Self::FailedPrecondition => "failed_precondition",
            Self::GrantAlreadyConsumed => "grant_already_consumed",
            Self::HistoryNotVisible => "history_not_visible",
            Self::HttpSignatureInvalid => "http_signature_invalid",
            Self::HttpSignatureRequired => "http_signature_required",
            Self::IceConfigDenied => "ice_config_denied",
            Self::InternalError => "internal_error",
            Self::JsonInvalid => "json_invalid",
            Self::KeyTransparencyProofMissing => "key_transparency_proof_missing",
            Self::KeypackageAlreadyConsumed => "keypackage_already_consumed",
            Self::KeypackageUnknown => "keypackage_unknown",
            Self::LimitExceeded => "limit_exceeded",
            Self::MediaPermissionDenied => "media_permission_denied",
            Self::MembershipCompensationConflict => "membership_compensation_conflict",
            Self::MethodNotAllowed => "method_not_allowed",
            Self::MimiE2eeBoundaryUnmarked => "mimi_e2ee_boundary_unmarked",
            Self::MimiRoomBindingEventInvalid => "mimi_room_binding_event_invalid",
            Self::NotFound => "not_found",
            Self::NotImplemented => "not_implemented",
            Self::OperationSelectorRequired => "operation_selector_required",
            Self::OrganizationRegistrationChallengeInvalid => {
                "organization_registration_challenge_invalid"
            }
            Self::OrganizationRegistrationControlProofInvalid => {
                "organization_registration_control_proof_invalid"
            }
            Self::OrganizationRegistrationQuorumNotMet => {
                "organization_registration_quorum_not_met"
            }
            Self::OrganizationRegistrationRevoked => "organization_registration_revoked",
            Self::OrganizationRegistrationStale => "organization_registration_stale",
            Self::ParamInvalid => "param_invalid",
            Self::ParamMissing => "param_missing",
            Self::PayloadTooLarge => "payload_too_large",
            Self::PolicyDenied => "policy_denied",
            Self::PolicyRevisionRollback => "policy_revision_rollback",
            Self::PolicyViolation => "policy_violation",
            Self::PrincipalUnknown => "principal_unknown",
            Self::PushGatewayUnreachable => "push_gateway_unreachable",
            Self::PushTokenInvalid => "push_token_invalid",
            Self::Quarantine => "quarantine",
            Self::QueryInvalid => "query_invalid",
            Self::QuotaExceeded => "quota_exceeded",
            Self::RateLimited => "rate_limited",
            Self::RealmFrozen => "realm_frozen",
            Self::RealmStateSnapshotAuthorityUnverified => {
                "realm_state_snapshot_authority_unverified"
            }
            Self::RealmStateSnapshotUnavailable => "realm_state_snapshot_unavailable",
            Self::ReauthenticationRequired => "reauthentication_required",
            Self::RecoveryPolicyDeviceUnauthorized => "recovery_policy_device_unauthorized",
            Self::RecoveryPolicyEquivocation => "recovery_policy_equivocation",
            Self::RecoveryPolicyMismatch => "recovery_policy_mismatch",
            Self::RecoveryPolicyRevoked => "recovery_policy_revoked",
            Self::RecoveryProofKindNotAllowed => "recovery_proof_kind_not_allowed",
            Self::RecoveryProofKindUnimplemented => "recovery_proof_kind_unimplemented",
            Self::RecoverySessionNotPending => "recovery_session_not_pending",
            Self::RevisionStale => "revision_stale",
            Self::RevisionUnavailable => "revision_unavailable",
            Self::SchemaViolation => "schema_violation",
            Self::ServiceIdentityConflict => "service_identity_conflict",
            Self::ServiceIdentityProviderUnavailable => "service_identity_provider_unavailable",
            Self::ServiceRegistrationDenied => "service_registration_denied",
            Self::ServiceUnavailable => "service_unavailable",
            Self::SessionGrantNotFound => "session_grant_not_found",
            Self::SessionGrantReplayExpired => "session_grant_replay_expired",
            Self::SessionGrantReplayIndeterminate => "session_grant_replay_indeterminate",
            Self::SessionGrantReplayTerminal => "session_grant_replay_terminal",
            Self::SessionLoggedOut => "session_logged_out",
            Self::SessionRevokeSelectorConflict => "session_revoke_selector_conflict",
            Self::SfuNotAllowed => "sfu_not_allowed",
            Self::SignalClassDenied => "signal_class_denied",
            Self::SignalRailUnavailable => "signal_rail_unavailable",
            Self::SignalTtlOutOfRange => "signal_ttl_out_of_range",
            Self::SignatureInvalid => "signature_invalid",
            Self::SignatureWindowInvalid => "signature_window_invalid",
            Self::SoftLoggedOut => "soft_logged_out",
            Self::SourceRefsUnverifiable => "source_refs_unverifiable",
            Self::StateMismatch => "state_mismatch",
            Self::StreamDropped => "stream_dropped",
            Self::StreamResyncRequired => "stream_resync_required",
            Self::TemporarilyUnavailable => "temporarily_unavailable",
            Self::TrackDisabled => "track_disabled",
            Self::TurnCredentialExpired => "turn_credential_expired",
            Self::Unauthenticated => "unauthenticated",
            Self::UnrecognizedEndpoint => "unrecognized_endpoint",
            Self::UnsupportedContentEncoding => "unsupported_content_encoding",
            Self::UnsupportedDidMethod => "unsupported_did_method",
            Self::UnsupportedEventKind => "unsupported_event_kind",
            Self::UnsupportedFeature => "unsupported_feature",
            Self::UnsupportedHpkeSuite => "unsupported_hpke_suite",
            Self::UnsupportedMediaPolicy => "unsupported_media_policy",
            Self::UnsupportedOperationVersion => "unsupported_operation_version",
            Self::UnsupportedOrganizationRegistrationScope => {
                "unsupported_organization_registration_scope"
            }
            Self::UnsupportedProfile => "unsupported_profile",
            Self::UnsupportedProfilePatchPath => "unsupported_profile_patch_path",
            Self::UnsupportedProtocolVersion => "unsupported_protocol_version",
        }
    }

    pub fn from_wire(value: &str) -> Option<Self> {
        match value {
            "account_deactivated" => Some(Self::AccountDeactivated),
            "account_erased" => Some(Self::AccountErased),
            "account_generation_equivocation" => Some(Self::AccountGenerationEquivocation),
            "account_locked" => Some(Self::AccountLocked),
            "account_suspended" => Some(Self::AccountSuspended),
            "applet_e2ee_join_unauthorized" => Some(Self::AppletE2eeJoinUnauthorized),
            "applet_install_plan_mismatch" => Some(Self::AppletInstallPlanMismatch),
            "applet_namespace_conflict" => Some(Self::AppletNamespaceConflict),
            "applet_namespace_pattern_invalid" => Some(Self::AppletNamespacePatternInvalid),
            "applet_registration_epoch_evidence_deactivated" => {
                Some(Self::AppletRegistrationEpochEvidenceDeactivated)
            }
            "applet_registration_unauthorized" => Some(Self::AppletRegistrationUnauthorized),
            "applet_revoked" => Some(Self::AppletRevoked),
            "audience_mismatch" => Some(Self::AudienceMismatch),
            "audience_unknown" => Some(Self::AudienceUnknown),
            "auth_expired" => Some(Self::AuthExpired),
            "authoring_request_expired" => Some(Self::AuthoringRequestExpired),
            "avatar_blob_ref_invalid" => Some(Self::AvatarBlobRefInvalid),
            "blob_digest_mismatch" => Some(Self::BlobDigestMismatch),
            "blob_expired" => Some(Self::BlobExpired),
            "blob_presign_invalid" => Some(Self::BlobPresignInvalid),
            "blob_quota_exceeded" => Some(Self::BlobQuotaExceeded),
            "call_already_answered" => Some(Self::CallAlreadyAnswered),
            "call_expired" => Some(Self::CallExpired),
            "call_not_found" => Some(Self::CallNotFound),
            "capability_denied" => Some(Self::CapabilityDenied),
            "cas_conflict" => Some(Self::CasConflict),
            "claim_failed" => Some(Self::ClaimFailed),
            "claim_required" => Some(Self::ClaimRequired),
            "conflict" => Some(Self::Conflict),
            "contact_lineage_conflict" => Some(Self::ContactLineageConflict),
            "contact_scope_stale" => Some(Self::ContactScopeStale),
            "current_did_authority_unavailable" => Some(Self::CurrentDidAuthorityUnavailable),
            "cursor_expired" => Some(Self::CursorExpired),
            "cursor_integrity_invalid" => Some(Self::CursorIntegrityInvalid),
            "cursor_invalid" => Some(Self::CursorInvalid),
            "dependency_missing" => Some(Self::DependencyMissing),
            "device_generation_fenced" => Some(Self::DeviceGenerationFenced),
            "device_reanchor_authority_mismatch" => Some(Self::DeviceReanchorAuthorityMismatch),
            "device_reanchor_authorize_mismatch" => Some(Self::DeviceReanchorAuthorizeMismatch),
            "device_revocation_pending" => Some(Self::DeviceRevocationPending),
            "device_revoked" => Some(Self::DeviceRevoked),
            "device_unauthorized" => Some(Self::DeviceUnauthorized),
            "did_already_exists" => Some(Self::DidAlreadyExists),
            "did_method_successor_invalid" => Some(Self::DidMethodSuccessorInvalid),
            "did_not_found" => Some(Self::DidNotFound),
            "did_proof_required" => Some(Self::DidProofRequired),
            "did_revoked" => Some(Self::DidRevoked),
            "digest_mismatch" => Some(Self::DigestMismatch),
            "direct_conversation_unavailable" => Some(Self::DirectConversationUnavailable),
            "discussion_track_disabled" => Some(Self::DiscussionTrackDisabled),
            "duplicate_conflict" => Some(Self::DuplicateConflict),
            "endpoint_authorization_invalid" => Some(Self::EndpointAuthorizationInvalid),
            "endpoint_delegation_parent_revoked" => Some(Self::EndpointDelegationParentRevoked),
            "epoch_mismatch" => Some(Self::EpochMismatch),
            "failed_precondition" => Some(Self::FailedPrecondition),
            "grant_already_consumed" => Some(Self::GrantAlreadyConsumed),
            "history_not_visible" => Some(Self::HistoryNotVisible),
            "http_signature_invalid" => Some(Self::HttpSignatureInvalid),
            "http_signature_required" => Some(Self::HttpSignatureRequired),
            "ice_config_denied" => Some(Self::IceConfigDenied),
            "internal_error" => Some(Self::InternalError),
            "json_invalid" => Some(Self::JsonInvalid),
            "key_transparency_proof_missing" => Some(Self::KeyTransparencyProofMissing),
            "keypackage_already_consumed" => Some(Self::KeypackageAlreadyConsumed),
            "keypackage_unknown" => Some(Self::KeypackageUnknown),
            "limit_exceeded" => Some(Self::LimitExceeded),
            "media_permission_denied" => Some(Self::MediaPermissionDenied),
            "membership_compensation_conflict" => Some(Self::MembershipCompensationConflict),
            "method_not_allowed" => Some(Self::MethodNotAllowed),
            "mimi_e2ee_boundary_unmarked" => Some(Self::MimiE2eeBoundaryUnmarked),
            "mimi_room_binding_event_invalid" => Some(Self::MimiRoomBindingEventInvalid),
            "not_found" => Some(Self::NotFound),
            "not_implemented" => Some(Self::NotImplemented),
            "operation_selector_required" => Some(Self::OperationSelectorRequired),
            "organization_registration_challenge_invalid" => {
                Some(Self::OrganizationRegistrationChallengeInvalid)
            }
            "organization_registration_control_proof_invalid" => {
                Some(Self::OrganizationRegistrationControlProofInvalid)
            }
            "organization_registration_quorum_not_met" => {
                Some(Self::OrganizationRegistrationQuorumNotMet)
            }
            "organization_registration_revoked" => Some(Self::OrganizationRegistrationRevoked),
            "organization_registration_stale" => Some(Self::OrganizationRegistrationStale),
            "param_invalid" => Some(Self::ParamInvalid),
            "param_missing" => Some(Self::ParamMissing),
            "payload_too_large" => Some(Self::PayloadTooLarge),
            "policy_denied" => Some(Self::PolicyDenied),
            "policy_revision_rollback" => Some(Self::PolicyRevisionRollback),
            "policy_violation" => Some(Self::PolicyViolation),
            "principal_unknown" => Some(Self::PrincipalUnknown),
            "push_gateway_unreachable" => Some(Self::PushGatewayUnreachable),
            "push_token_invalid" => Some(Self::PushTokenInvalid),
            "quarantine" => Some(Self::Quarantine),
            "query_invalid" => Some(Self::QueryInvalid),
            "quota_exceeded" => Some(Self::QuotaExceeded),
            "rate_limited" => Some(Self::RateLimited),
            "realm_frozen" => Some(Self::RealmFrozen),
            "realm_state_snapshot_authority_unverified" => {
                Some(Self::RealmStateSnapshotAuthorityUnverified)
            }
            "realm_state_snapshot_unavailable" => Some(Self::RealmStateSnapshotUnavailable),
            "reauthentication_required" => Some(Self::ReauthenticationRequired),
            "recovery_policy_device_unauthorized" => Some(Self::RecoveryPolicyDeviceUnauthorized),
            "recovery_policy_equivocation" => Some(Self::RecoveryPolicyEquivocation),
            "recovery_policy_mismatch" => Some(Self::RecoveryPolicyMismatch),
            "recovery_policy_revoked" => Some(Self::RecoveryPolicyRevoked),
            "recovery_proof_kind_not_allowed" => Some(Self::RecoveryProofKindNotAllowed),
            "recovery_proof_kind_unimplemented" => Some(Self::RecoveryProofKindUnimplemented),
            "recovery_session_not_pending" => Some(Self::RecoverySessionNotPending),
            "revision_stale" => Some(Self::RevisionStale),
            "revision_unavailable" => Some(Self::RevisionUnavailable),
            "schema_violation" => Some(Self::SchemaViolation),
            "service_identity_conflict" => Some(Self::ServiceIdentityConflict),
            "service_identity_provider_unavailable" => {
                Some(Self::ServiceIdentityProviderUnavailable)
            }
            "service_registration_denied" => Some(Self::ServiceRegistrationDenied),
            "service_unavailable" => Some(Self::ServiceUnavailable),
            "session_grant_not_found" => Some(Self::SessionGrantNotFound),
            "session_grant_replay_expired" => Some(Self::SessionGrantReplayExpired),
            "session_grant_replay_indeterminate" => Some(Self::SessionGrantReplayIndeterminate),
            "session_grant_replay_terminal" => Some(Self::SessionGrantReplayTerminal),
            "session_logged_out" => Some(Self::SessionLoggedOut),
            "session_revoke_selector_conflict" => Some(Self::SessionRevokeSelectorConflict),
            "sfu_not_allowed" => Some(Self::SfuNotAllowed),
            "signal_class_denied" => Some(Self::SignalClassDenied),
            "signal_rail_unavailable" => Some(Self::SignalRailUnavailable),
            "signal_ttl_out_of_range" => Some(Self::SignalTtlOutOfRange),
            "signature_invalid" => Some(Self::SignatureInvalid),
            "signature_window_invalid" => Some(Self::SignatureWindowInvalid),
            "soft_logged_out" => Some(Self::SoftLoggedOut),
            "source_refs_unverifiable" => Some(Self::SourceRefsUnverifiable),
            "state_mismatch" => Some(Self::StateMismatch),
            "stream_dropped" => Some(Self::StreamDropped),
            "stream_resync_required" => Some(Self::StreamResyncRequired),
            "temporarily_unavailable" => Some(Self::TemporarilyUnavailable),
            "track_disabled" => Some(Self::TrackDisabled),
            "turn_credential_expired" => Some(Self::TurnCredentialExpired),
            "unauthenticated" => Some(Self::Unauthenticated),
            "unrecognized_endpoint" => Some(Self::UnrecognizedEndpoint),
            "unsupported_content_encoding" => Some(Self::UnsupportedContentEncoding),
            "unsupported_did_method" => Some(Self::UnsupportedDidMethod),
            "unsupported_event_kind" => Some(Self::UnsupportedEventKind),
            "unsupported_feature" => Some(Self::UnsupportedFeature),
            "unsupported_hpke_suite" => Some(Self::UnsupportedHpkeSuite),
            "unsupported_media_policy" => Some(Self::UnsupportedMediaPolicy),
            "unsupported_operation_version" => Some(Self::UnsupportedOperationVersion),
            "unsupported_organization_registration_scope" => {
                Some(Self::UnsupportedOrganizationRegistrationScope)
            }
            "unsupported_profile" => Some(Self::UnsupportedProfile),
            "unsupported_profile_patch_path" => Some(Self::UnsupportedProfilePatchPath),
            "unsupported_protocol_version" => Some(Self::UnsupportedProtocolVersion),
            _ => None,
        }
    }

    /// Whether `value` is a top-level error code registered in
    /// `registry/error-code-registry.json` `codes[]`. A `reason_codes[]`
    /// member is not a top-level code: it belongs on
    /// `error.details.reason_code`, never on the wire `error.code`.
    pub fn is_registered(value: &str) -> bool {
        Self::from_wire(value).is_some()
    }

    pub fn descriptor(self) -> &'static ErrorCodeDescriptor {
        &ERROR_CODE_DESCRIPTORS[self as usize]
    }
    pub fn http_status(self) -> u16 {
        self.descriptor().http_status
    }
    pub fn type_uri(self) -> &'static str {
        self.descriptor().type_uri
    }
    pub fn title(self) -> &'static str {
        self.descriptor().title
    }
    pub fn http_status_in(self, context: ErrorStatusContext) -> u16 {
        let descriptor = self.descriptor();
        descriptor
            .http_status_by_context
            .iter()
            .find(|(entry, _)| *entry == context)
            .map_or(descriptor.http_status, |(_, status)| *status)
    }
}

impl std::fmt::Display for ErrorCode {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str(self.as_str())
    }
}

pub const ERROR_CODE_DESCRIPTORS: &[ErrorCodeDescriptor] = &[
    ErrorCodeDescriptor {
        code: ErrorCode::AccountDeactivated,
        type_uri: "https://arkret.org/problems/account_deactivated",
        title: "Account deactivated",
        http_status: 401,
        http_status_by_context: &[
            (ErrorStatusContext::ProtectedResource, 401),
            (ErrorStatusContext::SessionIssuanceOrRefresh, 403),
        ],
        scope: "both",
        applies_to: &[],
    },
    ErrorCodeDescriptor {
        code: ErrorCode::AccountErased,
        type_uri: "https://arkret.org/problems/account_erased",
        title: "Account erased",
        http_status: 401,
        http_status_by_context: &[],
        scope: "both",
        applies_to: &[],
    },
    ErrorCodeDescriptor {
        code: ErrorCode::AccountGenerationEquivocation,
        type_uri: "https://arkret.org/problems/account_generation_equivocation",
        title: "Account generation equivocation",
        http_status: 409,
        http_status_by_context: &[],
        scope: "both",
        applies_to: &[],
    },
    ErrorCodeDescriptor {
        code: ErrorCode::AccountLocked,
        type_uri: "https://arkret.org/problems/account_locked",
        title: "Account locked",
        http_status: 401,
        http_status_by_context: &[
            (ErrorStatusContext::ProtectedResource, 401),
            (ErrorStatusContext::SessionIssuanceOrRefresh, 403),
        ],
        scope: "both",
        applies_to: &[],
    },
    ErrorCodeDescriptor {
        code: ErrorCode::AccountSuspended,
        type_uri: "https://arkret.org/problems/account_suspended",
        title: "Account suspended",
        http_status: 403,
        http_status_by_context: &[],
        scope: "both",
        applies_to: &[],
    },
    ErrorCodeDescriptor {
        code: ErrorCode::AppletE2eeJoinUnauthorized,
        type_uri: "https://arkret.org/problems/applet_e2ee_join_unauthorized",
        title: "Applet e2ee join unauthorized",
        http_status: 403,
        http_status_by_context: &[],
        scope: "endpoint",
        applies_to: &["service_call", "auth_decision", "state_resolution"],
    },
    ErrorCodeDescriptor {
        code: ErrorCode::AppletInstallPlanMismatch,
        type_uri: "https://arkret.org/problems/applet_install_plan_mismatch",
        title: "Applet install plan mismatch",
        http_status: 409,
        http_status_by_context: &[],
        scope: "endpoint",
        applies_to: &["service_call"],
    },
    ErrorCodeDescriptor {
        code: ErrorCode::AppletNamespaceConflict,
        type_uri: "https://arkret.org/problems/applet_namespace_conflict",
        title: "Applet namespace conflict",
        http_status: 409,
        http_status_by_context: &[],
        scope: "endpoint",
        applies_to: &[],
    },
    ErrorCodeDescriptor {
        code: ErrorCode::AppletNamespacePatternInvalid,
        type_uri: "https://arkret.org/problems/applet_namespace_pattern_invalid",
        title: "Applet namespace pattern invalid",
        http_status: 400,
        http_status_by_context: &[],
        scope: "endpoint",
        applies_to: &[],
    },
    ErrorCodeDescriptor {
        code: ErrorCode::AppletRegistrationEpochEvidenceDeactivated,
        type_uri: "https://arkret.org/problems/applet_registration_epoch_evidence_deactivated",
        title: "Applet registration epoch evidence deactivated",
        http_status: 409,
        http_status_by_context: &[],
        scope: "endpoint",
        applies_to: &[],
    },
    ErrorCodeDescriptor {
        code: ErrorCode::AppletRegistrationUnauthorized,
        type_uri: "https://arkret.org/problems/applet_registration_unauthorized",
        title: "Applet registration unauthorized",
        http_status: 403,
        http_status_by_context: &[],
        scope: "endpoint",
        applies_to: &["service_call", "auth_decision"],
    },
    ErrorCodeDescriptor {
        code: ErrorCode::AppletRevoked,
        type_uri: "https://arkret.org/problems/applet_revoked",
        title: "Applet revoked",
        http_status: 403,
        http_status_by_context: &[],
        scope: "endpoint",
        applies_to: &["service_call", "auth_decision"],
    },
    ErrorCodeDescriptor {
        code: ErrorCode::AudienceMismatch,
        type_uri: "https://arkret.org/problems/audience_mismatch",
        title: "Audience mismatch",
        http_status: 400,
        http_status_by_context: &[],
        scope: "endpoint",
        applies_to: &[],
    },
    ErrorCodeDescriptor {
        code: ErrorCode::AudienceUnknown,
        type_uri: "https://arkret.org/problems/audience_unknown",
        title: "Audience unknown",
        http_status: 404,
        http_status_by_context: &[],
        scope: "endpoint",
        applies_to: &[],
    },
    ErrorCodeDescriptor {
        code: ErrorCode::AuthExpired,
        type_uri: "https://arkret.org/problems/auth_expired",
        title: "Auth expired",
        http_status: 401,
        http_status_by_context: &[],
        scope: "both",
        applies_to: &[],
    },
    ErrorCodeDescriptor {
        code: ErrorCode::AuthoringRequestExpired,
        type_uri: "https://arkret.org/problems/authoring_request_expired",
        title: "Authoring request expired",
        http_status: 410,
        http_status_by_context: &[],
        scope: "endpoint",
        applies_to: &[],
    },
    ErrorCodeDescriptor {
        code: ErrorCode::AvatarBlobRefInvalid,
        type_uri: "https://arkret.org/problems/avatar_blob_ref_invalid",
        title: "Avatar blob ref invalid",
        http_status: 422,
        http_status_by_context: &[],
        scope: "endpoint",
        applies_to: &["schema_validation", "service_call"],
    },
    ErrorCodeDescriptor {
        code: ErrorCode::BlobDigestMismatch,
        type_uri: "https://arkret.org/problems/blob_digest_mismatch",
        title: "Blob digest mismatch",
        http_status: 422,
        http_status_by_context: &[],
        scope: "endpoint",
        applies_to: &[],
    },
    ErrorCodeDescriptor {
        code: ErrorCode::BlobExpired,
        type_uri: "https://arkret.org/problems/blob_expired",
        title: "Blob expired",
        http_status: 410,
        http_status_by_context: &[],
        scope: "endpoint",
        applies_to: &[],
    },
    ErrorCodeDescriptor {
        code: ErrorCode::BlobPresignInvalid,
        type_uri: "https://arkret.org/problems/blob_presign_invalid",
        title: "Blob presign invalid",
        http_status: 400,
        http_status_by_context: &[],
        scope: "endpoint",
        applies_to: &[],
    },
    ErrorCodeDescriptor {
        code: ErrorCode::BlobQuotaExceeded,
        type_uri: "https://arkret.org/problems/blob_quota_exceeded",
        title: "Blob quota exceeded",
        http_status: 403,
        http_status_by_context: &[],
        scope: "endpoint",
        applies_to: &[],
    },
    ErrorCodeDescriptor {
        code: ErrorCode::CallAlreadyAnswered,
        type_uri: "https://arkret.org/problems/call_already_answered",
        title: "Call already answered",
        http_status: 409,
        http_status_by_context: &[],
        scope: "service_call",
        applies_to: &["service_call"],
    },
    ErrorCodeDescriptor {
        code: ErrorCode::CallExpired,
        type_uri: "https://arkret.org/problems/call_expired",
        title: "Call expired",
        http_status: 410,
        http_status_by_context: &[],
        scope: "service_call",
        applies_to: &["service_call"],
    },
    ErrorCodeDescriptor {
        code: ErrorCode::CallNotFound,
        type_uri: "https://arkret.org/problems/call_not_found",
        title: "Call not found",
        http_status: 404,
        http_status_by_context: &[],
        scope: "service_call",
        applies_to: &["service_call"],
    },
    ErrorCodeDescriptor {
        code: ErrorCode::CapabilityDenied,
        type_uri: "https://arkret.org/problems/capability_denied",
        title: "Capability denied",
        http_status: 403,
        http_status_by_context: &[],
        scope: "both",
        applies_to: &[],
    },
    ErrorCodeDescriptor {
        code: ErrorCode::CasConflict,
        type_uri: "https://arkret.org/problems/cas_conflict",
        title: "Cas conflict",
        http_status: 409,
        http_status_by_context: &[],
        scope: "both",
        applies_to: &[],
    },
    ErrorCodeDescriptor {
        code: ErrorCode::ClaimFailed,
        type_uri: "https://arkret.org/problems/claim_failed",
        title: "Claim failed",
        http_status: 400,
        http_status_by_context: &[],
        scope: "endpoint",
        applies_to: &[],
    },
    ErrorCodeDescriptor {
        code: ErrorCode::ClaimRequired,
        type_uri: "https://arkret.org/problems/claim_required",
        title: "Claim required",
        http_status: 403,
        http_status_by_context: &[],
        scope: "both",
        applies_to: &[],
    },
    ErrorCodeDescriptor {
        code: ErrorCode::Conflict,
        type_uri: "https://arkret.org/problems/conflict",
        title: "Conflict",
        http_status: 409,
        http_status_by_context: &[],
        scope: "both",
        applies_to: &[],
    },
    ErrorCodeDescriptor {
        code: ErrorCode::ContactLineageConflict,
        type_uri: "https://arkret.org/problems/contact_lineage_conflict",
        title: "Contact lineage conflict",
        http_status: 409,
        http_status_by_context: &[],
        scope: "endpoint",
        applies_to: &[],
    },
    ErrorCodeDescriptor {
        code: ErrorCode::ContactScopeStale,
        type_uri: "https://arkret.org/problems/contact_scope_stale",
        title: "Contact scope stale",
        http_status: 409,
        http_status_by_context: &[],
        scope: "endpoint",
        applies_to: &[],
    },
    ErrorCodeDescriptor {
        code: ErrorCode::CurrentDidAuthorityUnavailable,
        type_uri: "https://arkret.org/problems/current_did_authority_unavailable",
        title: "Current did authority unavailable",
        http_status: 503,
        http_status_by_context: &[],
        scope: "both",
        applies_to: &[],
    },
    ErrorCodeDescriptor {
        code: ErrorCode::CursorExpired,
        type_uri: "https://arkret.org/problems/cursor_expired",
        title: "Cursor expired",
        http_status: 410,
        http_status_by_context: &[],
        scope: "endpoint",
        applies_to: &[],
    },
    ErrorCodeDescriptor {
        code: ErrorCode::CursorIntegrityInvalid,
        type_uri: "https://arkret.org/problems/cursor_integrity_invalid",
        title: "Cursor integrity invalid",
        http_status: 400,
        http_status_by_context: &[],
        scope: "endpoint",
        applies_to: &[],
    },
    ErrorCodeDescriptor {
        code: ErrorCode::CursorInvalid,
        type_uri: "https://arkret.org/problems/cursor_invalid",
        title: "Cursor invalid",
        http_status: 400,
        http_status_by_context: &[],
        scope: "endpoint",
        applies_to: &[],
    },
    ErrorCodeDescriptor {
        code: ErrorCode::DependencyMissing,
        type_uri: "https://arkret.org/problems/dependency_missing",
        title: "Dependency missing",
        http_status: 409,
        http_status_by_context: &[],
        scope: "both",
        applies_to: &[],
    },
    ErrorCodeDescriptor {
        code: ErrorCode::DeviceGenerationFenced,
        type_uri: "https://arkret.org/problems/device_generation_fenced",
        title: "Device generation fenced",
        http_status: 409,
        http_status_by_context: &[],
        scope: "both",
        applies_to: &[],
    },
    ErrorCodeDescriptor {
        code: ErrorCode::DeviceReanchorAuthorityMismatch,
        type_uri: "https://arkret.org/problems/device_reanchor_authority_mismatch",
        title: "Device reanchor authority mismatch",
        http_status: 409,
        http_status_by_context: &[],
        scope: "both",
        applies_to: &["service_call", "delivery"],
    },
    ErrorCodeDescriptor {
        code: ErrorCode::DeviceReanchorAuthorizeMismatch,
        type_uri: "https://arkret.org/problems/device_reanchor_authorize_mismatch",
        title: "Device reanchor authorize mismatch",
        http_status: 409,
        http_status_by_context: &[],
        scope: "both",
        applies_to: &[],
    },
    ErrorCodeDescriptor {
        code: ErrorCode::DeviceRevocationPending,
        type_uri: "https://arkret.org/problems/device_revocation_pending",
        title: "Device revocation pending",
        http_status: 409,
        http_status_by_context: &[],
        scope: "endpoint",
        applies_to: &[],
    },
    ErrorCodeDescriptor {
        code: ErrorCode::DeviceRevoked,
        type_uri: "https://arkret.org/problems/device_revoked",
        title: "Device revoked",
        http_status: 409,
        http_status_by_context: &[],
        scope: "endpoint",
        applies_to: &[],
    },
    ErrorCodeDescriptor {
        code: ErrorCode::DeviceUnauthorized,
        type_uri: "https://arkret.org/problems/device_unauthorized",
        title: "Device unauthorized",
        http_status: 403,
        http_status_by_context: &[],
        scope: "endpoint",
        applies_to: &[],
    },
    ErrorCodeDescriptor {
        code: ErrorCode::DidAlreadyExists,
        type_uri: "https://arkret.org/problems/did_already_exists",
        title: "DID already exists",
        http_status: 409,
        http_status_by_context: &[],
        scope: "endpoint",
        applies_to: &[],
    },
    ErrorCodeDescriptor {
        code: ErrorCode::DidMethodSuccessorInvalid,
        type_uri: "https://arkret.org/problems/did_method_successor_invalid",
        title: "DID method successor invalid",
        http_status: 409,
        http_status_by_context: &[],
        scope: "both",
        applies_to: &[],
    },
    ErrorCodeDescriptor {
        code: ErrorCode::DidNotFound,
        type_uri: "https://arkret.org/problems/did_not_found",
        title: "DID not found",
        http_status: 404,
        http_status_by_context: &[],
        scope: "endpoint",
        applies_to: &[],
    },
    ErrorCodeDescriptor {
        code: ErrorCode::DidProofRequired,
        type_uri: "https://arkret.org/problems/did_proof_required",
        title: "DID proof required",
        http_status: 401,
        http_status_by_context: &[],
        scope: "both",
        applies_to: &[],
    },
    ErrorCodeDescriptor {
        code: ErrorCode::DidRevoked,
        type_uri: "https://arkret.org/problems/did_revoked",
        title: "DID revoked",
        http_status: 410,
        http_status_by_context: &[],
        scope: "endpoint",
        applies_to: &[],
    },
    ErrorCodeDescriptor {
        code: ErrorCode::DigestMismatch,
        type_uri: "https://arkret.org/problems/digest_mismatch",
        title: "Digest mismatch",
        http_status: 422,
        http_status_by_context: &[],
        scope: "both",
        applies_to: &[],
    },
    ErrorCodeDescriptor {
        code: ErrorCode::DirectConversationUnavailable,
        type_uri: "https://arkret.org/problems/direct_conversation_unavailable",
        title: "Direct conversation unavailable",
        http_status: 409,
        http_status_by_context: &[],
        scope: "both",
        applies_to: &[],
    },
    ErrorCodeDescriptor {
        code: ErrorCode::DiscussionTrackDisabled,
        type_uri: "https://arkret.org/problems/discussion_track_disabled",
        title: "Discussion track disabled",
        http_status: 409,
        http_status_by_context: &[],
        scope: "both",
        applies_to: &["service_call", "delivery"],
    },
    ErrorCodeDescriptor {
        code: ErrorCode::DuplicateConflict,
        type_uri: "https://arkret.org/problems/duplicate_conflict",
        title: "Duplicate conflict",
        http_status: 409,
        http_status_by_context: &[],
        scope: "both",
        applies_to: &[],
    },
    ErrorCodeDescriptor {
        code: ErrorCode::EndpointAuthorizationInvalid,
        type_uri: "https://arkret.org/problems/endpoint_authorization_invalid",
        title: "Endpoint authorization invalid",
        http_status: 409,
        http_status_by_context: &[],
        scope: "both",
        applies_to: &[],
    },
    ErrorCodeDescriptor {
        code: ErrorCode::EndpointDelegationParentRevoked,
        type_uri: "https://arkret.org/problems/endpoint_delegation_parent_revoked",
        title: "Endpoint delegation parent revoked",
        http_status: 409,
        http_status_by_context: &[],
        scope: "both",
        applies_to: &[],
    },
    ErrorCodeDescriptor {
        code: ErrorCode::EpochMismatch,
        type_uri: "https://arkret.org/problems/epoch_mismatch",
        title: "Epoch mismatch",
        http_status: 409,
        http_status_by_context: &[],
        scope: "both",
        applies_to: &[],
    },
    ErrorCodeDescriptor {
        code: ErrorCode::FailedPrecondition,
        type_uri: "https://arkret.org/problems/failed_precondition",
        title: "Failed precondition",
        http_status: 409,
        http_status_by_context: &[],
        scope: "both",
        applies_to: &[],
    },
    ErrorCodeDescriptor {
        code: ErrorCode::GrantAlreadyConsumed,
        type_uri: "https://arkret.org/problems/grant_already_consumed",
        title: "Grant already consumed",
        http_status: 400,
        http_status_by_context: &[],
        scope: "endpoint",
        applies_to: &[],
    },
    ErrorCodeDescriptor {
        code: ErrorCode::HistoryNotVisible,
        type_uri: "https://arkret.org/problems/history_not_visible",
        title: "History not visible",
        http_status: 403,
        http_status_by_context: &[],
        scope: "both",
        applies_to: &[],
    },
    ErrorCodeDescriptor {
        code: ErrorCode::HttpSignatureInvalid,
        type_uri: "https://arkret.org/problems/http_signature_invalid",
        title: "Http signature invalid",
        http_status: 401,
        http_status_by_context: &[],
        scope: "endpoint",
        applies_to: &["service_call", "auth_decision"],
    },
    ErrorCodeDescriptor {
        code: ErrorCode::HttpSignatureRequired,
        type_uri: "https://arkret.org/problems/http_signature_required",
        title: "Http signature required",
        http_status: 401,
        http_status_by_context: &[],
        scope: "endpoint",
        applies_to: &["service_call", "auth_decision"],
    },
    ErrorCodeDescriptor {
        code: ErrorCode::IceConfigDenied,
        type_uri: "https://arkret.org/problems/ice_config_denied",
        title: "Ice config denied",
        http_status: 403,
        http_status_by_context: &[],
        scope: "service_call",
        applies_to: &[],
    },
    ErrorCodeDescriptor {
        code: ErrorCode::InternalError,
        type_uri: "https://arkret.org/problems/internal_error",
        title: "Internal error",
        http_status: 500,
        http_status_by_context: &[],
        scope: "endpoint",
        applies_to: &[],
    },
    ErrorCodeDescriptor {
        code: ErrorCode::JsonInvalid,
        type_uri: "https://arkret.org/problems/json_invalid",
        title: "Json invalid",
        http_status: 400,
        http_status_by_context: &[],
        scope: "both",
        applies_to: &[],
    },
    ErrorCodeDescriptor {
        code: ErrorCode::KeyTransparencyProofMissing,
        type_uri: "https://arkret.org/problems/key_transparency_proof_missing",
        title: "Key transparency proof missing",
        http_status: 422,
        http_status_by_context: &[],
        scope: "both",
        applies_to: &[],
    },
    ErrorCodeDescriptor {
        code: ErrorCode::KeypackageAlreadyConsumed,
        type_uri: "https://arkret.org/problems/keypackage_already_consumed",
        title: "Keypackage already consumed",
        http_status: 409,
        http_status_by_context: &[],
        scope: "endpoint",
        applies_to: &[],
    },
    ErrorCodeDescriptor {
        code: ErrorCode::KeypackageUnknown,
        type_uri: "https://arkret.org/problems/keypackage_unknown",
        title: "Keypackage unknown",
        http_status: 404,
        http_status_by_context: &[],
        scope: "endpoint",
        applies_to: &[],
    },
    ErrorCodeDescriptor {
        code: ErrorCode::LimitExceeded,
        type_uri: "https://arkret.org/problems/limit_exceeded",
        title: "Limit exceeded",
        http_status: 413,
        http_status_by_context: &[],
        scope: "both",
        applies_to: &[],
    },
    ErrorCodeDescriptor {
        code: ErrorCode::MediaPermissionDenied,
        type_uri: "https://arkret.org/problems/media_permission_denied",
        title: "Media permission denied",
        http_status: 403,
        http_status_by_context: &[],
        scope: "service_call",
        applies_to: &["service_call"],
    },
    ErrorCodeDescriptor {
        code: ErrorCode::MembershipCompensationConflict,
        type_uri: "https://arkret.org/problems/membership_compensation_conflict",
        title: "Membership compensation conflict",
        http_status: 409,
        http_status_by_context: &[],
        scope: "endpoint",
        applies_to: &["endpoint"],
    },
    ErrorCodeDescriptor {
        code: ErrorCode::MethodNotAllowed,
        type_uri: "https://arkret.org/problems/method_not_allowed",
        title: "Method not allowed",
        http_status: 405,
        http_status_by_context: &[],
        scope: "endpoint",
        applies_to: &["endpoint"],
    },
    ErrorCodeDescriptor {
        code: ErrorCode::MimiE2eeBoundaryUnmarked,
        type_uri: "https://arkret.org/problems/mimi_e2ee_boundary_unmarked",
        title: "Mimi e2ee boundary unmarked",
        http_status: 400,
        http_status_by_context: &[],
        scope: "endpoint",
        applies_to: &[],
    },
    ErrorCodeDescriptor {
        code: ErrorCode::MimiRoomBindingEventInvalid,
        type_uri: "https://arkret.org/problems/mimi_room_binding_event_invalid",
        title: "Mimi room binding event invalid",
        http_status: 400,
        http_status_by_context: &[],
        scope: "endpoint",
        applies_to: &[],
    },
    ErrorCodeDescriptor {
        code: ErrorCode::NotFound,
        type_uri: "https://arkret.org/problems/not_found",
        title: "Not found",
        http_status: 404,
        http_status_by_context: &[],
        scope: "both",
        applies_to: &[],
    },
    ErrorCodeDescriptor {
        code: ErrorCode::NotImplemented,
        type_uri: "https://arkret.org/problems/not_implemented",
        title: "Not implemented",
        http_status: 501,
        http_status_by_context: &[],
        scope: "both",
        applies_to: &[],
    },
    ErrorCodeDescriptor {
        code: ErrorCode::OperationSelectorRequired,
        type_uri: "https://arkret.org/problems/operation_selector_required",
        title: "Operation selector required",
        http_status: 400,
        http_status_by_context: &[],
        scope: "both",
        applies_to: &[],
    },
    ErrorCodeDescriptor {
        code: ErrorCode::OrganizationRegistrationChallengeInvalid,
        type_uri: "https://arkret.org/problems/organization_registration_challenge_invalid",
        title: "Organization registration challenge invalid",
        http_status: 400,
        http_status_by_context: &[],
        scope: "endpoint",
        applies_to: &[],
    },
    ErrorCodeDescriptor {
        code: ErrorCode::OrganizationRegistrationControlProofInvalid,
        type_uri: "https://arkret.org/problems/organization_registration_control_proof_invalid",
        title: "Organization registration control proof invalid",
        http_status: 400,
        http_status_by_context: &[],
        scope: "endpoint",
        applies_to: &[],
    },
    ErrorCodeDescriptor {
        code: ErrorCode::OrganizationRegistrationQuorumNotMet,
        type_uri: "https://arkret.org/problems/organization_registration_quorum_not_met",
        title: "Organization registration quorum not met",
        http_status: 400,
        http_status_by_context: &[],
        scope: "endpoint",
        applies_to: &[],
    },
    ErrorCodeDescriptor {
        code: ErrorCode::OrganizationRegistrationRevoked,
        type_uri: "https://arkret.org/problems/organization_registration_revoked",
        title: "Organization registration revoked",
        http_status: 409,
        http_status_by_context: &[],
        scope: "endpoint",
        applies_to: &[],
    },
    ErrorCodeDescriptor {
        code: ErrorCode::OrganizationRegistrationStale,
        type_uri: "https://arkret.org/problems/organization_registration_stale",
        title: "Organization registration stale",
        http_status: 409,
        http_status_by_context: &[],
        scope: "endpoint",
        applies_to: &[],
    },
    ErrorCodeDescriptor {
        code: ErrorCode::ParamInvalid,
        type_uri: "https://arkret.org/problems/param_invalid",
        title: "Param invalid",
        http_status: 400,
        http_status_by_context: &[],
        scope: "both",
        applies_to: &[],
    },
    ErrorCodeDescriptor {
        code: ErrorCode::ParamMissing,
        type_uri: "https://arkret.org/problems/param_missing",
        title: "Param missing",
        http_status: 400,
        http_status_by_context: &[],
        scope: "both",
        applies_to: &[],
    },
    ErrorCodeDescriptor {
        code: ErrorCode::PayloadTooLarge,
        type_uri: "https://arkret.org/problems/payload_too_large",
        title: "Payload too large",
        http_status: 413,
        http_status_by_context: &[],
        scope: "both",
        applies_to: &[],
    },
    ErrorCodeDescriptor {
        code: ErrorCode::PolicyDenied,
        type_uri: "https://arkret.org/problems/policy_denied",
        title: "Policy denied",
        http_status: 403,
        http_status_by_context: &[],
        scope: "both",
        applies_to: &[],
    },
    ErrorCodeDescriptor {
        code: ErrorCode::PolicyRevisionRollback,
        type_uri: "https://arkret.org/problems/policy_revision_rollback",
        title: "Policy revision rollback",
        http_status: 409,
        http_status_by_context: &[],
        scope: "service_call",
        applies_to: &[],
    },
    ErrorCodeDescriptor {
        code: ErrorCode::PolicyViolation,
        type_uri: "https://arkret.org/problems/policy_violation",
        title: "Policy violation",
        http_status: 403,
        http_status_by_context: &[],
        scope: "both",
        applies_to: &[],
    },
    ErrorCodeDescriptor {
        code: ErrorCode::PrincipalUnknown,
        type_uri: "https://arkret.org/problems/principal_unknown",
        title: "Principal unknown",
        http_status: 404,
        http_status_by_context: &[],
        scope: "endpoint",
        applies_to: &[],
    },
    ErrorCodeDescriptor {
        code: ErrorCode::PushGatewayUnreachable,
        type_uri: "https://arkret.org/problems/push_gateway_unreachable",
        title: "Push gateway unreachable",
        http_status: 503,
        http_status_by_context: &[],
        scope: "endpoint",
        applies_to: &[],
    },
    ErrorCodeDescriptor {
        code: ErrorCode::PushTokenInvalid,
        type_uri: "https://arkret.org/problems/push_token_invalid",
        title: "Push token invalid",
        http_status: 400,
        http_status_by_context: &[],
        scope: "endpoint",
        applies_to: &[],
    },
    ErrorCodeDescriptor {
        code: ErrorCode::Quarantine,
        type_uri: "https://arkret.org/problems/quarantine",
        title: "Quarantine",
        http_status: 409,
        http_status_by_context: &[],
        scope: "both",
        applies_to: &[],
    },
    ErrorCodeDescriptor {
        code: ErrorCode::QueryInvalid,
        type_uri: "https://arkret.org/problems/query_invalid",
        title: "Query invalid",
        http_status: 400,
        http_status_by_context: &[],
        scope: "both",
        applies_to: &[],
    },
    ErrorCodeDescriptor {
        code: ErrorCode::QuotaExceeded,
        type_uri: "https://arkret.org/problems/quota_exceeded",
        title: "Quota exceeded",
        http_status: 403,
        http_status_by_context: &[],
        scope: "both",
        applies_to: &[],
    },
    ErrorCodeDescriptor {
        code: ErrorCode::RateLimited,
        type_uri: "https://arkret.org/problems/rate_limited",
        title: "Rate limited",
        http_status: 429,
        http_status_by_context: &[],
        scope: "both",
        applies_to: &[],
    },
    ErrorCodeDescriptor {
        code: ErrorCode::RealmFrozen,
        type_uri: "https://arkret.org/problems/realm_frozen",
        title: "Realm frozen",
        http_status: 403,
        http_status_by_context: &[],
        scope: "both",
        applies_to: &[],
    },
    ErrorCodeDescriptor {
        code: ErrorCode::RealmStateSnapshotAuthorityUnverified,
        type_uri: "https://arkret.org/problems/realm_state_snapshot_authority_unverified",
        title: "Snapshot authority unverified",
        http_status: 403,
        http_status_by_context: &[],
        scope: "endpoint",
        applies_to: &[],
    },
    ErrorCodeDescriptor {
        code: ErrorCode::RealmStateSnapshotUnavailable,
        type_uri: "https://arkret.org/problems/realm_state_snapshot_unavailable",
        title: "Snapshot unavailable",
        http_status: 503,
        http_status_by_context: &[],
        scope: "endpoint",
        applies_to: &[],
    },
    ErrorCodeDescriptor {
        code: ErrorCode::ReauthenticationRequired,
        type_uri: "https://arkret.org/problems/reauthentication_required",
        title: "Reauthentication required",
        http_status: 401,
        http_status_by_context: &[],
        scope: "endpoint",
        applies_to: &[],
    },
    ErrorCodeDescriptor {
        code: ErrorCode::RecoveryPolicyDeviceUnauthorized,
        type_uri: "https://arkret.org/problems/recovery_policy_device_unauthorized",
        title: "Recovery policy device unauthorized",
        http_status: 409,
        http_status_by_context: &[],
        scope: "endpoint",
        applies_to: &["endpoint"],
    },
    ErrorCodeDescriptor {
        code: ErrorCode::RecoveryPolicyEquivocation,
        type_uri: "https://arkret.org/problems/recovery_policy_equivocation",
        title: "Recovery policy equivocation",
        http_status: 409,
        http_status_by_context: &[],
        scope: "both",
        applies_to: &[],
    },
    ErrorCodeDescriptor {
        code: ErrorCode::RecoveryPolicyMismatch,
        type_uri: "https://arkret.org/problems/recovery_policy_mismatch",
        title: "Recovery policy mismatch",
        http_status: 409,
        http_status_by_context: &[],
        scope: "both",
        applies_to: &[],
    },
    ErrorCodeDescriptor {
        code: ErrorCode::RecoveryPolicyRevoked,
        type_uri: "https://arkret.org/problems/recovery_policy_revoked",
        title: "Recovery policy revoked",
        http_status: 409,
        http_status_by_context: &[],
        scope: "endpoint",
        applies_to: &["endpoint"],
    },
    ErrorCodeDescriptor {
        code: ErrorCode::RecoveryProofKindNotAllowed,
        type_uri: "https://arkret.org/problems/recovery_proof_kind_not_allowed",
        title: "Recovery proof kind not allowed",
        http_status: 409,
        http_status_by_context: &[],
        scope: "endpoint",
        applies_to: &["endpoint"],
    },
    ErrorCodeDescriptor {
        code: ErrorCode::RecoveryProofKindUnimplemented,
        type_uri: "https://arkret.org/problems/recovery_proof_kind_unimplemented",
        title: "Recovery proof kind unimplemented",
        http_status: 501,
        http_status_by_context: &[],
        scope: "endpoint",
        applies_to: &["endpoint"],
    },
    ErrorCodeDescriptor {
        code: ErrorCode::RecoverySessionNotPending,
        type_uri: "https://arkret.org/problems/recovery_session_not_pending",
        title: "Recovery session not pending",
        http_status: 409,
        http_status_by_context: &[],
        scope: "endpoint",
        applies_to: &[],
    },
    ErrorCodeDescriptor {
        code: ErrorCode::RevisionStale,
        type_uri: "https://arkret.org/problems/revision_stale",
        title: "Checkpoint stale",
        http_status: 409,
        http_status_by_context: &[],
        scope: "both",
        applies_to: &[],
    },
    ErrorCodeDescriptor {
        code: ErrorCode::RevisionUnavailable,
        type_uri: "https://arkret.org/problems/revision_unavailable",
        title: "Checkpoint unavailable",
        http_status: 503,
        http_status_by_context: &[],
        scope: "endpoint",
        applies_to: &[],
    },
    ErrorCodeDescriptor {
        code: ErrorCode::SchemaViolation,
        type_uri: "https://arkret.org/problems/schema_violation",
        title: "Schema violation",
        http_status: 422,
        http_status_by_context: &[],
        scope: "both",
        applies_to: &[],
    },
    ErrorCodeDescriptor {
        code: ErrorCode::ServiceIdentityConflict,
        type_uri: "https://arkret.org/problems/service_identity_conflict",
        title: "Service identity conflict",
        http_status: 409,
        http_status_by_context: &[],
        scope: "both",
        applies_to: &[],
    },
    ErrorCodeDescriptor {
        code: ErrorCode::ServiceIdentityProviderUnavailable,
        type_uri: "https://arkret.org/problems/service_identity_provider_unavailable",
        title: "Service identity provider unavailable",
        http_status: 503,
        http_status_by_context: &[],
        scope: "service_call",
        applies_to: &[],
    },
    ErrorCodeDescriptor {
        code: ErrorCode::ServiceRegistrationDenied,
        type_uri: "https://arkret.org/problems/service_registration_denied",
        title: "Service registration denied",
        http_status: 400,
        http_status_by_context: &[],
        scope: "both",
        applies_to: &[],
    },
    ErrorCodeDescriptor {
        code: ErrorCode::ServiceUnavailable,
        type_uri: "https://arkret.org/problems/service_unavailable",
        title: "Service unavailable",
        http_status: 503,
        http_status_by_context: &[],
        scope: "both",
        applies_to: &[],
    },
    ErrorCodeDescriptor {
        code: ErrorCode::SessionGrantNotFound,
        type_uri: "https://arkret.org/problems/session_grant_not_found",
        title: "Session grant not found",
        http_status: 404,
        http_status_by_context: &[],
        scope: "endpoint",
        applies_to: &["auth_decision", "service_call"],
    },
    ErrorCodeDescriptor {
        code: ErrorCode::SessionGrantReplayExpired,
        type_uri: "https://arkret.org/problems/session_grant_replay_expired",
        title: "Session grant replay expired",
        http_status: 410,
        http_status_by_context: &[],
        scope: "endpoint",
        applies_to: &[],
    },
    ErrorCodeDescriptor {
        code: ErrorCode::SessionGrantReplayIndeterminate,
        type_uri: "https://arkret.org/problems/session_grant_replay_indeterminate",
        title: "Session grant replay indeterminate",
        http_status: 409,
        http_status_by_context: &[],
        scope: "endpoint",
        applies_to: &[],
    },
    ErrorCodeDescriptor {
        code: ErrorCode::SessionGrantReplayTerminal,
        type_uri: "https://arkret.org/problems/session_grant_replay_terminal",
        title: "Session grant replay terminal",
        http_status: 409,
        http_status_by_context: &[],
        scope: "endpoint",
        applies_to: &[],
    },
    ErrorCodeDescriptor {
        code: ErrorCode::SessionLoggedOut,
        type_uri: "https://arkret.org/problems/session_logged_out",
        title: "Session logged out",
        http_status: 400,
        http_status_by_context: &[],
        scope: "endpoint",
        applies_to: &[],
    },
    ErrorCodeDescriptor {
        code: ErrorCode::SessionRevokeSelectorConflict,
        type_uri: "https://arkret.org/problems/session_revoke_selector_conflict",
        title: "Session revoke selector conflict",
        http_status: 422,
        http_status_by_context: &[],
        scope: "endpoint",
        applies_to: &["schema_validation", "service_call"],
    },
    ErrorCodeDescriptor {
        code: ErrorCode::SfuNotAllowed,
        type_uri: "https://arkret.org/problems/sfu_not_allowed",
        title: "Sfu not allowed",
        http_status: 403,
        http_status_by_context: &[],
        scope: "service_call",
        applies_to: &["service_call"],
    },
    ErrorCodeDescriptor {
        code: ErrorCode::SignalClassDenied,
        type_uri: "https://arkret.org/problems/signal_class_denied",
        title: "Signal class denied",
        http_status: 403,
        http_status_by_context: &[],
        scope: "service_call",
        applies_to: &[],
    },
    ErrorCodeDescriptor {
        code: ErrorCode::SignalRailUnavailable,
        type_uri: "https://arkret.org/problems/signal_rail_unavailable",
        title: "Signal rail unavailable",
        http_status: 503,
        http_status_by_context: &[],
        scope: "service_call",
        applies_to: &[],
    },
    ErrorCodeDescriptor {
        code: ErrorCode::SignalTtlOutOfRange,
        type_uri: "https://arkret.org/problems/signal_ttl_out_of_range",
        title: "Signal ttl out of range",
        http_status: 400,
        http_status_by_context: &[],
        scope: "service_call",
        applies_to: &[],
    },
    ErrorCodeDescriptor {
        code: ErrorCode::SignatureInvalid,
        type_uri: "https://arkret.org/problems/signature_invalid",
        title: "Signature invalid",
        http_status: 401,
        http_status_by_context: &[],
        scope: "both",
        applies_to: &[],
    },
    ErrorCodeDescriptor {
        code: ErrorCode::SignatureWindowInvalid,
        type_uri: "https://arkret.org/problems/signature_window_invalid",
        title: "Signature window invalid",
        http_status: 401,
        http_status_by_context: &[],
        scope: "endpoint",
        applies_to: &["service_call", "auth_decision"],
    },
    ErrorCodeDescriptor {
        code: ErrorCode::SoftLoggedOut,
        type_uri: "https://arkret.org/problems/soft_logged_out",
        title: "Soft logged out",
        http_status: 401,
        http_status_by_context: &[],
        scope: "both",
        applies_to: &[],
    },
    ErrorCodeDescriptor {
        code: ErrorCode::SourceRefsUnverifiable,
        type_uri: "https://arkret.org/problems/source_refs_unverifiable",
        title: "Source refs unverifiable",
        http_status: 400,
        http_status_by_context: &[],
        scope: "service_call",
        applies_to: &[],
    },
    ErrorCodeDescriptor {
        code: ErrorCode::StateMismatch,
        type_uri: "https://arkret.org/problems/state_mismatch",
        title: "State mismatch",
        http_status: 409,
        http_status_by_context: &[],
        scope: "both",
        applies_to: &[],
    },
    ErrorCodeDescriptor {
        code: ErrorCode::StreamDropped,
        type_uri: "https://arkret.org/problems/stream_dropped",
        title: "Stream dropped",
        http_status: 409,
        http_status_by_context: &[],
        scope: "endpoint",
        applies_to: &[],
    },
    ErrorCodeDescriptor {
        code: ErrorCode::StreamResyncRequired,
        type_uri: "https://arkret.org/problems/stream_resync_required",
        title: "Stream resync required",
        http_status: 409,
        http_status_by_context: &[],
        scope: "endpoint",
        applies_to: &[],
    },
    ErrorCodeDescriptor {
        code: ErrorCode::TemporarilyUnavailable,
        type_uri: "https://arkret.org/problems/temporarily_unavailable",
        title: "Temporarily unavailable",
        http_status: 503,
        http_status_by_context: &[],
        scope: "endpoint",
        applies_to: &[],
    },
    ErrorCodeDescriptor {
        code: ErrorCode::TrackDisabled,
        type_uri: "https://arkret.org/problems/track_disabled",
        title: "Track disabled",
        http_status: 409,
        http_status_by_context: &[],
        scope: "both",
        applies_to: &[],
    },
    ErrorCodeDescriptor {
        code: ErrorCode::TurnCredentialExpired,
        type_uri: "https://arkret.org/problems/turn_credential_expired",
        title: "Turn credential expired",
        http_status: 401,
        http_status_by_context: &[],
        scope: "endpoint",
        applies_to: &[],
    },
    ErrorCodeDescriptor {
        code: ErrorCode::Unauthenticated,
        type_uri: "https://arkret.org/problems/unauthenticated",
        title: "Unauthenticated",
        http_status: 401,
        http_status_by_context: &[],
        scope: "both",
        applies_to: &[],
    },
    ErrorCodeDescriptor {
        code: ErrorCode::UnrecognizedEndpoint,
        type_uri: "https://arkret.org/problems/unrecognized_endpoint",
        title: "Unrecognized endpoint",
        http_status: 404,
        http_status_by_context: &[],
        scope: "endpoint",
        applies_to: &["endpoint"],
    },
    ErrorCodeDescriptor {
        code: ErrorCode::UnsupportedContentEncoding,
        type_uri: "https://arkret.org/problems/unsupported_content_encoding",
        title: "Unsupported content encoding",
        http_status: 415,
        http_status_by_context: &[],
        scope: "both",
        applies_to: &[],
    },
    ErrorCodeDescriptor {
        code: ErrorCode::UnsupportedDidMethod,
        type_uri: "https://arkret.org/problems/unsupported_did_method",
        title: "Unsupported did method",
        http_status: 422,
        http_status_by_context: &[],
        scope: "endpoint",
        applies_to: &[],
    },
    ErrorCodeDescriptor {
        code: ErrorCode::UnsupportedEventKind,
        type_uri: "https://arkret.org/problems/unsupported_event_kind",
        title: "Unsupported event kind",
        http_status: 501,
        http_status_by_context: &[],
        scope: "both",
        applies_to: &[],
    },
    ErrorCodeDescriptor {
        code: ErrorCode::UnsupportedFeature,
        type_uri: "https://arkret.org/problems/unsupported_feature",
        title: "Unsupported feature",
        http_status: 501,
        http_status_by_context: &[],
        scope: "both",
        applies_to: &[],
    },
    ErrorCodeDescriptor {
        code: ErrorCode::UnsupportedHpkeSuite,
        type_uri: "https://arkret.org/problems/unsupported_hpke_suite",
        title: "Unsupported hpke suite",
        http_status: 422,
        http_status_by_context: &[],
        scope: "both",
        applies_to: &[],
    },
    ErrorCodeDescriptor {
        code: ErrorCode::UnsupportedMediaPolicy,
        type_uri: "https://arkret.org/problems/unsupported_media_policy",
        title: "Unsupported media policy",
        http_status: 422,
        http_status_by_context: &[],
        scope: "endpoint",
        applies_to: &[],
    },
    ErrorCodeDescriptor {
        code: ErrorCode::UnsupportedOperationVersion,
        type_uri: "https://arkret.org/problems/unsupported_operation_version",
        title: "Unsupported operation version",
        http_status: 422,
        http_status_by_context: &[],
        scope: "both",
        applies_to: &[],
    },
    ErrorCodeDescriptor {
        code: ErrorCode::UnsupportedOrganizationRegistrationScope,
        type_uri: "https://arkret.org/problems/unsupported_organization_registration_scope",
        title: "Unsupported organization registration scope",
        http_status: 422,
        http_status_by_context: &[],
        scope: "endpoint",
        applies_to: &[],
    },
    ErrorCodeDescriptor {
        code: ErrorCode::UnsupportedProfile,
        type_uri: "https://arkret.org/problems/unsupported_profile",
        title: "Unsupported profile",
        http_status: 422,
        http_status_by_context: &[],
        scope: "both",
        applies_to: &[],
    },
    ErrorCodeDescriptor {
        code: ErrorCode::UnsupportedProfilePatchPath,
        type_uri: "https://arkret.org/problems/unsupported_profile_patch_path",
        title: "Unsupported profile patch path",
        http_status: 422,
        http_status_by_context: &[],
        scope: "endpoint",
        applies_to: &["schema_validation", "service_call"],
    },
    ErrorCodeDescriptor {
        code: ErrorCode::UnsupportedProtocolVersion,
        type_uri: "https://arkret.org/problems/unsupported_protocol_version",
        title: "Unsupported protocol version",
        http_status: 422,
        http_status_by_context: &[],
        scope: "both",
        applies_to: &[],
    },
];

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn enum_descriptor_and_wire_tables_are_bijective() {
        assert_eq!(ErrorCode::ALL.len(), ERROR_CODE_DESCRIPTORS.len());
        for (index, code) in ErrorCode::ALL.iter().copied().enumerate() {
            let descriptor = &ERROR_CODE_DESCRIPTORS[index];
            assert_eq!(descriptor.code, code);
            assert_eq!(code.descriptor(), descriptor);
            assert_eq!(ErrorCode::from_wire(code.as_str()), Some(code));
            assert!(ErrorCode::is_registered(code.as_str()));
        }
        assert_eq!(ErrorCode::from_wire("reserved_or_unknown"), None);
        assert!(!ErrorCode::is_registered("reserved_or_unknown"));
    }
}
