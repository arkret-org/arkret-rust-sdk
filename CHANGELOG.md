# Changelog

All notable changes to the Arkret Rust SDK are recorded here. The workspace is
under active `0.3.x` development and has not published a stable release.

The format follows [Keep a Changelog](https://keepachangelog.com/en/1.1.0/).

## [Unreleased]

### Wire-breaking, no compatibility shim

- Message-stream preview Signal frames follow closed keyframe, delta and abort
  branches without the retired `track_name` field.
- Strand create drafts omit the derived `id` and business `stage`; the stage
  can be initialized through the dedicated stage-set Event. The create draft
  carries the optional registered schema references and state-change time.
- The SFrame MLS exporter context uses the registered `frame_key_kind`
  discriminator for the direct and focus branches. The corrected canonical
  context changes the derived frame key and requires peers to use the same SDK.
- Session grants use opaque 32-byte credentials and issuer-allocated UUIDv7
  records; portable references and local session snapshots bind the issuer.
  Recovery submits one signed receipt containing the complete native PCR pair,
  and completion uses its actual consecutive Commits. Rotation retains its
  independent prepared workflow. Write CAS uses a single source Commit ID;
  read revisions retain positions. Grants use strict predecessor order and
  real source-window unions, Reaction current contains active entries, ready
  recordings contain one artifact, and backup operations use one challenge.
- Ordinary messages use local canonical authoring and unchanged signed Event
  submission. Retired the optional message prepare operation and its dedicated DTOs.
- Direct Conversation binding is one immutable original confirmation and reference;
  retired endorsement collections and the semantic binding digest.
- Consent uses exact-peer full-set replacement with signed never-written/present
  CAS, concrete scopes, complete current reads and scope-limited MIMI decisions.
  Removed native consent IDs, any, grant/revoke Events and operations.

- Adopted the formal Applet managed governance contract: installation accepts
  a Service only, independent Bot/Ghost provision uses signed four-Event units,
  and package/registration/epoch carriers contain no default Bot identity.
  HTTPS management URLs remain mandatory; content is supplied to concrete
  accepted Devices through native Station operations.
- Added Applet Policy evaluation, Agent publish/serve operations, management
  review DTOs and exact approval binding helpers, managed terminal child role
  constraints, and management Policy CAS/exact-current supply.
- Added strict managed Device metadata and generated RFC9421 operation
  allowlists; typed HTTP clients can use independent Service or Device
  signatures without inheriting account sessions. Retired Applet self-actor
  client-pull operation IDs and Applet disclosure/result detached-signature domains.
- Preserved exact current-state cuts in Applet authority material and unified
  the Applet committed Event carrier with its required regular Account Device
  evidence. Browser Device nonces use the `getrandom` Web Crypto backend.

- Removed the device-level SAS verification surface. `arkret-crypto`'s
  `key_verification` module and its `key-verification` feature, the
  `KeyVerificationContent` wire type with its purpose / cancellation enums,
  the eight `ak.key.verification.*` kind constants, the
  `DeviceMessageContent::KeyVerification` branch and the eight typed
  `device_message_spec` markers are gone. `arkret-spec` retired the message
  family with `device-lifecycle.md` §10; device trust now comes from the
  closed verification checkpoint (§10.1) and secret sharing requires a
  current checkpoint bound to the exact device and key.
- Removed `ak.profile.matrix_compat.v1` from the generated profile surfaces.
- Removed the reducer-stamped `Event.actor_kind` wire field. Authoritative
  attribution now comes from the signed `actor_id`, optional `executed_by`, and
  immutable historical provenance; Actor Profile `actor_kind` remains display
  metadata only.
- `Event.refs` and `Event.causal_refs` are now omitted when empty and explicit
  empty arrays are rejected during decoding. `prev_refs` remains required and
  may be empty.
- Removed the Realm-configured ordinary Event revocation grace window and its stale-Seal error,
  and Seal-distance grace handling. Origin admission freezes its validated
  proof atomically; later revocation blocks new admissions without invalidating
  events already admitted.
- Renamed `ServiceRegistrationReceipt.receipt_id` to the spec-defined
  `registration_receipt_id` and changed it to `ServiceRegistrationReceiptId`.
- Installation commits now bind the canonical digest of the complete preview plan.
- Replaced open strings with generated closed-registry types for service binding
  kinds and collaboration message tracks.

### Changed

- Raised the minimum supported Rust version to `1.100` and updated the pinned
  CI toolchains and compile baseline. Salvo dependencies now use `2.0.0-rc.5`.
- `VerifiedDidBindingInput.{verified_at,refresh_at,expires_at}` and
  `CalendarOccurrence.{start_instant,end_instant}` now serialize through the
  canonical UTC-millisecond timestamp adapter instead of chrono's default
  RFC 3339 encoding, matching the rest of the wire surface.
- Repaired the registry-derived surface gate so it regenerates and checks the
  actual wire-base, policy, and schema outputs, including event kinds.
- Renamed the Rust enum variant `MediaIceCredentialType::Oauth` to
  `MediaIceCredentialType::OAuth`; its lowercase wire representation is
  unchanged.
- Expanded coverage policy from `crates/sdk` to the full workspace and enabled
  patch coverage reporting.
- Replaced the hand-maintained schema-coverage list with generated active-schema
  descriptors, generated the closed binding/track/authority registries and
  operation-to-error mappings, and made drift checks symmetric against the live
  spec registries.

### Security

- Removed the obsolete `RUSTSEC-2024-0384` and `RUSTSEC-2026-0124` exceptions
  after their affected packages left the resolved graph.
- Updated `crossbeam-epoch` to `0.9.20` to resolve `RUSTSEC-2026-0204`.

### Documentation

- Aligned the supported-version policy with the active `0.3.x` development
  line and clarified the status of historical local-freeze evidence.
