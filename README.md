# Arkret Rust SDK

[![codecov](https://codecov.io/gh/arkret-org/arkret-rust-sdk/branch/main/graph/badge.svg)](https://codecov.io/gh/arkret-org/arkret-rust-sdk)

The workspace tracks Arkret v1. See [Releasing](RELEASING.md) for release
requirements and [Feature matrix](docs/feature-matrix.md) for opt-in APIs.

This repository contains the Rust SDK for Arkret v1. The public SDK surface is
centered on:

- DID principals
- Realm / Space / Strand / Message / Relation / Event / View
- signed Event Envelopes as the canonical wire facts for durable history
- Operations as SDK builders and offline draft objects before Event Envelope wrapping
- capability grants and policy checks
- MLS RFC 9420 group E2EE based on OpenMLS behind the `mls` feature
- Station account, Event, index and authorization capabilities, plus optional Blob and Directory services

The active v1 wire contract follows `arkret/spec/v1/zh` plus `arkret/spec/v1/artifacts`.
All public SDK surfaces are expected to use `strand`, `track`, relation and
message semantics directly.

## Realm vs Space

- **Realm:** security boundary — membership, capability, E2EE, and federation
  are governed at this level.
- **Space:** navigation container — board, list, section, calendar bucket.
  Lives inside a Realm.

The wire layer and Rust model types use the same names: `Realm` for the
security boundary, `Space` for the product container.

## Entry Point

Use the top-level crate:

```toml
arkret = { path = "crates/sdk" }
```

The default feature set exposes protocol IDs, wire models, canonical helpers
and shared DTO contracts without enabling `openmls`, `reqwest`, `tokio` or
server framework integrations. Enable only the integration a consumer needs:

```toml
arkret = { path = "crates/sdk", features = ["client"] }
arkret = { path = "crates/sdk", features = ["mls"] }
arkret = { path = "crates/sdk", features = ["server"] }
```

The workspace is split into focused crates and the top-level `arkret` crate
re-exports the public SDK surface:

- `arkret-canonical`: canonical JSON, digest, base64url and multibase primitives
- `arkret-crypto`: local encryption, backup and key-management helpers
- `arkret-identifiers`: validated DIDs, typed IDs, hashes, cursors and HLC values
- `arkret-http-client`: HTTP transport bindings
- `arkret-keystore`: platform KeyStore backends behind target-specific feature gates
- `arkret-policy`: protocol policy, authorization and resource-selector models
- `arkret-schema`: typed wire checks and fixed Draft 2020-12 assertions for `ak.schema.define`
- `arkret-server`: cursor authority, idempotency, rate limiting and protocol rejections
- `arkret-signatures`: HTTP signatures, JWS/JWT and proof verification helpers
- `arkret-wire`: wire constants, static registries, identifiers and protocol primitives
- `arkret-models-*`: kernel, identity, crypto, collaboration, discovery and Applet protocol model leaves
- `arkret-push`: push payload and redaction rules
- `arkret`: umbrella SDK crate with curated owner re-exports and integration feature forwarding

The unpublished `arkret-schema-conformance` crate owns the general JSON Schema
registry. Only tests and conformance tools should depend on it. Set
`ARKRET_SPEC_ARTIFACTS` to the current `spec/v1/artifacts` directory when
working without a sibling `arkret` checkout. No schema bundle ships in the SDK.

To check the default members and run their tests:

```sh
cargo check
cargo test
```

## Workspace checks

Run `cargo xtask --help` from this checkout. Use `cargo xtask check-layering`
for direct edges and per-crate feature closures, `cargo xtask check-publish-order`
for release order, and `cargo xtask lint types` for public Rust names.
`cargo xtask dep-matrix` and `cargo xtask audit identity` forward arguments to
the Python workspace and schema checks.

`cargo xtask codegen --check` uses PowerShell 7 and the current sibling
`../arkret/spec/v1/artifacts`. The `codegen models` and `codegen http`
subcommands write their respective generated files. Pass `--output-root DIR`
to stage them outside the source tree. Run `cargo test --locked -p xtask`
for the graph and naming regression tests.

## Guides

- [Quick start](docs/quick-start.md)
- [API and error handling](docs/api-and-errors.md)
- [Sync best practices](docs/sync-best-practices.md)
- [Deployment](docs/deployment.md)
- [Feature matrix](docs/feature-matrix.md)
- [Release readiness](docs/release-readiness.md)
- [Security audit checklist](docs/security-audit.md)
- [Conformance certification](docs/conformance-certification.md)

## Applet managed governance

The active Applet contract uses HTTPS management discovery and Service-only
installation. Bot and Ghost creation is a separate four-Event operation;
installation creates neither an Account nor a Device. Shared DTOs, Policy
restrictions, management approval binding, and Service/managed-Device HTTP
signature helpers follow the Applet installation and management contracts. Approval consumption,
current installation/ownership verification, shared quota accounting and MLS
recipient admission remain the implementing Station's durable transaction
responsibilities; the pure SDK helpers do not establish them by themselves.

`AppletAuthorityMaterialResponseBody` preserves present current results with their
Realm, governance generation and exact covering heads. Its structural validator
binds grant streams to the requested scope and requires one head per stream.
The shared `AppletCommittedEvent` retains the regular
`AccountDeviceSignerEvidence` exactly for an Account Device producer; it rejects
missing, surplus and forward-only evidence. Consumers authenticate the original Event, Commit and
retained native Station history at the original accepted coordinates; codec
validation alone does not establish that authority.

## Project documents

- [Changelog](CHANGELOG.md) — release notes and unreleased SDK changes.
  Normative protocol changes remain sourced from the sibling `arkret`
  repository and its machine-readable registries.
- [Security policy](SECURITY.md) — supported versions and how to report
  vulnerabilities responsibly.
- [Releasing](RELEASING.md) — workspace package checks
  in topological order.
- [Contributing](CONTRIBUTING.md) — development checks, API rules, commit
  style.

## Implemented Arkret Surface

The first Arkret crate currently includes:

- v1 identifiers and protocol constants
- canonical JSON and SHA-256 digest helpers
- Space, ActorProfile, Strand, Message, Relation, Event Envelope, View, Operation draft and Capability models
- protocol-shaped Query and Client Sync response models (`space_ids`, filter arrays, `spaces`)
- Event Envelope digest payload calculation
- HLC parsing and deterministic ordering
- Proof signature-binding payload calculation
- Policy, Invite, Read Cursor, Notification, Blob Metadata and Encrypted Envelope models
- encrypted content digest calculation over plaintext routing metadata plus ciphertext bytes
- MLS KeyPackage, Commit and Welcome envelopes
- OpenMLS-backed group creation, member add, Welcome join, payload encryption and decryption behind the `mls` feature
- Server description and profile version checks
- HTTP client methods for the Arkret v1 service HTTP binding behind the `client` feature, including request metadata, retry/backoff and `Retry-After` handling
- shared contract DTOs live in semantic model leaves; the umbrella SDK exposes a curated root surface and namespaced `arkret::models` aggregate
- `arkret-server` provides framework-independent server contracts through the `server` feature
- runtime-neutral crypto capabilities are selected directly on
  `arkret-crypto`; application orchestration lives in runtime/client crates

## License

Apache-2.0

## External compatibility checkout

Set `ARKRET_SAVFOX_ROOT` to select the Savfox checkout for the compatibility gate and dependency matrix. Absolute paths and paths relative to the workspace root are supported. Without an override, the tools use the CI layout (`../savfox-ai/savfox`). The selected checkout must still match the resolved commit.
