# Architecture

Use the smallest owning package that supplies the needed operation. The
`arkret` facade re-exports selected owners and forwards features. The
workspace [manifest](Cargo.toml) lists all members and shared versions.

## Protocol and model ownership

- `arkret-canonical` encodes canonical JSON, digests and binary text formats.
  Use these functions when framing signed inputs.
- `arkret-identifiers` validates protocol identifiers. `arkret-wire` owns
  shared wire primitives, static operation and event metadata, error codes
  and envelope rules. `arkret-schema` provides runtime schema validation.
- The kernel, identity, crypto, collaboration, discovery and Applet model
  crates own protocol data. `arkret::models` also exposes wire and push
  modules. Peer contacts use `crates/models-collaboration/src/contact_operations.rs`.
- `arkret-policy` evaluates authorization rules. `arkret-event-draft` builds
  intents and checks payload scope. Accepted history, current authorization
  and effect ordering require the host's authoritative state.
- Production graphs must exclude the four unpublished workspace packages
  `arkret-test-kit`, `arkret-schema-conformance`, `arkret-reference-validator`
  and `xtask`.

## Identity and encryption

`arkret-signatures` handles HTTP signatures, JWS and proof verification.
A `TranscriptSigner` can keep private material inside an external provider.
`arkret-keystore` supplies platform-specific key storage.
`arkret-identity` verifies method evidence and authorization chains. Fetch
online material through `AsyncDidResolver` and pass a verified snapshot to
offline checks. See [API and errors](docs/api-and-errors.md).

`arkret-crypto` supplies encryption, key derivation and backup primitives.
`arkret-mls` owns OpenMLS groups, credentials, key packages and public
tracking. The application owns durable storage. Bind the group record to its
actor, endpoint and epoch, and commit application progress with the record.
Never publish a candidate generation before the durable transition succeeds.

## HTTP and runtime boundaries

`arkret-http-client` implements service bindings, response parsing and retry
handling. Native resolution uses `arkret-egress-policy` and
`arkret-egress-reqwest` to classify and pin destinations before dispatch.
Browser implementations must respect the platform's transport limits.

`arkret-server` provides framework-independent rejection, rate limiting,
idempotency and cursor authority APIs. Only the issuer resolves cursor
handles to positions. The host mounts routes and enforces service-specific
policy. See [Deployment](docs/deployment.md) for the host boundary.

Garth orchestrates client work across requests. Application code owns UI
state, durable checkpoints, cancellation and reconciliation after an
interrupted write.
