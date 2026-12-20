# API and error handling

Import `arkret::models::{kernel, identity, crypto, collaboration, discovery,
applet, push, wire}` for protocol data. The facade exposes `canonical`,
`identifiers`, `signatures`, `crypto`, `identity`, `schema` and `sync`.
`http_client`, `mls` and `server` require their respective features.
Consult [the feature matrix](feature-matrix.md) before selecting a target.

## Errors

Owner crates return their own error types. `arkret::Error` aggregates
failures at the facade. Use `error_code()` and `reason_code()` for registered
wire classifications. Either may be absent. Keep the original error for
diagnostics and avoid branching on rendered descriptions.

- `Wire` retains the structured validation failure. `Validation` and
  `KeyBackup` retain crypto validation and backup failures.
- `Api` carries HTTP status and the peer's Problem body. Use `retry_hint()`
  with the client feature to respect the retry floor. A missing response
  leaves a non-idempotent write's outcome unknown.
- Concurrent HTTP DID lookups share the original failure via
  `arkret_http_client::Error::Shared`. Inspect the underlying typed error
  to distinguish transport failure from invalid evidence.

## Cross-service contracts

`AsyncDidResolver::resolve_did_async` yields a `ResolvedDid` including
method evidence. Native futures support `Send`. Browser resolvers can await
local fetch promises. `AsyncAuthorityDidHistoryResolver` supplies complete
history for offline verification. Synchronous `DidResolver` and
`AuthorityDidHistoryResolver` implementations read offline material. The
general HTTP resolver never treats expired history as current authority.

- Ordinary per-object verification uses `verify_jws_with_binding`,
  `verify_jws_with_document` or `verify_event_proof_with_binding`. None of them
  takes a resolver parameter, so an ordinary call site cannot express a network
  resolution at all.
- The authority path uses `resolve_and_verify_binding` offline or `resolve_and_verify_binding_async` for online refresh. Their
  `BindingResolveRequest` requires a trust domain, purpose, policy digest and
  freshness profile. Accepted results are held by a `VerifiedDidBindingStore`
  (`InMemoryVerifiedDidBindingStore` is the reference implementation; durable
  ones re-validate every row through `AcceptedDidBinding`) and revoked through
  the conjunctive `BindingInvalidation` selector.

Per-signature verification and per-signature resolution are therefore two
independent counters; see the `identity::verifier` module docs.

Server bindings should preserve the standard Arkret error envelope and retry
metadata while implementing authentication, idempotency and rate limiting in
their host framework stack.

The HTTP client preserves Arkret error envelopes and retry metadata. Standard
retry mode covers transient statuses, applies bounded exponential backoff, and
uses `Retry-After` when the server supplies it.
