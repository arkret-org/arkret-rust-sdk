# Arkret Server

Framework-independent server handler contracts, cursor authority, idempotency and rate limiting for Arkret v1 services. The `applet` feature enables Applet handlers and the integration-model dependencies they require.

> **Not a reference implementation.** `arkret-server` ships protocol contract
> types. It does not provide a backing protocol service. A production
> deployment plugs in its own implementation (`coland` is the canonical one
> today). Shared DTOs used by both producers and consumers live in
> semantic model leaves and are re-exported here for server-side users.

## Framework integration

The default contracts have no HTTP runtime dependency. Register installed
provider bindings with `MountedOperationRegistry` before advertising a profile
or operation bundle. Only issuing services use `cursor::Cursor`; clients
transport opaque tokens with `arkret_wire::Cursor`.

`ProblemResponse` derives retry and request ID headers from a validated
problem body. Enable the optional `salvo` feature for the shared RFC 9457
response adapter. Inbound signed JSON uses
`arkret_signatures::http_signature::verify_signed_canonical_json_message`.
Take the key and nonce from the verified result for replay checks.
Host applications parse path/query/header inputs, JSON request bodies and
successful outputs with framework-local adapters.

The canonical OpenAPI document is owned by the Arkret Spec artifact. Host
applications may add a separately declared product appendix, but must not
derive a competing protocol schema from SDK DTO metadata.
