# Quick Start

Add the umbrella SDK for protocol IDs, wire models, canonical helpers and
shared DTO contracts:

```toml
arkret = { path = "crates/sdk" }
```

Create validated protocol identifiers:

```rust
use arkret::{DeviceId, DidCoreId, RealmId};

let actor_id = DidCoreId::new("ak:did_core:webvh:z6mkexample")?;
let device_id =
    DeviceId::new("ak:device:01904100-0000-7000-8000-000000000001")?;
let realm_id =
    RealmId::new("ak:realm:ARQRpvtCGBgQfVQzTK4_Hgbg0D0HSnc3gPCvXOQUICir")?;

assert_eq!(actor_id.as_str(), "ak:did_core:webvh:z6mkexample");
assert!(device_id.as_str().starts_with("ak:device:"));
assert!(realm_id.as_str().starts_with("ak:realm:"));
# Ok::<(), arkret::WireError>(())
```

Enable only the integration surface the application uses:

```toml
arkret = { path = "crates/sdk", features = ["client"] }
arkret = { path = "crates/sdk", features = ["mls"] }
arkret = { path = "crates/sdk", features = ["server"] }
```

Runtime-neutral crypto capabilities are selected directly on their owner:

```toml
arkret-crypto = { path = "crates/crypto", features = ["blob-aead", "sframe"] }
```

Run verification:

```sh
cargo test -p arkret
cargo test -p arkret --all-features
```

## Task Guides

### Build A Client

Enable `client` for the reqwest/Tokio HTTP binding. Application state,
durability, retry scheduling and UI orchestration belong to the consuming
runtime; the shared runtime-neutral engine lives in Garth.

### Run Sync With Durable Storage

Persist sync positions, cached events and verified state snapshots through
application-owned durable storage. On a gap or invalid snapshot, replay from a
verified frontier rather than trusting unverified local cache state.

### Review Security Gates

Review `docs/security-audit.md` for internal pre-audit evidence. Do not log
payloads that may contain tokens, proofs, signatures or private key material;
applications must apply field-aware redaction at their logging boundary.

### Send And Receive Encrypted Messages

Enable `mls` for the OpenMLS-backed group machine. Publish device key packages,
process Welcomes and persist group state through durable application storage.
Undecryptable timeline items should be retained and retried after keys arrive.

When using `arkret-crypto` directly, select `blob-aead`, `sframe`, `backup`
or `secret-share` for the corresponding operation. Signature verification
lives in `arkret-signatures`.

### Write A Server

Enable `server` for framework-independent cursor, idempotency and rejection contracts. Host applications own HTTP parsing, routing, authentication
and response writing.

The canonical HTTP binding remains in the Arkret Spec repository. Hosts can
optionally expose a simplified runtime OpenAPI document using their mounted
routes and SDK DTO metadata. The SDK does not embed the canonical document;
clients discover protocol capabilities through the registered Describe operations.

For TLS, CORS, rate limits, body size, systemd and other production concerns,
see [`docs/deployment.md`](deployment.md).
