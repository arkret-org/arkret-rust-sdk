# Security audit checklist

Record the candidate commit, target, feature set, dependency lock and
evidence for each applicable check. A source review alone cannot establish
interoperability or operational key custody.

| Source | Review and integration checks |
| --- | --- |
| `crates/canonical`, `crates/identifiers`, `crates/wire` | Validate canonical encoding, duplicate keys, length limits, absent values, identifier scope and machine-readable rejections at ingress. Compare signed bytes with protocol vectors. |
| `crates/signatures` | Verify target URI, method, covered headers, digest, nonce, audience and time constraints. Confirm the replay store consumes proofs atomically. Exercise opaque signing providers without exporting private material. |
| `crates/identity` | Check WebVH provenance, SCID, rotation and witness thresholds. Bind evidence to trust domain, purpose and freshness. Distinguish historical authorization at acceptance from current revocation status. |
| `crates/policy`, `crates/event-draft` | Check controller scope, device, Agent and session bindings, delegation expiry, quotas and revocation. Verify that the submitted payload matches the admitted Realm and authority. |
| `crates/crypto`, `crates/keystore` | Authenticate backup signer and historical authorization before decryption. Verify source and series binding, rollback protection, failure cleanup, storage permissions, process coordination and recovery from interrupted writes. |
| `crates/mls` | Verify credential and endpoint bindings on admission and restore. Check roster history, key package capabilities, epoch transitions and post-removal access. Persist private state atomically with application progress. |
| `crates/models-collaboration` | Enforce Sidecar participant scope, cross-Realm isolation and disclosure boundaries. Validate peer contact evidence and signed ownership at the receiving service. |
| `crates/egress-policy`, `crates/egress-reqwest`, `crates/http-client` | Exercise mixed DNS answers, rebinding, redirect and proxy handling, TLS root selection, deadlines, response bounds and retry budgets. Verify untrusted DID histories cannot trigger stale authorization. |
| `crates/server` | Authenticate before executing effects. Scope cursors to the original context, fence late settlements, reconcile unknown outcomes, check quota windows and return the registered Problem with retry metadata. |

## Release checks

1. Review changed dependencies, advisories and enabled features using
   [Dependency maintenance](dependency-maintenance.md).
2. Run [release gates](release-readiness.md) on the candidate commits.
   Include failure paths, native storage backends, browser builds and
   real peer interactions where applicable.
3. Record unresolved risks and their owners. Redact credentials, seeds,
   bearer tokens, decrypted backups and private key material from evidence.
   Follow [the reporting policy](../SECURITY.md) for security issues.
