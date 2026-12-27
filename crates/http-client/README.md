# arkret-http-client

HTTP client bindings for Arkret v1 service endpoints, including safe request
construction, standard headers, error envelope preservation and transient retry
backoff.

## Native TLS and response encoding

With `tls-rustls`, decode a PEM bundle with `tls_certificates_from_pem` or
pass owned DER certificates as `Vec<TlsCertificate>`. Use `tls_certs_only`
to replace the platform roots or `tls_certs_merge` to add to them. Select one
policy per client. Both work with `require_pq_hybrid_tls()`, which restricts
negotiation to TLS 1.3 and `X25519MLKEM768`. Without an explicit root policy,
the client honors `SSL_CERT_FILE` when set.

The native client disables automatic decompression. For non-streaming JSON
operations, any visible `Content-Encoding` header on a request or response
is a protocol error, including on retryable responses. Browser Fetch controls
negotiation and which response headers are visible to Wasm.

## Automatic retries

Native clients send once by default. To enable retries for an account client,
use `Client::builder(url).retry_identity(actor, destination).retry(RetryConfig::standard(5))`
with an authenticated `ActorId` and the verified target service DID. An accepted
own-Station session or a service, managed-device or Realm-control signer
supplies that identity directly. Without both coordinates the SDK sends once.
Changing the base URL clears the explicit binding. Browser clients send once.

The first send does not spend a retry. Within one process, all clients share
at most five resends in any rolling 300 seconds for each actor, service DID and
registered operation. Resource IDs, query strings and credential rotation do
not reset that count. A full window returns `Error::RetryBudgetExhausted`.
A registry prohibition takes precedence over any idempotency header. Injected
HTTP transports must disable their own retries to avoid independent resends.
