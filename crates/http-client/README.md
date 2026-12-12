# arkret-http-client

HTTP client bindings for Arkret v1 service endpoints, including safe request
construction, standard headers, error envelope preservation and transient retry
backoff.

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
