# Sync best practices

`arkret-http-client` handles requests, subscription frames and retry hints.
Garth provides `garth::run::AccountRunner` for account synchronization.
Integrate it with an application-owned transport and persistence boundary.

1. Bind each continuation to its authenticated account, device and filter.
   Forward the opaque cursor unchanged. Never infer a stream position from it.
2. Validate incoming frames before applying changes. Commit accepted state
   and its continuation together so a restart cannot skip uncommitted work.
3. On a transient error, honor the server retry floor and the local retry
   budget. On cursor invalidation, follow the recovery flow for that operation.
4. Separate UI ordering and acknowledgement from durable progress. Cancellation
   alone cannot tell the caller whether a remote write was applied.
