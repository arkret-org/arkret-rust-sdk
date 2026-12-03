# arkret-rate-limit

Capacity-bounded, framework-independent in-memory token-bucket and fixed-window
rate-limit mechanisms shared by Arkret services.

This crate has no protocol-model, runtime, HTTP framework, or storage
dependencies. Services supply their own semantic keys, quotas, persistence,
and error mapping.

`MemoryFixedWindowRateLimiter` accepts per-key quotas and window durations.
When a key is checked, its current configuration determines whether its
existing window has elapsed. The key cap also limits retained counters.

`MemoryUniformWindowRateLimiter` accepts weighted batches with a quota for
each key and one shared window duration. Each key's first successful charge
starts its window. The next check removes expired keys in insertion order,
and the capacity limit evicts the oldest active key when necessary. A rejected
batch leaves every active quota available at its previous value.
