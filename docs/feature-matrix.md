# Feature matrix

The [facade manifest](../crates/sdk/Cargo.toml) defines feature forwarding.
The default feature list is empty. The facade still includes protocol data,
identity checks, canonicalization, signature and selected crypto primitives.

| Facade feature | Enabled surface |
| --- | --- |
| `client` | HTTP bindings plus contact, Realm actor and submission extensions |
| `tls-rustls` | Client with Rustls support |
| `server` | Framework-independent `arkret-server` contracts including Applet support |
| `mls` | Group processing, roster authority and content history |
| `content-history` | Content history and backup helpers |
| `native-backup` | Native identity backup, content history and Realm actor support |
| `blob-aead`, `file-transfer`, `call-recording` | Blob encryption and selected transfer or recording helpers |
| `signer` | Signing support in `arkret-signatures` |
| `extension-agent`, `extension-applet`, `extension-signal` | Agent, Applet and Signal policy extensions |
| `extension-call` | MLS, recording and call support |
| `extension-contact`, `extension-realm-actor`, `extension-submission` | Identity verification extensions |
| `keystore-linux`, `keystore-macos`, `keystore-windows` | Native storage for the matching platform |
| `mls-test-utils` | Internal test fixtures only |

For direct dependencies inspect the relevant package manifest. In
particular, `arkret-crypto` exposes `account-data`, `aead`, `backup`,
`blob-aead`, `content-history`, `hpke`, `identity-root`, `secret-share` and
`sframe`. Model packages can offer `openapi` independently of the facade.

A compiled feature says which code is available. Establish a service's
profile support from its verified description, required operations and
conformance evidence. See [Conformance certification](conformance-certification.md).
