# Release Readiness

Current target: active Arkret v1 SDK `0.3.x` development line. Workspace crate
versions remain `0.3.0` until an explicit release cut.

Use the tracked workspace `Cargo.lock` for locked builds. Package verification
excludes that lockfile from the published archives and compiles the normalized
packages. Set `CARGO_TARGET_DIR` to a fresh directory for each packaging run,
as in CI. Cargo can otherwise reuse a prior local registry entry for the same
crate version after its source has changed.

This repository is ready for a local `0.3.x` release-candidate cut only when
these gates pass:

- `cargo +nightly fmt --all -- --check`
- `cargo check -p arkret`
- `cargo check --no-default-features`
- `cargo check --no-default-features --features client`
- `cargo check --no-default-features --features server`
- `cargo check --no-default-features --features mls`
- `cargo check --all-features`
- `cargo clippy --all-features --all-targets -- -D warnings`
- `cargo test --all-features`
- `python tools/check-publish-order.py`
- `cargo package --workspace --exclude arkret-schema-conformance --exclude arkret-test-kit --exclude-lockfile --locked`
- `cargo doc --no-deps --all-features --workspace`
- `cargo deny --config .deny.toml check`
- `cargo run -p arkret-schema-conformance --example spec_drift_report`
- Public Rust API changes follow the current Spec during unpublished
  development. Adjacent commits are not a release compatibility baseline.
  Coordinated consumer compatibility requires an explicitly dispatched exact
  manifest gate; a future release cut must use its actual published release
  as the semver baseline.
- `cargo tarpaulin --config tarpaulin.toml --out Xml` uploads coverage to
  Codecov without a hard threshold.
- README and crate docs clearly state the local security-review packet and
  current interoperability evidence status.
- Local encryption helpers use authenticated encryption and no insecure placeholder encryption remains.
- Mobile bindings stay unpublished until the runtime-facing FFI and callback
  contracts have real downstream consumers and release commitments.
- Basic interoperability smoke is recorded under `docs/` for `coland`,
  `floria`, `chime`, and federation endpoints.
- The `cargo audit` ignore is a tracked upstream-dependency exception:
  `libcrux-chacha20poly1305` is present only through hpke-rs's optional
  libcrux backend while the SDK enables the RustCrypto HPKE backend.
- This local readiness workflow does not publish crates, create GitHub
  releases, or require release tags.

Security notes for the `0.3.x` development line:

- Back production MLS state with a platform key store and durable crypto store implementation.
- Run protocol conformance tests against at least one real server implementation.
