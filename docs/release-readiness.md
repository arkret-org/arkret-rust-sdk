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

- `cargo +nightly fmt --manifest-path Cargo.toml --all -- --check`
- `cargo check -p arkret`
- `cargo check -p arkret --no-default-features`
- `cargo check -p arkret --no-default-features --features client`
- `cargo check -p arkret --no-default-features --features server`
- `cargo check -p arkret --no-default-features --features mls`
- `cargo check --all-features`
- `cargo clippy --all-features --all-targets -- -D warnings`
- `cargo test --all-features`
- `cargo xtask check-publish-order`
- `cargo package --workspace --exclude xtask --exclude arkret-schema-conformance --exclude arkret-test-kit --exclude arkret-reference-validator --exclude-lockfile --locked`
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
- README and crate docs clearly state the security review scope and
  current interoperability evidence status.
- Local encryption helpers use authenticated encryption and no insecure placeholder encryption remains.
- Record the exact consumer commits and interoperability results for
  applicable Station, directory, blob and federation integrations.
- Review the resolved graph and document any advisory exceptions with
  the owning dependency, affected targets and expiry criteria.
- This local readiness workflow does not publish crates, create GitHub
  releases, or require release tags.

Security notes for the `0.3.x` development line:

- Back production MLS state with a platform key store and durable crypto store implementation.
- Run protocol conformance tests against at least one real server implementation.
