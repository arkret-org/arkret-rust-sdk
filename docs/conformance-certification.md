# Conformance evidence and signed claims

Unit and integration tests validate SDK behavior for the selected build. They
do not by themselves certify an implementation profile or establish a release's
complete SDK support claim. A registered fixture is an execution obligation;
loading it, checking its schema, or passing a diagnostic model does not prove
that the production consumer executed every required case.

Development checks include:

```sh
cargo test -p arkret
cargo test -p arkret --no-default-features
cargo test -p arkret --all-features
```

Record the actual target, features, configuration, immutable source revision,
artifact digest, executed case IDs, assertions and natural result for each run.
Only credit the scope exercised by those results.

## Applicable profile coverage

Use the pinned specification's `profiles/conformance-profiles.json` and
`registry/vector-registry.json`. Compute the profile's transitive inherited
fixture requirements before combining universal vectors, direct profile
selectors, explicitly claimed vector groups and fixture-selected vectors.
Deduplicate the resulting set. Unknown or unmapped required suites fail closed.
An internal audit across all named suites has a different scope from an
individual profile claim.

## SDK claim contract

The normative contract is `conformance-profiles.md` section 23 and its canonical
`sdk_conformance_contract`. The release checks run in
`crates/signatures/tests/sdk_claim_contract.rs` with test-only helpers in `tests/sdk_conformance/`.

1. Load `SdkConformanceContract::from_value` with the pinned contract and active
   vector IDs. Retain its canonical digest.
2. Review every applicable clause and bind immutable evidence to the exact
   specification revision and SDK artifact. For `pass` or `fail`, supply at
   least one evidence item. Each item's kind must belong to the clause's
   `required_evidence` acceptable set; the list does not require every allowed
   type. A permitted code or API audit can be used independently of vector
   evidence when the contract allows it.
3. When choosing `vector_result`, record the actual executed results. Its
   `covers_vectors` union must remain within the clause's expanded vector set
   and cover all decision-point vectors. Review the canonical fixture carriers
   and conjunctive `required_case_refs` against those results before claiming
   coverage. `vector_result_evidence` constructs vector metadata from the
   contract; it neither runs cases nor validates the referenced result bytes.
4. Construct `SdkConformanceClaim` with the artifact URI and digest, exact spec
   revision, contract digest, issue time, issuer and clause verdicts. Include
   the complete signed build inventory where required. `not_applicable` needs
   a machine-readable rationale, rather than an omitted clause.
5. Sign `signing_bytes()` with the authorized issuer's key. It returns the
   domain-separated JCS transcript without the top-level proof. Bind
   `proof.kid` to `issuer.verification_method`.
6. Resolve the immutable artifact and evidence, verify their digests and
   provenance, and call `validate_against_contract` with independently trusted
   artifact and specification expectations. Its verification callback must
   check the issuer's current authorization and the real signature. A callback
   returning a constant is suitable only for isolated structural unit tests.

The APIs check claim structure, contract evidence coverage, bindings and the
signature callback result. Callers remain responsible for applicability,
evidence authenticity, per-case execution and authorized key resolution. A
validator's own passing tests or an internal `complete_suite_claim` boolean
cannot replace the signed, artifact-bound claim and its production evidence.
