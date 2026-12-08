# AUTH-01 / CORE-03 — Checked operation-intent documents

This increment implements the exact operation request envelope in
[Phase 0 persistence section 4](../phase-0/04-persistence.md) as immutable Rust
contract data. No live approval, signing, publishing, or database mutation is
introduced.

- `ValidatedOperationIntent::from_json` and `from_value` validate the closed
  v1 envelope, required nullable fields, canonical IDs and digests, safe53
  attempt/time bounds, and sign/publish target distinctions.
- `from_persisted` rejects noncanonical bytes and a mismatched expected
  operation-intent digest rather than silently normalizing a stored record.
- `check_signing_step` reconstructs the selected transform from the retained
  plan and caller-supplied mapped parent, checks the plan window and exact
  digest, and rejects reuse entries as signer requests.
- `check_publication` checks the exact validated publication envelope and its
  signing-plan digest and creation window.
- `check_retry_sequence` checks the next counter, stable job/plan/kind/step,
  distinct intent ID and nondecreasing request time. It does not decide
  whether a previous attempt was conclusive or a retry is authorized.

Two independent digest vectors (Python sorted compact JSON and hashlib
SHA-256 with the accepted domain prefix) and negative Rust integration tests
cover representation, canonical storage bytes, exact plan/transform/publication
linkage, time boundaries, reuse and retry identity. No schema migration,
digest domain change or new dependency is required.

Remaining gates: authenticated local actor and admission, immutable approval
record and revocation lookup, actual parent/pin ownership, fresh time and policy
checks, transactional intent/audit/claim storage and completion/reconciliation
validation. A parsed request, matching digest or checked retry counter is not
an execution capability. Existing storage profiles remain unchanged and
paused; no operational signer or publication path is enabled.
