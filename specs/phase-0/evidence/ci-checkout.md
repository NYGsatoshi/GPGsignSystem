# CI checkout correction — 2026-12-03

The first hosted [Phase 0 workflow run](https://github.com/NYGsatoshi/GPGsignSystem/actions/runs/47060684392)
on commit `9bf3e69c6b767d1b402488cb5b485046dac48ae6cf63a3ee3df0b3949a6457aa`
failed in `actions/checkout` on both Ubuntu and Windows. No contract test ran
in that attempt. Git reported that it could not find the supplied 64-hex remote
ref. Local contract validation had passed; that result did not qualify checkout.

## Cause and reproduction

The repository uses SHA-256 Git objects. The pinned checkout action initializes
a new repository using plain `git init`, whose default object format is SHA-1
unless configured otherwise. Its exact 64-hex fetch then failed in that store.

Using Git 2.56.1 and isolated temporary bare repositories, the same read-only
fetch of the published commit produced:

| Initial object format | Exact-OID fetch result |
|---|---|
| SHA-1 | Exit 128: could not find the 64-hex remote ref |
| SHA-256 via `GIT_DEFAULT_HASH=sha256` | Exit 0; fetched the exact commit |

The experiments fetched only the public project repository, created no remote
ref and used no signing key. The fetch target remained the immutable commit OID.

## Correction and constraints

The checkout step now sets `GIT_DEFAULT_HASH=sha256` only for that step. It
retains the workflow-context ref and exact event commit, read-only permissions
and `persist-credentials: false`. A following check requires both a SHA-256
store and `HEAD == github.sha`; a different checkout fails the job.

Do not set the pinned action's explicit `ref` input to a 64-hex OID: its
input helper only recognizes a 40-hex explicit SHA and would otherwise treat
the value as an unqualified branch/tag. Leaving the default workflow context
preserves its separate ref and commit fields.

This corrects the repository's contract CI. It does not add SHA-256 signing
support to the product's approved v1 capability or qualify runtime Git adapters.
The follow-up commit's hosted run must complete before hosted CI success is
claimed; the initial failed run remains visible as evidence.

## Primary references

- [Git initialization formats and GIT_DEFAULT_HASH](https://git-scm.com/docs/git-init)
- [Pinned checkout input helper](https://github.com/actions/checkout/blob/34e114876b0b11c390a56381ad16ebd13914f8d5/src/input-helper.ts)
- [Pinned checkout Git invocation](https://github.com/actions/checkout/blob/34e114876b0b11c390a56381ad16ebd13914f8d5/src/git-command-manager.ts)
