# ADR-0005 — Validate immutable configuration and policy before activation

Status: accepted implementation refinement, 2026-12-03. Version: 0.3.0 development.
Authority: the owner's instruction to continue implementation with the approved
recommendations and Rust core.

## Context

CORE-03 deliberately permits only paused, unconfigured state. Activating a file
or accepting a policy digest before validating the corresponding documents,
registrations, capabilities and authorization would bypass the accepted
configuration and approval contracts. Pure document validation is a useful
independent increment while signing, endpoint admission and authenticated IPC
remain incomplete.

The Python reference covers normalization and effective-policy documents, but
independent implementation exposed gaps in its cross-field checks. In particular,
some checks applied only to a repository's default profile or compared an
effective budget with the wrong scope. Its regex-based schema checks also did
not always exclude a terminal newline. Passing that implementation is not a
reason to reproduce a contradiction of the normative grammar or hard bounds.

## Decisions

1. Add `gpgsign-config` as a sixth Rust workspace crate. Construct immutable
   `ValidatedConfiguration` and `ValidatedEffectivePolicy` values only through
   strict parsing, complete shape checks and semantic checks. Expose read-only
   document, canonical-byte and typed-digest accessors. A validated document
   grants no operational authority.
2. Implement the JSON portion of C-01 first, with a 1 MiB input limit and the
   existing strict canonical parser's depth and scalar rules. Do not install a
   permissive YAML fallback. Restricted YAML remains an explicit incomplete
   requirement; this increment does not claim full C-01 acceptance.
3. Validate before normalization, normalize the published defaults and lexical
   forms, validate again, and cap the resulting canonical configuration at
   1 MiB. Keep arrays ordered and inheritable policy fields absent when omitted.
   The schema-required `global.mode` must be supplied even though the design
   table recommends `ManualApproval` as its initial value.
4. Validate policy documents against the complete accepted wire shape and
   mode/gate, enrollment-claim, hard-denial, capability and limit invariants.
   Do not derive policies from file aliases. A resolver needs trusted immutable
   registrations, ordered revision scopes and a specified binding-override
   input; a UUID or boolean supplied by a caller is not that evidence.
5. Fix the reference checks and add independent regressions for global budgets
   with no repositories, repository-local total budgets, selected primary and
   subkey fingerprints, branch override identities and author requirements,
   exact alias/fingerprint forms and person control characters. Check protected
   default/base namespaces under the same case comparison used for collisions.
   Keep published schemas, valid canonical fixtures and digest domains unchanged.
6. Pin branch-comparison full case folding to Unicode 15.0.0, matching the
   Python 3.12 reference. Use the official `CaseFolding.txt` common and full
   mappings, leave unlisted scalars unchanged and exclude Turkic/simple-only
   alternatives. Do not substitute lowercasing or Unicode normalization. Keep
   the original branch bytes in normalized configuration and captured suffixes.
7. Vendor the pinned Unicode data and upstream license with provenance, a
   deterministic generator and an exhaustive scalar comparison. Add no external
   Cargo dependency or build-time network access for this comparator. Bound
   route collections and graph work without materializing a dense graph.
8. Add offline CLI validation and normalization commands with redacted errors
   and explicit false authority/verification flags. Do not add live database
   activation, resume, enrollment, approval, signing or publication commands.
   Existing paused/unconfigured storage admission remains intact.

## Consequences

The next trusted host can consume canonical configuration and policy documents
without accepting arbitrary caller-provided digests as validated data. It still
must establish endpoint identity, key availability, enrollment, effective scope,
current revisions and authorized peers before committing activation or dispatch.
The policy validator checks claims for internal consistency; it does not prove
that their UUID revisions exist or that automatic operation was consented to.

The admitted lexical mapping language stays exact refs or one terminal capture.
Case folding is conservative conflict analysis, not a claim about filesystem
case rules or actual Git-host identity. Upgrading the pinned Unicode rules is a
deliberate compatibility change requiring new review and vectors. Runtime
discovery must recheck concrete captures and the global binding registry.

No key is loaded or signed with in this increment. The Rust core, external
GnuPG/Pinentry custody, explicit DCO consent and Avalonia client decisions remain
unchanged. AUTH-01, CORE-01 and CORE-03 remain incomplete work packages.

See the [implementation guide](../implementation/auth-01.md),
[dependency and Unicode review](../implementation/auth-01-dependencies.md) and
[validation record](../implementation/auth-01-validation.md).
