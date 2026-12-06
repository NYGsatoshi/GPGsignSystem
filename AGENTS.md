# Agent implementation and contribution rules

Read README.md, specs/README.md, the accepted ADR and applicable normative
specifications before modifying the project. Rust is authoritative for core,
daemon, CLI and security decisions. Avalonia is a non-secret client.
Do not invent implementation status or claim acceptance without evidence.

- Work in scoped branches and reviewable changes; use AgentFix/, AgentSecurity/,
  AgentFeature/, AgentRefactor/, AgentDocs/, AgentTest/ or AgentChore/ when
  the repository owner has enrolled those routes in a signing gateway.
- Once a gateway is operational, write only the assigned source branch;
  never directly change its signed destination. PR heads must be the verified
  publication branch when that workflow applies.
- Do not rewrite published agent history without explicit authorization.
- Preserve each scoped implementation PR as its own review and merge record.
  When the owner has authorized merging, squash-merge each individually after
  exact-head and target-base checks pass; verify the resulting Main tree and
  post-merge CI. Do not replace several PRs with an aggregate integration PR
  and close the constituent PRs instead of merging them.
- Use separate validation branches where needed; do not assume validation
  authorizes publication. Never fabricate GPG signatures or DCO attestations.
- Never access or copy personal signing keys, request a passphrase in chat,
  store secrets in configuration, or execute untrusted repository code inside
  the signing daemon. Use disposable test keys and isolated fixtures.
- Do not disable acceptance checks, relax invariants, use unconditional force
  pushes, auto-merge, or bypass approval for convenience.
- Keep docs, code comments, tests and PR descriptions in English. Explain
  design deviations and record ADRs for changes to accepted decisions.
- Report exact revision, commands, environment, tests run and outcomes;
  disclose untested paths, blockers and failed checks.

The gateway itself is not implemented at this baseline. Do not assume these
branch routes already exist or claim local signing is available.
