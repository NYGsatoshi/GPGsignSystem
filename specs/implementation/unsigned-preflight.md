# CORE-02: diagnostic unsigned initial-entry preflight

This increment implements the unsigned part of the reconstruction contract
in [Phase 0 Git execution, section 5](../phase-0/05-git-execution.md).

- `GitEngine::preflight_initial_entry` checks the active initial-binding plan
  and resolved policy using the same claim-validation path as plan verification.
  It checks all observed source commits and their tree closure, including the
  unselected suffix, before construction.
- A private typed operation adds exactly the six Git author/committer
  environment fields and invokes `commit-tree TREE -p PARENT --no-gpg-sign -F -`
  in the isolated managed store. No inherited identity, signer, external
  transport, arbitrary options or shell is admitted.
- The output object is re-read and rehashed. Its entire unsigned byte sequence
  must equal the transform, including metadata, parent and complete message.
  The strict parser and existing transform comparison must also agree. The
  operation checks that the ref inventory is unchanged.
- Non-UTF-8 identities/messages, embedded NUL messages and unsupported author
  date representations are denied; any Git normalization is a mismatch.
  The message, commit, cumulative object, store and operation limits still
  apply. This does not establish a physical filesystem quota.
- The returned OID is diagnostic only. No approval, secret-key operation,
  retention pin or publication is created. The object can be collected by GC;
  an interrupted or rejected construction may leave an unreachable object.
  Only the first initial entry is supported, not continuation output creation.

## Qualification

The real-Git integration test constructs each independent fixture's exact
unsigned object from its plan, before the expected object exists. It checks
message preservation, exact replay, wrong policy/source/suffix, expired plan
and unchanged heads and recovery pins. The existing mandatory native batch
test also uses the newly constructed unsigned object as the payload for
verification against a previously generated public signature fixture.

The fixture signature is not a new signature created by this code. Fresh
synthetic signing is covered separately by the test-only
[disposable-key qualification](disposable-signing-qualification.md).
Operational signing, durable signing intents, authenticated
host/time/key admission, production quota qualification, and publication remain
separate work. The normal workspace and mandatory native gates must qualify
the new code on Windows and Ubuntu before merge. No dependency or contract
migration change is required.
