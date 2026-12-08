# CORE-02: disposable-key signing qualification

This increment adds a mandatory Rust integration test for fresh synthetic
signing. It exercises the existing unsigned preflight and verification APIs
with a signature created during that test. The signing helper exists only
under `crates/gpgsign-git/tests`; the library and CLI expose no signer.

## Owned test boundary

The test creates its own temporary GnuPG home and asks the explicitly selected
GnuPG installation to generate a disposable Ed25519 certification primary and
signing subkey. It accepts no existing key home and never exports or reads
private-key bytes. Only public fingerprints and a public export are passed to
the policy and verification APIs. Unprotected synthetic keys are limited to
this fixture, as permitted by [the signing specification](../04-security-signing.md).

The signing helper's commands use fixed argument forms, a cleared environment,
owned working directories, bounded input/output and process deadlines. The test
driver pins both GnuPG and its adjacent `gpgconf` executable by their observed
SHA-256 digests.

Before key generation and each signing invocation, the helper compares
`gpgconf --list-dirs homedir` with `gpgconf --homedir . --list-dirs homedir`
under the same isolated environment and owned working directory. Both bounded,
unescaped UTF-8 directory values must be nonempty, contain no control
characters, and match exactly after removing the line terminator. Named queries
return unescaped paths, so literal percent signs remain path data. The explicit
dot anchors the reference to the owned directory. Comparing the provider's own
path representations avoids interpreting Git-for-Windows MSYS paths with Windows
filesystem APIs.

On Windows, the helper retains its Job Object while awaiting the command
leader, then terminates remaining job members and waits for the job to become
empty. The command's own exit status remains the result. This prevents a
long-lived fixture agent from consuming the deadline after the command exits.
The bounded stdout/stderr drains remain concurrent, and the same 30-second
deadline covers this sequence. Unix process-group handling is unchanged.

Final cleanup invokes `gpgconf --homedir . --kill all` from that owned directory,
including after a failed home-selection check; it never targets
the user's default agent. Explicit successful cleanup is checked, with bounded
best-effort fallback cleanup on failure. This does not qualify production
Pinentry, user key custody, or behavior after abrupt process termination.

## Runtime path exercised

The test uses the independently recorded unsigned commit fixtures for messages
with no final LF, CRLF with header-like text, and Unicode with multiple final
LFs. For each case it:

1. Creates synthetic source/base objects and a plan containing the newly
   generated public primary and signing-subkey fingerprints.
2. Calls `GitEngine::preflight_initial_entry`, which must complete its exact
   byte verification before the helper invokes synthetic signing.
3. Invokes Git `commit-tree` with the exact full signing-subkey selector and
   the same planned tree, parent, identity, timestamp and message.
4. Checks the unsigned OID and bytes against the independent fixture, then uses
   a separate public-only verifier and the actual Rust signed-commit and
   plan-verification APIs to check the fresh signed object.
5. Checks metadata, payload, fingerprints and unchanged repository refs.

Focused negative checks cover a wrong signer profile, modified signed payload,
preflight denial before a signing invocation, and a nonexistent exact subkey.
Signed OIDs are not required to repeat across signing attempts; the independent
unsigned bytes remain the exact comparison target.

## Mandatory execution and limits

`tools/check_native_openpgp.py` explicitly runs
`native_disposable_signing_roundtrip` alongside the existing 12 native cases.
Missing tools, a failed process, a zero-test filter match or an ignored test
fail the driver. Each case must report one active successful test. The normal
workspace suite compiles this ignored native case; the mandatory native step
executes it on Windows and Ubuntu.

The hosted exact-head and Main-based preview jobs must pass before merge,
followed by the resulting Main jobs. Local compilation or signing results are
not implied by source review or Python driver validation. Exact revisions,
tool versions, results and any failed attempts are recorded in the PR.

This test does not add an operational signing adapter. A runtime signer still
needs authenticated admission and approval, a committed per-commit intent,
the final dispatch fence, retention and reconciliation, as required by
[the persistence contract](../phase-0/04-persistence.md). Publication remains
separate work. No dependency, schema or accepted security decision changes.

## Primary tool references

- [GnuPG key management](https://www.gnupg.org/documentation/manuals/gnupg/OpenPGP-Key-Management.html)
- [GnuPG 2.4 gpgconf options](https://www.gnupg.org/documentation/manuals/gnupg24/gpgconf.1.html)
