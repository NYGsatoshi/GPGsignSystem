# CORE-02 — exact signed Git commit verification

This increment adds a diagnostic `GitEngine::verify_signed_commit` operation
over a managed SHA-1 store. The caller selects the expected unsigned preflight
object and resulting signed object by exact full OIDs, the resolved policy
and the pinned public keyring. This API does not prove that these inputs came
from an authorized plan or authorize any signing or publication.

Both object bodies are independently rehashed using the existing isolated
Git read engine and parsed under its existing resource and raw-header rules.
Both must have exactly one parent, the preflight must be unsigned, and the
signed object must have a single final OpenPGP `gpgsig` header. The exact
header span alone is excluded from the signed object's bytes. The original
blank separator, tree, parent, identity headers and all message bytes must
match the exact preflight bytes, including CRLF, UTF-8 and final newlines.
No commit text is normalized or interpreted as commands. The selected parent
must exist as a valid commit, and the selected tree and local descendants
are verified by the existing bounded tree walk; this is not whole-history
verification and gitlinks remain opaque.

The narrow armor profile supports a single PGP SIGNATURE block, an empty
separator line, optional bounded printable Version/Comment headers, canonical
base64, LF lines and an optional structurally valid CRC24 footer. As explained
in [RFC 9580 section 6.1](https://www.rfc-editor.org/rfc/rfc9580.html#section-6.1),
CRC24 is not integrity evidence. Its numeric value is not used as a gate;
the actual binary signature must pass GnuPG cryptographic verification.
Unknown armor headers, extra blocks, malformed base64, malformed packet
framing and more than one signature packet are rejected. This is an explicitly
limited Git signature profile, not a general RFC 9580 parser.

The [existing public-only native adapter](openpgp-verification-adapter.md)
verifies the decoded binary signature against the exact unsigned bytes.
Successful evidence binds the signed/unsigned/tree/parent OIDs, configuration
and effective-policy digests, raw resolution-context SHA-256, and the
detached signature evidence (payload, signature, public keyring and executable
digests and exact fingerprints). The result has no public constructor or
deserialization API. It is not the canonical successful verification record:
that record requires a live approved signing plan, an authenticated verifier
profile and full ordered source-to-signed mapping. No field asserting
plan authorization, publication permission or source transformation is
manufactured from caller-selected OIDs.

## Independent fixture and mandatory native CI

The [fixture](../../crates/gpgsign-git/tests/fixtures/openpgp-git-commit-v1.json)
contains three real synthetic Git signed/unsigned commit pairs generated
with Git 2.47.3 and GnuPG 2.4.7 in disposable isolated directories, on
December 4, 2026 UTC. Upstream `git verify-commit --raw --verbose` in a
separate public-only keyring returned the identical preflight bytes and
the exact primary and signing-subkey fingerprints for all three. The
fixture records independently calculated SHA-1 object IDs and SHA-256
payload/signature/public export digests. The temporary keyring containing
synthetic private keys was removed. No personal keys, credentials, or
working repository are involved.

The existing mandatory native test driver now explicitly runs both the
detached-signature case and the signed-commit case on each OS. The new
case writes only synthetic objects to a new isolated store, verifies all
three pairs, rejects a different preflight, and rejects a changed pair
that has internally consistent object IDs and metadata but a bad signature.
This does not qualify the production provider versions, authenticated
enrollment, signing, durable approval or publication.
