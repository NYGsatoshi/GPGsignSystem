# CORE-02 — bounded native public-only verification

This diagnostic increment delegates cryptographic verification to a locally
selected GnuPG executable. It is not a signer, an authorization token, an
authenticated registry, or a complete Git-commit verifier.

The host provides a previously approved executable digest and an absolute
private scratch directory. The existing executable identity and bounded
process-tree runner are shared with the Git engine. The public export must
match a supplied SHA-256 digest and contain only a single primary group of
definite-length public OpenPGP packet types. Secret key/subkey packet tags,
compressed/encrypted containers, extra primary groups and malformed or
indeterminate packet lengths are rejected before the bytes are copied. This
is a structural guard, not a general OpenPGP certificate implementation.

Every operation creates a fresh private home. It writes only the admitted
binary public export, exact detached binary signature and exact payload. The
command has no caller-chosen flags, shell, inherited keyring, agent startup
or automatic network key retrieval. It lists the selected key using the
same public export, checks the exact configured fingerprints and key
lifetime/capabilities, and then performs detached verification. The GnuPG
exit status and one complete NEWSIG / GOODSIG / VALIDSIG sequence must agree
with the full primary and signing fingerprints. Weak digests, non-binary or
non-v4 signature classes, invalid/expired/revoked/unknown status and multiple
signatures fail closed. The observed signature time is checked against the
caller-supplied trusted time; the actual GnuPG clock is not overridden.

The returned evidence binds the raw SHA-256 digests of the payload,
signature, public export and executable. It is not an existing canonical
verification-record contract and cannot grant signing or publication
authority. The selected algorithms are a conservative metadata profile,
not a qualification of every key size/curve/library combination. The
application still needs Git signed-object extraction and verification,
policy and actor authentication, provider/key lifecycle and freshness,
Windows DACL and helper/DLL qualification, and a durable approval fence.
Same-user interference and an untrusted OS remain outside this boundary.

The native diagnostic uses a disposable fixture generated with GnuPG 2.4.7
on December 3, 2026 (UTC). The committed
[fixture](../../crates/gpgsign-git/tests/fixtures/openpgp-detached-v1.json)
contains a synthetic public export, one detached signature and its public
message, not private key material. The temporary generation keyring was
removed. The runner tool is discovered explicitly by
[the test driver](../../tools/check_native_openpgp.py); its exact digest and
version are printed, and the mandatory CI step fails if no native test
runs. This is diagnostic compatibility testing, not qualification of the
Phase 0 production provider pin. The native case also rejects modified
payload, wrong signer and concatenated signature packets.

The binary packet input is deliberately narrow; Git armored-signature
extraction, real signing, Pinentry, and remote transport are future work.
References:
[GnuPG status format](https://github.com/gpg/gnupg/blob/master/doc/DETAILS)
and [GnuPG manual](https://gnupg.org/documentation/manuals/gnupg/).

## Windows keyring argument compatibility

The native diagnostic on Git for Windows GnuPG 2.4.9 returned exit 2
and "invalid key resource URL" for both drive-letter backslash and
forward-slash absolute keyring arguments. See
[push diagnostic](https://github.com/NYGsatoshi/GPGsignSystem/actions/runs/47225748476)
and [PR diagnostic](https://github.com/NYGsatoshi/GPGsignSystem/actions/runs/47225758920).
The adapter now uses the fixed basename `public.gpg` with
`--no-default-keyring` and the same explicitly selected private
`--homedir`. The [GnuPG 2.4 manual](https://www.gnupg.org/documentation/manuals/gnupg24/gpg.1.html)
specifies that a keyring name without a slash is resolved inside the home.
The detached signature and payload also use fixed filenames in the selected
private working directory. No user-provided relative filenames, additional
keyrings, inherited configuration or process flags are accepted. The
fixture-only Windows probe requires a successful home-relative lookup
with the expected full fingerprints; the native Rust cryptographic test
remains mandatory.

The first basename-only correction still failed on the MSYS build: its
diagnostic resolved the Win32 home argument as a path beneath `/tmp`.
See [second diagnostic run](https://github.com/NYGsatoshi/GPGsignSystem/actions/runs/47343360454).
The next correction sets the child's OS working directory to the validated
private home and explicitly passes the fixed `--homedir .` and
`--keyring public.gpg`. No user-supplied path is interpolated into these
arguments. The mandatory probe now exercises this exact combination; earlier
variants remain diagnostic comparisons. A local GnuPG 2.4.7 invocation in a
disposable directory containing spaces successfully listed both fingerprints
and verified the existing public-only signature with this form.

A separate Ubuntu read-engine run on the basename-only revision failed once
when reopening the managed store immediately after dropping its owner. The
same PR-preview test passed. On Unix an inherited duplicate of a locked file
description can defer close-based lock release. The store now explicitly
unlocks on normal owner drop (the OS close remains the fallback); a deterministic
Unix test retains a duplicate file handle to exercise this behavior. This is
a targeted mitigation of that failure mode, not proof of the intermittent
runner failure's cause. Exclusive acquisition is unchanged.
