# 04 — Security and signing

## 1. Threat model and key lifecycle

A remote writer, repository contents, commit metadata, ref names, event payloads,
and AI-generated instructions are untrusted. The daemon, local user authorization
channel, managed configuration, trusted Git/GnuPG binaries and selected signing
provider form the trust boundary. The OS, provider and authenticated local user
are assumed trustworthy; arbitrary code execution as the user or administrator,
a compromised OS or signer, or physical memory compromise cannot be fully
mitigated by this service. Auto-signing necessarily authorizes a bounded class
of inputs and is unsuitable for an untrusted writer with broad source access.

Rust is the owner-selected security-sensitive implementation language. Ownership
and deterministic destruction on normal paths permit explicit lifetime control
rather than dependence on garbage collection. They do not themselves securely
erase all copies of a secret. Use zeroize/Zeroizing and appropriate secrecy
wrappers for unavoidable application-owned secret buffers, minimize lifetime,
preallocate or avoid reallocating, avoid clones, formatting, serialization,
argv/env, logs and IPC transfer. Review FFI, cancellation and error paths.
A destructor is not guaranteed after abort, process termination or power loss;
compiler-created copies, stack/registers, swap, crash dumps, OS caches and
external processes are outside a buffer wipe's guarantee. No claim of complete
memory erasure is permitted.

The primary rule is stronger: the application MUST NOT import, load, export or
retain raw private signing keys or collect a passphrase. Delegate to GnuPG and
Pinentry or an approved provider. Store only public fingerprints, profile IDs
and non-secret metadata. Keep credentials in OS credential management or
external helpers; never put credentials in repository URLs or configuration
files. If a future adapter genuinely requires application-held secrets, it
requires separate threat review, bounded secret buffers, explicit erasure tests
and an approved design decision. Optional OS memory locking/dump restrictions
are defense-in-depth with documented platform limits, not a guarantee.
No personal/production private key, passphrase or real credential in CI or
committed test fixtures. Future signing tests may generate disposable synthetic
keys in an isolated ephemeral keyring, which must be removed after the test.

Avalonia is a thin UI; it never receives signing key material or passphrases.
GnuPG agent cache behavior is governed by the provider, not Rust memory
management. Respect user-selected TTL and key-touch/PIN requirements; do not
bypass Pinentry or silently extend cache duration. A locked/unavailable key
queues or blocks until the user acts; do not retry prompts indefinitely.
Prefer a dedicated signing subkey. Pause stops new daemon operations but does
not promise to erase or lock an external agent's cache. Any explicit cache
management must be scoped, provider-supported and separately authorized.

## 2. Provider contracts

| Format or backing | Phase |
|---|---|
| OpenPGP via trusted Git/GnuPG | MVP |
| SSH signing | P1 |
| X.509 / S/MIME | P2 |
| Hardware-backed key (OpenPGP/SSH/etc.) | P2 |
| External signing service | Future, separate trust review |

A provider exposes capabilities, profile validation, signing availability,
commit signing and machine-readable verification. Only the permitted signing
format and exact full fingerprint (including approved signing subkey / primary
relationship) may satisfy a profile. Resolve and validate the actual signer;
reject missing, ambiguous, expired or revoked signing credentials at the
relevant policy check; do not rely on a textual "good signature" or exit
code alone. Verify cryptographic signature and policy independently using a
controlled trust configuration. Provider recognition (e.g. GitHub Verified or
Partially verified) is a separate outcome, not guaranteed by local success.
Never overwrite an original signed object.

## 3. Threats and mandatory mitigations

| Threat | Control |
|---|---|
| Signing oracle via arbitrary ref creation | Explicit scope/enrollment, verified plan, trusted write isolation, manual default |
| Forged author or agent instructions | Treat as data, identity checks, no authorization via commit text |
| TOCTOU replacement | Exact OIDs, canonical plan digest, revalidation and leases |
| Destination hijack or redirect | Canonical approved endpoint, controlled transports, reauthorize changes |
| Git hooks, config, filters, external diff, submodule execution | Isolated bare repos, trusted config/environment, no checkout or recursive fetch, safe diff paths |
| Shell/argument injection | Typed argument arrays, strict ref/OID validation, no shell interpolation |
| Malicious Git helper or executable | Trusted absolute executable resolution and allowlisted helpers/protocols; no repository-controlled path/config |
| Secret leakage | External signer, OS credential helper, redaction, bounded secret lifetime, no secrets in DB/logs/IPC |
| Replay/stale approval | Exact digest, revision, expiry and persisted intent, invalidate on change |
| Resource exhaustion | Object/ref/commit/message/byte/time/parallelism budgets, backoff, queue bounds |
| Local unauthorized policy change | User-scoped file ACLs, authenticated IPC, audit; no TCP by default |
| Sync loops/collisions | Validate global mapping graph and namespace reservations |
| Remote races | Exact old OID lease; reconcile uncertain outcomes |
| Partial failure | Durable journal and managed refs; no unsafe auto-retry |
| Dependency compromise | Review lockfile, advisories, checksums, pinned release inputs, isolated test keys |
| Audit rewriting | Append-only API and hash chain; optional trusted external anchor |
| UI injection | Render commit/diff content as inert text; escape controls, no executable HTML or automatic links |

Use explicit trusted Git/GnuPG config and sanitize inherited environment including
Git config overrides, object alternates, credential/helper overrides and
executable search paths. Do not accept arbitrary source URLs, path traversal,
config includes, remote helper schemes, hooks, external commands, repository
attributes-driven helpers or source-provided signing programs. Keep Git and
GnuPG supported/patched. Display diffs without checkout, external diff, textconv
or network access; treat binary/submodule changes as inert metadata. Bound and
sanitize subprocess output before displaying or logging; no untrusted terminal
escape interpretation. Actual Git subprocess behavior must be proven by tests;
a bare repository alone is not isolation.

## 4. Runtime authorization and release

One authenticated local owner controls policy; no remote approval API in MVP.
OS peer identity alone does not prove human consent. An unrestricted agent
running as that same OS user can invoke local approval interfaces. The manual
approval trust boundary assumes agents cannot access the signer's user account,
IPC or control files; otherwise external OS/sandbox separation is required.
See the [Phase 0 IPC boundary](phase-0/03-ipc.md).
Separate credential contexts for source read and destination write where
available. Secure IPC via OS identity/ACL checks, local endpoint ownership,
bounded framed messages, protocol version and request correlation. Reject
untrusted peers and unknown operations; do not let client-supplied success
flags replace daemon verification. Prefer signed distributable updates,
explicit opt-in, and verify artifact authenticity before installation; updater
is not MVP. No default telemetry. Exported audit/diffs may contain proprietary
data and require an explicit local action. Treat logs as sensitive.

## 5. References and limits

- https://docs.rs/zeroize/latest/zeroize/ — buffer wiping and its limitations.
- https://www.gnupg.org/documentation/manuals/gnupg/Agent-Options.html — external cache behavior.
- https://git-scm.com/docs/git-verify-commit — Git commit signature verification.
- https://docs.github.com/en/authentication/managing-commit-signature-verification/about-commit-signature-verification — host verification semantics.

These are design requirements, not verified security properties of a released
application. A security review, negative tests and operational documentation
are mandatory before enabling automatic signing in production.
