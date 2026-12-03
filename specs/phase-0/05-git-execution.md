# Phase 0: Git execution and publication contract

Status: normative adapter contract. This baseline contains no production Git
runner, signer, watcher or publisher. The command forms below describe controlled
argument arrays; they are not shell snippets for operating a personal repository.
All object/ref/identity values come from a validated immutable plan or a trusted
local registration. See [02-approval-digest.md](02-approval-digest.md) and
[04-persistence.md](04-persistence.md) for plan and durable-effect boundaries.

## 1. Repository and executable trust

Create the signing object store with a qualified absolute Git executable using
init --bare and an explicitly empty template directory. Do not inherit template
hooks, clone a user's working directory, or use --shared, --reference, alternate
object stores, shallow history or partial-clone/promisor behavior. Keep managed
config, refs, object packs, hooks directory and temporary files under the
owner's application directory with restricted access. The source worktree,
.git/config and files inside a monitored commit are not configuration sources
for the signing worker.

Maintain a locally approved tool profile containing canonical Git, GnuPG and
transport executable locations, qualified versions, allowed signing profile
and transport configuration. Reject paths writable by an untrusted agent or
resolved through repository-controlled PATH entries. Configuration changes to
those profiles invalidate affected dispatch permission. A version string alone
does not prove binary authenticity or absence of vulnerabilities; packaging
must qualify and maintain the actual installation.

Inspect managed repository structure and config before use. Reject unexpected
config includes, unknown extensions, grafts, shallow markers, promisor/partial
state, alternates, replace refs or unexpected symbolic refs. Source ref fetches
must never write refs/replace, tags, default/base branches or recovery refs
chosen from untrusted text. Validate names and store snapshots in unique
application-generated private refs. Managed ref identities are data, not Git
revision expressions. A local administrator or arbitrary same-user process
can still alter this state; the trust boundary is the one in
[03-ipc.md](03-ipc.md), not a promise of protection against that principal.

Only explicitly registered local endpoints are eligible. Read operations on a
local source must use a qualified local Git transport/server invocation with
trusted executable and configuration; never run commands from that repository.
Local source/destination administrative Git configuration must be inspected
and restricted before enabling the adapter. Reject linked worktrees, unexpected
gitdir indirection, unknown ownership, symbolic destination refs and hooks that
cannot be isolated by the approved adapter. A local bare destination with
controlled config and hooks is the initial qualification target. Arbitrary
user worktree destinations are blocked until their config, hooks and locking
behavior are separately qualified. Do not interpret this restriction as a
claim that file transport automatically isolates a repository.

## 2. Process construction and environment

Spawn the trusted executable directly with an argument array and explicit cwd
outside any source worktree. Do not use a shell, git aliases, response scripts,
arbitrary Git options, command substitution, shell credential helpers, or
repository-supplied executables. Resolve endpoint/ref/OID types before building
arguments. An OID must be a full validated lowercase digest for its registered
Git object format, with no suffix operators. A ref must be fully qualified and
pass both the application rules and check-ref-format. Endpoints are registered
canonical values, never a client-provided argv fragment.

Build a minimal child environment from a documented OS allowlist. Preserve
only required OS variables and the explicitly registered user-session signer
context; construct a trusted executable search path for Git's own helpers.
Remove inherited GIT_*, GCM_*, SSH_*, loader-injection and tool-config override
variables, then set only approved per-operation values. OS-specific environment
requirements must be tested rather than handled by blindly inheriting the
parent environment. No key or passphrase is passed in argv or environment.
Author/committer metadata is public Git data but still requires validation.

Required controls include:

| Area | Required behavior |
|---|---|
| Config scopes | GIT_CONFIG_NOSYSTEM=1 and GIT_CONFIG_GLOBAL pointing to a managed empty file; managed local config only; clear inherited GIT_CONFIG_COUNT/KEY/VALUE/PARAMETERS and include paths. |
| Repository choice | Explicit --git-dir for the managed store; clear inherited GIT_DIR, GIT_WORK_TREE, GIT_COMMON_DIR, GIT_INDEX_FILE and object-directory variables. |
| Replacement graph | GIT_NO_REPLACE_OBJECTS=1 on every object/graph command; reject graft/replace state. |
| Lazy retrieval | No promisor/partial/shallow store; disable lazy fetching on commands that inspect/verify objects. |
| Hooks and maintenance | core.hooksPath points to a managed empty directory; core.fsmonitor=false; gc.auto=0 and maintenance.auto=false; no background maintenance during a job. |
| Display/process execution | No pager; color.ui=false; no external diff or textconv; sanitize terminal escapes in captured output. |
| Credentials | GIT_TERMINAL_PROMPT=0; explicitly enrolled OS/helper integration only, with a bounded prompt policy; no inherited helper chains or askpass scripts. |
| Signing | Explicit openpgp format and trusted program; expected full signing-subkey fingerprint, no inherited user.signingKey or accidental automatic signing. |
| Transport | protocol.allow=never, opt in only the selected approved transport; recursively invoked or helper schemes remain denied. |
| Push scope | push.default=nothing, push.followTags=false, push.recurseSubmodules=no; one exact destination refspec only. |
| Integrity | Fetch object checking enabled with a strict reviewed fsck policy; no ignore/skip list that hides malformed required objects. |

These controls are cumulative. Setting global-config paths does not stop Git
from reading local config; that is why the object store and local config are
managed and verified. Setting hooksPath does not constrain a remote server's
own hooks. Preventing remote repository code from running locally does not
mean bypassing server-side policy. The credential and SSH/GnuPG adapters are
explicit trusted executable exceptions, not a generic plugin facility. [G1, G2]

HTTPS requires certificate verification and an approved credential helper;
reject embedded passwords, query strings, fragments, redirects to unapproved
identities and URL rewrite rules. SSH requires a trusted client, controlled
config/known-host policy, host verification, no repository-controlled ProxyCommand
or arbitrary remote helper, and a validated host/user/path tuple. Local file
transport is enabled only for its registered path and qualified adapter. Disable
unregistered git://, http://, ext:: and unknown helper schemes. No automatic
submodule or LFS content fetch is part of the signing pipeline.

## 3. Operation allowlist

The application exposes typed operations, not a generic run_git API to clients.
Each operation has an explicit deadline, output bound and expected result type.
The concrete qualified argument form is pinned by adapter tests before use.

| Operation | Allowed Git form / validation |
|---|---|
| Check capabilities | --version; version/capability probing against a disposable managed repository. |
| Validate ref | check-ref-format on a full generated/ref-typed name; symbolic-ref --quiet for bounded local ref-kind inspection. |
| Observe refs | ls-remote --refs against one registered endpoint and bounded heads patterns; parse exact OID/ref records. |
| Snapshot fetch | fetch --no-tags --no-recurse-submodules --no-write-fetch-head with one explicit source:generated-private-ref mapping. |
| Read objects | cat-file with a full OID or bounded binary-safe batch protocol; obtain type and size before body. |
| Walk history | rev-list/merge-base constrained to validated immutable OIDs, no user revision syntax; verify each raw parent link independently. |
| Inspect tree | ls-tree with NUL-delimited output and full immutable tree OID; never follow worktree symlinks. |
| Review diff | diff-tree/diff with --no-ext-diff --no-textconv --no-color and exact OIDs; bounded NUL-delimited metadata; no automatic diff tool. |
| Reconstruct | commit-tree TREE -p PARENT --no-gpg-sign -F - for preflight; commit-tree TREE -p PARENT -SFINGERPRINT! -F - only after approval and preflight. |
| Verify | verify-commit --raw with controlled keyring/program; parse bounded machine-readable status, then inspect exact raw object. |
| Retain/reconcile refs | update-ref with explicit expected old value and no symbolic dereference, private generated names only. |
| Publish remotely | push --porcelain --no-follow-tags --recurse-submodules=no with one exact OID:destination ref and explicit lease. |
| Publish locally | Controlled update-ref transaction with exact old OID/absence; only in a qualified local bare destination. |

Do not accept --mirror, --all, --tags, -f/--force, wildcard push refspecs,
plus-prefixed refspecs, push options, user-controlled --upload-pack/--receive-pack,
checkout, apply, cherry-pick, rebase, reset, clean, archive extraction, hooks,
submodule update, filters or build commands. A leading option terminator is
used where supported, but typed input validation remains necessary. Command
allowlisting does not make a vulnerable Git binary safe; updates and negative
fixtures remain required.

## 4. Source snapshots, prefix selection and ancestry

Observe and fetch an explicit source ref to a fresh private snapshot ref. A
mismatch between observed and fetched head yields a fresh observation/replan;
never silently sign the substituted tip. Read the base, source head and all
eligible objects, validate OID/type/size, and keep their graph reachable before
persisting a plan. Missing required history blocks; do not deepen implicitly
past an approved base or infer authority from a commit message.

Distinguish observed_head from selected_head. A batch approval covers a
contiguous prefix ending at selected_head, even when observed_head is later.
The base and selection, every source commit/tree and mapped-parent context are
bound to the digest. Nothing after selected_head is signed under that approval.
Before dispatch, re-observe the source: an identical head or a verified pure
append descendant of the original observed_head may leave the exact selected
batch valid. A rebase, deletion, unrelated tip or change to required mapping
blocks/supersedes the plan. Record the latest observation; append-only commits
are new plans. No moving merge base can expand the authorized range.

A source read and destination push across repositories are not atomic. A source
can change after the last read, even if the destination lease succeeds. The
guarantee is publication of exactly the approved immutable objects under the
validated destination expectation, not instantaneous equality with a mutable
source ref. Unknown/ref movement observations cause a block or later
reconciliation; they never replace approved bytes. A stricter source-lock
requirement needs a server cooperation protocol and is outside generic Git v1.

MVP accepts one-parent commits after a fixed approved base, preserving trusted
base objects. Reject merges within the selected range, shallow/grafted graph,
unsupported Git object format or missing ancestors. The hash algorithm is part
of the OID type; no SHA-1/SHA-256 conversion or silent format inference.

## 5. Commit preflight and exact reconstruction

Read the raw source commit as bytes, parse its required header boundary and
ordered parents, and validate that the proposed transform is fully represented
in the plan. The initial supported format accepts the known single tree,
author and committer headers, one parent per selected commit, and a recognized
existing signature header preserved only in the source object. Unknown extra
headers/encodings, duplicate required headers, invalid identity bytes, embedded
NULs or ambiguous multiline metadata block the plan. Do not decode and re-encode
messages through locale or normalize line endings. Non-UTF-8 source data must
be losslessly supported end to end or rejected before signing; base64 storage
alone is not proof that Windows environment/process APIs can preserve it.

Plan author bytes, output message bytes (including approved DCO/provenance
changes), committer identity and one fixed timestamp/timezone per output commit
before approval. Parent OIDs come from the approved base or verified mapped
preceding commit. GnuPG may include its own actual signature timestamp; that
is not a reason to mutate approved Git committer fields. Retried signing is
not guaranteed to reproduce a byte-identical signature/OID. Reuse a captured,
verified signed object instead of signing again.

Run an unsigned commit-tree preflight inside the managed store, then read it
back and compare tree, parents, author, committer and complete message to the
plan. The preflight must succeed before invoking an external signer. Send the
message on stdin with -F -, never via shell-escaped -m text or a repository
file. Then create the signed commit with the exact signing subkey selector and
repeat field-by-field checks on the actual signed object. Verify the signature
and actual full fingerprint/primary-subkey relationship using controlled
machine-readable verifier output. Do not equate exit code zero or a displayed
"good signature" with satisfaction of all policy checks.

The original source signature is not copied into a changed object. Conditional
preservation is permitted only when the entire source commit, including its
parent graph and metadata, already satisfies the approved destination/key
policy. Source-to-output tree equality is checked for every selected commit,
not only the branch tip. File modes, symlinks and submodule gitlinks are
included in that tree guarantee; external submodule/LFS object availability
is a separate publication concern. This service does not execute those files.

A local unsigned experiment on Git 2.56.1 confirmed that commit-tree -F -
preserved message inputs with no final newline, one LF, multiple final LFs,
and CRLF in an isolated temporary bare repository. This is narrow evidence for
those four cases only. It does not qualify another Git build, metadata edge
cases, GnuPG signing, Windows, or the planned production adapter. Required
runtime tests must enforce the round-trip rule even if an executable's behavior
changes. commit-tree's object-construction interface and identity/date inputs
are documented by Git. [G3]

## 6. Exact publication and races

Persist a publication intent before starting a remote mutation. Serialize by
canonical destination identity/ref, acquire its local writer lock, and check
emergency pause, effective policy revision, unexpired authorization, verified
output mapping and expected old destination immediately before dispatch.
For an ordinary existing destination, verify that expected_old is an ancestor
of signed_head. For a creation, expectation is explicitly absent. A failed
ancestry check is not made safe by a lease; it is an unauthorized rewrite.

Construct exactly these lease/refspec arguments as individual argv entries:

    Existing: --force-with-lease=refs/heads/fix/topic:EXPECTED_OLD_OID
    Creation: --force-with-lease=refs/heads/fix/topic:
    Ref update: SIGNED_HEAD_OID:refs/heads/fix/topic

The branch text and OIDs above stand for validated typed values. Neither an
unqualified --force-with-lease nor a lease that consults a mutable tracking ref
satisfies this contract. The empty expectation is create-if-absent. Git and the
server enforce the expected old value during the update; a separate ls-remote
precheck is insufficient. One destination ref is updated per intent. A remote
that cannot enforce the condition is unsupported. Remote server protections
and hooks may reject the operation and MUST NOT be bypassed. [G4]

An OID lease compares current ref state; it does not detect an ABA sequence
where another writer moves the ref away and later restores the same OID. A
stronger no-intervening-writer guarantee requires server-side generation or
locking support outside generic Git v1.

The word force in this explicit lease option is not an authorization to rewrite
history. MVP additionally requires the independent fast-forward proof. A later
approved-history-rewrite adapter may relax that proof only through its
separately reviewed epoch and authorization rules. It never gains unconditional
force or multi-ref update rights.

For a qualified local destination, transfer/verify the necessary objects before
updating its ref. The ref mutation uses update-ref's exact expected-old
transaction semantics, with symbolic refs rejected, no-dereference behavior,
and an absence expectation for creation. Creating only a ref without the
objects is not a valid local publish. Local configuration/hooks must satisfy
the isolation rules above. Private staging/retention refs are never implicitly
published or pruned. [G5]

`--no-deref` prevents writing through a symbolic ref, but it can still overwrite
that symbolic ref when its resolved OID matches the expected value. The local
adapter must inspect and reject symbolic state while a qualified ref transaction
holds the destination lock, then commit only the expected direct/absent ref.
A pre-lock `symbolic-ref` check is insufficient. The `update-ref --stdin`
start/prepare/commit interface can support such a guarded adapter, but its
actual lock lifetime, inspection sequence, ref backend and failure behavior
require qualification. Until that guard is implemented and verified, local
publication is disabled. An isolated unsigned Git 2.56.1 check confirmed that
plain `--no-deref` CAS replaced a symbolic candidate without changing its target;
that check does not qualify the proposed locked adapter. [G5]

After success, timeout, connection loss or a killed push process, read the
actual destination and reconcile the durable intent:

| Observation | Outcome |
|---|---|
| Exactly signed_head | Record desired state observed; do not re-sign or push again. |
| Exactly expected_old / still absent | Complete the prior intent with the observed old state; keep the exact signed object. A retry needs a new numbered intent after fresh policy/authorization/source checks. |
| Any other OID or unexpected deletion | Conflict; stop and retain evidence. |
| Cannot read | Outcome unknown; leave recovery pending; no blind retry. |

A later desired OID observation proves state, not necessarily which actor
performed the push. A pause, revoked approval or process kill cannot roll back
a remote update already accepted. Record dispatch and reconciliation facts
separately. If policy changes while a transport operation is in flight, stop
new dispatch and reconcile this operation under its recorded prior intent.
There is no distributed atomic transaction between SQLite, Git objects and the
remote; never claim exactly-once external signing or global source/destination
atomicity.

## 7. Bounds and failure handling

Use a shared capacity gate, drain subprocess stdout/stderr concurrently with
bounds, and terminate the process group/job object on timeout or excess. Do
not allow deadlock from an unread stderr pipe. A killed publication remains
ambiguous until reconciliation; a killed signing process requires object/intent
recovery. Pinentry cancellation queues/blocks the job rather than entering an
unbounded prompt retry loop. Drain/termination semantics require OS tests.

| Budget | Default / contract ceiling |
|---|---|
| Commits in one signing plan | 128 default; 256 hard cap. |
| Canonical signing/publication document | 16 MiB. |
| Raw commit message | 1 MiB. |
| Captured stderr | 256 KiB, sanitized; overrun stops operation. |
| Diff page / preview total | 64 KiB / 4 MiB; explicitly incomplete if more remains. |
| Observed refs per registered repository | 1,024. |
| Local control/object operation deadline | 60 seconds. |
| Fetch / push deadline | 600 seconds. |
| Signing including Pinentry interaction | 120 seconds. |
| Managed object storage | 20 GiB per repository, 40 GiB global. |
| Minimum free disk | 2 GiB reserve. |
| Growth permitted for one fetch | 4 GiB default, never above remaining configured quota. |
| Concurrent fetch / signing / publication | 2 / 1 / 2. |

Monitor actual storage growth and apply an enforceable OS/filesystem quota or
equivalent qualified bound; a periodic preflight disk-size check alone does not
prove a hard cap. Per-object reads check declared size before allocation and
stream large permitted blobs. Total commit/header/tree/output size budgets
are applied before parsing. Decompression bombs, deeply nested trees, excessive
refs, malicious filenames and oversized stderr have negative fixtures. Budget
numbers are initial design limits to qualify, not a performance certification
for O3DE or another large repository. Operators may lower them; increasing
limits is an authorized local policy revision and cannot override hard caps.

No signing worker loads/builds/tests source code or submodules. CI evidence
comes from a separately trusted provider and exact OID, with validation-ref
publication separately authorized. Signing success establishes approved object
integrity under the configured key; it does not certify code quality or a
usable checkout of missing LFS/submodule content.

## 8. Sources and runtime evidence still required

- G1: [Git environment and command interface](https://git-scm.com/docs/git).
- G2: [Git configuration scopes and controls](https://git-scm.com/docs/git-config).
- G3: [Git commit-tree](https://git-scm.com/docs/git-commit-tree).
- G4: [Git push explicit leases](https://git-scm.com/docs/git-push).
- G5: [Git update-ref transactions](https://git-scm.com/docs/git-update-ref).
- G6: [Git diff options](https://git-scm.com/docs/git-diff).
- G7: [Git verify-commit](https://git-scm.com/docs/git-verify-commit).

Primary documents define the underlying tool interfaces. The allowlist,
revalidation rules, budgets, source-append policy and evidence requirements
are project choices. Actual adapter qualification must cover ST-01, ST-03,
ST-05, ST-07, ST-09, ST-10, ST-11, ST-14, ST-15, ST-16 and ST-18, including
lease races on a real Git remote and Windows-specific process/environment
handling. The schema/reference tests alone do not satisfy those runtime gates.
