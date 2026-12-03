# Read-only Git foundation

This crate executes real Git inspection against isolated stores created by the
engine. It does not sign, push, enroll an arbitrary repository, or treat an
inspection result as approval. The host supplies an absolute trusted Git
installation and a private local application directory. Its callers must keep
untrusted processes outside that directory's security boundary.

## Available operations

`TrustedGit::new` records the canonical executable path and its raw SHA-256.
The engine checks the same executable bytes before each launch. Unix additionally
records the admitted installation/ancestor owners, requires them to remain
unchanged, and rejects unsafe write permissions; Windows rejects non-EXE files
and reparse paths.
The path is an explicit local admission decision. Hashing an arbitrary executable
does not make it trusted, and hashing one file does not authenticate its DLLs or
the entire installed toolchain.

`GitEngine::create_store` initializes an explicit SHA-1 bare store with empty
templates, a fixed configuration and no inherited hooks. `open_store` requires
that exact managed layout, a matching marker and an exclusive application file
lock. Both return a `ManagedStore`, not an enrollment or signing capability.

`list_heads` and `resolve_head` use typed `HeadRef` values. Raw loose and packed
refs are checked before Git runs, including dangling symbolic refs which Git's
normal enumeration can omit. Replacement refs, alternate stores, grafts,
shallow markers, promisor state, unexpected configuration, symlinks and Windows
reparse points block inspection.

`read_commit` validates the commit's content hash and bounded tree/blob closure,
then returns exact author, committer, message and existing signature bytes.
Existing signature bytes remain unverified source data. Gitlinks remain opaque
external object IDs; the engine does not fetch or execute their repositories.

`inspect_range` requires an explicit fixed base and observed head. It walks and
validates the entire one-parent range, including an unselected suffix, and only
then returns a contiguous selected prefix. Missing history, unrelated bases,
merges, unsupported object formats and budget overflow fail closed. Ancestors
before the explicitly trusted base are outside this range check.

`capture_snapshot` creates a unique private retention ref for the exact head
already present in the managed store. It rechecks the source ref after creating
the pin. A changed source leaves the captured pin available for later recovery
and reports `GIT_SOURCE_CHANGED`. The method does not transfer objects or modify
the source branch. It is not the later cross-repository fetch adapter.

## Process and resource behavior

The runner constructs private argv arrays and a small replacement environment.
It never invokes a shell and never takes Git options from a client. HOME and
configuration lookup point into the private control directory, helper lookup
uses the admitted installation, and Git's helper directory is empty. Transport
protocols, automatic maintenance, optional signing and external hooks are
disabled. A real read operation additionally uses `hash-object --stdin` without
`-w` to check object identity: `cat-file` by itself does not prove that a loose
object is stored under the correct content hash.

On Windows, canonical OS paths are retained for executable identity, ownership
and reparse checks. Git-facing path arguments and environment values use a
separate, conservative drive-letter spelling. Rust canonicalization produces
the verbatim prefix `\\?\`, while Git's Windows directory creation rejects the
`?` character in that spelling. The adapter removes only that prefix, after
checking the original lexical components; it does not normalize caller input.
UNC shares, device/volume namespaces, relative paths, dot segments, repeated
separators, trailing dots/spaces, reserved device names even before multiple
extensions, alternate data streams and invalid characters are rejected. A
semicolon is also rejected because these paths may enter a search-path value.
The adapter accepts at most 247 UTF-16 code units in the ordinary spelling and
does not enable Git's long-path option. Deeper paths created internally by Git
can still exceed its limits; long-path support is not qualified.

This conversion does not establish local-volume identity or Windows ACL
protection; the trusted host must still admit a private local application
directory and Git installation. The OS executable and working directory use
their canonical paths. No inherited PATH entries, config, hooks or credentials
are added to make the conversion work.

Stdout and stderr are drained independently under byte limits. Operation
deadlines include the async read/range operation, and concurrent use of one
store returns `GIT_STORE_BUSY` rather than entering an unbounded queue. The
runner uses `process-wrap` process groups on Unix and Job Objects on Windows;
an owned guard terminates the wrapped group/job on cancellation. Its public
errors contain stable bounded codes, never raw child output. Process groups
are lifecycle controls, not a sandbox against a deliberately escaping program.

The initial diagnostic ceilings are 256 commits per complete inspected range
(128 by default), 1 MiB per message, 2 MiB per commit object, 4 MiB per tree or
blob, and 16 MiB of cumulative object bytes per inspection. Store metadata,
ref counts, tree depth/entries, stderr and operation time are also bounded.
These conservative read limits can reject a large repository or asset. They
are not O3DE performance qualification. There is no untrusted fetch or pack
ingestion and no claim of an enforced global disk quota or minimum free-space
reserve; those remain requirements before enabling ingestion.

## Qualification boundaries

Unix store ownership and mode checks are implemented. Windows owner/DACL
admission remains a host/daemon gate and is not established by these tests.
Windows tests of Job Object cancellation do not establish an ACL boundary.
Reparse rejection is implemented on Windows, while live coverage depends on
the platform test environment. A same-owner unrestricted process can race or
modify these files, so it is outside the independent trust guarantee described
by the project specification.

Local application locks coordinate this engine's cooperating callers. They do
not prevent another program from ignoring that convention. Filesystem
durability after power loss, ingestion quotas, arbitrary local source safety,
network credentials/identity, GPG, publication leases and service behavior all
remain unimplemented or unqualified. No capability-bypass switch is provided.

Run the synthetic, key-free fixtures with:

```sh
cargo test -p gpgsign-git
cargo clippy -p gpgsign-git --all-targets -- -D warnings
```

The process fixture marked `ignored` is a helper executable invoked by active
timeout/cancellation tests; it is not a skipped acceptance test. Tests create
temporary stores and synthetic author identities. They never open personal
signing keys or use a configured remote.

## Primary implementation references

- [Git command environment](https://git-scm.com/docs/git)
- [Git init object format and templates](https://git-scm.com/docs/git-init)
- [Git cat-file](https://git-scm.com/docs/git-cat-file)
- [Git hash-object](https://git-scm.com/docs/git-hash-object)
- [Git update-ref](https://git-scm.com/docs/git-update-ref)
- [Rust canonicalize platform behavior](https://doc.rust-lang.org/std/fs/fn.canonicalize.html)
- [Windows file names and namespaces](https://learn.microsoft.com/en-us/windows/win32/fileio/naming-a-file)
- [Windows path limits](https://learn.microsoft.com/en-us/windows/win32/fileio/maximum-file-path-limitation)
- [Git for Windows path validation](https://github.com/git-for-windows/git/blob/main/compat/mingw.c)
  and [drive-prefix handling](https://github.com/git-for-windows/git/blob/main/compat/win32/path-utils.c):
  reviewed content blobs `3cca0db8a77fef98073f6ea433efcaf0557a327e` and
  `f779f367cfc35982a0d73c3ef396cb08d3b39fc4`, respectively.
- [process-wrap upstream](https://github.com/watchexec/process-wrap), version
  11.0.0 source reviewed for process groups, Windows suspension/Job assignment,
  cancellation and cleanup behavior.
