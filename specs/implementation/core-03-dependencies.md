# CORE-03 SQLite dependency admission

Reviewed 2026-12-03 for the first durable-control increment. This review extends
the [CORE-01 dependency policy](core-01-dependencies.md); it does not certify
every supported platform, compiler or future release of these dependencies.
Executed checks are recorded in [CORE-03 validation](core-03-validation.md).

## Selected runtime and source identities

`rusqlite` is pinned to 0.43.0 with default features disabled. The admitted
features are `bundled`, `limits` and `load_extension`; the last enables the safe
disabling method required below, not a public extension mechanism. Cargo.lock
selects `libsqlite3-sys` 0.40.0 and its bundled SQLite 3.54.1 source.

| Artifact | Verified identity |
|---|---|
| rusqlite 0.43.0 archive SHA-256 | `f172c4812a19b26d1c23cdb0070e69db335503dfa378b910eb857386e5b8beba` |
| libsqlite3-sys 0.40.0 archive SHA-256 | `b06e69070b7e12262b0cd90832f0a7396f142a2b330181255562decf9f0c6215` |
| SQLite version | `3.54.1` / `3054001` |
| SQLite source ID | `2026-10-16 14:45:20 555e07ef33f69a0957d24d8e555b702464a131d6f1607f4c3c1e4551e8e6ca76` |
| sqlite3.c SHA3-256 | `e2b869d3003b33c942b7dd7063604fbc53553e1b66609570df39b9b7b558ee81` |

The archives were downloaded from the official crates.io distribution and
verified against its metadata. The bundled C source's SHA3-256 and source ID
match the [official SQLite 3.54.1 release](https://sqlite.org/releaselog/3_54_1.html).
The runtime requires that admitted version and source ID in addition to the
accepted specification's 3.53.1 compatibility floor. It does not silently admit
an arbitrary newer or system-provided SQLite build.

## Additional locked packages

The graph contains five first-party workspace packages and 77 external locked
packages, ten more external packages than the previous foundation.

| Package | Version | Role | License expression |
|---|---|---|---|
| rusqlite | 0.43.0 | Safe SQLite wrapper | MIT |
| libsqlite3-sys | 0.40.0 | SQLite C source, bindings and build script | MIT |
| fallible-iterator | 0.3.0 | Fallible query iteration | MIT / Apache-2.0 |
| fallible-streaming-iterator | 0.1.9 | Borrowed query iteration | MIT / Apache-2.0 |
| smallvec | 1.16.6 | Internal short collections | MIT OR Apache-2.0 |
| cc | 1.12.0 | Native C compilation | MIT OR Apache-2.0 |
| find-msvc-tools | 0.1.16 | Windows compiler discovery | MIT OR Apache-2.0 |
| shlex | 2.0.1 | Compiler argument parsing | MIT OR Apache-2.0 |
| pkg-config | 0.3.34 | Retained sys-crate build dependency | MIT OR Apache-2.0 |
| vcpkg | 0.2.15 | Retained sys-crate build dependency | MIT / Apache-2.0 |

Published archive checksums and selected feature sets are recorded in the
[dependency evidence](evidence/core-03/admitted-packages.json). `Cargo.lock`
remains authoritative for the complete graph. No existing external version was
replaced to introduce this increment, and no advisory/license/source exclusion
was added. The existing reviewed syn 2.x/3.x duplicate warning remains.

## Source review and connection choices

The pinned sys crate compiles with `SQLITE_ENABLE_LOAD_EXTENSION=1`. Its SQLite
C API initially allows extension loading even though the SQL function is not
initially enabled. Omitting rusqlite's `load_extension` feature would therefore
not prove that both mechanisms were disabled. Every application connection now
calls the safe `load_extension_disable()` method before schema reads. A fixed
negative SQL probe verifies rejection. Enabling/loading APIs and the connection
handle are never exposed, and first-party unsafe code remains forbidden.

The bundled build also enables URI support. Omitting an open flag alone is not
treated as URI disabling: the application constructs fixed absolute OS filenames
after filesystem admission and accepts no database URI from a client.
`OPEN_EXCLUSIVE` does not provide create-new behavior for SQLite's open API;
filesystem `create_new` supplies that guarantee before SQLite initialization.
Writer admission also checks actual read/write mode because a requested
read/write open can fall back to read-only behavior.

The library uses explicit connection configuration/readbacks rather than wrapper
defaults, parameterized mutation values, limited SQLite resources and a private
SQL surface. It applies the complete accepted DDL unchanged. WAL/SHM are durable
companions of the database, not disposable error-recovery files.

## Build and qualification boundaries

Native C compilation is now required. The bundled dependency has a build script
and third-party unsafe/FFI code; banning first-party unsafe Rust does not remove
that trust boundary. The trusted build environment and compiler can affect the
binary, so source checksums and runtime identity do not establish byte-for-byte
reproducible binaries or freedom from vulnerabilities.

Native Windows and Linux CI compile and execute the actual bundled build.
Installing only a Windows Rust standard library on Linux is insufficient to
qualify a C/SQLite Windows build. Release packaging, Windows ACL/local-volume
checks, macOS, physical power-loss behavior and storage-controller guarantees
remain separate work.

The existing cargo-deny policy and checksum-pinned checker continue unchanged.
The selected licenses are already within the allowlist, and advisories remain
unignored. Future dependency or feature changes require a new graph review.

## Primary references

- [rusqlite 0.43.0 API](https://docs.rs/rusqlite/0.43.0/rusqlite/)
- [rusqlite source repository](https://github.com/rusqlite/rusqlite)
- [SQLite 3.54.1 release and source hashes](https://sqlite.org/releaselog/3_54_1.html)
- [SQLite open semantics](https://sqlite.org/c3ref/open.html)
- [SQLite extension disabling](https://sqlite.org/c3ref/enable_load_extension.html)
- [SQLite WAL files and local shared-memory boundary](https://sqlite.org/wal.html)
- [SQLite database configuration](https://sqlite.org/c3ref/c_dbconfig_defensive.html)
