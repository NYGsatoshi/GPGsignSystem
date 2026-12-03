# AUTH-01 dependency and Unicode data admission

Reviewed 2026-12-03 for offline configuration/policy validation. This review
extends the [CORE-01](core-01-dependencies.md) and
[CORE-03](core-03-dependencies.md) dependency records. It does not qualify live
signing, service installation or a complete platform security boundary.

## Cargo graph

`gpgsign-config` uses the existing first-party `gpgsign-domain` and
`gpgsign-contracts` crates and the already pinned `serde_json` 1.0.154. It adds
no YAML, regex, generic JSON Schema or Unicode package. The CLI depends on the
new workspace crate at exactly 0.3.0. The workspace therefore has six first-party
packages; the 77 external packages and their selected features remain unchanged
from CORE-03.

The accepted schemas are implemented through explicit bounded shape and
semantic checks, with independent Python schema/reference vectors and negative
tests. No dependency exclusion, source override, advisory exception or broader
feature is required. First-party unsafe code remains forbidden.

## Pinned comparison data

Branch collision, namespace and cycle analysis needs full case folding. Rust
lowercasing does not provide that operation, and an implicitly changing Unicode
version would change acceptance behavior. The reference runtime is Python 3.12
with Unicode 15.0.0; this increment pins the same version explicitly.

The [vendored source and provenance](../../crates/gpgsign-config/data/unicode-15.0.0/README.md)
record the exact official inputs:

| Artifact | Bytes | SHA-256 |
|---|---:|---|
| `CaseFolding.txt`, Unicode 15.0.0 | 84,690 | `cdd49e55eae3bbf1f0a3f6580c974a0263cb86a6a08daa10fbf705b4808a56f7` |
| Upstream `LICENSE-UNICODE.txt`, retrieved 2026-12-03 | 1,995 | `e7a93b009565cfce55919a381437ac4db883e9da2126fa28b91d12732bc53d96` |

The original data notice is retained. The accompanying current upstream license
identifies itself as Unicode License V3 and retains its own copyright notice.
It is included with the data; the project's Apache-2.0 license does not replace
that upstream notice. Cargo's existing policy already allows Unicode-3.0, but
vendored data provenance is reviewed separately because Cargo does not inventory
these files as a dependency.

The deterministic [generator](../../tools/generate_casefold.py) checks pinned
input hashes and emits the sorted common/full (`C` and `F`) mappings. Unlisted
scalars map to themselves; simple-only and Turkic (`S` and `T`) alternatives are
not selected. No NFC/NFKC normalization or lowercase fallback is applied.
The generated Rust function performs table lookup without loading Unicode data
or making network requests at runtime/build time.

`--check` compares the generated source without rewriting it and compares all
valid Unicode scalars against the Python 3.12 Unicode 15.0 reference. A mismatched
reference Unicode version fails explicitly. Byte-sensitive fixtures, data and
generated source use LF checkout attributes and are checked under simulated
Windows `core.autocrlf=true` conversion in native CI.

## Update boundary

Changing the Unicode version, table, normalization behavior or lookup algorithm
requires review and regeneration with positive/negative equivalence evidence.
Unassigned characters in Unicode 15.0 remain unchanged even if a newer Rust
standard library knows additional mappings. Comparison does not rewrite branch
names or establish OS/host identity.

The [validation record](auth-01-validation.md) binds the exercised implementation
and unchanged Cargo graph. No claim of dependency vulnerability absence,
binary reproducibility or complete Unicode filesystem qualification is made.

## Primary sources

- [Unicode 15.0.0 CaseFolding.txt](https://www.unicode.org/Public/15.0.0/ucd/CaseFolding.txt)
- [Unicode upstream license](https://www.unicode.org/license.txt)
- [Unicode 15.0 UCD specification](https://www.unicode.org/reports/tr44/tr44-30.html)
- [Python 3.12 string casefold reference](https://docs.python.org/3.12/library/stdtypes.html#str.casefold)
