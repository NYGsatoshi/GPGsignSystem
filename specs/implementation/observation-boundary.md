# AUTH-01 / CORE-02 — endpoint and public-key observation boundary

This increment implements offline interpretation of observation data. It does
not contact remote endpoints, authenticate Git providers, run the user's
GnuPG installation, inspect private keys, or permit signing/publication.

## OpenPGP public listing profile

The input profile is stdout of a successful, bounded GnuPG
`--with-colons --with-fingerprint --with-subkey-fingerprint --list-keys`
operation selecting exactly one primary key. The qualified future provider
must pin the executable, keyring, configuration and exit status independently.
The parser checks one primary group and its immediate fingerprint records,
full v1 fingerprints and key-ID suffix consistency, duplicate fingerprints,
key creation and expiry at a supplied time, explicitly unusable key states,
and actual lowercase signing capability of the selected key. The primary
must also report usable aggregate signing capability. Unknown record tags
are rejected in this deliberately narrow profile; ordinary metadata records
and additional fields are ignored as data. Unknown trust is not identity
authentication. No user IDs are exposed by the result or diagnostic errors.

An omitted signing-subkey fingerprint selects the primary itself only.
There is no silent fallback to another signing subkey. A later host
admission implementation can require the owner to explicitly select a
different subkey. No private key or passphrase is accepted or stored. The
parser is not a cryptographic certificate validator and does not establish
key availability, supported algorithm qualification or signature verification.

The hard parser budgets are 1 MiB, 16 KiB per line, 4,096 records and 256 keys.
A public-only disposable GnuPG 2.4.7 listing was captured separately from a
temporary synthetic keyring; the test uses that shape and public fingerprints,
not private key material. See upstream
[GnuPG DETAILS](https://github.com/gpg/gnupg/blob/master/doc/DETAILS)
and [GPG manual](https://gnupg.org/documentation/manuals/gnupg26/gpg.1.html).

## Git observations

The endpoint comparator binds repository, endpoint, access revision,
canonical locator and supported SHA-1 format to the selected source or
destination role in a resolved policy. It verifies consistency, not remote
identity, DNS/TLS/SSH trust or credentials. Different access revisions of
the same resource must not be substituted across roles.

The heads parser accepts only full lowercase SHA-1 OIDs, a tab, full
validated head refs and LF record terminators. It rejects duplicate refs,
symbolic/non-head refs, unsupported formats, malformed/truncated records and
budget overflow (at most 1,024 heads). Empty output is not authority to
create or overwrite a remote ref. A future adapter must establish command
scope, exit status, transport trust and fresh observations before use.

### Exact ref advertisement and plan comparison

The exact-ref parser additionally interprets the bounded output and exit
status of a scoped heads-only `ls-remote --refs --exit-code` command. A
successful result must contain exactly one record for the requested full
ref, with no duplicate, extra or tail-matching branch. Status 2 is accepted
only with empty stdout and yields NotAdvertised, not confirmed absence.
All other exit statuses, including missing status, are rejected. Git's
pattern matching is tail-based, so even a full requested ref name is not
sufficient without checking the actual returned ref. See
[git-ls-remote](https://git-scm.com/docs/git-ls-remote).

The plan comparator retains and compares the exact source and destination
ref names. Source comparison uses the full observed head rather than the
selected prefix. A changed head requires separate ancestry verification;
a missing advertisement does not establish deletion. For an expected
absent destination, NotAdvertised yields AbsenceUnproven rather than a
lease or approval. Endpoint origin and role, command execution, time
freshness, history, authorization and publication reconciliation remain
separate host obligations. The API performs no Git process or network
operation, and supplies no dispatch capability.

### Resolved endpoint and advertisement consistency

A second, non-authorizing comparison pairs each exact advertisement with
its declared source/destination role and endpoint observation. It reuses
the configuration module's endpoint observation validator and compares
the plan's policy digest/revision/mode, binding, repository, stable
endpoint and access revision IDs, canonical locator, transport, and both
full refs with the resolved context. Unsupported object formats and
mismatched roles, locators or revisions fail closed. Credential-bound
plans and selected endpoint profiles are refused by this narrow adapter
because an opaque credential alias cannot prove a registered revision.
This API checks endpoint consistency only, not all signing-plan
claims. Even consistent results remain untrusted caller-supplied data;
the existing host origin/freshness, ancestry, authorization and lease
gates are unchanged. Regression tests use the checked resolution and plan
fixtures, and cover cross-role substitution, invalid revision/locator,
wrong ref, unsupported format and credential claims.

### Local plan-source ancestry recheck

The managed Git engine now has a read-only diagnostic for a latest exact
source advertisement. It rejects mismatched refs and non-advertised heads
without treating the latter as deletion evidence. Under the existing store
operation lock and bounded linear-range inspection it reads and verifies
the complete latest source range from the original source anchor, including
all tree/blob closure and unselected commits. The original eligible OIDs
must be an exact prefix of that range; comparison is against the original
observed head rather than only the selected head. Selected source tree,
parent, author and message bytes must match the immutable plan.

The result binds the original plan digest, selected and prior observed
heads, latest advertised OID and appended OIDs in oldest-first order.
It never expands the selected plan, creates a ref, or authorizes signing or
publication. Missing objects, shortened or changed history, merges,
metadata mismatches and resource overflow fail closed. Tests use actual
Git objects in disposable managed stores, including a rewritten unselected
suffix, a missing tree and the unchanged/append-only cases. This checks
local object ancestry only; the host must still establish endpoint origin,
freshness, current policy/admission and the actual publication lease.
No new network command or remote operation is introduced.

No existing migration, policy gate or accepted digest domain is changed.
The next host increment must establish authenticated observation origin and
freshness under the existing control fence. No live signing or network
transport is exposed by these APIs.
