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

No existing migration, policy gate or accepted digest domain is changed.
The next host increment must establish authenticated observation origin and
freshness under the existing control fence. No live signing or network
transport is exposed by these APIs.
