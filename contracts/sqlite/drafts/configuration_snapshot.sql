-- Draft storage-v2 component for disposable reference tests ONLY.
-- This is not a migration, does not change user_version, and must not be
-- applied to any live/v1 state database. The host must recompute normalized
-- canonical bytes and the existing configuration v1 domain digest.
CREATE TABLE configuration_snapshot (
    digest TEXT NOT NULL PRIMARY KEY CHECK(
        length(digest)=71 AND instr(digest,char(0))=0
        AND substr(digest,1,7)='sha256:'
        AND substr(digest,8) NOT GLOB '*[^0-9a-f]*'
    ),
    contract_version INTEGER NOT NULL CHECK(contract_version=1),
    canonical_bytes BLOB NOT NULL CHECK(length(canonical_bytes) BETWEEN 1 AND 1048576),
    created_at INTEGER NOT NULL CHECK(created_at BETWEEN 0 AND 9007199254740991)
) STRICT;

-- A caller first compares existing exact bytes; replay does not write.
-- Reject duplicate insert explicitly, including INSERT OR REPLACE, without
-- depending on the recursive-triggers setting for replacement deletion.
CREATE TRIGGER configuration_snapshot_duplicate BEFORE INSERT ON configuration_snapshot
WHEN EXISTS (SELECT 1 FROM configuration_snapshot WHERE digest=NEW.digest)
BEGIN
    SELECT RAISE(ABORT,'configuration snapshot already exists');
END;
CREATE TRIGGER configuration_snapshot_update BEFORE UPDATE ON configuration_snapshot
BEGIN
    SELECT RAISE(ABORT,'configuration snapshot is immutable');
END;
CREATE TRIGGER configuration_snapshot_delete BEFORE DELETE ON configuration_snapshot
BEGIN
    SELECT RAISE(ABORT,'configuration snapshot is retained');
END;
