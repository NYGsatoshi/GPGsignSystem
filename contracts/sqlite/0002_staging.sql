-- Storage v2: fresh, paused, non-authorizing staging profile.
-- Only StateStore::create_staging may apply this after initializing a NEW v1 file.
-- Existing stores are not upgraded; no staged claim is an admitted registration.
BEGIN IMMEDIATE;
CREATE TEMP TABLE staging_migration_guard (valid INTEGER NOT NULL CHECK(valid=1)) STRICT;
INSERT INTO staging_migration_guard VALUES (
    (SELECT user_version FROM pragma_user_version)=1
    AND (SELECT count(*) FROM schema_migration)=1
    AND EXISTS (SELECT 1 FROM schema_migration WHERE version=1 AND contract_name='gpgsignsystem.storage.v1')
    AND (SELECT count(*) FROM daemon_control)=1
    AND EXISTS (SELECT 1 FROM daemon_control WHERE singleton_id=1 AND state_revision=0 AND paused=1 AND active_configuration_digest IS NULL)
    AND NOT EXISTS (SELECT 1 FROM repository)
    AND NOT EXISTS (SELECT 1 FROM remote_endpoint)
    AND NOT EXISTS (SELECT 1 FROM policy_revision)
    AND NOT EXISTS (SELECT 1 FROM branch_binding)
    AND NOT EXISTS (SELECT 1 FROM history_epoch)
    AND NOT EXISTS (SELECT 1 FROM signing_plan)
    AND NOT EXISTS (SELECT 1 FROM plan_revocation)
    AND NOT EXISTS (SELECT 1 FROM verification_record)
    AND NOT EXISTS (SELECT 1 FROM publication_plan)
    AND NOT EXISTS (SELECT 1 FROM approval_record)
    AND NOT EXISTS (SELECT 1 FROM approval_revocation)
    AND NOT EXISTS (SELECT 1 FROM signing_job)
    AND NOT EXISTS (SELECT 1 FROM operation_intent)
    AND NOT EXISTS (SELECT 1 FROM operation_observation)
    AND NOT EXISTS (SELECT 1 FROM operation_result)
    AND NOT EXISTS (SELECT 1 FROM destination_claim)
    AND NOT EXISTS (SELECT 1 FROM commit_mapping)
    AND NOT EXISTS (SELECT 1 FROM recovery_pin)
    AND NOT EXISTS (SELECT 1 FROM ipc_mutation_request)
    AND NOT EXISTS (SELECT 1 FROM audit_event)
);
DROP TABLE staging_migration_guard;

DROP TRIGGER immutable_schema_migration_update;
DROP TRIGGER immutable_schema_migration_delete;
ALTER TABLE schema_migration RENAME TO schema_migration_v1;
CREATE TABLE schema_migration (
    version INTEGER PRIMARY KEY CHECK(version IN (1,2)),
    contract_name TEXT NOT NULL,
    applied_at INTEGER NOT NULL CHECK(applied_at BETWEEN 0 AND 9007199254740991),
    CHECK((version=1 AND contract_name='gpgsignsystem.storage.v1')
       OR (version=2 AND contract_name='gpgsignsystem.storage.v2-staging'))
) STRICT;
INSERT INTO schema_migration SELECT version,contract_name,applied_at FROM schema_migration_v1;
DROP TABLE schema_migration_v1;
INSERT INTO schema_migration VALUES(2,'gpgsignsystem.storage.v2-staging',CAST(strftime('%s','now') AS INTEGER));
CREATE TRIGGER immutable_schema_migration_update BEFORE UPDATE ON schema_migration BEGIN SELECT RAISE(ABORT,'schema_migration is append-only'); END;
CREATE TRIGGER immutable_schema_migration_delete BEFORE DELETE ON schema_migration BEGIN SELECT RAISE(ABORT,'schema_migration is append-only'); END;
CREATE TRIGGER immutable_schema_migration_insert BEFORE INSERT ON schema_migration
BEGIN SELECT RAISE(ABORT,'staging migration history is sealed'); END;

CREATE TRIGGER staging_no_activation BEFORE UPDATE ON daemon_control
WHEN NEW.paused<>1 OR NEW.active_configuration_digest IS NOT NULL
BEGIN SELECT RAISE(ABORT,'staging cannot activate or resume'); END;
CREATE TRIGGER staging_no_control_insert BEFORE INSERT ON daemon_control
BEGIN SELECT RAISE(ABORT,'staging control is retained'); END;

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

CREATE TABLE staged_policy_resolution (
    id TEXT NOT NULL PRIMARY KEY CHECK(length(id)=36 AND instr(id,char(0))=0 AND id<>'00000000-0000-0000-0000-000000000000' AND substr(id,9,1)='-' AND substr(id,14,1)='-' AND substr(id,19,1)='-' AND substr(id,24,1)='-' AND length(replace(id,'-',''))=32 AND replace(id,'-','') NOT GLOB '*[^0-9a-f]*'),
    configuration_digest TEXT NOT NULL REFERENCES configuration_snapshot(digest),
    policy_digest TEXT NOT NULL CHECK(length(policy_digest)=71 AND instr(policy_digest,char(0))=0 AND substr(policy_digest,1,7)='sha256:' AND substr(policy_digest,8) NOT GLOB '*[^0-9a-f]*'),
    context_bytes BLOB NOT NULL CHECK(length(context_bytes) BETWEEN 1 AND 1048576),
    created_at INTEGER NOT NULL CHECK(created_at BETWEEN 0 AND 9007199254740991)
) STRICT;

-- These are untrusted snapshot identities, not live registry credentials.
-- Exact content/owner consistency is rederived from every context in Rust.
CREATE TABLE staged_revision_identity (
    id TEXT NOT NULL PRIMARY KEY CHECK(length(id)=36 AND instr(id,char(0))=0 AND id<>'00000000-0000-0000-0000-000000000000' AND substr(id,9,1)='-' AND substr(id,14,1)='-' AND substr(id,19,1)='-' AND substr(id,24,1)='-' AND length(replace(id,'-',''))=32 AND replace(id,'-','') NOT GLOB '*[^0-9a-f]*'),
    kind TEXT NOT NULL CHECK(kind IN ('endpoint','signing_profile','identity_profile','global','repository','pattern','binding','effective_policy')),
    owner_key TEXT NOT NULL CHECK(length(owner_key) BETWEEN 1 AND 128 AND instr(owner_key,char(0))=0),
    UNIQUE(id,kind,owner_key)
) STRICT;
CREATE TABLE staged_revision_link (
    policy_id TEXT NOT NULL REFERENCES staged_policy_resolution(id),
    role TEXT NOT NULL,
    revision_id TEXT NOT NULL,
    kind TEXT NOT NULL,
    owner_key TEXT NOT NULL,
    PRIMARY KEY(policy_id,role),
    FOREIGN KEY(revision_id,kind,owner_key) REFERENCES staged_revision_identity(id,kind,owner_key),
    CHECK((role IN ('source_endpoint','destination_endpoint') AND kind='endpoint')
       OR (role IN ('signing_profile','identity_profile','global','repository','pattern','binding') AND role=kind)
       OR (role='effective_policy' AND kind='effective_policy' AND revision_id=policy_id))
) STRICT;

CREATE TRIGGER staged_policy_resolution_duplicate BEFORE INSERT ON staged_policy_resolution
WHEN EXISTS (SELECT 1 FROM staged_policy_resolution WHERE id=NEW.id)
BEGIN SELECT RAISE(ABORT,'staged record already exists'); END;
CREATE TRIGGER staged_policy_resolution_update BEFORE UPDATE ON staged_policy_resolution
BEGIN SELECT RAISE(ABORT,'staged record is immutable'); END;
CREATE TRIGGER staged_policy_resolution_delete BEFORE DELETE ON staged_policy_resolution
BEGIN SELECT RAISE(ABORT,'staged record is retained'); END;
CREATE TRIGGER staged_revision_identity_duplicate BEFORE INSERT ON staged_revision_identity
WHEN EXISTS (SELECT 1 FROM staged_revision_identity WHERE id=NEW.id)
BEGIN SELECT RAISE(ABORT,'staged record already exists'); END;
CREATE TRIGGER staged_revision_identity_update BEFORE UPDATE ON staged_revision_identity
BEGIN SELECT RAISE(ABORT,'staged record is immutable'); END;
CREATE TRIGGER staged_revision_identity_delete BEFORE DELETE ON staged_revision_identity
BEGIN SELECT RAISE(ABORT,'staged record is retained'); END;
CREATE TRIGGER staged_revision_link_duplicate BEFORE INSERT ON staged_revision_link
WHEN EXISTS (SELECT 1 FROM staged_revision_link WHERE policy_id=NEW.policy_id AND role=NEW.role)
BEGIN SELECT RAISE(ABORT,'staged record already exists'); END;
CREATE TRIGGER staged_revision_link_update BEFORE UPDATE ON staged_revision_link
BEGIN SELECT RAISE(ABORT,'staged record is immutable'); END;
CREATE TRIGGER staged_revision_link_delete BEFORE DELETE ON staged_revision_link
BEGIN SELECT RAISE(ABORT,'staged record is retained'); END;

PRAGMA user_version=2;
COMMIT;
