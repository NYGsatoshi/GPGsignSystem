-- Storage v5: fresh-only, non-authorizing native verification batch records.
-- Applied only after v1 through v4 initialization in a newly created store.
BEGIN IMMEDIATE;
CREATE TEMP TABLE evidence_migration_guard (valid INTEGER NOT NULL CHECK(valid=1)) STRICT;
INSERT INTO evidence_migration_guard VALUES (
    (SELECT user_version FROM pragma_user_version)=4
    AND (SELECT count(*) FROM schema_migration)=4
    AND EXISTS (SELECT 1 FROM schema_migration WHERE version=1 AND contract_name='gpgsignsystem.storage.v1')
    AND EXISTS (SELECT 1 FROM schema_migration WHERE version=2 AND contract_name='gpgsignsystem.storage.v2-staging')
    AND EXISTS (SELECT 1 FROM schema_migration WHERE version=3 AND contract_name='gpgsignsystem.storage.v3-mapping-staging')
    AND EXISTS (SELECT 1 FROM schema_migration WHERE version=4 AND contract_name='gpgsignsystem.storage.v4-pin-staging')
    AND NOT EXISTS (SELECT 1 FROM staged_recovery_pin_set)
    AND NOT EXISTS (SELECT 1 FROM staged_mapping_recipe)
    AND NOT EXISTS (SELECT 1 FROM configuration_snapshot)
    AND NOT EXISTS (SELECT 1 FROM staged_policy_resolution)
    AND NOT EXISTS (SELECT 1 FROM staged_revision_identity)
    AND NOT EXISTS (SELECT 1 FROM staged_revision_link)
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
DROP TABLE evidence_migration_guard;

DROP TRIGGER immutable_schema_migration_update;
DROP TRIGGER immutable_schema_migration_delete;
DROP TRIGGER immutable_schema_migration_insert;
ALTER TABLE schema_migration RENAME TO schema_migration_v4;
CREATE TABLE schema_migration (
    version INTEGER PRIMARY KEY CHECK(version IN (1,2,3,4,5)),
    contract_name TEXT NOT NULL,
    applied_at INTEGER NOT NULL CHECK(applied_at BETWEEN 0 AND 9007199254740991),
    CHECK((version=1 AND contract_name='gpgsignsystem.storage.v1')
       OR (version=2 AND contract_name='gpgsignsystem.storage.v2-staging')
       OR (version=3 AND contract_name='gpgsignsystem.storage.v3-mapping-staging')
       OR (version=4 AND contract_name='gpgsignsystem.storage.v4-pin-staging')
       OR (version=5 AND contract_name='gpgsignsystem.storage.v5-evidence-staging'))
) STRICT;
INSERT INTO schema_migration SELECT version,contract_name,applied_at FROM schema_migration_v4;
DROP TABLE schema_migration_v4;
INSERT INTO schema_migration VALUES(5,'gpgsignsystem.storage.v5-evidence-staging',CAST(strftime('%s','now') AS INTEGER));
CREATE TRIGGER immutable_schema_migration_update BEFORE UPDATE ON schema_migration BEGIN SELECT RAISE(ABORT,'schema_migration is append-only'); END;
CREATE TRIGGER immutable_schema_migration_delete BEFORE DELETE ON schema_migration BEGIN SELECT RAISE(ABORT,'schema_migration is append-only'); END;
CREATE TRIGGER immutable_schema_migration_insert BEFORE INSERT ON schema_migration BEGIN SELECT RAISE(ABORT,'evidence staging migration history is sealed'); END;

-- One immutable aggregate per initial plan, referencing its exact pin set.
-- All ordered mapping projections and artifact hashes are rederived in Rust.
-- No live verification_record or commit_mapping is created.
CREATE TABLE staged_verification_batch (
    plan_id TEXT PRIMARY KEY NOT NULL REFERENCES staged_recovery_pin_set(plan_id),
    store_id TEXT NOT NULL CHECK(length(store_id)=36 AND instr(store_id,char(0))=0),
    verification_digest TEXT NOT NULL UNIQUE CHECK(length(verification_digest)=71 AND substr(verification_digest,1,7)='sha256:' AND instr(verification_digest,char(0))=0 AND substr(verification_digest,8) NOT GLOB '*[^0-9a-f]*'),
    verified_at INTEGER NOT NULL CHECK(verified_at BETWEEN 0 AND 9007199254740991),
    profile_bytes BLOB NOT NULL CHECK(length(profile_bytes) BETWEEN 1 AND 16384),
    verification_bytes BLOB NOT NULL CHECK(length(verification_bytes) BETWEEN 1 AND 262144),
    git_config_bytes BLOB NOT NULL CHECK(length(git_config_bytes) BETWEEN 1 AND 65536),
    gpg_config_bytes BLOB NOT NULL CHECK(length(gpg_config_bytes) BETWEEN 1 AND 65536),
    public_keyring_bytes BLOB NOT NULL CHECK(length(public_keyring_bytes) BETWEEN 1 AND 1048576),
    mapping_bytes BLOB NOT NULL CHECK(length(mapping_bytes) BETWEEN 1 AND 262144),
    CHECK(length(profile_bytes)+length(verification_bytes)+length(git_config_bytes)+length(gpg_config_bytes)+length(public_keyring_bytes)+length(mapping_bytes)<=1835008)
) STRICT;
CREATE TRIGGER staged_verification_batch_insert BEFORE INSERT ON staged_verification_batch
WHEN EXISTS (SELECT 1 FROM staged_verification_batch WHERE plan_id=NEW.plan_id OR verification_digest=NEW.verification_digest)
BEGIN SELECT RAISE(ABORT,'verification batch must not replace an existing record'); END;
CREATE TRIGGER staged_verification_batch_update BEFORE UPDATE ON staged_verification_batch
BEGIN SELECT RAISE(ABORT,'verification batch is immutable'); END;
CREATE TRIGGER staged_verification_batch_delete BEFORE DELETE ON staged_verification_batch
BEGIN SELECT RAISE(ABORT,'verification batch is retained'); END;

PRAGMA user_version=5;
COMMIT;
