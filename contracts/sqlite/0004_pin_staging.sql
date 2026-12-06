-- Storage v4: fresh-only, non-authorizing recovery pin ownership claims.
-- Applied only after v1, v2 and v3 initialization in a newly created store.
BEGIN IMMEDIATE;
CREATE TEMP TABLE pin_migration_guard (valid INTEGER NOT NULL CHECK(valid=1)) STRICT;
INSERT INTO pin_migration_guard VALUES (
    (SELECT user_version FROM pragma_user_version)=3
    AND (SELECT count(*) FROM schema_migration)=3
    AND EXISTS (SELECT 1 FROM schema_migration WHERE version=1 AND contract_name='gpgsignsystem.storage.v1')
    AND EXISTS (SELECT 1 FROM schema_migration WHERE version=2 AND contract_name='gpgsignsystem.storage.v2-staging')
    AND EXISTS (SELECT 1 FROM schema_migration WHERE version=3 AND contract_name='gpgsignsystem.storage.v3-mapping-staging')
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
DROP TABLE pin_migration_guard;

DROP TRIGGER immutable_schema_migration_update;
DROP TRIGGER immutable_schema_migration_delete;
DROP TRIGGER immutable_schema_migration_insert;
ALTER TABLE schema_migration RENAME TO schema_migration_v3;
CREATE TABLE schema_migration (
    version INTEGER PRIMARY KEY CHECK(version IN (1,2,3,4)),
    contract_name TEXT NOT NULL,
    applied_at INTEGER NOT NULL CHECK(applied_at BETWEEN 0 AND 9007199254740991),
    CHECK((version=1 AND contract_name='gpgsignsystem.storage.v1')
       OR (version=2 AND contract_name='gpgsignsystem.storage.v2-staging')
       OR (version=3 AND contract_name='gpgsignsystem.storage.v3-mapping-staging')
       OR (version=4 AND contract_name='gpgsignsystem.storage.v4-pin-staging'))
) STRICT;
INSERT INTO schema_migration SELECT version,contract_name,applied_at FROM schema_migration_v3;
DROP TABLE schema_migration_v3;
INSERT INTO schema_migration VALUES(4,'gpgsignsystem.storage.v4-pin-staging',CAST(strftime('%s','now') AS INTEGER));
CREATE TRIGGER immutable_schema_migration_update BEFORE UPDATE ON schema_migration BEGIN SELECT RAISE(ABORT,'schema_migration is append-only'); END;
CREATE TRIGGER immutable_schema_migration_delete BEFORE DELETE ON schema_migration BEGIN SELECT RAISE(ABORT,'schema_migration is append-only'); END;
CREATE TRIGGER immutable_schema_migration_insert BEFORE INSERT ON schema_migration BEGIN SELECT RAISE(ABORT,'pin staging migration history is sealed'); END;

-- Exact per-plan ownership claims. The live recovery_pin table remains empty.
-- An observation is not proof of authorization or physical store identity.
CREATE TABLE staged_recovery_pin_set (
    plan_id TEXT PRIMARY KEY NOT NULL REFERENCES staged_mapping_recipe(plan_id),
    store_id TEXT NOT NULL CHECK(length(store_id)=36 AND instr(store_id,char(0))=0),
    pin_bytes BLOB NOT NULL CHECK(length(pin_bytes) BETWEEN 1 AND 1048576),
    created_at INTEGER NOT NULL CHECK(created_at BETWEEN 0 AND 9007199254740991)
) STRICT;
CREATE TRIGGER staged_recovery_pin_set_insert BEFORE INSERT ON staged_recovery_pin_set
WHEN EXISTS (SELECT 1 FROM staged_recovery_pin_set WHERE plan_id=NEW.plan_id)
BEGIN SELECT RAISE(ABORT,'pin set must not replace an existing record'); END;
CREATE TRIGGER staged_recovery_pin_set_update BEFORE UPDATE ON staged_recovery_pin_set
BEGIN SELECT RAISE(ABORT,'pin set is immutable'); END;
CREATE TRIGGER staged_recovery_pin_set_delete BEFORE DELETE ON staged_recovery_pin_set
BEGIN SELECT RAISE(ABORT,'pin set is retained'); END;

PRAGMA user_version=4;
COMMIT;
