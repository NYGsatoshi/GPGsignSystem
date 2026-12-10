-- Storage v7: fresh-only diagnostic initial-intent revocations.
-- Applied only after v1 through v6 initialization in a newly created store.
BEGIN IMMEDIATE;
CREATE TEMP TABLE revocation_migration_guard (valid INTEGER NOT NULL CHECK(valid=1)) STRICT;
INSERT INTO revocation_migration_guard VALUES (
    (SELECT user_version FROM pragma_user_version)=6
    AND (SELECT count(*) FROM schema_migration)=6
    AND EXISTS (SELECT 1 FROM schema_migration WHERE version=1 AND contract_name='gpgsignsystem.storage.v1')
    AND EXISTS (SELECT 1 FROM schema_migration WHERE version=2 AND contract_name='gpgsignsystem.storage.v2-staging')
    AND EXISTS (SELECT 1 FROM schema_migration WHERE version=3 AND contract_name='gpgsignsystem.storage.v3-mapping-staging')
    AND EXISTS (SELECT 1 FROM schema_migration WHERE version=4 AND contract_name='gpgsignsystem.storage.v4-pin-staging')
    AND EXISTS (SELECT 1 FROM schema_migration WHERE version=5 AND contract_name='gpgsignsystem.storage.v5-evidence-staging')
    AND EXISTS (SELECT 1 FROM schema_migration WHERE version=6 AND contract_name='gpgsignsystem.storage.v6-intent-staging')
    AND NOT EXISTS (SELECT 1 FROM staged_initial_intent)
    AND NOT EXISTS (SELECT 1 FROM staged_verification_batch)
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
DROP TABLE revocation_migration_guard;

DROP TRIGGER immutable_schema_migration_update;
DROP TRIGGER immutable_schema_migration_delete;
DROP TRIGGER immutable_schema_migration_insert;
ALTER TABLE schema_migration RENAME TO schema_migration_v6;
CREATE TABLE schema_migration (
    version INTEGER PRIMARY KEY CHECK(version IN (1,2,3,4,5,6,7)),
    contract_name TEXT NOT NULL,
    applied_at INTEGER NOT NULL CHECK(applied_at BETWEEN 0 AND 9007199254740991),
    CHECK((version=1 AND contract_name='gpgsignsystem.storage.v1')
       OR (version=2 AND contract_name='gpgsignsystem.storage.v2-staging')
       OR (version=3 AND contract_name='gpgsignsystem.storage.v3-mapping-staging')
       OR (version=4 AND contract_name='gpgsignsystem.storage.v4-pin-staging')
       OR (version=5 AND contract_name='gpgsignsystem.storage.v5-evidence-staging')
       OR (version=6 AND contract_name='gpgsignsystem.storage.v6-intent-staging')
       OR (version=7 AND contract_name='gpgsignsystem.storage.v7-revocation-staging'))
) STRICT;
INSERT INTO schema_migration SELECT version,contract_name,applied_at FROM schema_migration_v6;
DROP TABLE schema_migration_v6;
INSERT INTO schema_migration VALUES(7,'gpgsignsystem.storage.v7-revocation-staging',CAST(strftime('%s','now') AS INTEGER));
CREATE TRIGGER immutable_schema_migration_update BEFORE UPDATE ON schema_migration BEGIN SELECT RAISE(ABORT,'schema_migration is append-only'); END;
CREATE TRIGGER immutable_schema_migration_delete BEFORE DELETE ON schema_migration BEGIN SELECT RAISE(ABORT,'schema_migration is append-only'); END;
CREATE TRIGGER immutable_schema_migration_insert BEFORE INSERT ON schema_migration BEGIN SELECT RAISE(ABORT,'revocation staging migration history is sealed'); END;

-- Append-only revocation facts. Retain the original diagnostic bundle.
CREATE TABLE staged_initial_revocation (
    plan_id TEXT NOT NULL REFERENCES staged_initial_intent(plan_id),
    kind TEXT NOT NULL CHECK(kind IN ('approval','plan')),
    subject_id TEXT NOT NULL CHECK(length(subject_id)=36 AND instr(subject_id,char(0))=0),
    actor_id TEXT NOT NULL CHECK(length(actor_id) BETWEEN 1 AND 200 AND instr(actor_id,char(0))=0),
    reason_code TEXT NOT NULL CHECK(length(reason_code) BETWEEN 1 AND 128 AND instr(reason_code,char(0))=0 AND reason_code NOT GLOB '*[^A-Z0-9_]*'),
    revoked_at INTEGER NOT NULL CHECK(revoked_at BETWEEN 0 AND 9007199254740991),
    PRIMARY KEY(plan_id,kind)
) STRICT;
CREATE TRIGGER staged_initial_revocation_insert BEFORE INSERT ON staged_initial_revocation
WHEN EXISTS (SELECT 1 FROM staged_initial_revocation WHERE plan_id=NEW.plan_id AND kind=NEW.kind)
 OR NOT EXISTS (SELECT 1 FROM staged_initial_intent i WHERE i.plan_id=NEW.plan_id
    AND NEW.revoked_at>=i.staged_at
    AND NEW.subject_id=CASE NEW.kind WHEN 'approval' THEN i.approval_id ELSE i.plan_id END)
BEGIN SELECT RAISE(ABORT,'revocation must match the retained bundle and cannot replace a fact'); END;
CREATE TRIGGER staged_initial_revocation_update BEFORE UPDATE ON staged_initial_revocation
BEGIN SELECT RAISE(ABORT,'initial revocation is immutable'); END;
CREATE TRIGGER staged_initial_revocation_delete BEFORE DELETE ON staged_initial_revocation
BEGIN SELECT RAISE(ABORT,'initial revocation is retained'); END;

PRAGMA user_version=7;
COMMIT;
