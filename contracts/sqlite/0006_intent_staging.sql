-- Storage v6: fresh-only diagnostic initial signing-intent records.
-- Applied only after v1 through v5 initialization in a newly created store.
BEGIN IMMEDIATE;
CREATE TEMP TABLE intent_migration_guard (valid INTEGER NOT NULL CHECK(valid=1)) STRICT;
INSERT INTO intent_migration_guard VALUES (
    (SELECT user_version FROM pragma_user_version)=5
    AND (SELECT count(*) FROM schema_migration)=5
    AND EXISTS (SELECT 1 FROM schema_migration WHERE version=1 AND contract_name='gpgsignsystem.storage.v1')
    AND EXISTS (SELECT 1 FROM schema_migration WHERE version=2 AND contract_name='gpgsignsystem.storage.v2-staging')
    AND EXISTS (SELECT 1 FROM schema_migration WHERE version=3 AND contract_name='gpgsignsystem.storage.v3-mapping-staging')
    AND EXISTS (SELECT 1 FROM schema_migration WHERE version=4 AND contract_name='gpgsignsystem.storage.v4-pin-staging')
    AND EXISTS (SELECT 1 FROM schema_migration WHERE version=5 AND contract_name='gpgsignsystem.storage.v5-evidence-staging')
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
DROP TABLE intent_migration_guard;

DROP TRIGGER immutable_schema_migration_update;
DROP TRIGGER immutable_schema_migration_delete;
DROP TRIGGER immutable_schema_migration_insert;
ALTER TABLE schema_migration RENAME TO schema_migration_v5;
CREATE TABLE schema_migration (
    version INTEGER PRIMARY KEY CHECK(version IN (1,2,3,4,5,6)),
    contract_name TEXT NOT NULL,
    applied_at INTEGER NOT NULL CHECK(applied_at BETWEEN 0 AND 9007199254740991),
    CHECK((version=1 AND contract_name='gpgsignsystem.storage.v1')
       OR (version=2 AND contract_name='gpgsignsystem.storage.v2-staging')
       OR (version=3 AND contract_name='gpgsignsystem.storage.v3-mapping-staging')
       OR (version=4 AND contract_name='gpgsignsystem.storage.v4-pin-staging')
       OR (version=5 AND contract_name='gpgsignsystem.storage.v5-evidence-staging')
       OR (version=6 AND contract_name='gpgsignsystem.storage.v6-intent-staging'))
) STRICT;
INSERT INTO schema_migration SELECT version,contract_name,applied_at FROM schema_migration_v5;
DROP TABLE schema_migration_v5;
INSERT INTO schema_migration VALUES(6,'gpgsignsystem.storage.v6-intent-staging',CAST(strftime('%s','now') AS INTEGER));
CREATE TRIGGER immutable_schema_migration_update BEFORE UPDATE ON schema_migration BEGIN SELECT RAISE(ABORT,'schema_migration is append-only'); END;
CREATE TRIGGER immutable_schema_migration_delete BEFORE DELETE ON schema_migration BEGIN SELECT RAISE(ABORT,'schema_migration is append-only'); END;
CREATE TRIGGER immutable_schema_migration_insert BEFORE INSERT ON schema_migration BEGIN SELECT RAISE(ABORT,'intent staging migration history is sealed'); END;

-- A single immutable diagnostic bundle per initial binding. Never insert
-- into the operational signing_plan, approval_record or operation_intent.
CREATE TABLE staged_initial_intent (
    plan_id TEXT PRIMARY KEY NOT NULL CHECK(length(plan_id)=36 AND instr(plan_id,char(0))=0 AND plan_id<>'00000000-0000-0000-0000-000000000000' AND substr(plan_id,9,1)='-' AND substr(plan_id,14,1)='-' AND substr(plan_id,19,1)='-' AND substr(plan_id,24,1)='-' AND length(replace(plan_id,'-',''))=32 AND replace(plan_id,'-','') NOT GLOB '*[^0-9a-f]*'),
    policy_id TEXT NOT NULL REFERENCES staged_policy_resolution(id),
    binding_id TEXT NOT NULL UNIQUE CHECK(length(binding_id)=36 AND instr(binding_id,char(0))=0 AND binding_id<>'00000000-0000-0000-0000-000000000000' AND substr(binding_id,9,1)='-' AND substr(binding_id,14,1)='-' AND substr(binding_id,19,1)='-' AND substr(binding_id,24,1)='-' AND length(replace(binding_id,'-',''))=32 AND replace(binding_id,'-','') NOT GLOB '*[^0-9a-f]*'),
    approval_id TEXT NOT NULL UNIQUE CHECK(length(approval_id)=36 AND instr(approval_id,char(0))=0 AND approval_id<>'00000000-0000-0000-0000-000000000000' AND substr(approval_id,9,1)='-' AND substr(approval_id,14,1)='-' AND substr(approval_id,19,1)='-' AND substr(approval_id,24,1)='-' AND length(replace(approval_id,'-',''))=32 AND replace(approval_id,'-','') NOT GLOB '*[^0-9a-f]*'),
    job_id TEXT NOT NULL UNIQUE CHECK(length(job_id)=36 AND instr(job_id,char(0))=0 AND job_id<>'00000000-0000-0000-0000-000000000000' AND substr(job_id,9,1)='-' AND substr(job_id,14,1)='-' AND substr(job_id,19,1)='-' AND substr(job_id,24,1)='-' AND length(replace(job_id,'-',''))=32 AND replace(job_id,'-','') NOT GLOB '*[^0-9a-f]*'),
    intent_id TEXT NOT NULL UNIQUE CHECK(length(intent_id)=36 AND instr(intent_id,char(0))=0 AND intent_id<>'00000000-0000-0000-0000-000000000000' AND substr(intent_id,9,1)='-' AND substr(intent_id,14,1)='-' AND substr(intent_id,19,1)='-' AND substr(intent_id,24,1)='-' AND length(replace(intent_id,'-',''))=32 AND replace(intent_id,'-','') NOT GLOB '*[^0-9a-f]*'),
    plan_digest TEXT NOT NULL UNIQUE CHECK(length(plan_digest)=71 AND instr(plan_digest,char(0))=0 AND substr(plan_digest,1,7)='sha256:' AND substr(plan_digest,8) NOT GLOB '*[^0-9a-f]*'),
    request_digest TEXT NOT NULL UNIQUE CHECK(length(request_digest)=71 AND instr(request_digest,char(0))=0 AND substr(request_digest,1,7)='sha256:' AND substr(request_digest,8) NOT GLOB '*[^0-9a-f]*'),
    plan_bytes BLOB NOT NULL CHECK(length(plan_bytes) BETWEEN 1 AND 1048576),
    approval_bytes BLOB NOT NULL CHECK(length(approval_bytes) BETWEEN 1 AND 8192),
    request_bytes BLOB NOT NULL CHECK(length(request_bytes) BETWEEN 1 AND 2048),
    staged_at INTEGER NOT NULL CHECK(staged_at BETWEEN 0 AND 9007199254740991)
) STRICT;
CREATE TRIGGER staged_initial_intent_insert BEFORE INSERT ON staged_initial_intent
WHEN EXISTS (SELECT 1 FROM staged_initial_intent
    WHERE plan_id=NEW.plan_id OR binding_id=NEW.binding_id OR approval_id=NEW.approval_id
       OR job_id=NEW.job_id OR intent_id=NEW.intent_id
       OR plan_digest=NEW.plan_digest OR request_digest=NEW.request_digest)
BEGIN SELECT RAISE(ABORT,'initial intent cannot replace a retained bundle'); END;
CREATE TRIGGER staged_initial_intent_update BEFORE UPDATE ON staged_initial_intent
BEGIN SELECT RAISE(ABORT,'initial intent bundle is immutable'); END;
CREATE TRIGGER staged_initial_intent_delete BEFORE DELETE ON staged_initial_intent
BEGIN SELECT RAISE(ABORT,'initial intent bundle is retained'); END;

PRAGMA user_version=6;
COMMIT;
