-- Storage v3: fresh-only, non-authorizing mapping replay recipes.
-- Applied only after v1 and v2 initialization in a newly created store.
BEGIN IMMEDIATE;
CREATE TEMP TABLE mapping_migration_guard (valid INTEGER NOT NULL CHECK(valid=1)) STRICT;
INSERT INTO mapping_migration_guard VALUES (
    (SELECT user_version FROM pragma_user_version)=2
    AND (SELECT count(*) FROM schema_migration)=2
    AND EXISTS (SELECT 1 FROM schema_migration WHERE version=1 AND contract_name='gpgsignsystem.storage.v1')
    AND EXISTS (SELECT 1 FROM schema_migration WHERE version=2 AND contract_name='gpgsignsystem.storage.v2-staging')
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
DROP TABLE mapping_migration_guard;

DROP TRIGGER immutable_schema_migration_update;
DROP TRIGGER immutable_schema_migration_delete;
DROP TRIGGER immutable_schema_migration_insert;
ALTER TABLE schema_migration RENAME TO schema_migration_v2;
CREATE TABLE schema_migration (
    version INTEGER PRIMARY KEY CHECK(version IN (1,2,3)),
    contract_name TEXT NOT NULL,
    applied_at INTEGER NOT NULL CHECK(applied_at BETWEEN 0 AND 9007199254740991),
    CHECK((version=1 AND contract_name='gpgsignsystem.storage.v1')
       OR (version=2 AND contract_name='gpgsignsystem.storage.v2-staging')
       OR (version=3 AND contract_name='gpgsignsystem.storage.v3-mapping-staging'))
) STRICT;
INSERT INTO schema_migration SELECT version,contract_name,applied_at FROM schema_migration_v2;
DROP TABLE schema_migration_v2;
INSERT INTO schema_migration VALUES(3,'gpgsignsystem.storage.v3-mapping-staging',CAST(strftime('%s','now') AS INTEGER));
CREATE TRIGGER immutable_schema_migration_update BEFORE UPDATE ON schema_migration BEGIN SELECT RAISE(ABORT,'schema_migration is append-only'); END;
CREATE TRIGGER immutable_schema_migration_delete BEFORE DELETE ON schema_migration BEGIN SELECT RAISE(ABORT,'schema_migration is append-only'); END;
CREATE TRIGGER immutable_schema_migration_insert BEFORE INSERT ON schema_migration BEGIN SELECT RAISE(ABORT,'mapping migration history is sealed'); END;

-- These are untrusted replay recipes, not verification_record/commit_mapping.
-- All projections, canonical bytes and ordered links are rederived in Rust.
CREATE TABLE staged_mapping_recipe (
    position INTEGER PRIMARY KEY CHECK(position BETWEEN 1 AND 128),
    plan_id TEXT NOT NULL UNIQUE CHECK(length(plan_id)=36 AND instr(plan_id,char(0))=0),
    policy_id TEXT NOT NULL REFERENCES staged_policy_resolution(id),
    plan_digest TEXT NOT NULL UNIQUE CHECK(length(plan_digest)=71 AND instr(plan_digest,char(0))=0 AND substr(plan_digest,1,7)='sha256:' AND substr(plan_digest,8) NOT GLOB '*[^0-9a-f]*'),
    plan_bytes BLOB NOT NULL CHECK(length(plan_bytes) BETWEEN 1 AND 1048576),
    candidate_bytes BLOB NOT NULL CHECK(length(candidate_bytes) BETWEEN 1 AND 1048576),
    created_at INTEGER NOT NULL CHECK(created_at BETWEEN 0 AND 9007199254740991),
    CHECK(length(plan_bytes)+length(candidate_bytes)<=1048576)
) STRICT;
CREATE TRIGGER staged_mapping_recipe_insert BEFORE INSERT ON staged_mapping_recipe
WHEN NEW.position<>(SELECT coalesce(max(position),0)+1 FROM staged_mapping_recipe)
    OR EXISTS (SELECT 1 FROM staged_mapping_recipe WHERE plan_id=NEW.plan_id OR plan_digest=NEW.plan_digest)
BEGIN SELECT RAISE(ABORT,'mapping recipe must append without replacement'); END;
CREATE TRIGGER staged_mapping_recipe_update BEFORE UPDATE ON staged_mapping_recipe
BEGIN SELECT RAISE(ABORT,'mapping recipe is immutable'); END;
CREATE TRIGGER staged_mapping_recipe_delete BEFORE DELETE ON staged_mapping_recipe
BEGIN SELECT RAISE(ABORT,'mapping recipe is retained'); END;

PRAGMA user_version=3;
COMMIT;
