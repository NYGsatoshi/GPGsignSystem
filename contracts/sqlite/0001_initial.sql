-- GPGsignSystem Phase 0 storage contract v1. Not a daemon implementation.
-- Apply once to a new database, using SQLite >= 3.53.1 for the qualification baseline.
-- Each connection MUST set and read back the PRAGMAs documented in 04-persistence.md.
-- The application MUST recompute canonical digests and verify all denormalized projections.
-- No SQL function here verifies signatures, Git objects, human intent or current policy.
PRAGMA foreign_keys = ON;
PRAGMA recursive_triggers = ON;
PRAGMA trusted_schema = OFF;
BEGIN IMMEDIATE;

CREATE TABLE schema_migration (
    version INTEGER PRIMARY KEY CHECK(version=1),
    contract_name TEXT NOT NULL,
    applied_at INTEGER NOT NULL CHECK(applied_at BETWEEN 0 AND 9007199254740991)
) STRICT;

CREATE TABLE daemon_control (
    singleton_id INTEGER PRIMARY KEY CHECK(singleton_id=1),
    state_revision INTEGER NOT NULL CHECK(state_revision BETWEEN 0 AND 9007199254740991),
    paused INTEGER NOT NULL CHECK(paused IN (0,1)),
    active_configuration_digest TEXT CHECK(active_configuration_digest IS NULL OR (length(active_configuration_digest)=71 AND substr(active_configuration_digest,1,7)='sha256:' AND substr(active_configuration_digest,8) NOT GLOB '*[^0-9a-f]*')),
    CHECK(paused=1 OR active_configuration_digest IS NOT NULL)
) STRICT;
INSERT INTO daemon_control(singleton_id,state_revision,paused) VALUES(1,0,1);

CREATE TABLE repository (
    id TEXT NOT NULL CHECK(id<>'00000000-0000-0000-0000-000000000000' AND length(id)=36 AND substr(id,9,1)='-' AND substr(id,14,1)='-' AND substr(id,19,1)='-' AND substr(id,24,1)='-' AND length(replace(id,'-',''))=32 AND replace(id,'-','') NOT GLOB '*[^0-9a-f]*') PRIMARY KEY,
    display_name TEXT NOT NULL CHECK(length(display_name) BETWEEN 1 AND 200),
    enabled INTEGER NOT NULL CHECK(enabled IN (0,1))
) STRICT;

CREATE TABLE remote_endpoint (
    id TEXT NOT NULL CHECK(id<>'00000000-0000-0000-0000-000000000000' AND length(id)=36 AND substr(id,9,1)='-' AND substr(id,14,1)='-' AND substr(id,19,1)='-' AND substr(id,24,1)='-' AND length(replace(id,'-',''))=32 AND replace(id,'-','') NOT GLOB '*[^0-9a-f]*') PRIMARY KEY,
    repository_id TEXT NOT NULL REFERENCES repository(id),
    canonical_identity TEXT NOT NULL UNIQUE CHECK(length(canonical_identity) BETWEEN 1 AND 4096),
    transport TEXT NOT NULL CHECK(transport IN ('https','ssh','local')),
    created_at INTEGER NOT NULL CHECK(created_at BETWEEN 0 AND 9007199254740991)
) STRICT;

CREATE TABLE policy_revision (
    id TEXT NOT NULL CHECK(id<>'00000000-0000-0000-0000-000000000000' AND length(id)=36 AND substr(id,9,1)='-' AND substr(id,14,1)='-' AND substr(id,19,1)='-' AND substr(id,24,1)='-' AND length(replace(id,'-',''))=32 AND replace(id,'-','') NOT GLOB '*[^0-9a-f]*') PRIMARY KEY,
    digest TEXT NOT NULL CHECK(length(digest)=71 AND substr(digest,1,7)='sha256:' AND substr(digest,8) NOT GLOB '*[^0-9a-f]*') UNIQUE,
    canonical_bytes BLOB NOT NULL CHECK(length(canonical_bytes) BETWEEN 1 AND 16777216),
    created_at INTEGER NOT NULL CHECK(created_at BETWEEN 0 AND 9007199254740991)
) STRICT;

CREATE TABLE branch_binding (
    id TEXT NOT NULL CHECK(id<>'00000000-0000-0000-0000-000000000000' AND length(id)=36 AND substr(id,9,1)='-' AND substr(id,14,1)='-' AND substr(id,19,1)='-' AND substr(id,24,1)='-' AND length(replace(id,'-',''))=32 AND replace(id,'-','') NOT GLOB '*[^0-9a-f]*') PRIMARY KEY,
    source_endpoint_id TEXT NOT NULL REFERENCES remote_endpoint(id),
    source_ref TEXT NOT NULL CHECK(source_ref GLOB 'refs/heads/?*' AND instr(source_ref,char(0))=0),
    destination_endpoint_id TEXT NOT NULL REFERENCES remote_endpoint(id),
    destination_ref TEXT NOT NULL CHECK(destination_ref GLOB 'refs/heads/?*' AND instr(destination_ref,char(0))=0),
    enrollment TEXT NOT NULL CHECK(enrollment IN ('pending','enrolled','suspended','retired')),
    retired_at INTEGER CHECK(retired_at BETWEEN 0 AND 9007199254740991),
    CHECK((enrollment='retired') = (retired_at IS NOT NULL)),
    CHECK(source_endpoint_id<>destination_endpoint_id OR source_ref<>destination_ref)
) STRICT;

CREATE UNIQUE INDEX one_active_destination ON branch_binding(destination_endpoint_id,destination_ref) WHERE retired_at IS NULL;

CREATE TABLE history_epoch (
    id TEXT NOT NULL CHECK(id<>'00000000-0000-0000-0000-000000000000' AND length(id)=36 AND substr(id,9,1)='-' AND substr(id,14,1)='-' AND substr(id,19,1)='-' AND substr(id,24,1)='-' AND length(replace(id,'-',''))=32 AND replace(id,'-','') NOT GLOB '*[^0-9a-f]*') PRIMARY KEY,
    binding_id TEXT NOT NULL REFERENCES branch_binding(id),
    ordinal INTEGER NOT NULL CHECK(ordinal>0),
    object_algorithm TEXT NOT NULL CHECK(object_algorithm='sha1'),
    base_oid TEXT NOT NULL CHECK(length(base_oid)=40 AND base_oid NOT GLOB '*[^0-9a-f]*' AND base_oid <> printf('%040d',0)),
    source_anchor_oid TEXT NOT NULL CHECK(length(source_anchor_oid)=40 AND source_anchor_oid NOT GLOB '*[^0-9a-f]*' AND source_anchor_oid <> printf('%040d',0)),
    destination_anchor_oid TEXT NOT NULL CHECK(length(destination_anchor_oid)=40 AND destination_anchor_oid NOT GLOB '*[^0-9a-f]*' AND destination_anchor_oid <> printf('%040d',0)),
    retired_at INTEGER CHECK(retired_at BETWEEN 0 AND 9007199254740991),
    UNIQUE(id,binding_id),
    UNIQUE(binding_id,ordinal)
) STRICT;

CREATE UNIQUE INDEX one_active_epoch ON history_epoch(binding_id) WHERE retired_at IS NULL;

CREATE TABLE signing_plan (
    id TEXT NOT NULL CHECK(id<>'00000000-0000-0000-0000-000000000000' AND length(id)=36 AND substr(id,9,1)='-' AND substr(id,14,1)='-' AND substr(id,19,1)='-' AND substr(id,24,1)='-' AND length(replace(id,'-',''))=32 AND replace(id,'-','') NOT GLOB '*[^0-9a-f]*') PRIMARY KEY,
    binding_id TEXT NOT NULL,
    history_epoch_id TEXT NOT NULL,
    policy_revision_id TEXT NOT NULL REFERENCES policy_revision(id),
    digest TEXT NOT NULL CHECK(length(digest)=71 AND substr(digest,1,7)='sha256:' AND substr(digest,8) NOT GLOB '*[^0-9a-f]*') UNIQUE,
    digest_version INTEGER NOT NULL CHECK(digest_version=1),
    canonical_bytes BLOB NOT NULL CHECK(length(canonical_bytes) BETWEEN 1 AND 16777216),
    object_algorithm TEXT NOT NULL CHECK(object_algorithm='sha1'),
    observed_source_head_oid TEXT NOT NULL CHECK(length(observed_source_head_oid)=40 AND observed_source_head_oid NOT GLOB '*[^0-9a-f]*' AND observed_source_head_oid <> printf('%040d',0)),
    selected_source_head_oid TEXT NOT NULL CHECK(length(selected_source_head_oid)=40 AND selected_source_head_oid NOT GLOB '*[^0-9a-f]*' AND selected_source_head_oid <> printf('%040d',0)),
    expected_destination_kind TEXT NOT NULL CHECK(expected_destination_kind IN ('absent','present')),
    expected_destination_oid TEXT,
    created_at INTEGER NOT NULL CHECK(created_at BETWEEN 0 AND 9007199254740991),
    expires_at INTEGER NOT NULL CHECK(expires_at BETWEEN 0 AND 9007199254740991),
    CHECK(expires_at>created_at),
    CHECK((expected_destination_kind='absent' AND expected_destination_oid IS NULL) OR (expected_destination_kind='present' AND expected_destination_oid IS NOT NULL AND length(expected_destination_oid)=40 AND expected_destination_oid NOT GLOB '*[^0-9a-f]*' AND expected_destination_oid<>printf('%040d',0))),
    FOREIGN KEY(history_epoch_id,binding_id) REFERENCES history_epoch(id,binding_id),
    UNIQUE(id,binding_id)
) STRICT;

CREATE TABLE plan_revocation (
    signing_plan_id TEXT PRIMARY KEY REFERENCES signing_plan(id),
    actor_id TEXT NOT NULL,
    reason_code TEXT NOT NULL,
    revoked_at INTEGER NOT NULL CHECK(revoked_at BETWEEN 0 AND 9007199254740991)
) STRICT;

CREATE TABLE verification_record (
    digest TEXT PRIMARY KEY CHECK(length(digest)=71 AND substr(digest,1,7)='sha256:' AND substr(digest,8) NOT GLOB '*[^0-9a-f]*'),
    signing_plan_id TEXT NOT NULL REFERENCES signing_plan(id),
    canonical_bytes BLOB NOT NULL CHECK(length(canonical_bytes) BETWEEN 1 AND 16777216),
    object_algorithm TEXT NOT NULL CHECK(object_algorithm='sha1'),
    signed_head_oid TEXT NOT NULL CHECK(length(signed_head_oid)=40 AND signed_head_oid NOT GLOB '*[^0-9a-f]*' AND signed_head_oid<>printf('%040d',0)),
    verified_at INTEGER NOT NULL CHECK(verified_at BETWEEN 0 AND 9007199254740991),
    UNIQUE(digest,signing_plan_id),
    UNIQUE(digest,signing_plan_id,signed_head_oid)
) STRICT;

CREATE TABLE publication_plan (
    id TEXT NOT NULL CHECK(id<>'00000000-0000-0000-0000-000000000000' AND length(id)=36 AND substr(id,9,1)='-' AND substr(id,14,1)='-' AND substr(id,19,1)='-' AND substr(id,24,1)='-' AND length(replace(id,'-',''))=32 AND replace(id,'-','') NOT GLOB '*[^0-9a-f]*') PRIMARY KEY,
    signing_plan_id TEXT NOT NULL REFERENCES signing_plan(id),
    digest TEXT NOT NULL CHECK(length(digest)=71 AND substr(digest,1,7)='sha256:' AND substr(digest,8) NOT GLOB '*[^0-9a-f]*') UNIQUE,
    digest_version INTEGER NOT NULL CHECK(digest_version=1),
    canonical_bytes BLOB NOT NULL CHECK(length(canonical_bytes) BETWEEN 1 AND 16777216),
    object_algorithm TEXT NOT NULL CHECK(object_algorithm='sha1'),
    signed_head_oid TEXT NOT NULL CHECK(length(signed_head_oid)=40 AND signed_head_oid NOT GLOB '*[^0-9a-f]*' AND signed_head_oid <> printf('%040d',0)),
    verification_digest TEXT NOT NULL CHECK(length(verification_digest)=71 AND substr(verification_digest,1,7)='sha256:' AND substr(verification_digest,8) NOT GLOB '*[^0-9a-f]*'),
    created_at INTEGER NOT NULL CHECK(created_at BETWEEN 0 AND 9007199254740991),
    expires_at INTEGER NOT NULL CHECK(expires_at BETWEEN 0 AND 9007199254740991),
    CHECK(expires_at>created_at),
    FOREIGN KEY(verification_digest,signing_plan_id,signed_head_oid) REFERENCES verification_record(digest,signing_plan_id,signed_head_oid),
    UNIQUE(id,signing_plan_id)
) STRICT;

CREATE TABLE approval_record (
    id TEXT NOT NULL CHECK(id<>'00000000-0000-0000-0000-000000000000' AND length(id)=36 AND substr(id,9,1)='-' AND substr(id,14,1)='-' AND substr(id,19,1)='-' AND substr(id,24,1)='-' AND length(replace(id,'-',''))=32 AND replace(id,'-','') NOT GLOB '*[^0-9a-f]*') PRIMARY KEY,
    signing_plan_id TEXT NOT NULL REFERENCES signing_plan(id),
    publication_plan_id TEXT,
    gate TEXT NOT NULL CHECK(gate IN ('sign','sign_and_publish','publish')),
    actor_kind TEXT NOT NULL CHECK(actor_kind IN ('human','policy')),
    actor_id TEXT NOT NULL CHECK(length(actor_id)>0),
    decision TEXT NOT NULL CHECK(decision IN ('approved','rejected')),
    subject_digest TEXT NOT NULL CHECK(length(subject_digest)=71 AND substr(subject_digest,1,7)='sha256:' AND substr(subject_digest,8) NOT GLOB '*[^0-9a-f]*'),
    evidence_bytes BLOB NOT NULL CHECK(length(evidence_bytes) BETWEEN 1 AND 16777216),
    created_at INTEGER NOT NULL CHECK(created_at BETWEEN 0 AND 9007199254740991),
    expires_at INTEGER NOT NULL CHECK(expires_at BETWEEN 0 AND 9007199254740991),
    CHECK(expires_at>created_at),
    CHECK((gate='publish') = (publication_plan_id IS NOT NULL)),
    FOREIGN KEY(publication_plan_id,signing_plan_id) REFERENCES publication_plan(id,signing_plan_id),
    UNIQUE(id,signing_plan_id)
) STRICT;

CREATE TABLE approval_revocation (
    approval_id TEXT PRIMARY KEY REFERENCES approval_record(id),
    actor_id TEXT NOT NULL,
    reason_code TEXT NOT NULL,
    revoked_at INTEGER NOT NULL CHECK(revoked_at BETWEEN 0 AND 9007199254740991)
) STRICT;

CREATE TABLE job_transition (
    old_state TEXT NOT NULL,
    new_state TEXT NOT NULL,
    PRIMARY KEY(old_state,new_state)
) STRICT;

INSERT INTO job_transition(old_state,new_state) VALUES
    ('Analyzed','AwaitingSigningApproval'),
    ('Analyzed','Blocked'),
    ('Analyzed','Cancelled'),
    ('Analyzed','Failed'),
    ('Analyzed','Monitored'),
    ('Analyzed','Superseded'),
    ('Approved','Blocked'),
    ('Approved','Cancelled'),
    ('Approved','Failed'),
    ('Approved','Signing'),
    ('Approved','Superseded'),
    ('AwaitingPublicationApproval','Blocked'),
    ('AwaitingPublicationApproval','Cancelled'),
    ('AwaitingPublicationApproval','Failed'),
    ('AwaitingPublicationApproval','Publishing'),
    ('AwaitingPublicationApproval','Rejected'),
    ('AwaitingPublicationApproval','Superseded'),
    ('AwaitingSigningApproval','Approved'),
    ('AwaitingSigningApproval','Blocked'),
    ('AwaitingSigningApproval','Cancelled'),
    ('AwaitingSigningApproval','Failed'),
    ('AwaitingSigningApproval','Rejected'),
    ('AwaitingSigningApproval','Superseded'),
    ('Blocked','Analyzed'),
    ('Blocked','Approved'),
    ('Blocked','AwaitingPublicationApproval'),
    ('Blocked','AwaitingSigningApproval'),
    ('Blocked','Cancelled'),
    ('Blocked','Failed'),
    ('Blocked','Reconciling'),
    ('Blocked','Superseded'),
    ('Blocked','Verifying'),
    ('Discovered','Blocked'),
    ('Discovered','Cancelled'),
    ('Discovered','Failed'),
    ('Discovered','Fetched'),
    ('Discovered','Superseded'),
    ('Fetched','Analyzed'),
    ('Fetched','Blocked'),
    ('Fetched','Cancelled'),
    ('Fetched','Failed'),
    ('Fetched','Superseded'),
    ('KeyLocked','Approved'),
    ('KeyLocked','Blocked'),
    ('KeyLocked','Cancelled'),
    ('KeyLocked','Failed'),
    ('KeyLocked','Superseded'),
    ('Publishing','Blocked'),
    ('Publishing','Cancelled'),
    ('Publishing','Conflict'),
    ('Publishing','Failed'),
    ('Publishing','Published'),
    ('Publishing','Reconciling'),
    ('Publishing','RetryPending'),
    ('Publishing','Superseded'),
    ('Reconciling','Blocked'),
    ('Reconciling','Cancelled'),
    ('Reconciling','Conflict'),
    ('Reconciling','Failed'),
    ('Reconciling','Published'),
    ('Reconciling','RetryPending'),
    ('Reconciling','Superseded'),
    ('Reconciling','Verifying'),
    ('RetryPending','Blocked'),
    ('RetryPending','Cancelled'),
    ('RetryPending','Failed'),
    ('RetryPending','Publishing'),
    ('RetryPending','Signing'),
    ('RetryPending','Superseded'),
    ('Signing','Blocked'),
    ('Signing','Cancelled'),
    ('Signing','Failed'),
    ('Signing','KeyLocked'),
    ('Signing','Reconciling'),
    ('Signing','Superseded'),
    ('Signing','Verifying'),
    ('Verifying','AwaitingPublicationApproval'),
    ('Verifying','Blocked'),
    ('Verifying','Cancelled'),
    ('Verifying','Failed'),
    ('Verifying','SignedOnly'),
    ('Verifying','Superseded');

CREATE TABLE signing_job (
    id TEXT NOT NULL CHECK(id<>'00000000-0000-0000-0000-000000000000' AND length(id)=36 AND substr(id,9,1)='-' AND substr(id,14,1)='-' AND substr(id,19,1)='-' AND substr(id,24,1)='-' AND length(replace(id,'-',''))=32 AND replace(id,'-','') NOT GLOB '*[^0-9a-f]*') PRIMARY KEY,
    binding_id TEXT NOT NULL REFERENCES branch_binding(id),
    signing_plan_id TEXT UNIQUE,
    state TEXT NOT NULL CHECK(state IN ('Analyzed','Approved','AwaitingPublicationApproval','AwaitingSigningApproval','Blocked','Cancelled','Conflict','Discovered','Failed','Fetched','KeyLocked','Monitored','Published','Publishing','Reconciling','Rejected','RetryPending','SignedOnly','Signing','Superseded','Verifying')),
    row_version INTEGER NOT NULL DEFAULT 0 CHECK(row_version BETWEEN 0 AND 9007199254740991),
    reason_code TEXT,
    created_at INTEGER NOT NULL CHECK(created_at BETWEEN 0 AND 9007199254740991),
    updated_at INTEGER NOT NULL CHECK(updated_at BETWEEN 0 AND 9007199254740991),
    CHECK(updated_at>=created_at),
    FOREIGN KEY(signing_plan_id,binding_id) REFERENCES signing_plan(id,binding_id),
    UNIQUE(id,signing_plan_id)
) STRICT;

CREATE TABLE operation_intent (
    id TEXT NOT NULL CHECK(id<>'00000000-0000-0000-0000-000000000000' AND length(id)=36 AND substr(id,9,1)='-' AND substr(id,14,1)='-' AND substr(id,19,1)='-' AND substr(id,24,1)='-' AND length(replace(id,'-',''))=32 AND replace(id,'-','') NOT GLOB '*[^0-9a-f]*') PRIMARY KEY,
    job_id TEXT NOT NULL,
    signing_plan_id TEXT NOT NULL,
    publication_plan_id TEXT,
    authorization_id TEXT NOT NULL,
    kind TEXT NOT NULL CHECK(kind IN ('sign','publish')),
    step_index INTEGER NOT NULL CHECK(step_index BETWEEN 0 AND 255),
    attempt INTEGER NOT NULL CHECK(attempt BETWEEN 1 AND 9007199254740991),
    request_digest TEXT NOT NULL UNIQUE CHECK(length(request_digest)=71 AND substr(request_digest,1,7)='sha256:' AND substr(request_digest,8) NOT GLOB '*[^0-9a-f]*'),
    canonical_request BLOB NOT NULL CHECK(length(canonical_request) BETWEEN 1 AND 16777216),
    created_at INTEGER NOT NULL CHECK(created_at BETWEEN 0 AND 9007199254740991),
    completed_at INTEGER CHECK(completed_at BETWEEN 0 AND 9007199254740991),
    CHECK(completed_at IS NULL OR completed_at>=created_at),
    CHECK((kind='publish') = (publication_plan_id IS NOT NULL)),
    CHECK(kind='sign' OR step_index=0),
    FOREIGN KEY(job_id,signing_plan_id) REFERENCES signing_job(id,signing_plan_id),
    FOREIGN KEY(publication_plan_id,signing_plan_id) REFERENCES publication_plan(id,signing_plan_id),
    FOREIGN KEY(authorization_id,signing_plan_id) REFERENCES approval_record(id,signing_plan_id),
    UNIQUE(signing_plan_id,kind,step_index,attempt)
) STRICT;

CREATE UNIQUE INDEX one_unresolved_effect ON operation_intent(signing_plan_id,kind,step_index) WHERE completed_at IS NULL;

CREATE TABLE operation_observation (
    id TEXT NOT NULL CHECK(id<>'00000000-0000-0000-0000-000000000000' AND length(id)=36 AND substr(id,9,1)='-' AND substr(id,14,1)='-' AND substr(id,19,1)='-' AND substr(id,24,1)='-' AND length(replace(id,'-',''))=32 AND replace(id,'-','') NOT GLOB '*[^0-9a-f]*') PRIMARY KEY,
    intent_id TEXT NOT NULL REFERENCES operation_intent(id),
    kind TEXT NOT NULL CHECK(kind IN ('dispatched','transport_success','transport_error','remote_observed','object_observed')),
    evidence_bytes BLOB NOT NULL CHECK(length(evidence_bytes) BETWEEN 1 AND 16777216),
    observed_at INTEGER NOT NULL CHECK(observed_at BETWEEN 0 AND 9007199254740991)
) STRICT;

CREATE TABLE operation_result (
    intent_id TEXT PRIMARY KEY REFERENCES operation_intent(id),
    outcome TEXT NOT NULL CHECK(outcome IN ('signed','remote_match','old_state_observed','not_applied','conflict','cancelled_before_dispatch')),
    object_algorithm TEXT CHECK(object_algorithm='sha1'),
    result_oid TEXT,
    evidence_bytes BLOB NOT NULL CHECK(length(evidence_bytes) BETWEEN 1 AND 16777216),
    finished_at INTEGER NOT NULL CHECK(finished_at BETWEEN 0 AND 9007199254740991),
    CHECK((object_algorithm IS NULL AND result_oid IS NULL) OR (object_algorithm IS NOT NULL AND object_algorithm='sha1' AND result_oid IS NOT NULL AND length(result_oid)=40 AND result_oid NOT GLOB '*[^0-9a-f]*' AND result_oid<>printf('%040d',0))),
    CHECK(outcome NOT IN ('signed','remote_match') OR result_oid IS NOT NULL)
) STRICT;

CREATE TABLE destination_claim (
    endpoint_id TEXT NOT NULL REFERENCES remote_endpoint(id),
    ref TEXT NOT NULL,
    intent_id TEXT NOT NULL UNIQUE REFERENCES operation_intent(id),
    acquired_at INTEGER NOT NULL CHECK(acquired_at BETWEEN 0 AND 9007199254740991),
    PRIMARY KEY(endpoint_id,ref)
) STRICT;

CREATE TABLE commit_mapping (
    id TEXT NOT NULL CHECK(id<>'00000000-0000-0000-0000-000000000000' AND length(id)=36 AND substr(id,9,1)='-' AND substr(id,14,1)='-' AND substr(id,19,1)='-' AND substr(id,24,1)='-' AND length(replace(id,'-',''))=32 AND replace(id,'-','') NOT GLOB '*[^0-9a-f]*') PRIMARY KEY,
    history_epoch_id TEXT NOT NULL REFERENCES history_epoch(id),
    signing_plan_id TEXT NOT NULL REFERENCES signing_plan(id),
    object_algorithm TEXT NOT NULL CHECK(object_algorithm='sha1'),
    source_oid TEXT NOT NULL CHECK(length(source_oid)=40 AND source_oid NOT GLOB '*[^0-9a-f]*' AND source_oid <> printf('%040d',0)),
    signed_oid TEXT NOT NULL CHECK(length(signed_oid)=40 AND signed_oid NOT GLOB '*[^0-9a-f]*' AND signed_oid <> printf('%040d',0)),
    tree_oid TEXT NOT NULL CHECK(length(tree_oid)=40 AND tree_oid NOT GLOB '*[^0-9a-f]*' AND tree_oid <> printf('%040d',0)),
    mapped_parent_oid TEXT NOT NULL CHECK(length(mapped_parent_oid)=40 AND mapped_parent_oid NOT GLOB '*[^0-9a-f]*' AND mapped_parent_oid <> printf('%040d',0)),
    transform_digest TEXT NOT NULL CHECK(length(transform_digest)=71 AND substr(transform_digest,1,7)='sha256:' AND substr(transform_digest,8) NOT GLOB '*[^0-9a-f]*'),
    verification_digest TEXT NOT NULL CHECK(length(verification_digest)=71 AND substr(verification_digest,1,7)='sha256:' AND substr(verification_digest,8) NOT GLOB '*[^0-9a-f]*'),
    signer_fingerprint TEXT NOT NULL CHECK(length(signer_fingerprint)=40 AND signer_fingerprint NOT GLOB '*[^0-9A-F]*'),
    verified_at INTEGER NOT NULL CHECK(verified_at BETWEEN 0 AND 9007199254740991),
    FOREIGN KEY(verification_digest,signing_plan_id) REFERENCES verification_record(digest,signing_plan_id),
    UNIQUE(history_epoch_id,source_oid,transform_digest,mapped_parent_oid)
) STRICT;

CREATE TABLE recovery_pin (
    ref TEXT PRIMARY KEY CHECK(ref GLOB 'refs/gpgsignsystem/recovery/?*'),
    signing_plan_id TEXT NOT NULL REFERENCES signing_plan(id),
    intent_id TEXT REFERENCES operation_intent(id),
    mapping_id TEXT REFERENCES commit_mapping(id),
    object_algorithm TEXT NOT NULL CHECK(object_algorithm='sha1'),
    object_oid TEXT NOT NULL CHECK(length(object_oid)=40 AND object_oid NOT GLOB '*[^0-9a-f]*' AND object_oid <> printf('%040d',0)),
    created_at INTEGER NOT NULL CHECK(created_at BETWEEN 0 AND 9007199254740991),
    released_at INTEGER CHECK(released_at BETWEEN 0 AND 9007199254740991),
    CHECK(released_at IS NULL OR released_at>=created_at)
) STRICT;

CREATE TABLE ipc_mutation_request (
    actor_id TEXT NOT NULL CHECK(length(actor_id)>0),
    operation_id TEXT NOT NULL CHECK(operation_id<>'00000000-0000-0000-0000-000000000000' AND length(operation_id)=36 AND substr(operation_id,9,1)='-' AND substr(operation_id,14,1)='-' AND substr(operation_id,19,1)='-' AND substr(operation_id,24,1)='-' AND length(replace(operation_id,'-',''))=32 AND replace(operation_id,'-','') NOT GLOB '*[^0-9a-f]*'),
    method TEXT NOT NULL CHECK(length(method) BETWEEN 1 AND 120),
    expected_state_revision INTEGER NOT NULL CHECK(expected_state_revision BETWEEN 0 AND 9007199254740991),
    request_digest TEXT NOT NULL CHECK(length(request_digest)=71 AND substr(request_digest,1,7)='sha256:' AND substr(request_digest,8) NOT GLOB '*[^0-9a-f]*'),
    canonical_response BLOB NOT NULL CHECK(length(canonical_response) BETWEEN 1 AND 16777216),
    created_at INTEGER NOT NULL CHECK(created_at BETWEEN 0 AND 9007199254740991),
    PRIMARY KEY(actor_id,operation_id)
) STRICT;

CREATE TABLE audit_event (
    sequence INTEGER PRIMARY KEY CHECK(sequence>0),
    event_type TEXT NOT NULL CHECK(length(event_type) BETWEEN 1 AND 120),
    actor_id TEXT NOT NULL,
    job_id TEXT REFERENCES signing_job(id),
    canonical_payload BLOB NOT NULL CHECK(length(canonical_payload) BETWEEN 1 AND 1048576),
    previous_hash TEXT NOT NULL CHECK(length(previous_hash)=71 AND substr(previous_hash,1,7)='sha256:' AND substr(previous_hash,8) NOT GLOB '*[^0-9a-f]*'),
    event_hash TEXT NOT NULL CHECK(length(event_hash)=71 AND substr(event_hash,1,7)='sha256:' AND substr(event_hash,8) NOT GLOB '*[^0-9a-f]*') UNIQUE,
    occurred_at INTEGER NOT NULL CHECK(occurred_at BETWEEN 0 AND 9007199254740991)
) STRICT;


CREATE INDEX endpoint_repository ON remote_endpoint(repository_id);
CREATE INDEX epoch_binding ON history_epoch(binding_id);
CREATE INDEX plan_epoch ON signing_plan(history_epoch_id,binding_id);
CREATE INDEX plan_policy ON signing_plan(policy_revision_id);
CREATE INDEX verification_plan ON verification_record(signing_plan_id);
CREATE INDEX publication_signing_plan ON publication_plan(signing_plan_id);
CREATE INDEX approval_signing_plan ON approval_record(signing_plan_id);
CREATE INDEX job_binding_state ON signing_job(binding_id,state);
CREATE INDEX intent_job ON operation_intent(job_id,signing_plan_id);
CREATE INDEX intent_authorization ON operation_intent(authorization_id,signing_plan_id);
CREATE INDEX observation_intent ON operation_observation(intent_id,observed_at);
CREATE INDEX mapping_plan ON commit_mapping(signing_plan_id);
CREATE INDEX recovery_plan ON recovery_pin(signing_plan_id);
CREATE INDEX audit_job ON audit_event(job_id);

-- SQL guards are defense in depth; policy, digest and crypto checks are application duties.
CREATE TRIGGER daemon_control_cas BEFORE UPDATE ON daemon_control BEGIN
    SELECT CASE WHEN NEW.singleton_id<>OLD.singleton_id OR NEW.state_revision<>OLD.state_revision+1
        THEN RAISE(ABORT,'daemon control revision mismatch') END;
END;
CREATE TRIGGER daemon_control_retained BEFORE DELETE ON daemon_control BEGIN SELECT RAISE(ABORT,'daemon control retained'); END;
CREATE TRIGGER binding_identity BEFORE UPDATE ON branch_binding BEGIN
    SELECT CASE WHEN NEW.id<>OLD.id OR NEW.source_endpoint_id<>OLD.source_endpoint_id OR NEW.source_ref<>OLD.source_ref
        OR NEW.destination_endpoint_id<>OLD.destination_endpoint_id OR NEW.destination_ref<>OLD.destination_ref
        OR (OLD.retired_at IS NOT NULL AND NEW.retired_at IS NOT OLD.retired_at)
        THEN RAISE(ABORT,'binding route immutable; create replacement') END;
END;
CREATE TRIGGER epoch_identity BEFORE UPDATE ON history_epoch BEGIN
    SELECT CASE WHEN NEW.id<>OLD.id OR NEW.binding_id<>OLD.binding_id OR NEW.ordinal<>OLD.ordinal
        OR NEW.object_algorithm<>OLD.object_algorithm OR NEW.base_oid<>OLD.base_oid
        OR NEW.source_anchor_oid<>OLD.source_anchor_oid OR NEW.destination_anchor_oid<>OLD.destination_anchor_oid
        OR (OLD.retired_at IS NOT NULL AND NEW.retired_at IS NOT OLD.retired_at)
        THEN RAISE(ABORT,'history epoch anchors immutable') END;
END;
CREATE TRIGGER approval_subject BEFORE INSERT ON approval_record BEGIN
    SELECT CASE WHEN NEW.created_at<(SELECT created_at FROM signing_plan WHERE id=NEW.signing_plan_id)
        OR NEW.expires_at>(SELECT expires_at FROM signing_plan WHERE id=NEW.signing_plan_id)
        THEN RAISE(ABORT,'approval outside plan validity') END;
    SELECT CASE WHEN NEW.subject_digest<>CASE WHEN NEW.gate='publish'
        THEN (SELECT digest FROM publication_plan WHERE id=NEW.publication_plan_id)
        ELSE (SELECT digest FROM signing_plan WHERE id=NEW.signing_plan_id) END
        THEN RAISE(ABORT,'approval digest mismatch') END;
    SELECT CASE WHEN NEW.gate='publish' AND
        (NEW.created_at<(SELECT created_at FROM publication_plan WHERE id=NEW.publication_plan_id)
        OR NEW.expires_at>(SELECT expires_at FROM publication_plan WHERE id=NEW.publication_plan_id))
        THEN RAISE(ABORT,'approval outside publication validity') END;
END;
CREATE TRIGGER publication_validity BEFORE INSERT ON publication_plan BEGIN
    SELECT CASE WHEN NEW.created_at<(SELECT verified_at FROM verification_record WHERE digest=NEW.verification_digest)
        THEN RAISE(ABORT,'publication predates verification') END;
    SELECT CASE WHEN NEW.created_at<(SELECT created_at FROM signing_plan WHERE id=NEW.signing_plan_id)
        OR NEW.expires_at>(SELECT expires_at FROM signing_plan WHERE id=NEW.signing_plan_id)
        THEN RAISE(ABORT,'publication outside signing validity') END;
END;
CREATE TRIGGER approval_revocation_time BEFORE INSERT ON approval_revocation BEGIN
    SELECT CASE WHEN NEW.revoked_at<(SELECT created_at FROM approval_record WHERE id=NEW.approval_id)
        THEN RAISE(ABORT,'revocation precedes approval') END;
END;
CREATE TRIGGER plan_revocation_time BEFORE INSERT ON plan_revocation BEGIN
    SELECT CASE WHEN NEW.revoked_at<(SELECT created_at FROM signing_plan WHERE id=NEW.signing_plan_id)
        THEN RAISE(ABORT,'revocation precedes plan') END;
END;
CREATE TRIGGER job_initial BEFORE INSERT ON signing_job BEGIN
    SELECT CASE WHEN NEW.state<>'Discovered' OR NEW.row_version<>0 OR NEW.signing_plan_id IS NOT NULL
        THEN RAISE(ABORT,'job must start discovered') END;
END;
CREATE TRIGGER job_cas_transition BEFORE UPDATE ON signing_job BEGIN
    SELECT CASE WHEN NEW.state IN ('Failed','Cancelled','Superseded','Rejected','Published','SignedOnly','Monitored','Conflict') AND EXISTS
        (SELECT 1 FROM operation_intent WHERE job_id=OLD.id AND completed_at IS NULL)
        THEN RAISE(ABORT,'unresolved effect requires reconciliation') END;
    SELECT CASE WHEN NEW.id<>OLD.id OR NEW.binding_id<>OLD.binding_id OR NEW.created_at<>OLD.created_at
        OR (OLD.signing_plan_id IS NOT NULL AND NEW.signing_plan_id IS NOT OLD.signing_plan_id)
        THEN RAISE(ABORT,'job identity is immutable') END;
    SELECT CASE WHEN NEW.row_version<>OLD.row_version+1 OR NEW.updated_at<OLD.updated_at
        THEN RAISE(ABORT,'job version or time mismatch') END;
    SELECT CASE WHEN NEW.state<>OLD.state AND NOT EXISTS
        (SELECT 1 FROM job_transition WHERE old_state=OLD.state AND new_state=NEW.state)
        THEN RAISE(ABORT,'invalid job state transition') END;
    SELECT CASE WHEN NEW.state IN ('AwaitingSigningApproval','Approved','Signing','Verifying','AwaitingPublicationApproval','Publishing','Published','SignedOnly','KeyLocked','Reconciling','RetryPending')
        AND NEW.signing_plan_id IS NULL THEN RAISE(ABORT,'state requires exact signing plan') END;
END;
CREATE TRIGGER intent_authorization BEFORE INSERT ON operation_intent BEGIN
    SELECT CASE WHEN NEW.attempt<>COALESCE((SELECT max(attempt) FROM operation_intent
        WHERE signing_plan_id=NEW.signing_plan_id AND kind=NEW.kind AND step_index=NEW.step_index),0)+1
        THEN RAISE(ABORT,'intent attempt must advance exactly once') END;
    SELECT CASE WHEN NOT EXISTS(SELECT 1 FROM daemon_control WHERE singleton_id=1 AND paused=0 AND active_configuration_digest IS NOT NULL)
        THEN RAISE(ABORT,'daemon is paused or unconfigured') END;
    SELECT CASE WHEN NOT EXISTS(SELECT 1 FROM signing_plan p JOIN history_epoch e ON e.id=p.history_epoch_id
        JOIN branch_binding b ON b.id=p.binding_id WHERE p.id=NEW.signing_plan_id AND e.retired_at IS NULL
        AND b.enrollment='enrolled' AND b.retired_at IS NULL)
        THEN RAISE(ABORT,'binding or epoch is not active') END;
    SELECT CASE WHEN NEW.completed_at IS NOT NULL THEN RAISE(ABORT,'intent must start unresolved') END;
    SELECT CASE WHEN NOT EXISTS(SELECT 1 FROM approval_record a WHERE a.id=NEW.authorization_id
        AND a.signing_plan_id=NEW.signing_plan_id AND a.decision='approved'
        AND a.created_at<=NEW.created_at AND a.expires_at>NEW.created_at
        AND NOT EXISTS(SELECT 1 FROM approval_revocation r WHERE r.approval_id=a.id)
        AND ((NEW.kind='sign' AND a.gate IN ('sign','sign_and_publish')) OR
             (NEW.kind='publish' AND (a.gate='sign_and_publish' OR
             (a.gate='publish' AND a.publication_plan_id=NEW.publication_plan_id)))))
        THEN RAISE(ABORT,'intent lacks matching current approval') END;
    SELECT CASE WHEN EXISTS(SELECT 1 FROM plan_revocation WHERE signing_plan_id=NEW.signing_plan_id)
        THEN RAISE(ABORT,'signing plan revoked') END;
    SELECT CASE WHEN NEW.kind='publish' AND NOT EXISTS(SELECT 1 FROM publication_plan p
        WHERE p.id=NEW.publication_plan_id AND p.created_at<=NEW.created_at AND p.expires_at>NEW.created_at)
        THEN RAISE(ABORT,'publication plan expired') END;
    SELECT CASE WHEN (SELECT state FROM signing_job WHERE id=NEW.job_id)<>CASE WHEN NEW.kind='sign' THEN 'Signing' ELSE 'Publishing' END
        THEN RAISE(ABORT,'job not at effect dispatch state') END;
END;
CREATE TRIGGER intent_completion BEFORE UPDATE ON operation_intent BEGIN
    SELECT CASE WHEN NEW.id<>OLD.id OR NEW.job_id<>OLD.job_id OR NEW.signing_plan_id<>OLD.signing_plan_id
        OR NEW.publication_plan_id IS NOT OLD.publication_plan_id OR NEW.authorization_id<>OLD.authorization_id
        OR NEW.kind<>OLD.kind OR NEW.step_index<>OLD.step_index OR NEW.attempt<>OLD.attempt
        OR NEW.request_digest<>OLD.request_digest OR NEW.canonical_request<>OLD.canonical_request OR NEW.created_at<>OLD.created_at
        OR OLD.completed_at IS NOT NULL OR NEW.completed_at IS NULL
        THEN RAISE(ABORT,'intent immutable except first completion') END;
    SELECT CASE WHEN NOT EXISTS(SELECT 1 FROM operation_result WHERE intent_id=NEW.id AND finished_at<=NEW.completed_at)
        THEN RAISE(ABORT,'conclusive result required before completion') END;
END;
CREATE TRIGGER result_matches_intent BEFORE INSERT ON operation_result BEGIN
    SELECT CASE WHEN NEW.outcome='old_state_observed' AND NEW.result_oid IS NOT
        (SELECT p.expected_destination_oid FROM operation_intent i JOIN signing_plan p ON p.id=i.signing_plan_id WHERE i.id=NEW.intent_id)
        THEN RAISE(ABORT,'observed old state differs from plan expectation') END;
    SELECT CASE WHEN NEW.finished_at<(SELECT created_at FROM operation_intent WHERE id=NEW.intent_id)
        OR (NEW.outcome='signed' AND (SELECT kind FROM operation_intent WHERE id=NEW.intent_id)<>'sign')
        OR (NEW.outcome IN ('remote_match','old_state_observed','conflict') AND (SELECT kind FROM operation_intent WHERE id=NEW.intent_id)<>'publish')
        THEN RAISE(ABORT,'result does not match intent') END;
    SELECT CASE WHEN NEW.outcome='remote_match' AND NEW.result_oid<>(SELECT p.signed_head_oid
        FROM operation_intent i JOIN publication_plan p ON p.id=i.publication_plan_id WHERE i.id=NEW.intent_id)
        THEN RAISE(ABORT,'remote result differs from publication plan') END;
END;
CREATE TRIGGER destination_claim_matches BEFORE INSERT ON destination_claim BEGIN
    SELECT CASE WHEN NOT EXISTS(SELECT 1 FROM operation_intent i JOIN signing_plan p ON p.id=i.signing_plan_id
        JOIN branch_binding b ON b.id=p.binding_id WHERE i.id=NEW.intent_id AND i.kind='publish' AND i.completed_at IS NULL
        AND b.destination_endpoint_id=NEW.endpoint_id AND b.destination_ref=NEW.ref)
        THEN RAISE(ABORT,'destination claim does not match intent') END;
END;
CREATE TRIGGER destination_claim_release BEFORE DELETE ON destination_claim BEGIN
    SELECT CASE WHEN (SELECT completed_at FROM operation_intent WHERE id=OLD.intent_id) IS NULL
        THEN RAISE(ABORT,'unresolved publication keeps destination claim') END;
END;
CREATE TRIGGER recovery_pin_scope BEFORE INSERT ON recovery_pin BEGIN
    SELECT CASE WHEN (NEW.intent_id IS NOT NULL AND NEW.signing_plan_id<>(SELECT signing_plan_id FROM operation_intent WHERE id=NEW.intent_id))
        OR (NEW.mapping_id IS NOT NULL AND NEW.signing_plan_id<>(SELECT signing_plan_id FROM commit_mapping WHERE id=NEW.mapping_id))
        THEN RAISE(ABORT,'recovery pin plan mismatch') END;
END;
CREATE TRIGGER recovery_pin_identity BEFORE UPDATE ON recovery_pin BEGIN
    SELECT CASE WHEN NEW.ref<>OLD.ref OR NEW.signing_plan_id<>OLD.signing_plan_id OR NEW.intent_id IS NOT OLD.intent_id
        OR NEW.mapping_id IS NOT OLD.mapping_id OR NEW.object_algorithm<>OLD.object_algorithm OR NEW.object_oid<>OLD.object_oid
        OR NEW.created_at<>OLD.created_at OR OLD.released_at IS NOT NULL OR NEW.released_at IS NULL
        THEN RAISE(ABORT,'recovery pin immutable except first release') END;
END;
CREATE TRIGGER recovery_pin_delete BEFORE DELETE ON recovery_pin BEGIN SELECT RAISE(ABORT,'recovery pin records retained'); END;
CREATE TRIGGER mapping_matches_epoch BEFORE INSERT ON commit_mapping BEGIN
    SELECT CASE WHEN NEW.history_epoch_id<>(SELECT history_epoch_id FROM signing_plan WHERE id=NEW.signing_plan_id)
        THEN RAISE(ABORT,'mapping epoch mismatch') END;
END;
CREATE TRIGGER audit_order BEFORE INSERT ON audit_event BEGIN
    SELECT CASE WHEN NEW.sequence<>COALESCE((SELECT max(sequence) FROM audit_event),0)+1
        OR NEW.previous_hash<>COALESCE((SELECT event_hash FROM audit_event ORDER BY sequence DESC LIMIT 1),
            'sha256:0000000000000000000000000000000000000000000000000000000000000000')
        THEN RAISE(ABORT,'audit chain discontinuity') END;
END;

CREATE TRIGGER immutable_schema_migration_update BEFORE UPDATE ON schema_migration BEGIN SELECT RAISE(ABORT,'schema_migration is append-only'); END;

CREATE TRIGGER immutable_schema_migration_delete BEFORE DELETE ON schema_migration BEGIN SELECT RAISE(ABORT,'schema_migration is append-only'); END;

CREATE TRIGGER immutable_remote_endpoint_update BEFORE UPDATE ON remote_endpoint BEGIN SELECT RAISE(ABORT,'remote_endpoint is append-only'); END;

CREATE TRIGGER immutable_remote_endpoint_delete BEFORE DELETE ON remote_endpoint BEGIN SELECT RAISE(ABORT,'remote_endpoint is append-only'); END;

CREATE TRIGGER immutable_policy_revision_update BEFORE UPDATE ON policy_revision BEGIN SELECT RAISE(ABORT,'policy_revision is append-only'); END;

CREATE TRIGGER immutable_policy_revision_delete BEFORE DELETE ON policy_revision BEGIN SELECT RAISE(ABORT,'policy_revision is append-only'); END;

CREATE TRIGGER immutable_signing_plan_update BEFORE UPDATE ON signing_plan BEGIN SELECT RAISE(ABORT,'signing_plan is append-only'); END;

CREATE TRIGGER immutable_signing_plan_delete BEFORE DELETE ON signing_plan BEGIN SELECT RAISE(ABORT,'signing_plan is append-only'); END;

CREATE TRIGGER immutable_plan_revocation_update BEFORE UPDATE ON plan_revocation BEGIN SELECT RAISE(ABORT,'plan_revocation is append-only'); END;

CREATE TRIGGER immutable_plan_revocation_delete BEFORE DELETE ON plan_revocation BEGIN SELECT RAISE(ABORT,'plan_revocation is append-only'); END;

CREATE TRIGGER immutable_publication_plan_update BEFORE UPDATE ON publication_plan BEGIN SELECT RAISE(ABORT,'publication_plan is append-only'); END;

CREATE TRIGGER immutable_publication_plan_delete BEFORE DELETE ON publication_plan BEGIN SELECT RAISE(ABORT,'publication_plan is append-only'); END;

CREATE TRIGGER immutable_approval_record_update BEFORE UPDATE ON approval_record BEGIN SELECT RAISE(ABORT,'approval_record is append-only'); END;

CREATE TRIGGER immutable_approval_record_delete BEFORE DELETE ON approval_record BEGIN SELECT RAISE(ABORT,'approval_record is append-only'); END;

CREATE TRIGGER immutable_approval_revocation_update BEFORE UPDATE ON approval_revocation BEGIN SELECT RAISE(ABORT,'approval_revocation is append-only'); END;

CREATE TRIGGER immutable_approval_revocation_delete BEFORE DELETE ON approval_revocation BEGIN SELECT RAISE(ABORT,'approval_revocation is append-only'); END;

CREATE TRIGGER immutable_job_transition_update BEFORE UPDATE ON job_transition BEGIN SELECT RAISE(ABORT,'job_transition is append-only'); END;

CREATE TRIGGER immutable_job_transition_delete BEFORE DELETE ON job_transition BEGIN SELECT RAISE(ABORT,'job_transition is append-only'); END;

CREATE TRIGGER immutable_operation_observation_update BEFORE UPDATE ON operation_observation BEGIN SELECT RAISE(ABORT,'operation_observation is append-only'); END;

CREATE TRIGGER immutable_operation_observation_delete BEFORE DELETE ON operation_observation BEGIN SELECT RAISE(ABORT,'operation_observation is append-only'); END;

CREATE TRIGGER immutable_operation_result_update BEFORE UPDATE ON operation_result BEGIN SELECT RAISE(ABORT,'operation_result is append-only'); END;

CREATE TRIGGER immutable_operation_result_delete BEFORE DELETE ON operation_result BEGIN SELECT RAISE(ABORT,'operation_result is append-only'); END;

CREATE TRIGGER immutable_commit_mapping_update BEFORE UPDATE ON commit_mapping BEGIN SELECT RAISE(ABORT,'commit_mapping is append-only'); END;

CREATE TRIGGER immutable_commit_mapping_delete BEFORE DELETE ON commit_mapping BEGIN SELECT RAISE(ABORT,'commit_mapping is append-only'); END;

CREATE TRIGGER immutable_audit_event_update BEFORE UPDATE ON audit_event BEGIN SELECT RAISE(ABORT,'audit_event is append-only'); END;

CREATE TRIGGER immutable_audit_event_delete BEFORE DELETE ON audit_event BEGIN SELECT RAISE(ABORT,'audit_event is append-only'); END;

CREATE TRIGGER immutable_destination_claim_update BEFORE UPDATE ON destination_claim BEGIN SELECT RAISE(ABORT,'destination claim immutable'); END;

CREATE TRIGGER immutable_operation_intent_delete BEFORE DELETE ON operation_intent BEGIN SELECT RAISE(ABORT,'operation intent retained'); END;

CREATE TRIGGER immutable_signing_job_delete BEFORE DELETE ON signing_job BEGIN SELECT RAISE(ABORT,'signing job retained'); END;

CREATE TRIGGER immutable_verification_record_update BEFORE UPDATE ON verification_record BEGIN SELECT RAISE(ABORT,'verification_record is append-only'); END;
CREATE TRIGGER immutable_verification_record_delete BEFORE DELETE ON verification_record BEGIN SELECT RAISE(ABORT,'verification_record is append-only'); END;
CREATE TRIGGER immutable_ipc_mutation_request_update BEFORE UPDATE ON ipc_mutation_request BEGIN SELECT RAISE(ABORT,'ipc_mutation_request is append-only'); END;
CREATE TRIGGER immutable_ipc_mutation_request_delete BEFORE DELETE ON ipc_mutation_request BEGIN SELECT RAISE(ABORT,'ipc_mutation_request is append-only'); END;

INSERT INTO schema_migration(version,contract_name,applied_at) VALUES(1,'gpgsignsystem.storage.v1',CAST(strftime('%s','now') AS INTEGER));

PRAGMA user_version = 1;
COMMIT;
