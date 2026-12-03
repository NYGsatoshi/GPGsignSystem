//! Public-API checks against synthetic local storage and independent Python
//! vectors. Offline SQLite connections are opened only after dropping the store.
//! These checks do not qualify real power loss, Windows ACLs, IPC or signing.

use std::fs;
use std::path::Path;
use std::process::Command;

use gpgsign_domain::{AuditDigest, OperationId, RowVersion, UtcSeconds};
use gpgsign_state::{
    ActorId, AuditCheckpoint, DATABASE_FILE_NAME, ErrorCode, LOCK_FILE_NAME, MutationReceipt,
    PauseRequest, StateError, StateStore,
};
use rusqlite::{Connection, OpenFlags, params};
use serde_json::Value;
use tempfile::TempDir;

const NOW: u64 = 1_796_256_000;

fn time(value: u64) -> UtcSeconds {
    UtcSeconds::new(value).unwrap()
}

fn operation(number: u64) -> OperationId {
    OperationId::parse(&format!("00000000-0000-4000-8000-{number:012x}")).unwrap()
}

fn request(number: u64, revision: u64, reason: &str) -> PauseRequest {
    PauseRequest::new(
        operation(number),
        RowVersion::new(revision).unwrap(),
        reason,
    )
    .unwrap()
}

fn actor() -> ActorId {
    ActorId::new("synthetic-owner").unwrap()
}

fn private_tempdir() -> TempDir {
    let mut builder = tempfile::Builder::new();
    builder.prefix("gpgsign-state-test-");
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        builder.permissions(fs::Permissions::from_mode(0o700));
    }
    builder.tempdir().unwrap()
}

fn fresh() -> (TempDir, StateStore) {
    let directory = private_tempdir();
    let store = StateStore::create(directory.path()).unwrap();
    (directory, store)
}

fn rejected<T>(result: Result<T, StateError>, code: ErrorCode) -> StateError {
    match result {
        Ok(_) => panic!("operation unexpectedly succeeded; expected {code:?}"),
        Err(error) => {
            assert_eq!(error.code(), code);
            error
        }
    }
}

fn offline_connection(root: &Path) -> Connection {
    Connection::open_with_flags(
        root.join(DATABASE_FILE_NAME),
        OpenFlags::SQLITE_OPEN_READ_WRITE,
    )
    .unwrap()
}

fn assert_same_receipt(first: &MutationReceipt, replay: &MutationReceipt) {
    assert_eq!(first.operation_id(), replay.operation_id());
    assert_eq!(first.state_revision(), replay.state_revision());
    assert_eq!(first.request_digest(), replay.request_digest());
    assert_eq!(first.canonical_response(), replay.canonical_response());
    assert_eq!(first.created_at(), replay.created_at());
}

fn remove_guard_for_offline_mutation(db: &Connection, trigger: &str, sql: &str) {
    let original: String = db
        .query_row(
            "SELECT sql FROM sqlite_schema WHERE type='trigger' AND name=?1",
            [trigger],
            |row| row.get(0),
        )
        .unwrap();
    // Only fixed test-selected trigger names reach this fixture helper.
    db.execute_batch(&format!("DROP TRIGGER {trigger};"))
        .unwrap();
    db.execute_batch(sql).unwrap();
    db.execute_batch(&original).unwrap();
}

#[test]
fn fresh_store_is_paused_unconfigured_and_has_no_receipt_or_audit() {
    let (_directory, store) = fresh();
    let control = store.control().unwrap();
    assert!(control.paused());
    assert_eq!(control.state_revision().as_u64(), 0);
    assert!(control.active_configuration_digest().is_none());
    assert!(store.receipt(&actor(), &operation(1)).unwrap().is_none());
    let checkpoint = store.verify_audit(None).unwrap();
    assert_eq!(checkpoint.sequence(), 0);
    assert_eq!(
        checkpoint.event_hash().as_str(),
        "sha256:0000000000000000000000000000000000000000000000000000000000000000"
    );
    assert_eq!(
        store
            .verify_audit(Some(&AuditCheckpoint::genesis()))
            .unwrap()
            .sequence(),
        0
    );
}

#[test]
fn runtime_reports_required_connection_controls_on_create_and_reopen() {
    let (directory, store) = fresh();
    let original_report = store.runtime().clone();
    for report in [&original_report, store.runtime()] {
        assert_eq!(report.sqlite_version(), rusqlite::version());
        let version: Vec<u32> = report
            .sqlite_version()
            .split('.')
            .map(|part| part.parse().unwrap())
            .collect();
        assert_eq!(version.len(), 3);
        assert!(version.as_slice() >= [3, 53, 1].as_slice());
        assert!(!report.sqlite_source_id().is_empty());
        assert!(report.foreign_keys());
        assert!(report.recursive_triggers());
        assert!(!report.trusted_schema());
        assert!(report.defensive());
        assert!(!report.writable_schema());
        assert!(!report.extension_loading());
        assert_eq!(report.journal_mode(), "wal");
        assert_eq!(report.synchronous(), 2);
        assert_eq!(report.busy_timeout_ms(), 5_000);
        assert_eq!(report.migration_digest().as_str().len(), 71);
        assert_eq!(report.schema_digest().as_str().len(), 71);
    }
    drop(store);
    {
        // Only persistent database properties are asserted through a fresh
        // independent connection. Per-connection controls belong to the report
        // read back by StateStore, not to defaults on this diagnostic handle.
        let db = offline_connection(directory.path());
        let mode: String = db
            .query_row("PRAGMA journal_mode", [], |row| row.get(0))
            .unwrap();
        let version: i64 = db
            .query_row("PRAGMA user_version", [], |row| row.get(0))
            .unwrap();
        let integrity: String = db
            .query_row("PRAGMA integrity_check", [], |row| row.get(0))
            .unwrap();
        assert_eq!(mode, "wal");
        assert_eq!(version, 1);
        assert_eq!(integrity, "ok");
    }
    let reopened = StateStore::open(directory.path(), None).unwrap();
    assert_eq!(&original_report, reopened.runtime());
}

#[test]
fn create_accepts_an_absent_private_child_directory() {
    let parent = private_tempdir();
    let path = parent.path().join("state");
    let store = StateStore::create(&path).unwrap();
    assert!(path.join(DATABASE_FILE_NAME).is_file());
    assert!(path.join(LOCK_FILE_NAME).is_file());
    drop(store);
    StateStore::open(&path, Some(&AuditCheckpoint::genesis())).unwrap();
}

#[test]
fn pause_and_receipt_survive_close_and_reopen() {
    let (directory, mut store) = fresh();
    let request = request(1, 0, "Synthetic review");
    let first = store.pause(&actor(), &request, time(NOW)).unwrap();
    let checkpoint = store.verify_audit(None).unwrap();
    assert_eq!(checkpoint.sequence(), 1);
    drop(store);

    let mut reopened = StateStore::open(directory.path(), Some(&checkpoint)).unwrap();
    let control = reopened.control().unwrap();
    assert!(control.paused());
    assert!(control.active_configuration_digest().is_none());
    assert_eq!(control.state_revision().as_u64(), 1);
    let loaded = reopened.receipt(&actor(), &operation(1)).unwrap().unwrap();
    assert_same_receipt(&first, &loaded);
    let replay = reopened.pause(&actor(), &request, time(NOW + 99)).unwrap();
    assert_same_receipt(&first, &replay);
    assert_eq!(
        reopened.verify_audit(Some(&checkpoint)).unwrap().sequence(),
        1
    );
}

#[test]
fn exact_replay_precedes_stale_revision_and_retains_original_time() {
    let (_directory, mut store) = fresh();
    let initial = request(1, 0, "Initial request");
    let first = store.pause(&actor(), &initial, time(NOW)).unwrap();
    store
        .pause(&actor(), &request(2, 1, "Later request"), time(NOW + 1))
        .unwrap();

    let replay = store.pause(&actor(), &initial, time(NOW + 2)).unwrap();
    assert_same_receipt(&first, &replay);
    assert_eq!(replay.state_revision().as_u64(), 1);
    assert_eq!(store.control().unwrap().state_revision().as_u64(), 2);
    assert_eq!(store.verify_audit(None).unwrap().sequence(), 2);
}

#[test]
fn operation_key_cannot_change_reason_or_expected_revision() {
    let (_directory, mut store) = fresh();
    let accepted = store
        .pause(&actor(), &request(1, 0, "Original reason"), time(NOW))
        .unwrap();
    for changed in [
        request(1, 0, "Changed reason"),
        request(1, 1, "Original reason"),
    ] {
        rejected(
            store.pause(&actor(), &changed, time(NOW + 1)),
            ErrorCode::IdempotencyConflict,
        );
    }
    let loaded = store.receipt(&actor(), &operation(1)).unwrap().unwrap();
    assert_same_receipt(&accepted, &loaded);
    assert_eq!(store.verify_audit(None).unwrap().sequence(), 1);
}

#[test]
fn operation_keys_and_receipt_lookup_are_scoped_to_actor() {
    let (_directory, mut store) = fresh();
    let other = ActorId::new("synthetic-other-owner").unwrap();
    let first = store
        .pause(&actor(), &request(1, 0, "First actor"), time(NOW))
        .unwrap();
    assert!(store.receipt(&other, &operation(1)).unwrap().is_none());

    let second = store
        .pause(&other, &request(1, 1, "Second actor"), time(NOW + 1))
        .unwrap();
    assert_eq!(first.operation_id(), second.operation_id());
    assert_ne!(first.request_digest(), second.request_digest());
    assert_eq!(first.state_revision().as_u64(), 1);
    assert_eq!(second.state_revision().as_u64(), 2);
    assert_same_receipt(
        &first,
        &store.receipt(&actor(), &operation(1)).unwrap().unwrap(),
    );
    assert_same_receipt(
        &second,
        &store.receipt(&other, &operation(1)).unwrap().unwrap(),
    );
}

#[test]
fn stale_compare_and_swap_does_not_consume_key_or_append_audit() {
    let (directory, mut store) = fresh();
    store
        .pause(&actor(), &request(1, 0, "Accepted"), time(NOW))
        .unwrap();
    let checkpoint = store.verify_audit(None).unwrap();
    rejected(
        store.pause(&actor(), &request(2, 0, "Stale"), time(NOW + 1)),
        ErrorCode::StaleRevision,
    );
    assert!(store.receipt(&actor(), &operation(2)).unwrap().is_none());
    assert_eq!(store.control().unwrap().state_revision().as_u64(), 1);
    assert_eq!(
        store.verify_audit(Some(&checkpoint)).unwrap().event_hash(),
        checkpoint.event_hash()
    );
    drop(store);
    {
        let db = offline_connection(directory.path());
        let counts: (i64, i64, i64) = db
            .query_row(
                "SELECT (SELECT state_revision FROM daemon_control), \
                 (SELECT count(*) FROM ipc_mutation_request), \
                 (SELECT count(*) FROM audit_event)",
                [],
                |row| Ok((row.get(0)?, row.get(1)?, row.get(2)?)),
            )
            .unwrap();
        assert_eq!(counts, (1, 1, 1));
    }
    let mut reopened = StateStore::open(directory.path(), Some(&checkpoint)).unwrap();
    let accepted = reopened
        .pause(&actor(), &request(2, 1, "Now current"), time(NOW + 2))
        .unwrap();
    assert_eq!(accepted.state_revision().as_u64(), 2);
}

#[test]
fn actor_and_reason_bounds_count_unicode_scalars() {
    assert!(ActorId::new(&"🦀".repeat(200)).is_ok());
    rejected(ActorId::new(""), ErrorCode::InvalidInput);
    rejected(ActorId::new(&"🦀".repeat(201)), ErrorCode::InvalidInput);
    assert!(PauseRequest::new(operation(1), RowVersion::new(0).unwrap(), "").is_ok());
    let (_directory, mut store) = fresh();
    let accepted = request(1, 0, &"🦀".repeat(512));
    assert_eq!(accepted.reason().chars().count(), 512);
    store.pause(&actor(), &accepted, time(NOW)).unwrap();
    rejected(
        PauseRequest::new(operation(2), RowVersion::new(1).unwrap(), &"🦀".repeat(513)),
        ErrorCode::InvalidInput,
    );
    assert_eq!(store.control().unwrap().state_revision().as_u64(), 1);
}

#[test]
fn failures_do_not_echo_untrusted_actor_reason_or_path() {
    let marker = "synthetic-private-marker";
    let invalid_actor = marker.repeat(201);
    let invalid_reason = marker.repeat(513);
    let actor_error = ActorId::new(&invalid_actor).err().unwrap();
    let reason_error =
        PauseRequest::new(operation(1), RowVersion::new(0).unwrap(), &invalid_reason)
            .err()
            .unwrap();
    let parent = private_tempdir();
    let file = parent.path().join(marker);
    fs::write(&file, marker).unwrap();
    let path_error = StateStore::create(&file).err().unwrap();
    for error in [actor_error, reason_error, path_error] {
        let display = error.to_string();
        let debug = format!("{error:?}");
        assert!(!display.contains(marker));
        assert!(!debug.contains(marker));
        assert!(display.len() < 256);
        assert!(debug.len() < 256);
    }
}

#[test]
fn pause_receipts_and_audit_chain_match_independent_python_vectors() {
    let vectors: Value = serde_json::from_slice(include_bytes!("fixtures/pause-v1.json")).unwrap();
    let events = vectors["events"].as_array().unwrap();
    let (directory, mut store) = fresh();
    for (index, event) in events.iter().enumerate() {
        let identity = ActorId::new(event["actor_id"].as_str().unwrap()).unwrap();
        let id = OperationId::parse(event["operation_id"].as_str().unwrap()).unwrap();
        let request = PauseRequest::new(
            id.clone(),
            RowVersion::new(event["expected_state_revision"].as_u64().unwrap()).unwrap(),
            event["reason"].as_str().unwrap(),
        )
        .unwrap();
        let now = time(event["occurred_at"].as_u64().unwrap());
        let receipt = store.pause(&identity, &request, now).unwrap();
        assert_eq!(receipt.operation_id(), &id);
        assert_eq!(receipt.created_at(), now);
        assert_eq!(
            receipt.request_digest().as_str(),
            event["request_digest"].as_str().unwrap()
        );
        assert_eq!(
            receipt.canonical_response(),
            event["canonical_response"].as_str().unwrap().as_bytes()
        );
        let response: Value = serde_json::from_slice(receipt.canonical_response()).unwrap();
        assert_eq!(response.as_object().unwrap().len(), 6);
        assert_eq!(response["kind"], "operation");
        assert_eq!(response["status"], "completed");
        assert!(response.get("request_id").is_none());
        assert!(response.get("session_id").is_none());
        let checkpoint = store.verify_audit(None).unwrap();
        assert_eq!(checkpoint.sequence(), (index + 1) as u64);
        assert_eq!(
            checkpoint.event_hash().as_str(),
            event["event_hash"].as_str().unwrap()
        );
    }
    drop(store);

    let db = offline_connection(directory.path());
    for (index, event) in events.iter().enumerate() {
        let (payload, previous, digest, kind, job): (
            Vec<u8>,
            String,
            String,
            String,
            Option<String>,
        ) = db
            .query_row(
                "SELECT canonical_payload,previous_hash,event_hash,event_type,job_id \
                 FROM audit_event WHERE sequence=?1",
                [i64::try_from(index + 1).unwrap()],
                |row| {
                    Ok((
                        row.get(0)?,
                        row.get(1)?,
                        row.get(2)?,
                        row.get(3)?,
                        row.get(4)?,
                    ))
                },
            )
            .unwrap();
        assert_eq!(
            payload,
            event["canonical_payload"].as_str().unwrap().as_bytes()
        );
        assert_eq!(previous, event["previous_hash"].as_str().unwrap());
        assert_eq!(digest, event["event_hash"].as_str().unwrap());
        assert_eq!(kind, "service.paused");
        assert!(job.is_none());
    }
}

#[test]
fn held_store_blocks_another_process_and_drop_releases_lock() {
    const PROBE: &str = "GPGSIGN_STATE_SYNTHETIC_LOCK_PROBE";
    if let Some(root) = std::env::var_os(PROBE) {
        rejected(StateStore::open(root, None), ErrorCode::Busy);
        return;
    }
    let (directory, store) = fresh();
    rejected(StateStore::open(directory.path(), None), ErrorCode::Busy);
    let child = Command::new(std::env::current_exe().unwrap())
        .args([
            "--exact",
            "held_store_blocks_another_process_and_drop_releases_lock",
            "--nocapture",
        ])
        .env(PROBE, directory.path())
        .output()
        .unwrap();
    assert!(
        child.status.success(),
        "lock probe failed: stdout={} stderr={}",
        String::from_utf8_lossy(&child.stdout),
        String::from_utf8_lossy(&child.stderr)
    );
    drop(store);
    StateStore::open(directory.path(), None).unwrap();
}

#[test]
fn create_never_reinitializes_an_existing_database() {
    let (directory, mut store) = fresh();
    store
        .pause(&actor(), &request(1, 0, "Persist this"), time(NOW))
        .unwrap();
    let checkpoint = store.verify_audit(None).unwrap();
    drop(store);
    let path = directory.path().join(DATABASE_FILE_NAME);
    let original = fs::read(&path).unwrap();
    rejected(
        StateStore::create(directory.path()),
        ErrorCode::AlreadyExists,
    );
    assert_eq!(fs::read(&path).unwrap(), original);
    let reopened = StateStore::open(directory.path(), Some(&checkpoint)).unwrap();
    assert_eq!(reopened.control().unwrap().state_revision().as_u64(), 1);
}

#[test]
fn open_missing_storage_does_not_initialize_a_database() {
    let directory = private_tempdir();
    rejected(
        StateStore::open(directory.path(), None),
        ErrorCode::NotFound,
    );
    assert!(!directory.path().join(DATABASE_FILE_NAME).exists());
    let absent = directory.path().join("absent");
    rejected(StateStore::open(&absent, None), ErrorCode::NotFound);
    assert!(!absent.exists());
}

#[test]
fn an_existing_empty_database_is_not_treated_as_uninitialized() {
    let (directory, store) = fresh();
    drop(store);
    let path = directory.path().join(DATABASE_FILE_NAME);
    fs::write(&path, []).unwrap();
    rejected(
        StateStore::create(directory.path()),
        ErrorCode::AlreadyExists,
    );
    assert!(StateStore::open(directory.path(), None).is_err());
    assert!(fs::read(&path).unwrap().is_empty());
}

#[test]
fn unknown_newer_schema_is_rejected_without_changing_database_bytes() {
    let (directory, store) = fresh();
    drop(store);
    {
        let db = offline_connection(directory.path());
        db.execute_batch("PRAGMA journal_mode=DELETE; PRAGMA user_version=2;")
            .unwrap();
    }
    let path = directory.path().join(DATABASE_FILE_NAME);
    let original = fs::read(&path).unwrap();
    rejected(
        StateStore::open(directory.path(), None),
        ErrorCode::UnsupportedSchema,
    );
    assert_eq!(fs::read(&path).unwrap(), original);
    assert!(!directory.path().join("state.sqlite3-wal").exists());
    assert!(!directory.path().join("state.sqlite3-shm").exists());
}

#[test]
fn partial_or_drifted_schema_is_not_repaired() {
    for change in [
        "DROP TRIGGER immutable_audit_event_update;",
        "CREATE TABLE unrecognized(value TEXT);",
        "DROP TRIGGER immutable_audit_event_update; \
         CREATE TRIGGER immutable_audit_event_update BEFORE UPDATE ON audit_event \
         BEGIN SELECT 1; END;",
    ] {
        let (directory, store) = fresh();
        drop(store);
        {
            let db = offline_connection(directory.path());
            db.execute_batch(change).unwrap();
        }
        let path = directory.path().join(DATABASE_FILE_NAME);
        let original = fs::read(&path).unwrap();
        rejected(
            StateStore::open(directory.path(), None),
            ErrorCode::SchemaMismatch,
        );
        assert_eq!(fs::read(&path).unwrap(), original);
    }
}

#[test]
fn migration_metadata_is_validated_with_schema_shape() {
    let (directory, store) = fresh();
    drop(store);
    {
        let db = offline_connection(directory.path());
        remove_guard_for_offline_mutation(
            &db,
            "immutable_schema_migration_update",
            "UPDATE schema_migration SET contract_name='synthetic.unknown.contract';",
        );
    }
    let path = directory.path().join(DATABASE_FILE_NAME);
    let original = fs::read(&path).unwrap();
    assert!(StateStore::open(directory.path(), None).is_err());
    assert_eq!(fs::read(&path).unwrap(), original);
}

#[test]
fn corrupt_database_is_preserved_and_failure_releases_lock() {
    let (directory, store) = fresh();
    drop(store);
    let path = directory.path().join(DATABASE_FILE_NAME);
    let valid_bytes = fs::read(&path).unwrap();
    let invalid_bytes = b"synthetic-private-marker: not a SQLite database";
    fs::write(&path, invalid_bytes).unwrap();
    let error = StateStore::open(directory.path(), None).err().unwrap();
    assert!(!error.to_string().contains("synthetic-private-marker"));
    assert!(!format!("{error:?}").contains("synthetic-private-marker"));
    assert_eq!(fs::read(&path).unwrap(), invalid_bytes);
    fs::write(&path, valid_bytes).unwrap();
    StateStore::open(directory.path(), None).unwrap();
}

#[test]
fn a_forged_audit_payload_is_rejected_even_with_original_schema_restored() {
    let (directory, mut store) = fresh();
    store
        .pause(&actor(), &request(1, 0, "Audit this"), time(NOW))
        .unwrap();
    let checkpoint = store.verify_audit(None).unwrap();
    drop(store);
    {
        let db = offline_connection(directory.path());
        remove_guard_for_offline_mutation(
            &db,
            "immutable_audit_event_update",
            "UPDATE audit_event SET canonical_payload=CAST('{\"altered\":true}' AS BLOB);",
        );
    }
    let path = directory.path().join(DATABASE_FILE_NAME);
    let original = fs::read(&path).unwrap();
    assert!(StateStore::open(directory.path(), Some(&checkpoint)).is_err());
    assert_eq!(fs::read(&path).unwrap(), original);
}

#[test]
fn changed_receipt_cannot_disagree_with_its_audited_result() {
    let (directory, mut store) = fresh();
    store
        .pause(&actor(), &request(1, 0, "Recorded result"), time(NOW))
        .unwrap();
    let checkpoint = store.verify_audit(None).unwrap();
    drop(store);
    {
        let db = offline_connection(directory.path());
        remove_guard_for_offline_mutation(
            &db,
            "immutable_ipc_mutation_request_update",
            "UPDATE ipc_mutation_request SET canonical_response=CAST('{}' AS BLOB);",
        );
    }
    assert!(StateStore::open(directory.path(), Some(&checkpoint)).is_err());
}

#[test]
fn control_revision_cannot_diverge_from_receipt_and_audit_projection() {
    let (directory, mut store) = fresh();
    store
        .pause(&actor(), &request(1, 0, "One recorded pause"), time(NOW))
        .unwrap();
    let checkpoint = store.verify_audit(None).unwrap();
    drop(store);
    {
        let db = offline_connection(directory.path());
        // The SQL CAS trigger permits +1; application projection checks must
        // still reject a transition without its matching receipt and audit.
        db.execute(
            "UPDATE daemon_control SET state_revision=state_revision+1",
            [],
        )
        .unwrap();
    }
    assert!(StateStore::open(directory.path(), Some(&checkpoint)).is_err());
}

#[test]
fn future_feature_rows_are_not_misrepresented_as_supported_state() {
    let (directory, store) = fresh();
    drop(store);
    {
        let db = offline_connection(directory.path());
        db.execute(
            "INSERT INTO repository(id,display_name,enabled) VALUES(?1,?2,1)",
            params![operation(1).as_str(), "Synthetic future feature"],
        )
        .unwrap();
    }
    rejected(
        StateStore::open(directory.path(), None),
        ErrorCode::UnsupportedState,
    );
}

#[test]
fn checkpoint_mismatch_and_future_sequence_are_rejected_without_consuming_lock() {
    let (directory, mut store) = fresh();
    store
        .pause(&actor(), &request(1, 0, "Checkpoint"), time(NOW))
        .unwrap();
    let valid = store.verify_audit(None).unwrap();
    let other_digest = AuditDigest::parse(&format!("sha256:{}", "f".repeat(64))).unwrap();
    let mismatched = AuditCheckpoint::new(1, other_digest).unwrap();
    rejected(
        store.verify_audit(Some(&mismatched)),
        ErrorCode::CheckpointMismatch,
    );
    let future = AuditCheckpoint::new(2, valid.event_hash().clone()).unwrap();
    rejected(
        store.verify_audit(Some(&future)),
        ErrorCode::CheckpointMismatch,
    );
    drop(store);
    rejected(
        StateStore::open(directory.path(), Some(&mismatched)),
        ErrorCode::CheckpointMismatch,
    );
    StateStore::open(directory.path(), Some(&valid)).unwrap();
}

#[test]
fn checkpoint_construction_preserves_genesis_and_safe_integer_bounds() {
    let genesis = AuditCheckpoint::genesis();
    let nonzero = AuditDigest::parse(&format!("sha256:{}", "a".repeat(64))).unwrap();
    rejected(
        AuditCheckpoint::new(0, nonzero.clone()),
        ErrorCode::InvalidInput,
    );
    rejected(
        AuditCheckpoint::new(1, genesis.event_hash().clone()),
        ErrorCode::InvalidInput,
    );
    rejected(
        AuditCheckpoint::new(1_u64 << 53, nonzero.clone()),
        ErrorCode::InvalidInput,
    );
    assert!(AuditCheckpoint::new((1_u64 << 53) - 1, nonzero).is_ok());
}

#[test]
fn external_checkpoint_detects_restore_of_an_older_internally_valid_snapshot() {
    let (directory, mut store) = fresh();
    store
        .pause(&actor(), &request(1, 0, "First"), time(NOW))
        .unwrap();
    let first_checkpoint = store.verify_audit(None).unwrap();
    drop(store);
    let path = directory.path().join(DATABASE_FILE_NAME);
    // A closed database snapshot is used here; copying a live WAL database is
    // deliberately not a backup implementation or a tested recovery procedure.
    let old_snapshot = fs::read(&path).unwrap();

    let mut reopened = StateStore::open(directory.path(), Some(&first_checkpoint)).unwrap();
    reopened
        .pause(&actor(), &request(2, 1, "Second"), time(NOW + 1))
        .unwrap();
    let later_checkpoint = reopened.verify_audit(None).unwrap();
    assert_eq!(
        reopened
            .verify_audit(Some(&first_checkpoint))
            .unwrap()
            .sequence(),
        2
    );
    drop(reopened);
    fs::write(&path, old_snapshot).unwrap();

    rejected(
        StateStore::open(directory.path(), Some(&later_checkpoint)),
        ErrorCode::CheckpointMismatch,
    );
    // A hash chain without a separately retained later anchor cannot detect
    // this valid old snapshot. Keep that security boundary executable.
    let unanchored = StateStore::open(directory.path(), None).unwrap();
    assert_eq!(unanchored.control().unwrap().state_revision().as_u64(), 1);
    assert_eq!(unanchored.verify_audit(None).unwrap().sequence(), 1);
}

#[test]
fn nonempty_lock_is_rejected_without_truncation() {
    let (directory, store) = fresh();
    drop(store);
    let lock = directory.path().join(LOCK_FILE_NAME);
    fs::write(&lock, b"synthetic-lock-content").unwrap();
    rejected(
        StateStore::open(directory.path(), None),
        ErrorCode::BudgetExceeded,
    );
    assert_eq!(fs::read(&lock).unwrap(), b"synthetic-lock-content");
}

#[test]
fn creation_preserves_unrecognized_directory_content_and_sidecars() {
    for name in ["unrelated-data", "state.sqlite3-wal", "state.sqlite3-shm"] {
        let directory = private_tempdir();
        let original = directory.path().join(name);
        fs::write(&original, b"synthetic-data-to-preserve").unwrap();
        assert!(StateStore::create(directory.path()).is_err());
        assert_eq!(fs::read(&original).unwrap(), b"synthetic-data-to-preserve");
        assert!(!directory.path().join(DATABASE_FILE_NAME).exists());
    }
}

#[cfg(unix)]
#[test]
fn unix_root_database_lock_and_sidecar_symlinks_are_rejected() {
    use std::os::unix::fs::symlink;

    let parent = private_tempdir();
    let (directory, store) = fresh();
    drop(store);
    let alias = parent.path().join("linked-root");
    symlink(directory.path(), &alias).unwrap();
    rejected(StateStore::open(&alias, None), ErrorCode::UnsafePath);
    for name in [
        DATABASE_FILE_NAME,
        LOCK_FILE_NAME,
        "state.sqlite3-wal",
        "state.sqlite3-shm",
    ] {
        let (directory, store) = fresh();
        drop(store);
        let target = parent.path().join(format!("target-{name}"));
        let path = directory.path().join(name);
        if path.exists() {
            fs::rename(&path, &target).unwrap();
        } else {
            fs::write(&target, b"synthetic-external-content").unwrap();
        }
        let original = fs::read(&target).unwrap();
        symlink(&target, &path).unwrap();
        rejected(
            StateStore::open(directory.path(), None),
            ErrorCode::UnsafePath,
        );
        assert_eq!(fs::read(&target).unwrap(), original);
        assert!(
            fs::symlink_metadata(&path)
                .unwrap()
                .file_type()
                .is_symlink()
        );
    }
}

#[cfg(unix)]
#[test]
fn unix_nonprivate_root_or_database_is_rejected() {
    use std::os::unix::fs::PermissionsExt;

    let (directory, store) = fresh();
    drop(store);
    fs::set_permissions(directory.path(), fs::Permissions::from_mode(0o755)).unwrap();
    rejected(
        StateStore::open(directory.path(), None),
        ErrorCode::PermissionDenied,
    );
    fs::set_permissions(directory.path(), fs::Permissions::from_mode(0o700)).unwrap();
    let database = directory.path().join(DATABASE_FILE_NAME);
    fs::set_permissions(&database, fs::Permissions::from_mode(0o644)).unwrap();
    rejected(
        StateStore::open(directory.path(), None),
        ErrorCode::PermissionDenied,
    );
    fs::set_permissions(&database, fs::Permissions::from_mode(0o600)).unwrap();
    StateStore::open(directory.path(), None).unwrap();
}

#[cfg(unix)]
#[test]
fn unix_removed_held_lock_blocks_every_subsequent_state_operation() {
    let (directory, mut store) = fresh();
    fs::remove_file(directory.path().join(LOCK_FILE_NAME)).unwrap();

    for error in [
        store.control().err().unwrap(),
        store.receipt(&actor(), &operation(1)).err().unwrap(),
        store.verify_audit(None).err().unwrap(),
        store
            .pause(&actor(), &request(1, 0, "Must not be recorded"), time(NOW))
            .err()
            .unwrap(),
    ] {
        // Depending on which metadata is examined first, a missing pathname
        // or the held inode's zero link count can establish the refusal.
        assert!(matches!(
            error.code(),
            ErrorCode::NotFound | ErrorCode::UnsafePath
        ));
    }
    drop(store);
    let db = offline_connection(directory.path());
    let persisted: (i64, i64, i64) = db
        .query_row(
            "SELECT (SELECT state_revision FROM daemon_control), \
             (SELECT count(*) FROM ipc_mutation_request), \
             (SELECT count(*) FROM audit_event)",
            [],
            |row| Ok((row.get(0)?, row.get(1)?, row.get(2)?)),
        )
        .unwrap();
    assert_eq!(persisted, (0, 0, 0));
}

#[cfg(unix)]
#[test]
fn unix_rotated_held_lock_cannot_be_replaced_by_another_private_empty_file() {
    use std::os::unix::fs::{MetadataExt, OpenOptionsExt};

    let (directory, mut store) = fresh();
    let outside = private_tempdir();
    let named_lock = directory.path().join(LOCK_FILE_NAME);
    let rotated_lock = outside.path().join("held-instance.lock");
    fs::rename(&named_lock, &rotated_lock).unwrap();
    fs::OpenOptions::new()
        .write(true)
        .create_new(true)
        .mode(0o600)
        .open(&named_lock)
        .unwrap();

    // Both files remain regular, private, empty and singly linked. Keeping the
    // held file outside the state directory avoids testing an unrelated-entry
    // rejection instead of the identity relationship of the acquired lock.
    let held = fs::metadata(&rotated_lock).unwrap();
    let replacement = fs::metadata(&named_lock).unwrap();
    assert_eq!((held.len(), held.nlink()), (0, 1));
    assert_eq!((replacement.len(), replacement.nlink()), (0, 1));
    assert_ne!(
        (held.dev(), held.ino()),
        (replacement.dev(), replacement.ino())
    );
    rejected(store.control(), ErrorCode::UnsafePath);
    rejected(
        store.receipt(&actor(), &operation(1)),
        ErrorCode::UnsafePath,
    );
    rejected(store.verify_audit(None), ErrorCode::UnsafePath);
    rejected(
        store.pause(&actor(), &request(1, 0, "Must not be recorded"), time(NOW)),
        ErrorCode::UnsafePath,
    );
    drop(store);

    fs::remove_file(&named_lock).unwrap();
    fs::rename(&rotated_lock, &named_lock).unwrap();
    let reopened = StateStore::open(directory.path(), Some(&AuditCheckpoint::genesis())).unwrap();
    assert_eq!(reopened.control().unwrap().state_revision().as_u64(), 0);
    assert!(reopened.receipt(&actor(), &operation(1)).unwrap().is_none());
}

#[cfg(unix)]
#[test]
fn unix_hardlinked_database_or_lock_is_refused_without_modifying_either_name() {
    let outside = private_tempdir();
    for name in [DATABASE_FILE_NAME, LOCK_FILE_NAME] {
        let (directory, store) = fresh();
        drop(store);
        let original = directory.path().join(name);
        let alias = outside.path().join(name);
        fs::hard_link(&original, &alias).unwrap();
        let original_bytes = fs::read(&original).unwrap();
        rejected(
            StateStore::open(directory.path(), None),
            ErrorCode::UnsafePath,
        );
        assert_eq!(fs::read(&original).unwrap(), original_bytes);
        assert_eq!(fs::read(&alias).unwrap(), original_bytes);
        fs::remove_file(&alias).unwrap();
        StateStore::open(directory.path(), Some(&AuditCheckpoint::genesis())).unwrap();
    }
}

#[cfg(unix)]
#[test]
fn unix_nonprivate_live_wal_or_shared_memory_blocks_state_access() {
    use std::os::unix::fs::PermissionsExt;

    for name in ["state.sqlite3-wal", "state.sqlite3-shm"] {
        let (directory, mut store) = fresh();
        let sidecar = directory.path().join(name);
        let private_permissions = fs::metadata(&sidecar).unwrap().permissions();
        fs::set_permissions(&sidecar, fs::Permissions::from_mode(0o644)).unwrap();
        rejected(store.control(), ErrorCode::PermissionDenied);
        rejected(
            store.pause(&actor(), &request(1, 0, "Must not be recorded"), time(NOW)),
            ErrorCode::PermissionDenied,
        );
        fs::set_permissions(&sidecar, private_permissions).unwrap();
        assert_eq!(store.control().unwrap().state_revision().as_u64(), 0);
        assert!(store.receipt(&actor(), &operation(1)).unwrap().is_none());
        assert_eq!(store.verify_audit(None).unwrap().sequence(), 0);
    }
}

#[cfg(windows)]
#[test]
fn windows_junction_root_is_rejected_as_a_reparse_point() {
    let parent = private_tempdir();
    let (directory, store) = fresh();
    drop(store);
    let alias = parent.path().join("junction");
    let result = Command::new("cmd")
        .args(["/D", "/C", "mklink", "/J"])
        .arg(&alias)
        .arg(directory.path())
        .output()
        .unwrap();
    assert!(
        result.status.success(),
        "could not create synthetic junction"
    );
    rejected(StateStore::open(&alias, None), ErrorCode::UnsafePath);
    fs::remove_dir(alias).unwrap();
}
