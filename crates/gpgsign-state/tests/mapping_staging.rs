//! File-backed replay staging: all candidate OIDs are synthetic claims.

use gpgsign_config::{ValidatedConfiguration, ValidatedResolutionContext, resolve_policy};
use gpgsign_contracts::ValidatedSigningPlan;
use gpgsign_domain::{GitOid, OperationId, RowVersion, UtcSeconds, UuidId};
use gpgsign_state::{
    ActorId, AnchoredMappingStore, CheckpointPhase, DATABASE_FILE_NAME, ErrorCode,
    MappingCandidate, PauseRequest, PreparedMappingStore, StateStore, expected_recovery_pin_claims,
};
use rusqlite::Connection;
use serde_json::{Value, json};

fn time(n: u64) -> UtcSeconds {
    UtcSeconds::new(n).unwrap()
}

fn oid(n: u32) -> GitOid {
    GitOid::sha1(&format!("{n:040x}")).unwrap()
}

fn fixture() -> (ValidatedConfiguration, ValidatedResolutionContext, Value) {
    let config = ValidatedConfiguration::from_json(include_bytes!(
        "../../gpgsign-config/tests/fixtures/policy-resolution-config-v1.json"
    ))
    .unwrap();
    let context = ValidatedResolutionContext::from_json(include_bytes!(
        "../../gpgsign-config/tests/fixtures/policy-resolution-context-v1.json"
    ))
    .unwrap();
    let resolved = resolve_policy(&config, &context).unwrap();
    let c = context.document();
    let mut plan: Value = serde_json::from_slice(include_bytes!(
        "../../../contracts/fixtures/plan-new-destination-v1.json"
    ))
    .unwrap();
    for (role, name) in [
        ("source", "source_endpoint"),
        ("destination", "destination_endpoint"),
    ] {
        let snapshot = &c[name];
        plan[role] = json!({
            "repository_id": snapshot["repository_id"],
            "endpoint_id": snapshot["endpoint_id"],
            "endpoint_revision_id": snapshot["revision_id"],
            "endpoint_identity": snapshot["value"]["url"],
            "transport": "https",
            "credential_profile_id": null,
            "ref": c[format!("{role}_ref")],
        });
    }
    plan["destination"]["expected"] = json!({"kind": "absent"});
    plan["binding_id"] = c["binding_id"].clone();
    plan["signing"] = json!({
        "profile_id": c["signing_profile"]["profile_id"],
        "profile_revision_id": c["signing_profile"]["revision_id"],
        "format": "openpgp",
        "primary_fingerprint": c["signing_profile"]["value"]["fingerprint"],
        "signing_fingerprint": c["signing_profile"]["value"]["signingSubkeyFingerprint"],
    });
    plan["identity"] = json!({
        "profile_id": c["identity_profile"]["profile_id"],
        "profile_revision_id": c["identity_profile"]["revision_id"],
        "name": c["identity_profile"]["value"]["committer"]["name"],
        "email": c["identity_profile"]["value"]["committer"]["email"],
    });
    plan["policy"] = json!({
        "revision_id": c["policy_revision_id"],
        "digest": resolved.policy().digest(),
        "mode": "ManualApproval",
    });
    (config, context, plan)
}

fn plan(value: Value) -> ValidatedSigningPlan {
    ValidatedSigningPlan::from_value(value).unwrap()
}

fn pair(n: u32) -> MappingCandidate {
    MappingCandidate {
        unsigned_oid: oid(n),
        signed_oid: oid(n + 1),
    }
}

#[test]
fn fresh_profile_retains_exact_recipes_and_rejects_old_checkpoint() {
    let dir = tempfile::tempdir().unwrap();
    let root = dir.path().join("state");
    let (config, context, data) = fixture();
    let mut store = StateStore::create_mapping_staging(&root).unwrap();
    assert_eq!(store.runtime().storage_version(), 3);
    assert!(store.runtime().mapping_migration_digest().is_some());
    let empty = store.mapping_checkpoint().unwrap();
    let mut first_data = data.clone();
    first_data["commits"].as_array_mut().unwrap().truncate(1);
    first_data["selected_source_head_oid"] = first_data["commits"][0]["source_oid"].clone();
    let first = plan(first_data.clone());
    let candidates = [pair(800)];
    assert_eq!(
        store
            .stage_mapping_recipe(&first, &candidates, time(1))
            .unwrap_err()
            .code(),
        ErrorCode::NotFound
    );
    store.stage_configuration(&config, time(1)).unwrap();
    store.stage_resolution(&context, time(2)).unwrap();
    assert!(
        store
            .stage_mapping_recipe(&first, &candidates, time(3))
            .unwrap()
    );
    let first_checkpoint = store.mapping_checkpoint().unwrap();
    assert!(
        !store
            .stage_mapping_recipe(&first, &candidates, time(4))
            .unwrap()
    );
    assert_eq!(store.mapping_checkpoint().unwrap(), first_checkpoint);
    assert_eq!(
        store
            .stage_mapping_recipe(&first, &[pair(810)], time(5))
            .unwrap_err()
            .code(),
        ErrorCode::IdempotencyConflict
    );
    let mut next_data = data;
    next_data["plan_id"] = json!("00000000-0000-4000-8000-000000000099");
    next_data["source_anchor_oid"] = first_data["selected_source_head_oid"].clone();
    next_data["destination_anchor_oid"] = json!(candidates[0].signed_oid);
    next_data["destination"]["expected"] =
        json!({"kind": "present", "oid": candidates[0].signed_oid});
    next_data["eligible_source_oids"]
        .as_array_mut()
        .unwrap()
        .remove(0);
    next_data["commits"].as_array_mut().unwrap().remove(0);
    next_data["commits"][0]["destination_parent"] = json!({"kind": "anchor"});
    let mut bad_anchor = next_data.clone();
    bad_anchor["destination_anchor_oid"] = json!(oid(1000));
    bad_anchor["destination"]["expected"]["oid"] = json!(oid(1000));
    assert_eq!(
        store
            .stage_mapping_recipe(&plan(bad_anchor), &[pair(820)], time(6))
            .unwrap_err()
            .code(),
        ErrorCode::IdempotencyConflict
    );
    let next = plan(next_data);
    assert!(
        store
            .stage_mapping_recipe(&next, &[pair(820)], time(7))
            .unwrap()
    );
    let final_checkpoint = store.mapping_checkpoint().unwrap();
    assert_ne!(first_checkpoint, final_checkpoint);
    assert!(store.control().unwrap().paused());
    drop(store);

    assert_eq!(
        StateStore::open_staging(&root, None).unwrap_err().code(),
        ErrorCode::UnsupportedSchema
    );
    for stale in [empty, first_checkpoint] {
        assert_eq!(
            StateStore::open_mapping_staging_checked(&root, None, &stale)
                .unwrap_err()
                .code(),
            ErrorCode::CheckpointMismatch
        );
    }
    let store = StateStore::open_mapping_staging_checked(&root, None, &final_checkpoint).unwrap();
    let stored = store
        .staged_mapping_recipe(&first.document().plan_id)
        .unwrap()
        .unwrap();
    assert_eq!(stored.plan().canonical_bytes(), first.canonical_bytes());
    assert_eq!(stored.candidates(), &candidates);
    assert_eq!(stored.created_at(), time(3));
    let appended = store
        .staged_mapping_recipe(&next.document().plan_id)
        .unwrap()
        .unwrap();
    assert_eq!(
        appended.transforms()[0].document().parent_oids,
        vec![candidates[0].signed_oid.clone()]
    );
    drop(store);

    // SQL immutability is checked independently of the Rust replay API.
    let db = Connection::open(root.join(DATABASE_FILE_NAME)).unwrap();
    assert!(
        db.execute("UPDATE staged_mapping_recipe SET created_at=9", [])
            .is_err()
    );
    assert!(db.execute("DELETE FROM staged_mapping_recipe", []).is_err());
    assert!(db.execute("INSERT OR REPLACE INTO staged_mapping_recipe SELECT * FROM staged_mapping_recipe WHERE position=1", []).is_err());
    assert_eq!(
        db.query_row("SELECT count(*) FROM commit_mapping", [], |row| row
            .get::<_, i64>(0))
            .unwrap(),
        0
    );
}

#[test]
fn v2_is_never_upgraded_and_v3_refuses_corrupted_recipe() {
    let dir = tempfile::tempdir().unwrap();
    let old = dir.path().join("old");
    drop(StateStore::create_staging(&old).unwrap());
    assert_eq!(
        StateStore::create_mapping_staging(&old).unwrap_err().code(),
        ErrorCode::AlreadyExists
    );
    StateStore::open_staging(&old, None).unwrap();

    let root = dir.path().join("state");
    let (config, context, data) = fixture();
    let mut store = StateStore::create_mapping_staging(&root).unwrap();
    store.stage_configuration(&config, time(1)).unwrap();
    store.stage_resolution(&context, time(2)).unwrap();
    let proposal = plan(data);
    assert!(
        store
            .stage_mapping_recipe(&proposal, &[pair(900), pair(910)], time(3))
            .unwrap()
    );
    let checkpoint = store.mapping_checkpoint().unwrap();
    drop(store);
    let db = Connection::open(root.join(DATABASE_FILE_NAME)).unwrap();
    let sql: String = db
        .query_row(
            "SELECT sql FROM sqlite_schema WHERE name='staged_mapping_recipe_update'",
            [],
            |row| row.get(0),
        )
        .unwrap();
    db.execute_batch("DROP TRIGGER staged_mapping_recipe_update; UPDATE staged_mapping_recipe SET candidate_bytes=x'5b5d';").unwrap();
    db.execute_batch(&sql).unwrap();
    drop(db);
    assert_eq!(
        StateStore::open_mapping_staging_checked(&root, None, &checkpoint)
            .unwrap_err()
            .code(),
        ErrorCode::CorruptState
    );
}

fn journal_id() -> UuidId {
    UuidId::parse("00000000-0000-4000-8000-000000000081").unwrap()
}

fn pause_request(number: u64, revision: u64) -> PauseRequest {
    PauseRequest::new(
        OperationId::parse(&format!("00000000-0000-4000-8000-{number:012x}")).unwrap(),
        RowVersion::new(revision).unwrap(),
        "synthetic checkpoint test",
    )
    .unwrap()
}

#[test]
fn independent_checkpoint_journal_binds_exact_audit_and_mapping_heads() {
    let directory = tempfile::tempdir().unwrap();
    let root = directory.path().join("state");
    let anchor = directory.path().join("independent");
    let id = journal_id();
    let (config, context, data) = fixture();
    let mut store = AnchoredMappingStore::create(&root, &anchor, &id).unwrap();
    let genesis = store.head().unwrap().clone();
    assert_eq!(genesis.generation(), 1);
    assert_eq!(genesis.state().audit().sequence(), 0);
    assert_eq!(
        AnchoredMappingStore::open(&root, &anchor, &id, None)
            .unwrap_err()
            .code(),
        ErrorCode::Busy
    );
    assert_eq!(
        store
            .stage_resolution(&context, time(1))
            .unwrap_err()
            .code(),
        ErrorCode::NotFound
    );
    assert_eq!(store.head().unwrap(), &genesis);
    assert!(store.stage_configuration(&config, time(2)).unwrap());
    let configured = store.head().unwrap().clone();
    assert_eq!(configured.generation(), 2);
    assert!(!store.stage_configuration(&config, time(3)).unwrap());
    assert_eq!(store.head().unwrap(), &configured);
    let actor = ActorId::new("synthetic-owner").unwrap();
    let pause = pause_request(1, 0);
    store.pause(&actor, &pause, time(4)).unwrap();
    let paused = store.head().unwrap().clone();
    assert_eq!(paused.generation(), 3);
    assert_eq!(paused.state().audit().sequence(), 1);
    assert_eq!(paused.state().mapping(), configured.state().mapping());
    store.pause(&actor, &pause, time(5)).unwrap();
    assert_eq!(store.head().unwrap(), &paused);
    assert!(store.stage_resolution(&context, time(6)).unwrap());
    assert!(
        store
            .stage_mapping_recipe(&plan(data), &[pair(800), pair(810)], time(7))
            .unwrap()
    );
    let latest = store.head().unwrap().clone();
    assert_eq!(latest.generation(), 5);
    assert_eq!(latest.state().audit(), paused.state().audit());
    assert_ne!(latest.state().mapping(), paused.state().mapping());
    assert_eq!(
        store.state().unwrap().mapping_state_checkpoint().unwrap(),
        *latest.state()
    );
    drop(store);
    assert_eq!(
        AnchoredMappingStore::open(&root, &anchor, &id, Some(genesis.digest()))
            .unwrap_err()
            .code(),
        ErrorCode::CheckpointMismatch
    );
    let store = AnchoredMappingStore::open(&root, &anchor, &id, Some(latest.digest())).unwrap();
    assert_eq!(store.head().unwrap(), &latest);
    assert!(store.state().unwrap().control().unwrap().paused());
    drop(store);
    assert_eq!(
        AnchoredMappingStore::create(&root, &anchor, &id)
            .unwrap_err()
            .code(),
        ErrorCode::AlreadyExists
    );
    assert_eq!(std::fs::read_dir(&anchor).unwrap().count(), 6);

    // The old prefix-based API accepts a later valid audit event. The new
    // exact independent anchor must reject it before writer admission.
    let mut bare = StateStore::open_mapping_staging_checked(
        &root,
        Some(latest.state().audit()),
        latest.state().mapping(),
    )
    .unwrap();
    bare.pause(&actor, &pause_request(2, 1), time(8)).unwrap();
    drop(bare);
    assert_eq!(
        StateStore::open_mapping_staging_exact(&root, latest.state())
            .unwrap_err()
            .code(),
        ErrorCode::CheckpointMismatch
    );
    assert_eq!(
        AnchoredMappingStore::open(&root, &anchor, &id, None)
            .unwrap_err()
            .code(),
        ErrorCode::CheckpointMismatch
    );
    assert_eq!(std::fs::read_dir(&anchor).unwrap().count(), 6);
}

#[test]
fn journal_refuses_torn_missing_or_substituted_records_without_fallback() {
    let directory = tempfile::tempdir().unwrap();
    let root = directory.path().join("state");
    let anchor = directory.path().join("independent");
    let id = journal_id();
    let (config, context, _) = fixture();
    let mut store = AnchoredMappingStore::create(&root, &anchor, &id).unwrap();
    store.stage_configuration(&config, time(1)).unwrap();
    store.stage_resolution(&context, time(2)).unwrap();
    let head = store.head().unwrap().clone();
    drop(store);

    let wrong_id = UuidId::parse("00000000-0000-4000-8000-000000000082").unwrap();
    assert_eq!(
        AnchoredMappingStore::open(&root, &anchor, &wrong_id, None)
            .unwrap_err()
            .code(),
        ErrorCode::CheckpointMismatch
    );
    let first = anchor.join("00000001.checkpoint");
    let second = anchor.join("00000002.checkpoint");
    let third = anchor.join("00000003.checkpoint");
    let first_bytes = std::fs::read(&first).unwrap();
    let second_bytes = std::fs::read(&second).unwrap();
    let third_bytes = std::fs::read(&third).unwrap();
    std::fs::write(&third, &third_bytes[..third_bytes.len() - 1]).unwrap();
    assert_eq!(
        AnchoredMappingStore::open(&root, &anchor, &id, None)
            .unwrap_err()
            .code(),
        ErrorCode::CorruptState
    );
    std::fs::write(&third, &third_bytes).unwrap();
    // Use a valid existing file's bytes with a wrong generation filename.
    std::fs::write(&second, &first_bytes).unwrap();
    assert_eq!(
        AnchoredMappingStore::open(&root, &anchor, &id, None)
            .unwrap_err()
            .code(),
        ErrorCode::CheckpointMismatch
    );
    std::fs::write(&second, &second_bytes).unwrap();
    // Move a record away rather than creating a replacement with wider modes.
    let saved = directory.path().join("saved-checkpoint");
    std::fs::rename(&second, &saved).unwrap();
    assert_eq!(
        AnchoredMappingStore::open(&root, &anchor, &id, None)
            .unwrap_err()
            .code(),
        ErrorCode::CorruptState
    );
    std::fs::rename(&saved, &second).unwrap();
    std::fs::rename(&third, &saved).unwrap();
    assert_eq!(
        AnchoredMappingStore::open(&root, &anchor, &id, None)
            .unwrap_err()
            .code(),
        ErrorCode::CheckpointMismatch
    );
    std::fs::rename(&saved, &third).unwrap();
    let store = AnchoredMappingStore::open(&root, &anchor, &id, Some(head.digest())).unwrap();
    assert_eq!(store.head().unwrap(), &head);
}

#[test]
fn independent_checkpoint_crash_child() {
    let Some(root) = std::env::var_os("GPGSIGN_TEST_UNANCHORED_STATE") else {
        return;
    };
    let digest = std::env::var("GPGSIGN_TEST_UNANCHORED_MAPPING").unwrap();
    let checkpoint = gpgsign_state::MappingCheckpoint::parse(&digest).unwrap();
    let mut store =
        StateStore::open_mapping_staging_checked(std::path::PathBuf::from(root), None, &checkpoint)
            .unwrap();
    let (config, _, _) = fixture();
    assert!(store.stage_configuration(&config, time(1)).unwrap());
    // Emulate the exact post-DB-commit / pre-journal-append gap. Exit without
    // dropping the SQLite handle; this is not a physical power-loss test.
    std::process::exit(73);
}

#[test]
fn independent_checkpoint_blocks_after_process_exits_in_commit_gap() {
    let directory = tempfile::tempdir().unwrap();
    let root = directory.path().join("state");
    let anchor = directory.path().join("independent");
    let id = journal_id();
    let store = AnchoredMappingStore::create(&root, &anchor, &id).unwrap();
    let head = store.head().unwrap().clone();
    drop(store);
    let status = std::process::Command::new(std::env::current_exe().unwrap())
        .args([
            "--exact",
            "independent_checkpoint_crash_child",
            "--nocapture",
        ])
        .env("GPGSIGN_TEST_UNANCHORED_STATE", &root)
        .env(
            "GPGSIGN_TEST_UNANCHORED_MAPPING",
            head.state().mapping().digest().as_str(),
        )
        .status()
        .unwrap();
    assert_eq!(status.code(), Some(73));
    assert_eq!(
        AnchoredMappingStore::open(&root, &anchor, &id, Some(head.digest()))
            .unwrap_err()
            .code(),
        ErrorCode::CheckpointMismatch
    );
    assert_eq!(std::fs::read_dir(&anchor).unwrap().count(), 2);
    assert_eq!(
        AnchoredMappingStore::create(&root, &anchor, &id)
            .unwrap_err()
            .code(),
        ErrorCode::AlreadyExists
    );
}

#[test]
fn prepared_journal_supports_all_scoped_mutations_and_noop_replay() {
    let directory = tempfile::tempdir().unwrap();
    let root = directory.path().join("state");
    let anchor = directory.path().join("prepared");
    let id = journal_id();
    let (config, context, data) = fixture();
    let mut store = PreparedMappingStore::create(&root, &anchor, &id).unwrap();
    let genesis = store.head().unwrap().clone();
    assert_eq!(genesis.phase(), CheckpointPhase::Genesis);
    assert_eq!(
        store
            .stage_resolution(&context, time(1))
            .unwrap_err()
            .code(),
        ErrorCode::NotFound
    );
    assert_eq!(store.head().unwrap(), &genesis);
    assert!(store.stage_configuration(&config, time(2)).unwrap());
    let configured = store.head().unwrap().clone();
    assert_eq!(configured.sequence(), 3);
    assert!(!store.stage_configuration(&config, time(3)).unwrap());
    assert_eq!(store.head().unwrap(), &configured);
    assert!(store.stage_resolution(&context, time(4)).unwrap());
    let proposal = plan(data);
    let candidates = [pair(800), pair(810)];
    assert!(
        store
            .stage_mapping_recipe(&proposal, &candidates, time(5))
            .unwrap()
    );
    assert!(
        !store
            .stage_mapping_recipe(&proposal, &candidates, time(6))
            .unwrap()
    );
    let actor = ActorId::new("synthetic-owner").unwrap();
    let request = pause_request(1, 0);
    let receipt = store.pause(&actor, &request, time(7)).unwrap();
    assert_eq!(store.pause(&actor, &request, time(8)).unwrap(), receipt);
    let head = store.head().unwrap().clone();
    assert_eq!(head.phase(), CheckpointPhase::Committed);
    assert_eq!(head.sequence(), 9);
    assert_eq!(head.state().audit().sequence(), 1);
    assert_eq!(std::fs::read_dir(&anchor).unwrap().count(), 10);
    assert_eq!(
        store.state().unwrap().mapping_state_checkpoint().unwrap(),
        *head.state()
    );
    assert!(store.state().unwrap().control().unwrap().paused());
    drop(store);
    assert_eq!(
        PreparedMappingStore::recover(&root, &anchor, &id, genesis.digest())
            .unwrap_err()
            .code(),
        ErrorCode::CheckpointMismatch
    );
    assert_eq!(
        AnchoredMappingStore::open(&root, &anchor, &id, None)
            .unwrap_err()
            .code(),
        ErrorCode::UnsafePath
    );
    let store = PreparedMappingStore::open(&root, &anchor, &id, Some(head.digest())).unwrap();
    assert_eq!(store.head().unwrap(), &head);
    assert!(
        store
            .state()
            .unwrap()
            .staged_mapping_recipe(&proposal.document().plan_id)
            .unwrap()
            .is_some()
    );
}

#[test]
fn v4_pin_claims_bind_exact_recipes_and_prepared_checkpoint() {
    let directory = tempfile::tempdir().unwrap();
    let root = directory.path().join("state");
    let anchor = directory.path().join("pins-journal");
    let id = journal_id();
    let store_id = UuidId::parse("00000000-0000-4000-8000-0000000000a1").unwrap();
    let other_id = UuidId::parse("00000000-0000-4000-8000-0000000000a2").unwrap();
    let (config, context, data) = fixture();
    let mut store = PreparedMappingStore::create_pin_staging(&root, &anchor, &id).unwrap();
    assert_eq!(store.state().unwrap().runtime().storage_version(), 4);
    assert!(
        store
            .state()
            .unwrap()
            .runtime()
            .pin_migration_digest()
            .is_some()
    );
    let genesis = store.head().unwrap().clone();
    assert!(genesis.state().pins().is_some());

    // A v4 checkpoint must not admit even an otherwise matching v3 state.
    let old_root = directory.path().join("v3-state");
    let old = StateStore::create_mapping_staging(&old_root).unwrap();
    let old_checkpoint = old.mapping_state_checkpoint().unwrap();
    assert_eq!(old_checkpoint.mapping(), genesis.state().mapping());
    assert_eq!(old_checkpoint.audit(), genesis.state().audit());
    drop(old);
    assert_eq!(
        StateStore::open_mapping_staging_exact(&old_root, genesis.state())
            .unwrap_err()
            .code(),
        ErrorCode::UnsupportedSchema
    );
    store.stage_configuration(&config, time(1)).unwrap();
    store.stage_resolution(&context, time(2)).unwrap();
    let proposal = plan(data);
    let candidates = [pair(800), pair(810)];
    store
        .stage_mapping_recipe(&proposal, &candidates, time(3))
        .unwrap();
    let before = store.head().unwrap().clone();
    assert_eq!(before.state().pins(), genesis.state().pins());
    let binding = &proposal.document().binding_id;
    let snapshot = store
        .state()
        .unwrap()
        .mapping_replay_history(binding, before.state().mapping())
        .unwrap();
    let pins = expected_recovery_pin_claims(&snapshot).unwrap();
    assert_eq!(pins.len(), 6);
    assert_eq!(
        store
            .stage_pin_ownership(genesis.digest(), binding, &store_id, &pins, time(4))
            .unwrap_err()
            .code(),
        ErrorCode::CheckpointMismatch
    );
    assert_eq!(
        store
            .stage_pin_ownership(before.digest(), binding, &store_id, &pins[..5], time(4))
            .unwrap_err()
            .code(),
        ErrorCode::InvalidInput
    );
    let mut duplicate = pins.clone();
    duplicate.push(pins[0].clone());
    assert_eq!(
        store
            .stage_pin_ownership(before.digest(), binding, &store_id, &duplicate, time(4))
            .unwrap_err()
            .code(),
        ErrorCode::InvalidInput
    );
    assert_eq!(store.head().unwrap(), &before);
    assert!(
        store
            .stage_pin_ownership(before.digest(), binding, &store_id, &pins, time(5))
            .unwrap()
    );
    let after = store.head().unwrap().clone();
    assert_eq!(after.sequence(), before.sequence() + 2);
    assert_eq!(after.state().audit(), before.state().audit());
    assert_eq!(after.state().mapping(), before.state().mapping());
    assert_ne!(after.state().pins(), before.state().pins());
    assert!(
        !store
            .stage_pin_ownership(after.digest(), binding, &store_id, &pins, time(6))
            .unwrap()
    );
    assert_eq!(
        store
            .stage_pin_ownership(after.digest(), binding, &other_id, &pins, time(6))
            .unwrap_err()
            .code(),
        ErrorCode::IdempotencyConflict
    );
    assert_eq!(store.head().unwrap(), &after);
    let owned = store.state().unwrap().staged_pin_ownership().unwrap();
    assert_eq!(owned.len(), 1);
    assert_eq!(owned[0].pins(), pins);
    assert_eq!(owned[0].store_id(), &store_id);
    assert_eq!(owned[0].created_at(), time(5));
    drop(store);

    assert_eq!(
        PreparedMappingStore::open(&root, &anchor, &id, Some(after.digest()))
            .unwrap_err()
            .code(),
        ErrorCode::UnsupportedSchema
    );
    assert_eq!(
        StateStore::open_mapping_staging_exact(&root, before.state())
            .unwrap_err()
            .code(),
        ErrorCode::UnsupportedSchema
    );
    let (store, phase) =
        PreparedMappingStore::recover_pin_staging(&root, &anchor, &id, before.digest()).unwrap();
    assert_eq!(phase, CheckpointPhase::Committed);
    assert_eq!(store.head().unwrap(), &after);
    assert_eq!(
        store.state().unwrap().staged_pin_ownership().unwrap(),
        owned
    );
    drop(store);
    let store =
        PreparedMappingStore::open_pin_staging(&root, &anchor, &id, after.digest()).unwrap();
    assert!(store.state().unwrap().control().unwrap().paused());
    drop(store);
    let db = Connection::open(root.join(DATABASE_FILE_NAME)).unwrap();
    db.pragma_update(None, "recursive_triggers", true).unwrap();
    assert!(
        db.execute("UPDATE staged_recovery_pin_set SET created_at=9", [])
            .is_err()
    );
    assert!(
        db.execute("DELETE FROM staged_recovery_pin_set", [])
            .is_err()
    );
    assert!(
        db.execute(
            "INSERT OR REPLACE INTO staged_recovery_pin_set SELECT * FROM staged_recovery_pin_set",
            []
        )
        .is_err()
    );
    assert_eq!(
        db.query_row("SELECT count(*) FROM recovery_pin", [], |row| row
            .get::<_, i64>(0))
            .unwrap(),
        0
    );
    // Coherent schema restoration after a byte-level corruption must still
    // fail full reconstruction before writer admission.
    let sql: String = db
        .query_row(
            "SELECT sql FROM sqlite_schema WHERE name='staged_recovery_pin_set_update'",
            [],
            |row| row.get(0),
        )
        .unwrap();
    db.execute_batch("DROP TRIGGER staged_recovery_pin_set_update; UPDATE staged_recovery_pin_set SET pin_bytes=x'5b5d';").unwrap();
    db.execute_batch(&sql).unwrap();
    drop(db);
    assert_eq!(
        PreparedMappingStore::open_pin_staging(&root, &anchor, &id, after.digest())
            .unwrap_err()
            .code(),
        ErrorCode::CorruptState
    );
}

#[test]
fn v5_genesis_and_prepared_checkpoint_keep_older_formats_separate() {
    let dir = tempfile::tempdir().unwrap();
    let root = dir.path().join("state");
    let anchor = dir.path().join("evidence");
    let id = journal_id();
    let mut store = PreparedMappingStore::create_evidence_staging(&root, &anchor, &id).unwrap();
    assert_eq!(store.state().unwrap().runtime().storage_version(), 5);
    assert!(
        store
            .state()
            .unwrap()
            .runtime()
            .evidence_migration_digest()
            .is_some()
    );
    let before = store.head().unwrap().clone();
    assert!(before.state().pins().is_some());
    assert!(before.state().evidence().is_some());
    assert!(
        store
            .state()
            .unwrap()
            .staged_verification_batches()
            .unwrap()
            .is_empty()
    );
    let (config, _, _) = fixture();
    store.stage_configuration(&config, time(1)).unwrap();
    let after = store.head().unwrap().clone();
    assert_eq!(after.state().pins(), before.state().pins());
    assert_eq!(after.state().evidence(), before.state().evidence());
    drop(store);
    assert_eq!(
        PreparedMappingStore::open_pin_staging(&root, &anchor, &id, after.digest())
            .unwrap_err()
            .code(),
        ErrorCode::UnsupportedSchema
    );
    assert_eq!(
        PreparedMappingStore::recover_pin_staging(&root, &anchor, &id, before.digest())
            .unwrap_err()
            .code(),
        ErrorCode::UnsupportedSchema
    );
    let (store, phase) =
        PreparedMappingStore::recover_evidence_staging(&root, &anchor, &id, before.digest())
            .unwrap();
    assert_eq!(phase, CheckpointPhase::Committed);
    assert_eq!(store.head().unwrap(), &after);
    assert!(
        store
            .state()
            .unwrap()
            .staged_verification_batches()
            .unwrap()
            .is_empty()
    );
}

fn initial_intent(
    plan: &ValidatedSigningPlan,
    context: &ValidatedResolutionContext,
    config: &ValidatedConfiguration,
) -> (
    gpgsign_state::ApprovalRecord,
    gpgsign_contracts::ValidatedOperationIntent,
) {
    intent_with_ids(plan, context, config, 901)
}

fn intent_with_ids(
    plan: &ValidatedSigningPlan,
    context: &ValidatedResolutionContext,
    config: &ValidatedConfiguration,
    first_id: u32,
) -> (
    gpgsign_state::ApprovalRecord,
    gpgsign_contracts::ValidatedOperationIntent,
) {
    use gpgsign_contracts::{ValidatedOperationIntent, canonicalize};
    use gpgsign_domain::ApprovalId;
    use gpgsign_state::{
        ApprovalActorKind, ApprovalDecision, ApprovalGate, ApprovalProjection, ApprovalRecord,
        ApprovalRecordContext,
    };
    let resolved = resolve_policy(config, context).unwrap();
    let data = plan.document();
    let row = ApprovalProjection {
        id: ApprovalId::parse(&format!("00000000-0000-4000-8000-{first_id:012}")).unwrap(),
        signing_plan_id: data.plan_id.clone(),
        publication_plan_id: None,
        gate: ApprovalGate::SignAndPublish,
        actor_kind: ApprovalActorKind::Human,
        actor_id: ActorId::new("synthetic-owner").unwrap(),
        decision: ApprovalDecision::Approved,
        subject_digest: plan.digest().as_content().clone(),
        created_at: data.authorization.created_at,
        expires_at: data.authorization.expires_at,
    };
    let evidence = canonicalize(&json!({
        "contract_version": 1,
        "approval_id": row.id,
        "signing_plan_id": row.signing_plan_id,
        "publication_plan_id": null,
        "gate": row.gate.as_str(),
        "actor_kind": row.actor_kind.as_str(),
        "actor_id": row.actor_id.as_str(),
        "decision": row.decision.as_str(),
        "subject_digest": row.subject_digest,
        "created_at": row.created_at,
        "expires_at": row.expires_at,
        "policy_revision_id": data.policy.revision_id,
        "policy_digest": data.policy.digest,
        "reason": "synthetic diagnostic record",
        "dco_attestation": null,
    }))
    .unwrap();
    let approval = ApprovalRecord::from_record(
        row,
        &evidence,
        &ApprovalRecordContext {
            plan,
            policy: resolved.policy(),
            publication: None,
            actor_attestor: None,
        },
    )
    .unwrap();
    let transform = plan
        .resolve_transform(0, &data.destination_anchor_oid)
        .unwrap();
    let intent = ValidatedOperationIntent::from_value(json!({
        "contract_version": 1,
        "intent_id": format!("00000000-0000-4000-8000-{:012}", first_id + 1),
        "job_id": format!("00000000-0000-4000-8000-{:012}", first_id + 2),
        "signing_plan_digest": plan.digest(),
        "kind": "sign",
        "step_index": 0,
        "attempt": 1,
        "authorization_id": approval.projection().id,
        "publication_digest": null,
        "transform_digest": transform.digest(),
        "created_at": data.authorization.created_at,
    }))
    .unwrap();
    (approval, intent)
}

#[test]
fn v6_initial_intent_is_atomic_replayable_and_externally_anchored() {
    use gpgsign_contracts::ValidatedOperationIntent;
    let dir = tempfile::tempdir().unwrap();
    let root = dir.path().join("state");
    let anchor = dir.path().join("journal");
    let id = journal_id();
    let (config, context, data) = fixture();
    let plan = plan(data);
    let (approval, intent) = initial_intent(&plan, &context, &config);
    let now = plan.document().authorization.created_at;
    let mut store = PreparedMappingStore::create_intent_staging(&root, &anchor, &id).unwrap();
    assert_eq!(store.state().unwrap().runtime().storage_version(), 6);
    assert!(
        store
            .state()
            .unwrap()
            .runtime()
            .intent_migration_digest()
            .is_some()
    );
    let genesis = store.head().unwrap().clone();
    assert!(genesis.state().intents().is_some());
    assert!(
        store
            .state()
            .unwrap()
            .staged_initial_intents()
            .unwrap()
            .is_empty()
    );
    assert!(
        store
            .stage_initial_intent(genesis.digest(), &plan, &approval, &intent, now)
            .is_err()
    );
    assert_eq!(store.head().unwrap(), &genesis);
    store.stage_configuration(&config, time(1)).unwrap();
    store.stage_resolution(&context, time(2)).unwrap();
    let before = store.head().unwrap().clone();
    assert_eq!(before.state().intents(), genesis.state().intents());
    assert!(
        store
            .stage_initial_intent(
                before.digest(),
                &plan,
                &approval,
                &intent,
                plan.document().authorization.expires_at
            )
            .is_err()
    );
    assert_eq!(store.head().unwrap(), &before);
    let mut bad = gpgsign_contracts::parse_strict(intent.canonical_bytes()).unwrap();
    bad["attempt"] = json!(2);
    let wrong = ValidatedOperationIntent::from_value(bad).unwrap();
    assert!(
        store
            .stage_initial_intent(before.digest(), &plan, &approval, &wrong, now)
            .is_err()
    );
    assert_eq!(store.head().unwrap(), &before);
    assert!(
        store
            .stage_initial_intent(before.digest(), &plan, &approval, &intent, now)
            .unwrap()
    );
    let after = store.head().unwrap().clone();
    assert_ne!(after.state().intents(), before.state().intents());
    assert_eq!(after.state().mapping(), before.state().mapping());
    assert_eq!(after.state().audit(), before.state().audit());
    assert!(
        !store
            .stage_initial_intent(
                after.digest(),
                &plan,
                &approval,
                &intent,
                plan.document().authorization.expires_at
            )
            .unwrap()
    );
    assert_eq!(store.head().unwrap(), &after);
    assert_eq!(
        store
            .stage_initial_intent(after.digest(), &plan, &approval, &wrong, now)
            .unwrap_err()
            .code(),
        ErrorCode::IdempotencyConflict
    );
    assert_eq!(store.head().unwrap(), &after);
    let state = store.state().unwrap();
    let bundles = state.staged_initial_intents().unwrap();
    assert_eq!(bundles.len(), 1);
    assert_eq!(bundles[0].plan().canonical_bytes(), plan.canonical_bytes());
    assert_eq!(
        bundles[0].approval().evidence_bytes(),
        approval.evidence_bytes()
    );
    assert_eq!(
        bundles[0].intent().canonical_bytes(),
        intent.canonical_bytes()
    );
    assert_eq!(bundles[0].staged_at(), now);
    assert!(state.control().unwrap().paused());
    assert!(
        state
            .control()
            .unwrap()
            .active_configuration_digest()
            .is_none()
    );
    drop(store);

    assert_eq!(
        PreparedMappingStore::open_evidence_staging(&root, &anchor, &id, after.digest())
            .unwrap_err()
            .code(),
        ErrorCode::UnsupportedSchema
    );
    assert_eq!(
        PreparedMappingStore::open_intent_staging(&root, &anchor, &id, before.digest())
            .unwrap_err()
            .code(),
        ErrorCode::CheckpointMismatch
    );
    let (store, phase) =
        PreparedMappingStore::recover_intent_staging(&root, &anchor, &id, before.digest()).unwrap();
    assert_eq!(phase, CheckpointPhase::Committed);
    assert_eq!(store.head().unwrap(), &after);
    drop(store);
    let store =
        PreparedMappingStore::open_intent_staging(&root, &anchor, &id, after.digest()).unwrap();
    assert_eq!(
        store
            .state()
            .unwrap()
            .staged_initial_intents()
            .unwrap()
            .len(),
        1
    );
    drop(store);
    let db = Connection::open(root.join(DATABASE_FILE_NAME)).unwrap();
    for table in [
        "approval_record",
        "operation_intent",
        "signing_job",
        "audit_event",
    ] {
        let count: i64 = db
            .query_row(&format!("SELECT count(*) FROM {table}"), [], |row| {
                row.get(0)
            })
            .unwrap();
        assert_eq!(count, 0);
    }
    assert!(db.execute("DELETE FROM staged_initial_intent", []).is_err());
    // Even a coherent removal after restoring the trigger is caught by the
    // independently retained journal, not merely by the SQL constraints.
    let original: String = db
        .query_row(
            "SELECT sql FROM sqlite_schema WHERE name='staged_initial_intent_delete'",
            [],
            |row| row.get(0),
        )
        .unwrap();
    db.execute_batch(&format!(
        "DROP TRIGGER staged_initial_intent_delete; DELETE FROM staged_initial_intent; {original};"
    ))
    .unwrap();
    drop(db);
    assert_eq!(
        PreparedMappingStore::open_intent_staging(&root, &anchor, &id, after.digest())
            .unwrap_err()
            .code(),
        ErrorCode::CheckpointMismatch
    );
}

#[test]
fn v7_revocation_retains_history_and_blocks_the_checked_snapshot() {
    use gpgsign_domain::{ApprovalId, PlanId};
    use gpgsign_state::{ApprovalRevocation, InitialRevocation, PlanRevocation};
    let dir = tempfile::tempdir().unwrap();
    let root = dir.path().join("state");
    let anchor = dir.path().join("journal");
    let id = journal_id();
    let (config, context, data) = fixture();
    let plan = plan(data);
    let (approval, intent) = initial_intent(&plan, &context, &config);
    let now = plan.document().authorization.created_at;
    let later = time(now.as_u64() + 1);
    let plan_id = &plan.document().plan_id;
    let fact = ApprovalRevocation {
        approval_id: approval.projection().id.clone(),
        actor_id: ActorId::new("synthetic-revoker").unwrap(),
        reason_code: "USER_REVOKED".to_owned(),
        revoked_at: later,
    };
    let revoke = InitialRevocation::Approval(fact.clone());
    let mut store = PreparedMappingStore::create_revocation_staging(&root, &anchor, &id).unwrap();
    assert_eq!(store.state().unwrap().runtime().storage_version(), 7);
    assert!(
        store
            .state()
            .unwrap()
            .runtime()
            .revocation_migration_digest()
            .is_some()
    );
    let genesis = store.head().unwrap().clone();
    assert!(genesis.state().revocations().is_some());
    assert!(
        store
            .stage_initial_revocation(genesis.digest(), plan_id, &revoke)
            .is_err()
    );
    assert_eq!(store.head().unwrap(), &genesis);
    store.stage_configuration(&config, time(1)).unwrap();
    store.stage_resolution(&context, time(2)).unwrap();
    let head = store.head().unwrap().digest().clone();
    store
        .stage_initial_intent(&head, &plan, &approval, &intent, now)
        .unwrap();
    let before = store.head().unwrap().clone();
    assert_eq!(before.state().revocations(), genesis.state().revocations());
    let records = store.state().unwrap().staged_initial_intents().unwrap();
    records[0].check_snapshot_at(now).unwrap();
    let wrong_plan = PlanId::parse("00000000-0000-4000-8000-000000000999").unwrap();
    assert_eq!(
        store
            .stage_initial_revocation(before.digest(), &wrong_plan, &revoke)
            .unwrap_err()
            .code(),
        ErrorCode::NotFound
    );
    let mut bad = fact.clone();
    bad.approval_id = ApprovalId::parse("00000000-0000-4000-8000-000000000999").unwrap();
    assert_eq!(
        store
            .stage_initial_revocation(before.digest(), plan_id, &InitialRevocation::Approval(bad))
            .unwrap_err()
            .code(),
        ErrorCode::RevocationMismatch
    );
    let mut bad = fact.clone();
    bad.revoked_at = time(now.as_u64() - 1);
    assert!(
        store
            .stage_initial_revocation(before.digest(), plan_id, &InitialRevocation::Approval(bad))
            .is_err()
    );
    let mut bad = fact.clone();
    bad.reason_code = "invalid reason".to_owned();
    assert!(
        store
            .stage_initial_revocation(before.digest(), plan_id, &InitialRevocation::Approval(bad))
            .is_err()
    );
    assert_eq!(store.head().unwrap(), &before);
    assert!(
        store
            .stage_initial_revocation(before.digest(), plan_id, &revoke)
            .unwrap()
    );
    let revoked = store.head().unwrap().clone();
    assert_ne!(revoked.state().revocations(), before.state().revocations());
    assert_eq!(revoked.state().intents(), before.state().intents());
    assert_eq!(revoked.state().mapping(), before.state().mapping());
    assert_eq!(revoked.state().audit(), before.state().audit());
    assert_eq!(
        store
            .stage_initial_revocation(before.digest(), plan_id, &revoke)
            .unwrap_err()
            .code(),
        ErrorCode::CheckpointMismatch
    );
    assert!(
        !store
            .stage_initial_revocation(revoked.digest(), plan_id, &revoke)
            .unwrap()
    );
    let mut changed = fact.clone();
    changed.reason_code = "POLICY_CHANGED".to_owned();
    assert_eq!(
        store
            .stage_initial_revocation(
                revoked.digest(),
                plan_id,
                &InitialRevocation::Approval(changed)
            )
            .unwrap_err()
            .code(),
        ErrorCode::IdempotencyConflict
    );
    assert!(
        !store
            .stage_initial_intent(revoked.digest(), &plan, &approval, &intent, later)
            .unwrap()
    );
    let records = store.state().unwrap().staged_initial_intents().unwrap();
    assert_eq!(records[0].revocations().unwrap().approval(), Some(&fact));
    // A clock regression cannot make a retained revocation disappear.
    assert_eq!(
        records[0].check_snapshot_at(now).unwrap_err().code(),
        ErrorCode::ApprovalInactive
    );
    assert_eq!(
        records[0].check_snapshot_at(later).unwrap_err().code(),
        ErrorCode::ApprovalInactive
    );
    let plan_fact = PlanRevocation {
        signing_plan_id: plan_id.clone(),
        actor_id: fact.actor_id.clone(),
        reason_code: "POLICY_CHANGED".to_owned(),
        revoked_at: later,
    };
    assert!(
        store
            .stage_initial_revocation(
                revoked.digest(),
                plan_id,
                &InitialRevocation::Plan(plan_fact.clone())
            )
            .unwrap()
    );
    let after = store.head().unwrap().clone();
    drop(store);
    assert_eq!(
        PreparedMappingStore::open_intent_staging(&root, &anchor, &id, after.digest())
            .unwrap_err()
            .code(),
        ErrorCode::UnsupportedSchema
    );
    let (store, phase) =
        PreparedMappingStore::recover_revocation_staging(&root, &anchor, &id, revoked.digest())
            .unwrap();
    assert_eq!(phase, CheckpointPhase::Committed);
    assert_eq!(store.head().unwrap(), &after);
    drop(store);
    let store =
        PreparedMappingStore::open_revocation_staging(&root, &anchor, &id, after.digest()).unwrap();
    let records = store.state().unwrap().staged_initial_intents().unwrap();
    assert_eq!(records[0].revocations().unwrap().approval(), Some(&fact));
    assert_eq!(records[0].revocations().unwrap().plan(), Some(&plan_fact));
    assert_eq!(
        records[0].check_snapshot_at(now).unwrap_err().code(),
        ErrorCode::ApprovalInactive
    );
    assert_eq!(
        records[0].approval().evidence_bytes(),
        approval.evidence_bytes()
    );
    assert_eq!(
        records[0].intent().canonical_bytes(),
        intent.canonical_bytes()
    );
    assert!(store.state().unwrap().control().unwrap().paused());
    drop(store);
    let db = Connection::open(root.join(DATABASE_FILE_NAME)).unwrap();
    for table in [
        "approval_record",
        "approval_revocation",
        "plan_revocation",
        "operation_intent",
        "audit_event",
    ] {
        let count: i64 = db
            .query_row(&format!("SELECT count(*) FROM {table}"), [], |row| {
                row.get(0)
            })
            .unwrap();
        assert_eq!(count, 0);
    }
    assert!(
        db.execute("DELETE FROM staged_initial_revocation", [])
            .is_err()
    );
    assert!(
        db.execute(
            "UPDATE staged_initial_revocation SET reason_code='REPLACED'",
            []
        )
        .is_err()
    );
    let original: String = db
        .query_row(
            "SELECT sql FROM sqlite_schema WHERE name='staged_initial_revocation_delete'",
            [],
            |row| row.get(0),
        )
        .unwrap();
    db.execute_batch(&format!("DROP TRIGGER staged_initial_revocation_delete; DELETE FROM staged_initial_revocation WHERE kind='approval'; {original};")).unwrap();
    drop(db);
    assert_eq!(
        PreparedMappingStore::open_revocation_staging(&root, &anchor, &id, after.digest())
            .unwrap_err()
            .code(),
        ErrorCode::CheckpointMismatch
    );
}

#[test]
fn v6_cannot_report_a_checked_revocation_snapshot() {
    use gpgsign_state::{InitialRevocation, PlanRevocation};
    let dir = tempfile::tempdir().unwrap();
    let root = dir.path().join("state");
    let anchor = dir.path().join("journal");
    let id = journal_id();
    let (config, context, data) = fixture();
    let plan = plan(data);
    let (approval, intent) = initial_intent(&plan, &context, &config);
    let now = plan.document().authorization.created_at;
    let mut store = PreparedMappingStore::create_intent_staging(&root, &anchor, &id).unwrap();
    store.stage_configuration(&config, time(1)).unwrap();
    store.stage_resolution(&context, time(2)).unwrap();
    let head = store.head().unwrap().digest().clone();
    store
        .stage_initial_intent(&head, &plan, &approval, &intent, now)
        .unwrap();
    let before = store.head().unwrap().clone();
    let records = store.state().unwrap().staged_initial_intents().unwrap();
    assert!(records[0].revocations().is_none());
    assert_eq!(
        records[0].check_snapshot_at(now).unwrap_err().code(),
        ErrorCode::UnsupportedSchema
    );
    let fact = InitialRevocation::Plan(PlanRevocation {
        signing_plan_id: plan.document().plan_id.clone(),
        actor_id: ActorId::new("synthetic-revoker").unwrap(),
        reason_code: "USER_REVOKED".to_owned(),
        revoked_at: now,
    });
    assert_eq!(
        store
            .stage_initial_revocation(before.digest(), &plan.document().plan_id, &fact)
            .unwrap_err()
            .code(),
        ErrorCode::UnsupportedSchema
    );
    drop(store);
    assert_eq!(
        PreparedMappingStore::open_revocation_staging(&root, &anchor, &id, before.digest())
            .unwrap_err()
            .code(),
        ErrorCode::UnsupportedSchema
    );
}

fn renewed_plan(
    prior: &ValidatedSigningPlan,
    number: u32,
    created: UtcSeconds,
) -> ValidatedSigningPlan {
    let mut value = gpgsign_contracts::parse_strict(prior.canonical_bytes()).unwrap();
    value["plan_id"] = json!(format!("00000000-0000-4000-8000-{number:012}"));
    value["authorization"]["created_at"] = json!(created);
    value["authorization"]["expires_at"] = json!(time(created.as_u64() + 3600));
    plan(value)
}

#[test]
fn v8_renewal_preserves_lineage_and_inherits_plan_revocation() {
    use gpgsign_state::{ApprovalRevocation, InitialRevocation, PlanRevocation};
    let dir = tempfile::tempdir().unwrap();
    let root = dir.path().join("state");
    let anchor = dir.path().join("journal");
    let id = journal_id();
    let (config, context, data) = fixture();
    let original = plan(data);
    let (approval, intent) = initial_intent(&original, &context, &config);
    let now = original.document().authorization.created_at;
    let later = time(now.as_u64() + 1);
    let original_id = &original.document().plan_id;
    let next = renewed_plan(&original, 1, later);
    let (next_approval, next_intent) = intent_with_ids(&next, &context, &config, 911);
    let mut store = PreparedMappingStore::create_renewal_staging(&root, &anchor, &id).unwrap();
    assert_eq!(store.state().unwrap().runtime().storage_version(), 8);
    assert!(store.head().unwrap().state().has_renewals());
    assert!(
        store
            .state()
            .unwrap()
            .runtime()
            .renewal_migration_digest()
            .is_some()
    );
    store.stage_configuration(&config, time(1)).unwrap();
    store.stage_resolution(&context, time(2)).unwrap();
    let head = store.head().unwrap().digest().clone();
    store
        .stage_initial_intent(&head, &original, &approval, &intent, now)
        .unwrap();
    let before = store.head().unwrap().clone();
    // No early renewal and no alternate root for the same binding.
    assert!(
        store
            .stage_renewal_intent(
                before.digest(),
                original_id,
                &next,
                &next_approval,
                &next_intent,
                later
            )
            .is_err()
    );
    assert!(
        store
            .stage_initial_intent(before.digest(), &next, &next_approval, &next_intent, later)
            .is_err()
    );
    assert_eq!(store.head().unwrap(), &before);
    let revoke = InitialRevocation::Approval(ApprovalRevocation {
        approval_id: approval.projection().id.clone(),
        actor_id: ActorId::new("synthetic-owner").unwrap(),
        reason_code: "USER_REVOKED".to_owned(),
        revoked_at: later,
    });
    store
        .stage_initial_revocation(before.digest(), original_id, &revoke)
        .unwrap();
    let revoked = store.head().unwrap().clone();
    // Fresh UUIDs are necessary, and a changed transform is not a renewal.
    let (reused, reused_intent) = initial_intent(&next, &context, &config);
    assert!(
        store
            .stage_renewal_intent(
                revoked.digest(),
                original_id,
                &next,
                &reused,
                &reused_intent,
                later
            )
            .is_err()
    );
    let mut changed = gpgsign_contracts::parse_strict(next.canonical_bytes()).unwrap();
    changed["commits"][0]["committer_time"] = json!(later);
    let changed = plan(changed);
    let (changed_approval, changed_intent) = intent_with_ids(&changed, &context, &config, 921);
    assert!(
        store
            .stage_renewal_intent(
                revoked.digest(),
                original_id,
                &changed,
                &changed_approval,
                &changed_intent,
                later
            )
            .is_err()
    );
    assert_eq!(store.head().unwrap(), &revoked);
    assert!(
        store
            .stage_renewal_intent(
                revoked.digest(),
                original_id,
                &next,
                &next_approval,
                &next_intent,
                later
            )
            .unwrap()
    );
    let renewed = store.head().unwrap().clone();
    assert_ne!(renewed.state().intents(), revoked.state().intents());
    assert_eq!(renewed.state().revocations(), revoked.state().revocations());
    assert_ne!(next.digest(), original.digest());
    assert_eq!(
        next_intent.document().transform_digest,
        intent.document().transform_digest
    );
    // Historical replay, even after a successor sorts before its root, is a no-op.
    assert!(
        !store
            .stage_initial_intent(renewed.digest(), &original, &approval, &intent, later)
            .unwrap()
    );
    assert!(
        !store
            .stage_renewal_intent(
                renewed.digest(),
                original_id,
                &next,
                &next_approval,
                &next_intent,
                later
            )
            .unwrap()
    );
    let fork = renewed_plan(&original, 2, later);
    let (fork_approval, fork_intent) = intent_with_ids(&fork, &context, &config, 931);
    assert_eq!(
        store
            .stage_renewal_intent(
                renewed.digest(),
                original_id,
                &fork,
                &fork_approval,
                &fork_intent,
                later
            )
            .unwrap_err()
            .code(),
        ErrorCode::IdempotencyConflict
    );
    let records = store.state().unwrap().staged_initial_intents().unwrap();
    let old = records
        .iter()
        .find(|r| r.plan().document().plan_id == *original_id)
        .unwrap();
    let active = records
        .iter()
        .find(|r| r.plan().document().plan_id == next.document().plan_id)
        .unwrap();
    assert!(old.superseded());
    assert!(old.check_snapshot_at(now).is_err());
    assert_eq!(active.predecessor(), Some(original_id));
    active.check_snapshot_at(later).unwrap();
    // A later ancestor plan revocation does not erase the child but blocks it.
    let plan_revoked = InitialRevocation::Plan(PlanRevocation {
        signing_plan_id: original_id.clone(),
        actor_id: ActorId::new("synthetic-owner").unwrap(),
        reason_code: "POLICY_CHANGED".to_owned(),
        revoked_at: time(later.as_u64() + 1),
    });
    assert!(
        store
            .stage_initial_revocation(renewed.digest(), original_id, &plan_revoked)
            .unwrap()
    );
    let after = store.head().unwrap().clone();
    let records = store.state().unwrap().staged_initial_intents().unwrap();
    assert!(
        records
            .iter()
            .all(|record| record.check_snapshot_at(later).is_err())
    );
    let successor = renewed_plan(&next, 3, next_approval.projection().expires_at);
    let (successor_approval, successor_intent) =
        intent_with_ids(&successor, &context, &config, 941);
    assert!(
        store
            .stage_renewal_intent(
                after.digest(),
                &next.document().plan_id,
                &successor,
                &successor_approval,
                &successor_intent,
                successor.document().authorization.created_at
            )
            .is_err()
    );
    assert_eq!(store.head().unwrap(), &after);
    drop(store);
    assert_eq!(
        PreparedMappingStore::open_revocation_staging(&root, &anchor, &id, after.digest())
            .unwrap_err()
            .code(),
        ErrorCode::UnsupportedSchema
    );
    let (store, phase) =
        PreparedMappingStore::recover_renewal_staging(&root, &anchor, &id, renewed.digest())
            .unwrap();
    assert_eq!(phase, CheckpointPhase::Committed);
    assert_eq!(store.head().unwrap(), &after);
    assert_eq!(
        store
            .state()
            .unwrap()
            .staged_initial_intents()
            .unwrap()
            .len(),
        2
    );
    assert!(store.state().unwrap().control().unwrap().paused());
    drop(store);
    let db = Connection::open(root.join(DATABASE_FILE_NAME)).unwrap();
    for table in [
        "approval_record",
        "operation_intent",
        "signing_job",
        "approval_revocation",
        "plan_revocation",
    ] {
        let count: i64 = db
            .query_row(&format!("SELECT count(*) FROM {table}"), [], |row| {
                row.get(0)
            })
            .unwrap();
        assert_eq!(count, 0);
    }
    assert!(db.execute("UPDATE staged_initial_intent SET predecessor_plan_id=NULL WHERE predecessor_plan_id IS NOT NULL", []).is_err());
    let trigger: String = db
        .query_row(
            "SELECT sql FROM sqlite_schema WHERE name='staged_initial_intent_update'",
            [],
            |row| row.get(0),
        )
        .unwrap();
    // Create a cycle by altering the root to point to its child. Restoring
    // the original trigger does not make the inconsistent catalog admissible.
    db.execute_batch(&format!("DROP TRIGGER staged_initial_intent_update; UPDATE staged_initial_intent SET predecessor_plan_id='{}' WHERE plan_id='{}'; {trigger};", next.document().plan_id, original_id)).unwrap();
    drop(db);
    assert!(
        PreparedMappingStore::open_renewal_staging(&root, &anchor, &id, after.digest()).is_err()
    );
}

#[test]
fn v8_expired_approval_can_be_renewed_without_reactivating_old_plan() {
    let dir = tempfile::tempdir().unwrap();
    let root = dir.path().join("state");
    let anchor = dir.path().join("journal");
    let (config, context, data) = fixture();
    let original = plan(data);
    let (approval, intent) = initial_intent(&original, &context, &config);
    let expires = approval.projection().expires_at;
    let next = renewed_plan(&original, 1, expires);
    let (new_approval, new_intent) = intent_with_ids(&next, &context, &config, 911);
    let id = journal_id();
    let mut store = PreparedMappingStore::create_renewal_staging(&root, &anchor, &id).unwrap();
    store.stage_configuration(&config, time(1)).unwrap();
    store.stage_resolution(&context, time(2)).unwrap();
    let head = store.head().unwrap().digest().clone();
    store
        .stage_initial_intent(
            &head,
            &original,
            &approval,
            &intent,
            original.document().authorization.created_at,
        )
        .unwrap();
    let head = store.head().unwrap().digest().clone();
    store
        .stage_renewal_intent(
            &head,
            &original.document().plan_id,
            &next,
            &new_approval,
            &new_intent,
            expires,
        )
        .unwrap();
    let after = store.head().unwrap().clone();
    drop(store);
    let store =
        PreparedMappingStore::open_renewal_staging(&root, &anchor, &id, after.digest()).unwrap();
    let records = store.state().unwrap().staged_initial_intents().unwrap();
    let old = records.iter().find(|r| r.superseded()).unwrap();
    assert!(
        old.check_snapshot_at(original.document().authorization.created_at)
            .is_err()
    );
    let active = records.iter().find(|r| !r.superseded()).unwrap();
    active.check_snapshot_at(expires).unwrap();
}
