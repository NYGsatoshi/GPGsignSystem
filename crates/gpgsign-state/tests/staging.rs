//! Native SQLite coverage of the explicit, non-authorizing staging profile.

use std::fs;

use gpgsign_config::{ValidatedConfiguration, ValidatedResolutionContext, resolve_policy};
use gpgsign_domain::{OperationId, PolicyRevisionId, RowVersion, UtcSeconds};
use gpgsign_state::{ActorId, DATABASE_FILE_NAME, ErrorCode, PauseRequest, StateStore};
use rusqlite::{Connection, params};
use serde_json::{Value, json};
use tempfile::TempDir;

const CONFIG: &[u8] =
    include_bytes!("../../gpgsign-config/tests/fixtures/policy-resolution-config-v1.json");
const CONTEXT: &[u8] =
    include_bytes!("../../gpgsign-config/tests/fixtures/policy-resolution-context-v1.json");

fn time(seconds: u64) -> UtcSeconds {
    UtcSeconds::new(seconds).unwrap()
}

fn config() -> ValidatedConfiguration {
    ValidatedConfiguration::from_json(CONFIG).unwrap()
}

fn context() -> ValidatedResolutionContext {
    ValidatedResolutionContext::from_json(CONTEXT).unwrap()
}

fn revision(context: &ValidatedResolutionContext) -> PolicyRevisionId {
    PolicyRevisionId::parse(context.document()["policy_revision_id"].as_str().unwrap()).unwrap()
}

fn id(number: u32) -> String {
    format!("00000000-0000-4000-8000-{number:012x}")
}

fn second_context() -> Value {
    let mut value = context().document().clone();
    value["policy_revision_id"] = json!(id(500));
    value["binding_id"] = json!(id(501));
    value["scopes"]["binding"]["revision_id"] = json!(id(502));
    value["source_ref"] = json!("refs/heads/AgentFix/second");
    value["destination_ref"] = json!("refs/heads/fix/second");
    value
}

fn checked(value: &Value) -> ValidatedResolutionContext {
    ValidatedResolutionContext::from_json(&serde_json::to_vec(value).unwrap()).unwrap()
}

fn fresh() -> (TempDir, StateStore) {
    let directory = tempfile::tempdir().unwrap();
    let store = StateStore::create_staging(directory.path().join("state")).unwrap();
    (directory, store)
}

#[test]
fn v2_is_explicit_and_never_implicitly_upgrades_v1() {
    let directory = tempfile::tempdir().unwrap();
    let root = directory.path().join("state");
    let mut old = StateStore::create(&root).unwrap();
    assert_eq!(old.runtime().storage_version(), 1);
    assert!(old.runtime().staging_migration_digest().is_none());
    assert_eq!(
        old.stage_configuration(&config(), time(1))
            .unwrap_err()
            .code(),
        ErrorCode::UnsupportedSchema
    );
    drop(old);
    let original = fs::read(root.join(DATABASE_FILE_NAME)).unwrap();
    assert_eq!(
        StateStore::open_staging(&root, None).unwrap_err().code(),
        ErrorCode::UnsupportedSchema
    );
    assert_eq!(
        StateStore::create_staging(&root).unwrap_err().code(),
        ErrorCode::AlreadyExists
    );
    assert_eq!(fs::read(root.join(DATABASE_FILE_NAME)).unwrap(), original);
    StateStore::open(&root, None).unwrap();
}

#[test]
fn exact_records_and_shared_revisions_survive_reopen_without_activation() {
    let (directory, mut store) = fresh();
    let root = directory.path().join("state");
    let config = config();
    let context = context();
    let expected = resolve_policy(&config, &context).unwrap();
    assert_eq!(store.runtime().storage_version(), 2);
    assert_eq!(
        store.runtime().staging_migration_digest().unwrap().as_str(),
        "sha256:ea093c2eb5436fbdaef8348f9f9670c0bc4b66344f88748971aa4a932e3f9987"
    );
    assert_eq!(
        store
            .stage_resolution(&context, time(1))
            .unwrap_err()
            .code(),
        ErrorCode::NotFound
    );
    assert!(store.stage_configuration(&config, time(2)).unwrap());
    assert!(!store.stage_configuration(&config, time(3)).unwrap());
    assert!(store.stage_resolution(&context, time(4)).unwrap());
    assert!(!store.stage_resolution(&context, time(5)).unwrap());
    let second = checked(&second_context());
    assert!(store.stage_resolution(&second, time(6)).unwrap());
    let control = store.control().unwrap();
    assert!(control.paused());
    assert!(control.active_configuration_digest().is_none());
    assert_eq!(control.state_revision().as_u64(), 0);
    let actor = ActorId::new("synthetic-owner").unwrap();
    let pause = PauseRequest::new(
        OperationId::parse(&id(600)).unwrap(),
        RowVersion::new(0).unwrap(),
        "test staging isolation",
    )
    .unwrap();
    store.pause(&actor, &pause, time(7)).unwrap();
    let anchor = store.verify_audit(None).unwrap();
    drop(store);
    assert_eq!(
        StateStore::open(&root, None).unwrap_err().code(),
        ErrorCode::UnsupportedSchema
    );
    let mut reopened = StateStore::open_staging(&root, Some(&anchor)).unwrap();
    let stored = reopened
        .staged_configuration(config.digest())
        .unwrap()
        .unwrap();
    assert_eq!(stored.canonical_bytes(), config.canonical_bytes());
    let stored = reopened
        .staged_resolution(&revision(&context))
        .unwrap()
        .unwrap();
    assert_eq!(
        stored.context().canonical_bytes(),
        context.canonical_bytes()
    );
    assert_eq!(
        stored.policy().canonical_bytes(),
        expected.policy().canonical_bytes()
    );
    assert!(!reopened.stage_resolution(&second, time(8)).unwrap());
    assert_eq!(reopened.verify_audit(Some(&anchor)).unwrap(), anchor);
    assert!(
        reopened
            .control()
            .unwrap()
            .active_configuration_digest()
            .is_none()
    );
    drop(reopened);
    let db = Connection::open(root.join(DATABASE_FILE_NAME)).unwrap();
    let created: i64 = db
        .query_row(
            "SELECT created_at FROM configuration_snapshot WHERE digest=?1",
            [config.digest().as_str()],
            |row| row.get(0),
        )
        .unwrap();
    assert_eq!(created, 2);
}

#[test]
fn conflicting_owner_and_effective_policy_reuse_roll_back() {
    let (directory, mut store) = fresh();
    let config = config();
    let first = context();
    store.stage_configuration(&config, time(1)).unwrap();
    store.stage_resolution(&first, time(2)).unwrap();
    let mut second = second_context();
    second["scopes"]["binding"]["revision_id"] =
        first.document()["scopes"]["binding"]["revision_id"].clone();
    let second = checked(&second);
    assert_eq!(
        store.stage_resolution(&second, time(3)).unwrap_err().code(),
        ErrorCode::IdempotencyConflict
    );
    assert!(
        store
            .staged_resolution(&revision(&second))
            .unwrap()
            .is_none()
    );
    let mut changed = first.document().clone();
    changed["source_ref"] = json!("refs/heads/AgentFix/changed");
    changed["destination_ref"] = json!("refs/heads/fix/changed");
    assert_eq!(
        store
            .stage_resolution(&checked(&changed), time(4))
            .unwrap_err()
            .code(),
        ErrorCode::IdempotencyConflict
    );
    let accepted = checked(&second_context());
    assert!(store.stage_resolution(&accepted, time(5)).unwrap());
    drop(store);
    let reopened = StateStore::open_staging(directory.path().join("state"), None).unwrap();
    assert!(
        reopened
            .staged_resolution(&revision(&accepted))
            .unwrap()
            .is_some()
    );
}

#[test]
fn independently_inconsistent_links_and_contexts_are_rejected_on_reopen() {
    for (guard, mutation) in [
        (
            "staged_revision_link_delete",
            "DELETE FROM staged_revision_link WHERE role='global'",
        ),
        (
            "staged_revision_identity_update",
            "UPDATE staged_revision_identity SET owner_key='foreign-owner' WHERE kind='global'",
        ),
        (
            "staged_policy_resolution_update",
            "UPDATE staged_policy_resolution SET context_bytes=x'7b7d'",
        ),
    ] {
        let (directory, mut store) = fresh();
        let config = config();
        store.stage_configuration(&config, time(1)).unwrap();
        store.stage_resolution(&context(), time(2)).unwrap();
        drop(store);
        let root = directory.path().join("state");
        {
            let db = Connection::open(root.join(DATABASE_FILE_NAME)).unwrap();
            db.pragma_update(None, "foreign_keys", false).unwrap();
            let original: String = db
                .query_row(
                    "SELECT sql FROM sqlite_schema WHERE type='trigger' AND name=?1",
                    params![guard],
                    |row| row.get(0),
                )
                .unwrap();
            db.execute_batch(&format!("DROP TRIGGER {guard}; {mutation}; {original};"))
                .unwrap();
        }
        assert_eq!(
            StateStore::open_staging(&root, None).unwrap_err().code(),
            ErrorCode::CorruptState
        );
    }
}
