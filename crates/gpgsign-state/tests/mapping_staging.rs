//! File-backed replay staging: all candidate OIDs are synthetic claims.

use gpgsign_config::{ValidatedConfiguration, ValidatedResolutionContext, resolve_policy};
use gpgsign_contracts::ValidatedSigningPlan;
use gpgsign_domain::{GitOid, UtcSeconds};
use gpgsign_state::{DATABASE_FILE_NAME, ErrorCode, MappingCandidate, StateStore};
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
