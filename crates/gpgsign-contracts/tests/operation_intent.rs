//! Independent operation-intent v1 digest and denial checks.
use gpgsign_contracts::{
    ValidatedOperationIntent, ValidatedPublicationDocument, ValidatedSigningPlan,
    ValidatedVerificationDocument, ValidatedVerifierProfile, parse_strict,
};
use gpgsign_domain::{GitOid, OperationIntentDigest};
use serde_json::{Value, json};

const SIGN: &[u8] = br#"{"attempt":1,"authorization_id":"00000000-0000-4000-8000-000000000019","contract_version":1,"created_at":1796256060,"intent_id":"00000000-0000-4000-8000-000000000011","job_id":"00000000-0000-4000-8000-000000000010","kind":"sign","publication_digest":null,"signing_plan_digest":"sha256:842865f1fd4e9105806c9e8e13cd8cfcf0fe43a670d10865def37d6fb82f86ae","step_index":0,"transform_digest":"sha256:f7162dc51a44c25edd1f42e6475c76a829ae4c50ed5458b82188959b44543cbf"}"#;
const PUBLISH: &[u8] = br#"{"attempt":1,"authorization_id":"00000000-0000-4000-8000-000000000019","contract_version":1,"created_at":1796256060,"intent_id":"00000000-0000-4000-8000-000000000012","job_id":"00000000-0000-4000-8000-000000000010","kind":"publish","publication_digest":"sha256:36e3d4d69320ad36e94e9b970c2ef565ec04a1f6288f1a92b252920537c4f851","signing_plan_digest":"sha256:842865f1fd4e9105806c9e8e13cd8cfcf0fe43a670d10865def37d6fb82f86ae","step_index":0,"transform_digest":null}"#;

fn sign() -> Value {
    parse_strict(SIGN).unwrap()
}

fn changed(original: &[u8], key: &str, value: Value) -> Value {
    let mut document = parse_strict(original).unwrap();
    document[key] = value;
    document
}

fn plan() -> ValidatedSigningPlan {
    ValidatedSigningPlan::from_json(include_bytes!("../../../contracts/fixtures/plan-v1.json"))
        .unwrap()
}

fn publication(plan: &ValidatedSigningPlan) -> ValidatedPublicationDocument {
    let profile = ValidatedVerifierProfile::from_json(include_bytes!(
        "../../../contracts/fixtures/verifier-profile-v1.json"
    ))
    .unwrap();
    let verification = ValidatedVerificationDocument::from_json(
        include_bytes!("../../../contracts/fixtures/verification-v1.json"),
        plan,
        &profile,
    )
    .unwrap();
    ValidatedPublicationDocument::from_json(
        include_bytes!("../../../contracts/fixtures/publication-v1.json"),
        plan,
        &verification,
    )
    .unwrap()
}

#[test]
fn independent_canonical_vectors_and_persisted_bytes() {
    // Independently computed with Python hashlib over sorted compact JSON.
    for (bytes, expected) in [
        (
            SIGN,
            "sha256:07a984c9af3d9774d4b6cb0b16a462d3017f9c8773b30702172a301a06da0507",
        ),
        (
            PUBLISH,
            "sha256:909c140ce08e0ad7af59630c65cbbff4d8670f8edf199126f160b7954f419fe6",
        ),
    ] {
        let digest = OperationIntentDigest::parse(expected).unwrap();
        let checked = ValidatedOperationIntent::from_persisted(bytes, &digest).unwrap();
        assert_eq!(checked.canonical_bytes(), bytes);
        assert_eq!(checked.digest(), &digest);
        let pretty = serde_json::to_vec_pretty(&parse_strict(bytes).unwrap()).unwrap();
        assert_eq!(
            ValidatedOperationIntent::from_json(&pretty)
                .unwrap()
                .digest(),
            &digest
        );
        assert_eq!(
            ValidatedOperationIntent::from_persisted(&pretty, &digest)
                .unwrap_err()
                .code(),
            "INTENT_RECORD_MISMATCH"
        );
        let wrong = OperationIntentDigest::parse(&format!("sha256:{}", "0".repeat(64))).unwrap();
        assert_eq!(
            ValidatedOperationIntent::from_persisted(bytes, &wrong)
                .unwrap_err()
                .code(),
            "INTENT_RECORD_MISMATCH"
        );
    }
}

#[test]
fn exact_required_object_and_variant_shapes() {
    for bytes in [SIGN, PUBLISH] {
        let document = parse_strict(bytes).unwrap();
        for key in document.as_object().unwrap().keys() {
            let mut omitted = document.clone();
            omitted.as_object_mut().unwrap().remove(key);
            assert!(ValidatedOperationIntent::from_value(omitted).is_err());
        }
        assert!(
            ValidatedOperationIntent::from_value(changed(bytes, "extra", json!(false))).is_err()
        );
        let positional = Value::Array(document.as_object().unwrap().values().cloned().collect());
        assert!(ValidatedOperationIntent::from_value(positional).is_err());
    }
    for (key, value) in [
        ("kind", json!({"sign": null})),
        ("kind", json!("SIGN")),
        ("contract_version", json!(2)),
        ("intent_id", json!("00000000-0000-0000-0000-000000000000")),
        ("job_id", json!("00000000-0000-4000-8000-00000000000A")),
        ("authorization_id", json!(null)),
        ("signing_plan_digest", json!("sha256:abc")),
        ("attempt", json!(0)),
        ("attempt", json!(9007199254740992_u64)),
        ("attempt", json!(1.0)),
        ("step_index", json!(-1)),
        ("step_index", json!(256)),
        ("created_at", json!(-1)),
        ("transform_digest", Value::Null),
        (
            "publication_digest",
            json!(format!("sha256:{}", "a".repeat(64))),
        ),
    ] {
        assert!(
            ValidatedOperationIntent::from_value(changed(SIGN, key, value)).is_err(),
            "{key} must be rejected"
        );
    }
    assert!(
        ValidatedOperationIntent::from_value(changed(PUBLISH, "step_index", json!(1))).is_err()
    );
    assert!(
        ValidatedOperationIntent::from_value(changed(PUBLISH, "publication_digest", Value::Null))
            .is_err()
    );
    let duplicate = br#"{"attempt":1,"attempt":2}"#;
    assert_eq!(
        ValidatedOperationIntent::from_json(duplicate)
            .unwrap_err()
            .code(),
        "DUPLICATE_MEMBER"
    );
    assert!(ValidatedOperationIntent::from_value(changed(SIGN, "step_index", json!(255))).is_ok());
    assert!(
        ValidatedOperationIntent::from_value(changed(SIGN, "attempt", json!(9007199254740991_u64)))
            .is_ok()
    );
}

#[test]
fn exact_plan_step_and_publication_linkage() {
    let plan = plan();
    let parent = &plan.document().destination_anchor_oid;
    let sign = ValidatedOperationIntent::from_json(SIGN).unwrap();
    let publish = ValidatedOperationIntent::from_json(PUBLISH).unwrap();
    let publication = publication(&plan);
    let transform = sign.check_signing_step(&plan, parent).unwrap();
    assert_eq!(
        Some(transform.digest()),
        sign.document().transform_digest.as_ref()
    );
    publish.check_publication(&publication).unwrap();
    assert!(sign.check_publication(&publication).is_err());
    assert!(publish.check_signing_step(&plan, parent).is_err());

    let other = GitOid::sha1(&"a".repeat(40)).unwrap();
    assert!(sign.check_signing_step(&plan, &other).is_err());
    for (key, value) in [
        (
            "signing_plan_digest",
            json!(format!("sha256:{}", "a".repeat(64))),
        ),
        (
            "transform_digest",
            json!(format!("sha256:{}", "a".repeat(64))),
        ),
        ("step_index", json!(255)),
        ("created_at", json!(1796255999)),
        ("created_at", json!(1796342400)),
    ] {
        let candidate = ValidatedOperationIntent::from_value(changed(SIGN, key, value)).unwrap();
        assert!(candidate.check_signing_step(&plan, parent).is_err());
    }
    // An actual retained parent is needed for every noninitial step. An OID
    // supplied by this test proves document linkage only, not retention.
    let second = plan.resolve_transform(1, &other).unwrap();
    let mut value = changed(SIGN, "step_index", json!(1));
    value["transform_digest"] = json!(second.digest());
    let candidate = ValidatedOperationIntent::from_value(value).unwrap();
    assert!(candidate.check_signing_step(&plan, &other).is_ok());
    assert!(candidate.check_signing_step(&plan, parent).is_err());

    for (key, value) in [
        (
            "signing_plan_digest",
            json!(format!("sha256:{}", "a".repeat(64))),
        ),
        (
            "publication_digest",
            json!(format!("sha256:{}", "a".repeat(64))),
        ),
        ("created_at", json!(1796256059)),
        ("created_at", json!(1796342400)),
    ] {
        let candidate = ValidatedOperationIntent::from_value(changed(PUBLISH, key, value)).unwrap();
        assert!(candidate.check_publication(&publication).is_err());
    }
}

#[test]
fn reuse_entries_never_become_signer_requests() {
    let mut value = parse_strict(include_bytes!(
        "../../../contracts/fixtures/plan-new-destination-v1.json"
    ))
    .unwrap();
    for commit in value["commits"].as_array_mut().unwrap() {
        commit["action"] = json!("reuse");
        commit["reuse_oid"] = commit["source_oid"].clone();
        commit["committer_time"] = json!(1000);
    }
    let plan = ValidatedSigningPlan::from_value(value).unwrap();
    let parent = &plan.document().destination_anchor_oid;
    let transform = plan.resolve_transform(0, parent).unwrap();
    let mut value = sign();
    value["signing_plan_digest"] = json!(plan.digest());
    value["transform_digest"] = json!(transform.digest());
    value["created_at"] = json!(plan.document().authorization.created_at);
    let intent = ValidatedOperationIntent::from_value(value).unwrap();
    assert_eq!(
        intent.check_signing_step(&plan, parent).unwrap_err().code(),
        "INTENT_TARGET_MISMATCH"
    );
}

#[test]
fn retry_counter_continuity_does_not_grant_authority() {
    let first = ValidatedOperationIntent::from_json(SIGN).unwrap();
    let mut next = sign();
    next["intent_id"] = json!("00000000-0000-4000-8000-000000000013");
    next["attempt"] = json!(2);
    let candidate = ValidatedOperationIntent::from_value(next.clone()).unwrap();
    candidate.check_retry_sequence(&first).unwrap();
    assert_ne!(candidate.digest(), first.digest());
    assert!(first.check_retry_sequence(&first).is_err());
    for (key, value) in [
        ("intent_id", sign()["intent_id"].clone()),
        ("job_id", json!("00000000-0000-4000-8000-000000000014")),
        ("step_index", json!(1)),
        (
            "signing_plan_digest",
            json!(format!("sha256:{}", "a".repeat(64))),
        ),
        ("attempt", json!(3)),
        ("created_at", json!(1796256059)),
    ] {
        let mut bad = next.clone();
        bad[key] = value;
        let candidate = ValidatedOperationIntent::from_value(bad).unwrap();
        assert!(candidate.check_retry_sequence(&first).is_err());
    }
    let exhausted =
        ValidatedOperationIntent::from_value(changed(SIGN, "attempt", json!(9007199254740991_u64)))
            .unwrap();
    assert!(candidate.check_retry_sequence(&exhausted).is_err());
}
