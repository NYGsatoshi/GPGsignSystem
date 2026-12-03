//! The expected bytes/digests come from committed Phase 0 Python/Node fixtures.
//! Tests never regenerate those expectations, use keys, or verify signatures.
use std::collections::BTreeMap;
use std::fs;
use std::path::PathBuf;

use gpgsign_contracts::{
    ContractError, DigestDomain, SigningPlanDocument, ValidatedPublicationDocument,
    ValidatedSigningPlan, ValidatedTransformDocument, ValidatedVerificationDocument,
    ValidatedVerifierProfile, canonicalize, dco_message, digest, parse_strict,
};
use gpgsign_domain::{GitBytes, GitOid};
use serde_json::{Value, json};

fn fixture_bytes(name: &str) -> Vec<u8> {
    let root = PathBuf::from(env!("CARGO_MANIFEST_DIR")).join("../../contracts/fixtures");
    fs::read(root.join(name)).expect("committed fixture")
}

fn fixture(name: &str) -> Value {
    parse_strict(&fixture_bytes(name)).expect("fixture uses restricted JSON")
}

fn plan() -> ValidatedSigningPlan {
    ValidatedSigningPlan::from_value(fixture("plan-v1.json")).expect("valid synthetic plan")
}

fn profile() -> ValidatedVerifierProfile {
    ValidatedVerifierProfile::from_value(fixture("verifier-profile-v1.json")).unwrap()
}

fn evidence(plan: &ValidatedSigningPlan) -> ValidatedVerificationDocument {
    ValidatedVerificationDocument::from_value(fixture("verification-v1.json"), plan, &profile())
        .unwrap()
}

fn replace(document: &Value, path: &str, value: Value) -> Value {
    let mut changed = document.clone();
    *changed.pointer_mut(path).expect("existing field") = value;
    changed
}

fn rejected<T>(result: Result<T, ContractError>, code: &str) {
    assert_eq!(
        result.err().expect("mutation must be rejected").code(),
        code
    );
}

fn encoded(value: &[u8]) -> Value {
    json!(GitBytes::from_bytes(value).unwrap().to_base64())
}

fn plan_rejected(path: &str, value: Value, code: &str) {
    let changed = replace(&fixture("plan-v1.json"), path, value);
    rejected(ValidatedSigningPlan::from_value(changed), code);
}

fn validate_fixture_document(name: &str, value: Value) -> Result<(), ContractError> {
    match name {
        "plan-v1.json" | "plan-prefix-v1.json" | "plan-new-destination-v1.json" => {
            ValidatedSigningPlan::from_value(value).map(|_| ())
        }
        "verifier-profile-v1.json" => ValidatedVerifierProfile::from_value(value).map(|_| ()),
        "verification-v1.json" => {
            ValidatedVerificationDocument::from_value(value, &plan(), &profile()).map(|_| ())
        }
        "publication-v1.json" => {
            let plan = plan();
            ValidatedPublicationDocument::from_value(value, &plan, &evidence(&plan)).map(|_| ())
        }
        "transform-v1.json" => ValidatedTransformDocument::from_value(value).map(|_| ()),
        _ => panic!("no validator for fixture"),
    }
}

fn walk_paths(value: &Value, path: &str, objects: &mut Vec<String>, leaves: &mut Vec<String>) {
    match value {
        Value::Object(members) => {
            objects.push(path.to_owned());
            for (name, child) in members {
                let name = name.replace('~', "~0").replace('/', "~1");
                walk_paths(child, &format!("{path}/{name}"), objects, leaves);
            }
        }
        Value::Array(items) => {
            for (index, child) in items.iter().enumerate() {
                walk_paths(child, &format!("{path}/{index}"), objects, leaves);
            }
        }
        _ => leaves.push(path.to_owned()),
    }
}

fn ordered_object_arrays(
    value: &Value,
    schema: &Value,
    schema_file: &str,
    registry: &BTreeMap<String, Value>,
    path: &str,
    result: &mut Vec<(String, Value)>,
) {
    if let Some(reference) = schema["$ref"].as_str() {
        let (file, fragment) = reference.split_once('#').unwrap_or((reference, ""));
        let file = if file.is_empty() { schema_file } else { file };
        let target = registry[file].pointer(fragment).unwrap();
        return ordered_object_arrays(value, target, file, registry, path, result);
    }
    if let Some(variants) = schema["oneOf"].as_array() {
        if value.is_object() {
            let selected = variants
                .iter()
                .find(|variant| {
                    variant["properties"].as_object().is_some_and(|properties| {
                        properties.iter().any(|(key, rule)| {
                            rule.get("const")
                                .is_some_and(|expected| value.get(key) == Some(expected))
                        })
                    })
                })
                .expect("object union has a matching fixture discriminator");
            return ordered_object_arrays(value, selected, schema_file, registry, path, result);
        }
        return;
    }
    match value {
        Value::Object(members) => {
            let fields = schema["required"]
                .as_array()
                .expect("closed fixture object has required fields");
            let ordered = fields
                .iter()
                .map(|field| value[field.as_str().unwrap()].clone())
                .collect();
            result.push((path.to_owned(), Value::Array(ordered)));
            for (field, child) in members {
                ordered_object_arrays(
                    child,
                    &schema["properties"][field],
                    schema_file,
                    registry,
                    &format!("{path}/{field}"),
                    result,
                );
            }
        }
        Value::Array(items) => {
            for (index, child) in items.iter().enumerate() {
                ordered_object_arrays(
                    child,
                    &schema["items"],
                    schema_file,
                    registry,
                    &format!("{path}/{index}"),
                    result,
                );
            }
        }
        _ => {}
    }
}

#[test]
fn nine_independent_external_vectors_match_exact_canonical_bytes_and_digests() {
    let manifest = fixture("digest-vectors.json");
    let vectors = manifest["vectors"].as_array().unwrap();
    assert_eq!(vectors.len(), 7);
    for vector in vectors {
        let document_name = vector["document"].as_str().unwrap();
        let value = fixture(document_name);
        let expected_bytes = fixture_bytes(vector["canonical_document"].as_str().unwrap());
        let domain = vector["domain"]
            .as_str()
            .unwrap()
            .parse::<DigestDomain>()
            .unwrap();
        assert_eq!(
            canonicalize(&value).unwrap(),
            expected_bytes,
            "{document_name}"
        );
        assert_eq!(
            digest(&value, domain).unwrap().as_str(),
            vector["expected_digest"].as_str().unwrap(),
            "{document_name}"
        );
        validate_fixture_document(document_name, value).unwrap();
    }
    for (name, domain) in [
        ("effective-policy-v1", DigestDomain::EffectivePolicy),
        ("configuration-v1", DigestDomain::Configuration),
    ] {
        let value = fixture(&format!("{name}.json"));
        let expected_digest =
            String::from_utf8(fixture_bytes(&format!("{name}.digest.txt"))).unwrap();
        assert_eq!(
            canonicalize(&value).unwrap(),
            fixture_bytes(&format!("{name}.canonical.json"))
        );
        assert_eq!(
            digest(&value, domain).unwrap().as_str(),
            expected_digest.trim()
        );
    }
}

#[test]
fn validated_plan_retains_exact_bytes_and_uses_the_actual_policy_fixture_digest() {
    let plan = plan();
    assert_eq!(
        plan.canonical_bytes(),
        fixture_bytes("plan-v1.canonical.json")
    );
    let serialized = serde_json::to_value(plan.document()).unwrap();
    assert_eq!(canonicalize(&serialized).unwrap(), plan.canonical_bytes());
    assert_eq!(
        plan.digest().as_content(),
        &digest(&serialized, DigestDomain::SigningPlan).unwrap()
    );
    assert_eq!(
        plan.document().policy.digest.as_content(),
        &digest(
            &fixture("effective-policy-v1.json"),
            DigestDomain::EffectivePolicy
        )
        .unwrap()
    );
    let pretty = serde_json::to_vec_pretty(&serialized).unwrap();
    assert_eq!(
        ValidatedSigningPlan::from_json(&pretty).unwrap().digest(),
        plan.digest()
    );
}

#[test]
fn every_signing_and_publication_leaf_changes_the_digest() {
    for (name, domain) in [
        ("plan-v1.json", DigestDomain::SigningPlan),
        ("publication-v1.json", DigestDomain::Publication),
    ] {
        let original = fixture(name);
        let original_digest = digest(&original, domain).unwrap();
        let mut leaves = Vec::new();
        walk_paths(&original, "", &mut Vec::new(), &mut leaves);
        for path in leaves {
            let replacement = match original.pointer(&path).unwrap() {
                Value::String(value) => json!(format!("{value}x")),
                Value::Number(value) => json!(value.as_u64().unwrap() + 1),
                Value::Bool(value) => json!(!value),
                Value::Null => json!(true),
                _ => unreachable!("walk_paths returns scalar leaves"),
            };
            assert_ne!(
                digest(&replace(&original, &path, replacement), domain).unwrap(),
                original_digest,
                "{name}: {path}"
            );
        }
    }
}

#[test]
fn every_object_rejects_unknown_fields_and_all_members_are_required() {
    for name in [
        "plan-v1.json",
        "plan-prefix-v1.json",
        "plan-new-destination-v1.json",
        "verifier-profile-v1.json",
        "verification-v1.json",
        "publication-v1.json",
        "transform-v1.json",
    ] {
        let original = fixture(name);
        let mut objects = Vec::new();
        walk_paths(&original, "", &mut objects, &mut Vec::new());
        for path in objects {
            let mut changed = original.clone();
            changed
                .pointer_mut(&path)
                .unwrap()
                .as_object_mut()
                .unwrap()
                .insert("unexpected".to_owned(), json!("not-authority"));
            assert!(
                validate_fixture_document(name, changed).is_err(),
                "unknown field accepted in {name}: {path}"
            );
            for name_to_remove in original.pointer(&path).unwrap().as_object().unwrap().keys() {
                let mut changed = original.clone();
                changed
                    .pointer_mut(&path)
                    .unwrap()
                    .as_object_mut()
                    .unwrap()
                    .remove(name_to_remove);
                assert!(
                    validate_fixture_document(name, changed).is_err(),
                    "missing field accepted in {name}: {path}/{name_to_remove}"
                );
            }
        }
    }
}

#[test]
fn every_object_rejects_positional_arrays_in_schema_field_order() {
    let root = PathBuf::from(env!("CARGO_MANIFEST_DIR")).join("../../contracts");
    let registry: BTreeMap<String, Value> = [
        "plan.schema.json",
        "verifier-profile.schema.json",
        "verification.schema.json",
        "publication.schema.json",
        "transform.schema.json",
    ]
    .into_iter()
    .map(|file| {
        (
            file.to_owned(),
            serde_json::from_slice(&fs::read(root.join(file)).unwrap()).unwrap(),
        )
    })
    .collect();
    for (name, schema_file) in [
        ("plan-v1.json", "plan.schema.json"),
        ("plan-new-destination-v1.json", "plan.schema.json"),
        ("verifier-profile-v1.json", "verifier-profile.schema.json"),
        ("verification-v1.json", "verification.schema.json"),
        ("publication-v1.json", "publication.schema.json"),
        ("transform-v1.json", "transform.schema.json"),
    ] {
        let original = fixture(name);
        let mut mutations = Vec::new();
        ordered_object_arrays(
            &original,
            &registry[schema_file],
            schema_file,
            &registry,
            "",
            &mut mutations,
        );
        for (path, replacement) in mutations {
            assert!(
                validate_fixture_document(name, replace(&original, &path, replacement)).is_err(),
                "positional array accepted in {name}: {path}"
            );
        }
    }
}

#[test]
fn every_string_field_rejects_externally_tagged_enum_object_aliases() {
    for name in [
        "plan-v1.json",
        "plan-new-destination-v1.json",
        "verification-v1.json",
        "publication-v1.json",
        "transform-v1.json",
        "verifier-profile-v1.json",
    ] {
        let original = fixture(name);
        let mut leaves = Vec::new();
        walk_paths(&original, "", &mut Vec::new(), &mut leaves);
        for path in leaves {
            if let Some(text) = original.pointer(&path).unwrap().as_str() {
                let replacement =
                    Value::Object(serde_json::Map::from_iter([(text.to_owned(), Value::Null)]));
                assert!(
                    validate_fixture_document(name, replace(&original, &path, replacement))
                        .is_err(),
                    "string object alias accepted in {name}: {path}"
                );
            }
        }
    }
}

#[test]
fn endpoint_locator_is_canonical_credential_free_and_matches_transport() {
    for identity in [
        "https://user:secret@git.example.test/owner/project.git",
        "https://git.example.test/owner/project.git?token=secret",
        "https://GIT.EXAMPLE.TEST/owner/project.git",
        "https://git.example.test:443/owner/project.git",
        "https://git.example.test/owner/../project.git",
        "https://git.example.test/owner/project.git/",
        "ext::untrusted command",
    ] {
        plan_rejected(
            "/source/endpoint_identity",
            json!(identity),
            "ENDPOINT_INVALID",
        );
    }
    plan_rejected("/source/transport", json!("ssh"), "ENDPOINT_INVALID");
}

#[test]
fn raw_json_constructor_rejects_duplicate_fields_before_typed_deserialization() {
    let input = String::from_utf8(fixture_bytes("plan-v1.json")).unwrap();
    let duplicate = input.replacen(
        "\"contract_version\": 1,",
        "\"contract_version\": 1,\"contract_version\": 1,",
        1,
    );
    rejected(
        ValidatedSigningPlan::from_json(duplicate.as_bytes()),
        "DUPLICATE_MEMBER",
    );
    let escaped = input.replacen(
        "\"contract_version\": 1,",
        "\"contract_version\": 1,\"\\u0063ontract_version\": 1,",
        1,
    );
    rejected(
        ValidatedSigningPlan::from_json(escaped.as_bytes()),
        "DUPLICATE_MEMBER",
    );
}

#[test]
fn omitted_null_and_unrecognized_variant_values_are_rejected() {
    for (path, replacement) in [
        ("/contract_version", json!(2)),
        ("/transform_version", json!(2)),
        ("/policy/mode", json!("Disabled")),
        ("/ci/kind", json!("passed")),
        ("/signing/format", json!("ssh")),
        ("/author_policy", json!("replace")),
        ("/commits/0/action", json!("sign")),
        ("/destination/expected", json!(null)),
        ("/destination/expected", json!({"kind":"absent","oid":null})),
        (
            "/commits/0/destination_parent",
            json!({"kind":"anchor","source_oid":null}),
        ),
    ] {
        plan_rejected(path, replacement, "SCHEMA_INVALID");
    }
    let original = fixture("plan-v1.json");
    let mut nullable = original;
    nullable["source"]["credential_profile_id"] = Value::Null;
    nullable["destination"]["credential_profile_id"] = Value::Null;
    assert!(ValidatedSigningPlan::from_value(nullable).is_ok());
}

#[test]
fn selected_commits_are_an_exact_contiguous_prefix_of_the_observed_range() {
    let prefix = ValidatedSigningPlan::from_value(fixture("plan-prefix-v1.json")).unwrap();
    assert_ne!(
        prefix.document().observed_source_head_oid,
        prefix.document().selected_source_head_oid
    );
    let original = fixture("plan-v1.json");
    let mut skipped = original.clone();
    skipped["commits"].as_array_mut().unwrap().remove(0);
    rejected(
        ValidatedSigningPlan::from_value(skipped),
        "NONCONTIGUOUS_SELECTION",
    );
    let mut reversed = original.clone();
    reversed["commits"].as_array_mut().unwrap().reverse();
    rejected(
        ValidatedSigningPlan::from_value(reversed),
        "NONCONTIGUOUS_SELECTION",
    );
    plan_rejected(
        "/observed_source_head_oid",
        original["base_oid"].clone(),
        "SNAPSHOT_HEAD_MISMATCH",
    );
    plan_rejected(
        "/selected_source_head_oid",
        original["base_oid"].clone(),
        "SELECTED_HEAD_MISMATCH",
    );
    plan_rejected("/eligible_source_oids", json!([]), "SCHEMA_INVALID");
    plan_rejected("/commits", json!([]), "SCHEMA_INVALID");
    plan_rejected(
        "/eligible_source_oids",
        json!(vec![original["base_oid"].clone(); 257]),
        "SCHEMA_INVALID",
    );
}

#[test]
fn existing_and_absent_destination_anchor_rules_are_distinct() {
    let original = fixture("plan-v1.json");
    plan_rejected(
        "/destination/expected/oid",
        original["base_oid"].clone(),
        "DESTINATION_ANCHOR_MISMATCH",
    );
    let absent = fixture("plan-new-destination-v1.json");
    assert!(ValidatedSigningPlan::from_value(absent.clone()).is_ok());
    let changed = replace(
        &absent,
        "/source_anchor_oid",
        original["source_anchor_oid"].clone(),
    );
    rejected(
        ValidatedSigningPlan::from_value(changed),
        "NEW_BINDING_ANCHOR_MISMATCH",
    );
    let mut changed = absent;
    changed["destination"]["expected"]["oid"] = original["base_oid"].clone();
    rejected(ValidatedSigningPlan::from_value(changed), "SCHEMA_INVALID");
}

#[test]
fn source_and_destination_parent_chains_cannot_be_substituted() {
    let original = fixture("plan-v1.json");
    plan_rejected(
        "/commits/1/source_parent_oid",
        original["base_oid"].clone(),
        "SOURCE_PARENT_MISMATCH",
    );
    plan_rejected(
        "/commits/1/destination_parent",
        json!({"kind":"anchor"}),
        "DESTINATION_PARENT_MISMATCH",
    );
    plan_rejected(
        "/commits/1/destination_parent/source_oid",
        original["base_oid"].clone(),
        "DESTINATION_PARENT_MISMATCH",
    );
}

#[test]
fn exact_raw_metadata_and_canonical_base64_are_preserved() {
    plan_rejected(
        "/commits/0/output_message_b64",
        encoded(b"Altered\n"),
        "MESSAGE_CHANGED",
    );
    plan_rejected(
        "/commits/0/output_author_b64",
        encoded(b"Different <other@example.test> 1 +0000"),
        "AUTHOR_CHANGED",
    );
    let mut raw = fixture("plan-v1.json");
    raw["commits"][0]["source_message_b64"] = encoded(b"\xff\0\n");
    raw["commits"][0]["output_message_b64"] = encoded(b"\xff\0\n");
    assert!(ValidatedSigningPlan::from_value(raw).is_ok());
    for malformed in ["/x==", "YQ==\n", "YQ", "====", "YWJj="] {
        plan_rejected(
            "/commits/0/source_message_b64",
            json!(malformed),
            "SCHEMA_INVALID",
        );
    }
    for malformed in [
        b"Bad <a<b> 1 +0000".as_slice(),
        b"Bad <email> x +0000",
        b"Bad <email> 1 +0000\n",
        b"Bad <email> 1 +0000\0",
        b"Bad <email> 1 +00000",
    ] {
        let mut changed = fixture("plan-v1.json");
        changed["commits"][0]["source_author_b64"] = encoded(malformed);
        changed["commits"][0]["output_author_b64"] = encoded(malformed);
        rejected(
            ValidatedSigningPlan::from_value(changed),
            "AUTHOR_HEADER_INVALID",
        );
    }
}

#[test]
fn dco_append_is_an_exact_transform_and_does_not_create_consent() {
    let identity = b"Example Signer <signer@example.test>";
    let mut proposed = fixture("plan-v1.json");
    proposed["dco"] =
        json!({"mode":"AttestOnApproval", "attestor_identity_b64": encoded(identity)});
    proposed["message_policy"] = json!("dco_append");
    for commit in proposed["commits"].as_array_mut().unwrap() {
        let source = GitBytes::from_base64(commit["source_message_b64"].as_str().unwrap()).unwrap();
        commit["output_message_b64"] = encoded(&dco_message(source.as_bytes(), identity).unwrap());
    }
    assert!(ValidatedSigningPlan::from_value(proposed.clone()).is_ok());
    proposed["commits"][0]["output_message_b64"] =
        proposed["commits"][0]["source_message_b64"].clone();
    rejected(
        ValidatedSigningPlan::from_value(proposed),
        "DCO_TRANSFORM_MISMATCH",
    );
    for (source, separator) in [
        (b"".as_slice(), b"".as_slice()),
        (b"Subject", b"\n\n"),
        (b"Subject\n", b"\n"),
        (b"Subject\n\n", b""),
    ] {
        let mut expected = source.to_vec();
        expected.extend_from_slice(separator);
        expected.extend_from_slice(b"Signed-off-by: ");
        expected.extend_from_slice(identity);
        expected.push(b'\n');
        assert_eq!(dco_message(source, identity).unwrap(), expected);
    }
}

#[test]
fn dco_duplicate_unsupported_bytes_and_identity_injection_are_rejected() {
    let identity = b"Example <example@example.test>";
    let duplicate = b"A\n\nSigned-off-by: Example <example@example.test>\n";
    rejected(dco_message(duplicate, identity), "DCO_ALREADY_PRESENT");
    rejected(dco_message(b"\xff", identity), "DCO_ENCODING_UNSUPPORTED");
    rejected(dco_message(b"A", b"Bad\n <email>"), "DCO_IDENTITY_INVALID");
    rejected(dco_message(b"A", b"Bad <a<b>"), "DCO_IDENTITY_INVALID");
    rejected(
        dco_message(b"A", b"\xff <email>"),
        "DCO_ENCODING_UNSUPPORTED",
    );
    let mut changed = fixture("plan-v1.json");
    changed["dco"]["attestor_identity_b64"] = encoded(identity);
    rejected(ValidatedSigningPlan::from_value(changed), "SCHEMA_INVALID");
    plan_rejected("/message_policy", json!("dco_append"), "SCHEMA_INVALID");
}

#[test]
fn commit_time_is_fixed_and_the_approval_window_is_exclusive() {
    let original = fixture("plan-v1.json");
    let created = original["authorization"]["created_at"].as_u64().unwrap();
    plan_rejected(
        "/commits/0/committer_time",
        json!(created + 1),
        "COMMITTER_TIME_OUTSIDE_PLAN",
    );
    plan_rejected(
        "/authorization/expires_at",
        json!(created),
        "APPROVAL_WINDOW_INVALID",
    );
    plan_rejected(
        "/commits/0/committer_timezone",
        json!("+1401"),
        "TIMEZONE_INVALID",
    );
    plan_rejected(
        "/commits/0/committer_timezone",
        json!("+1260"),
        "TIMEZONE_INVALID",
    );
    plan_rejected(
        "/commits/0/committer_timezone",
        json!("UTC"),
        "TIMEZONE_INVALID",
    );
    plan_rejected("/authorization/created_at", json!(-1), "SCHEMA_INVALID");
}

#[test]
fn renewal_changes_authorization_digest_but_can_keep_the_exact_transform() {
    let previous = plan();
    let mut renewed = fixture("plan-v1.json");
    renewed["plan_id"] = json!("00000000-0000-4000-8000-000000000099");
    for field in ["created_at", "expires_at"] {
        renewed["authorization"][field] =
            json!(renewed["authorization"][field].as_u64().unwrap() + 60);
    }
    let renewed = ValidatedSigningPlan::from_value(renewed).unwrap();
    assert_ne!(renewed.digest(), previous.digest());
    assert_eq!(renewed.document().commits, previous.document().commits);
    assert_eq!(
        renewed
            .resolve_transform(0, &renewed.document().destination_anchor_oid)
            .unwrap()
            .digest(),
        previous
            .resolve_transform(0, &previous.document().destination_anchor_oid)
            .unwrap()
            .digest()
    );
    rejected(
        ValidatedVerificationDocument::from_value(
            fixture("verification-v1.json"),
            &renewed,
            &profile(),
        ),
        "VERIFICATION_PLAN_MISMATCH",
    );
}

#[test]
fn original_signature_reuse_requires_unchanged_metadata_and_every_parent() {
    let mut reuse = fixture("plan-new-destination-v1.json");
    for commit in reuse["commits"].as_array_mut().unwrap() {
        commit["action"] = json!("reuse");
        commit["reuse_oid"] = commit["source_oid"].clone();
        commit["committer_time"] = json!(1000);
    }
    assert!(ValidatedSigningPlan::from_value(reuse.clone()).is_ok());
    reuse["commits"][0]["action"] = json!("rebuild");
    reuse["commits"][0]["reuse_oid"] = Value::Null;
    reuse["commits"][0]["committer_time"] = reuse["authorization"]["created_at"].clone();
    rejected(
        ValidatedSigningPlan::from_value(reuse),
        "ORIGINAL_SIGNATURE_NOT_REUSABLE",
    );
    plan_rejected(
        "/commits/0/reuse_oid",
        fixture("plan-v1.json")["base_oid"].clone(),
        "SCHEMA_INVALID",
    );
}

#[test]
fn nil_ids_zero_oids_and_unsupported_object_formats_are_rejected() {
    plan_rejected(
        "/plan_id",
        json!("00000000-0000-0000-0000-000000000000"),
        "SCHEMA_INVALID",
    );
    plan_rejected("/base_oid/hex", json!("0".repeat(40)), "SCHEMA_INVALID");
    plan_rejected(
        "/signing/primary_fingerprint",
        json!("a".repeat(40)),
        "SCHEMA_INVALID",
    );
    let changed = replace(
        &fixture("plan-v1.json"),
        "/base_oid",
        json!({"algorithm":"sha256","hex":"a".repeat(64)}),
    );
    assert!(serde_json::from_value::<SigningPlanDocument>(changed.clone()).is_ok());
    rejected(
        ValidatedSigningPlan::from_value(changed),
        "OBJECT_FORMAT_UNSUPPORTED",
    );
}

#[test]
fn git_ref_syntax_and_both_forms_of_self_mapping_are_rejected() {
    for name in [
        "refs/heads/a..b",
        "refs/heads/a.lock",
        "refs/heads/a@{b",
        "refs/heads/.hidden",
        "refs/heads/a?b",
        "refs/heads/a\\b",
        "refs/heads/a\nb",
        "refs/heads/a//b",
    ] {
        plan_rejected("/source/ref", json!(name), "SCHEMA_INVALID");
    }
    for identity in ["endpoint_identity", "endpoint_id"] {
        let mut changed = fixture("plan-v1.json");
        changed["destination"][identity] = changed["source"][identity].clone();
        changed["destination"]["ref"] = changed["source"]["ref"].clone();
        rejected(
            ValidatedSigningPlan::from_value(changed),
            "REF_SELF_MAPPING",
        );
    }
}

#[test]
fn signing_modes_constrain_scope_and_sign_only_cannot_publish() {
    plan_rejected("/authorization/scope", json!("sign"), "SCHEMA_INVALID");
    for mode in ["FullyManual", "ManualPublication", "SignOnly"] {
        let mut changed = fixture("plan-v1.json");
        changed["policy"]["mode"] = json!(mode);
        rejected(
            ValidatedSigningPlan::from_value(changed.clone()),
            "SCHEMA_INVALID",
        );
        changed["authorization"]["scope"] = json!("sign");
        assert!(ValidatedSigningPlan::from_value(changed).is_ok());
    }
    let mut changed = fixture("plan-v1.json");
    changed["policy"]["mode"] = json!("SignOnly");
    changed["authorization"]["scope"] = json!("sign");
    let sign_only = ValidatedSigningPlan::from_value(changed).unwrap();
    let mut publication = fixture("publication-v1.json");
    publication["signing_plan_digest"] = json!(sign_only.digest().as_str());
    rejected(
        ValidatedPublicationDocument::from_value(publication, &sign_only, &evidence(&plan())),
        "PUBLICATION_FORBIDDEN",
    );
}

#[test]
fn verification_binds_exact_plan_profile_signers_range_and_time() {
    let plan = plan();
    let profile = profile();
    let original = fixture("verification-v1.json");
    let forged_digest = json!(format!("sha256:{}", "f".repeat(64)));
    for (path, value, code) in [
        (
            "/plan_id",
            json!("00000000-0000-4000-8000-000000000099"),
            "VERIFICATION_PLAN_MISMATCH",
        ),
        (
            "/signing_plan_digest",
            forged_digest.clone(),
            "VERIFICATION_PLAN_MISMATCH",
        ),
        (
            "/verifier_profile_digest",
            forged_digest,
            "VERIFIER_PROFILE_MISMATCH",
        ),
        (
            "/results/0/signing_fingerprint",
            json!("F".repeat(40)),
            "SIGNER_FINGERPRINT_MISMATCH",
        ),
        (
            "/results/0/primary_fingerprint",
            json!("F".repeat(40)),
            "SIGNER_FINGERPRINT_MISMATCH",
        ),
        (
            "/verified_at",
            json!(plan.document().authorization.expires_at.as_u64()),
            "VERIFICATION_TIME_INVALID",
        ),
        (
            "/verified_at",
            json!(plan.document().authorization.created_at.as_u64() - 1),
            "VERIFICATION_TIME_INVALID",
        ),
        ("/results", json!([]), "VERIFICATION_RANGE_MISMATCH"),
        (
            "/results/0/signed_parent_oid",
            serde_json::to_value(&plan.document().base_oid).unwrap(),
            "VERIFICATION_MAPPING_MISMATCH",
        ),
        (
            "/results/0/signature_status",
            json!("unchecked"),
            "SCHEMA_INVALID",
        ),
    ] {
        rejected(
            ValidatedVerificationDocument::from_value(
                replace(&original, path, value),
                &plan,
                &profile,
            ),
            code,
        );
    }
    let changed_profile = replace(
        &fixture("verifier-profile-v1.json"),
        "/public_keyring_digest",
        json!(format!("sha256:{}", "f".repeat(64))),
    );
    let changed_profile = ValidatedVerifierProfile::from_value(changed_profile).unwrap();
    rejected(
        ValidatedVerificationDocument::from_value(original, &plan, &changed_profile),
        "VERIFIER_PROFILE_MISMATCH",
    );
}

#[test]
fn publication_cannot_substitute_route_range_result_or_verification() {
    let plan = plan();
    let evidence = evidence(&plan);
    let original = fixture("publication-v1.json");
    for (path, value, code) in [
        (
            "/destination/ref",
            json!("refs/heads/other"),
            "PUBLICATION_PLAN_MISMATCH",
        ),
        (
            "/signing_plan_digest",
            json!(format!("sha256:{}", "f".repeat(64))),
            "SIGNING_DIGEST_MISMATCH",
        ),
        (
            "/mappings/1/signed_parent_oid",
            serde_json::to_value(&plan.document().base_oid).unwrap(),
            "SIGNED_PARENT_MISMATCH",
        ),
        (
            "/signed_head_oid",
            serde_json::to_value(&plan.document().base_oid).unwrap(),
            "SIGNED_HEAD_MISMATCH",
        ),
        (
            "/expires_at",
            json!(original["expires_at"].as_u64().unwrap() + 1),
            "PUBLICATION_WINDOW_INVALID",
        ),
        (
            "/verification_digest",
            json!(format!("sha256:{}", "f".repeat(64))),
            "VERIFICATION_DIGEST_MISMATCH",
        ),
        ("/mappings", json!([]), "PUBLICATION_RANGE_MISMATCH"),
    ] {
        rejected(
            ValidatedPublicationDocument::from_value(
                replace(&original, path, value),
                &plan,
                &evidence,
            ),
            code,
        );
    }
    let mut changed = original;
    let alternate = json!({"algorithm":"sha1","hex":"f".repeat(40)});
    changed["mappings"][1]["signed_oid"] = alternate.clone();
    changed["signed_head_oid"] = alternate;
    rejected(
        ValidatedPublicationDocument::from_value(changed, &plan, &evidence),
        "VERIFICATION_RESULT_MISMATCH",
    );
}

#[test]
fn transform_descriptor_binds_actual_parent_and_matches_external_vector() {
    let plan = plan();
    let transform = plan
        .resolve_transform(0, &plan.document().destination_anchor_oid)
        .unwrap();
    assert_eq!(
        transform.canonical_bytes(),
        fixture_bytes("transform-v1.canonical.json")
    );
    let parent: GitOid =
        serde_json::from_value(fixture("publication-v1.json")["mappings"][0]["signed_oid"].clone())
            .unwrap();
    let original = plan.resolve_transform(1, &parent).unwrap();
    let changed = plan
        .resolve_transform(1, &plan.document().destination_anchor_oid)
        .unwrap();
    assert_ne!(original.digest(), changed.digest());
    rejected(
        plan.resolve_transform(0, &plan.document().base_oid),
        "DESTINATION_PARENT_MISMATCH",
    );
    rejected(
        plan.resolve_transform(999, &plan.document().base_oid),
        "COMMIT_INDEX_INVALID",
    );
    let no_parent = replace(&fixture("transform-v1.json"), "/parent_oids", json!([]));
    rejected(
        ValidatedTransformDocument::from_value(no_parent),
        "SCHEMA_INVALID",
    );
}

#[test]
fn error_diagnostics_do_not_echo_untrusted_metadata_or_unknown_field_names() {
    let marker = "do-not-echo-sensitive-marker";
    let mut changed = fixture("plan-v1.json");
    changed
        .as_object_mut()
        .unwrap()
        .insert(marker.to_owned(), json!(marker));
    let error = ValidatedSigningPlan::from_value(changed).unwrap_err();
    assert_eq!(error.to_string(), "SCHEMA_INVALID");
    assert!(!format!("{error:?}").contains(marker));
}
