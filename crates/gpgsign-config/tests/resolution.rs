//! Independent resolution vectors and public-API boundary checks. Every input
//! is synthetic data; no test establishes registration or signing authority.

use gpgsign_config::{
    ConfigError, MAX_CONFIG_BYTES, ResolvedPolicy, ValidatedConfiguration,
    ValidatedResolutionContext, resolve_policy,
};
use serde_json::{Value, json};

fn configuration() -> Value {
    serde_json::from_slice(include_bytes!("fixtures/policy-resolution-config-v1.json")).unwrap()
}

fn context() -> Value {
    serde_json::from_slice(include_bytes!("fixtures/policy-resolution-context-v1.json")).unwrap()
}

fn staged(value: &Value) -> ValidatedConfiguration {
    ValidatedConfiguration::from_json(&serde_json::to_vec(value).unwrap()).unwrap()
}

fn checked_context(value: &Value) -> Result<ValidatedResolutionContext, ConfigError> {
    ValidatedResolutionContext::from_json(&serde_json::to_vec(value).unwrap())
}

fn resolve(configuration: &Value, context: &Value) -> Result<ResolvedPolicy, ConfigError> {
    resolve_policy(&staged(configuration), &checked_context(context)?)
}

fn reject(configuration: &Value, context: &Value, expected: &str) {
    let error = resolve(configuration, context).expect_err("rejected claims");
    assert_eq!(error.code(), expected);
}

// Refresh only the known baseline scope/profile snapshots after a test edits
// configuration. Pattern selection and non-default profiles are set explicitly
// by each test, not by reimplementing the resolver in a test helper.
fn refreshed(configuration: &Value) -> Value {
    let configuration = staged(configuration);
    let document = configuration.document();
    let repository = &document["repositories"][0];
    let mut context = context();
    context["configuration_digest"] = json!(configuration.digest());
    context["scopes"]["global"]["value"] = document["global"].clone();
    context["scopes"]["repository"]["value"] = repository.clone();
    context["source_endpoint"]["value"] = repository["source"].clone();
    context["destination_endpoint"]["value"] = repository["destination"].clone();
    context["signing_profile"]["value"] = document["signingProfiles"][0].clone();
    context["identity_profile"]["value"] = document["identityProfiles"][0].clone();
    context
}

fn object_paths(value: &Value, path: &str, paths: &mut Vec<String>) {
    match value {
        Value::Object(members) => {
            paths.push(path.to_owned());
            for (name, item) in members {
                object_paths(item, &format!("{path}/{name}"), paths);
            }
        }
        Value::Array(items) => {
            for (index, item) in items.iter().enumerate() {
                object_paths(item, &format!("{path}/{index}"), paths);
            }
        }
        _ => {}
    }
}

#[test]
fn independently_derived_policies_match_exact_bytes_digests_and_provenance() {
    let corpus: Value =
        serde_json::from_slice(include_bytes!("fixtures/policy-resolution-v1.json")).unwrap();
    for case in corpus["accepted"].as_array().unwrap() {
        let result = resolve(&case["configuration"], &case["context"])
            .unwrap_or_else(|error| panic!("{}: {error}", case["name"]));
        assert_eq!(
            result.policy().canonical_bytes(),
            case["canonical"].as_str().unwrap().as_bytes(),
            "{}",
            case["name"]
        );
        assert_eq!(
            result.policy().digest().as_str(),
            case["digest"].as_str().unwrap()
        );
        assert_eq!(
            result.configuration_digest(),
            staged(&case["configuration"]).digest()
        );
        assert_eq!(result.context().document(), &case["context"]);
    }
}

#[test]
fn independently_rejected_contexts_fail_with_the_recorded_reason() {
    let corpus: Value =
        serde_json::from_slice(include_bytes!("fixtures/policy-resolution-v1.json")).unwrap();
    for case in corpus["rejected"].as_array().unwrap() {
        let error = resolve(&case["configuration"], &case["context"])
            .err()
            .unwrap_or_else(|| panic!("{} was accepted", case["name"]));
        assert_eq!(
            error.code(),
            case["code"].as_str().unwrap(),
            "{}",
            case["name"]
        );
    }
}

#[test]
fn baseline_resolution_reproduces_the_existing_policy_contract() {
    let result = resolve(&configuration(), &context()).unwrap();
    assert_eq!(
        result.policy().canonical_bytes(),
        include_bytes!("../../../contracts/fixtures/effective-policy-v1.canonical.json")
    );
    assert_eq!(
        result.policy().digest().as_str(),
        include_str!("../../../contracts/fixtures/effective-policy-v1.digest.txt").trim()
    );
}

#[test]
fn context_canonicalization_is_idempotent_and_resolution_does_not_mutate_inputs() {
    let configuration = staged(&configuration());
    let context = checked_context(&context()).unwrap();
    let before_config = configuration.canonical_bytes().to_vec();
    let before_context = context.canonical_bytes().to_vec();
    let reparsed = ValidatedResolutionContext::from_json(&before_context).unwrap();
    assert_eq!(reparsed.canonical_bytes(), before_context);
    let result = resolve_policy(&configuration, &context).unwrap();
    let repeated = resolve_policy(&configuration, &reparsed).unwrap();
    assert_eq!(
        result.policy().canonical_bytes(),
        repeated.policy().canonical_bytes()
    );
    assert_eq!(configuration.canonical_bytes(), before_config);
    assert_eq!(context.canonical_bytes(), before_context);
}

#[test]
fn every_scope_applies_before_the_final_mandatory_manual_gate() {
    let expected = [
        (
            "Automatic",
            "ManualApproval",
            "manual",
            "covered_by_signing_approval",
        ),
        ("ManualPublication", "FullyManual", "manual", "manual"),
        ("SignOnly", "SignOnly", "manual", "disabled"),
        ("FullyManual", "FullyManual", "manual", "manual"),
        ("MonitorOnly", "MonitorOnly", "disabled", "disabled"),
        ("Disabled", "Disabled", "disabled", "disabled"),
    ];
    for (requested, mode, signing, publication) in expected {
        let mut config = configuration();
        config["global"]["mandatoryManualApproval"] = json!(true);
        let mut context = refreshed(&config);
        context["scopes"]["binding"]["value"] =
            json!({"mode":requested,"policy":{"signOnlyApproval":"Automatic"}});
        context["automatic_scope_authorized"] = json!(false);
        let result = resolve(&config, &context).unwrap();
        let policy = result.policy().document();
        assert_eq!(policy["mode"], mode);
        assert_eq!(policy["signing_gate"], signing);
        assert_eq!(policy["publication_gate"], publication);
    }
}

#[test]
fn disabled_repository_cannot_be_reenabled_by_a_binding_override() {
    let mut config = configuration();
    config["repositories"][0]["enabled"] = json!(false);
    let mut context = refreshed(&config);
    context["scopes"]["binding"]["value"] = json!({"mode":"Automatic"});
    context["binding_state"] = json!("pending");
    let result = resolve(&config, &context).unwrap();
    assert_eq!(result.policy().document()["mode"], "Disabled");
    assert_eq!(result.policy().document()["enrolled"], false);
}

#[test]
fn global_mode_is_an_inherited_default_and_not_a_pause_capability() {
    let mut config = configuration();
    config["global"]["mode"] = json!("Disabled");
    config["repositories"][0]["policy"]["mode"] = json!("Automatic");
    let mut context = refreshed(&config);
    context["automatic_scope_authorized"] = json!(true);
    assert_eq!(
        resolve(&config, &context).unwrap().policy().document()["mode"],
        "Automatic"
    );
}

#[test]
fn pending_and_inactive_bindings_never_gain_signing_from_file_modes() {
    let config = configuration();
    for state in ["suspended", "retired"] {
        let mut context = context();
        context["binding_state"] = json!(state);
        context["scopes"]["binding"]["value"] = json!({"mode":"Disabled"});
        reject(&config, &context, "BINDING_INACTIVE");
    }
    let mut context = context();
    context["binding_state"] = json!("pending");
    reject(&config, &context, "ENROLLMENT_REQUIRED");
    context["scopes"]["binding"]["value"] = json!({"mode":"MonitorOnly"});
    let result = resolve(&config, &context).unwrap();
    assert_eq!(result.policy().document()["signing_gate"], "disabled");
    assert_eq!(result.policy().document()["enrolled"], false);
}

#[test]
fn automatic_mode_requires_its_claim_and_never_silently_falls_back() {
    let config = configuration();
    for value in [
        json!({"mode":"Automatic"}),
        json!({"mode":"ManualPublication"}),
        json!({"mode":"SignOnly","policy":{"signOnlyApproval":"Automatic"}}),
    ] {
        let mut context = context();
        context["scopes"]["binding"]["value"] = value;
        reject(&config, &context, "AUTOMATIC_SCOPE_REQUIRED");
    }
}

#[test]
fn same_endpoint_accepts_distinct_access_revisions_and_credentials() {
    let mut config = configuration();
    config["repositories"][0]["source"]["credentialRef"] = json!("read-access");
    config["repositories"][0]["destination"] =
        json!({"url":config["repositories"][0]["source"]["url"],"credentialRef":"write-access"});
    let mut context = refreshed(&config);
    context["destination_endpoint"]["repository_id"] =
        context["source_endpoint"]["repository_id"].clone();
    context["destination_endpoint"]["endpoint_id"] =
        context["source_endpoint"]["endpoint_id"].clone();
    let result = resolve(&config, &context).unwrap();
    assert_ne!(
        result.policy().document()["source_endpoint_revision_id"],
        result.policy().document()["destination_endpoint_revision_id"]
    );
    context["destination_endpoint"]["revision_id"] =
        context["source_endpoint"]["revision_id"].clone();
    reject(&config, &context, "REGISTRATION_CONFLICT");
}

#[test]
fn all_snapshot_revisions_preserve_kind_and_exact_contents_within_the_context() {
    let config = configuration();
    for path in [
        "/signing_profile/revision_id",
        "/identity_profile/revision_id",
        "/policy_revision_id",
        "/scopes/global/revision_id",
    ] {
        let mut context = context();
        *context.pointer_mut(path).unwrap() = context["source_endpoint"]["revision_id"].clone();
        reject(&config, &context, "REGISTRATION_CONFLICT");
    }
}

#[test]
fn each_full_snapshot_is_checked_even_when_its_alias_and_revision_match() {
    let config = configuration();
    for (path, replacement) in [
        ("/scopes/global/value/idleBackoff", json!(false)),
        ("/scopes/repository/value/enabled", json!(false)),
        (
            "/source_endpoint/value/url",
            json!("https://example.invalid/changed/project.git"),
        ),
        ("/signing_profile/value/fingerprint", json!("A".repeat(40))),
        (
            "/identity_profile/value/committer/name",
            json!("Synthetic Changed"),
        ),
    ] {
        let mut context = context();
        *context.pointer_mut(path).unwrap() = replacement;
        reject(&config, &context, "SNAPSHOT_MISMATCH");
    }
}

#[test]
fn concrete_substitution_cannot_create_an_invalid_destination_ref() {
    let mut config = configuration();
    config["repositories"][0]["mappings"] = json!([{"source":"Agent*","destination":"fix/*"}]);
    let mut context = refreshed(&config);
    context["source_ref"] = json!("refs/heads/Agent.foo");
    reject(&config, &context, "REF_PATTERN_INVALID");
    context["source_ref"] = json!("refs/heads/Agent");
    reject(&config, &context, "BINDING_ROUTE_MISMATCH");
}

#[test]
fn binding_selected_key_and_author_profiles_are_checked_after_overrides() {
    let mut config = configuration();
    config["signingProfiles"]
        .as_array_mut()
        .unwrap()
        .push(json!({"id":"future-key","provider":"openpgp","fingerprint":"A".repeat(64)}));
    let mut context = refreshed(&config);
    context["scopes"]["binding"]["value"] = json!({"signingProfile":"future-key"});
    context["signing_profile"]["value"] = config["signingProfiles"][1].clone();
    reject(&config, &context, "FINGERPRINT_UNSUPPORTED");
    let mut identity = config["identityProfiles"][0].clone();
    identity["id"] = json!("empty-authors");
    identity["allowedAuthors"] = json!([]);
    config["identityProfiles"]
        .as_array_mut()
        .unwrap()
        .push(identity);
    let mut context = refreshed(&config);
    context["scopes"]["binding"]["value"] = json!({"identityProfile":"empty-authors"});
    context["identity_profile"]["value"] = config["identityProfiles"][1].clone();
    reject(&config, &context, "AUTHOR_ALLOWLIST_REQUIRED");
    context["scopes"]["binding"]["value"]["policy"] = json!({"requireKnownAuthor":false});
    assert_eq!(
        resolve(&config, &context).unwrap().policy().document()["require_known_author"],
        false
    );
}

#[test]
fn every_object_rejects_unknown_members_and_positional_arrays() {
    let input = context();
    let mut paths = Vec::new();
    object_paths(&input, "", &mut paths);
    for path in paths {
        let mut extra = input.clone();
        extra
            .pointer_mut(&path)
            .unwrap()
            .as_object_mut()
            .unwrap()
            .insert("PRIVATE_VALUE_MARKER".to_owned(), json!(true));
        assert!(checked_context(&extra).is_err(), "unknown member at {path}");
        let mut positional = input.clone();
        *positional.pointer_mut(&path).unwrap() = json!([]);
        assert!(
            checked_context(&positional).is_err(),
            "positional object at {path}"
        );
    }
}

#[test]
fn required_wire_fields_and_nullable_scope_slots_cannot_be_omitted() {
    let input = context();
    for name in input.as_object().unwrap().keys() {
        let mut changed = input.clone();
        changed.as_object_mut().unwrap().remove(name);
        assert!(checked_context(&changed).is_err(), "missing {name}");
    }
    for name in ["global", "repository", "pattern", "binding"] {
        let mut changed = input.clone();
        changed["scopes"].as_object_mut().unwrap().remove(name);
        assert!(
            checked_context(&changed).is_err(),
            "missing scope slot {name}"
        );
    }
}

#[test]
fn aliases_and_identifiers_reject_terminal_newlines_and_alternate_forms() {
    for (path, value) in [
        ("/repository_alias", json!("example\n")),
        (
            "/registration_id",
            json!("00000000-0000-4000-8000-000000000100\n"),
        ),
        (
            "/registration_id",
            json!("00000000-0000-0000-0000-000000000000"),
        ),
        (
            "/source_endpoint/revision_id",
            json!("00000000-0000-4000-8000-0000000000AB"),
        ),
        (
            "/configuration_digest",
            json!(format!("sha256:{}\n", "a".repeat(64))),
        ),
        (
            "/identity_profile/value/committer/name",
            json!("Synthetic\n"),
        ),
        (
            "/signing_profile/value/fingerprint",
            json!(format!("{}\n", "A".repeat(40))),
        ),
        ("/automatic_scope_authorized", json!("true")),
        ("/binding_state", json!({"enrolled":{}})),
    ] {
        let mut context = context();
        *context.pointer_mut(path).unwrap() = value;
        assert!(
            checked_context(&context).is_err(),
            "invalid value at {path}"
        );
    }
    let mut context = context();
    context["source_endpoint"]["value"]["credentialRef"] = json!("credential\n");
    assert!(checked_context(&context).is_err());
}

#[test]
fn strict_json_failures_and_one_mebibyte_admission_are_enforced() {
    let mut bytes = serde_json::to_vec(&context()).unwrap();
    bytes.resize(MAX_CONFIG_BYTES, b' ');
    let checked = ValidatedResolutionContext::from_json(&bytes).unwrap();
    assert!(checked.canonical_bytes().len() < MAX_CONFIG_BYTES);
    bytes.push(b' ');
    assert_eq!(
        ValidatedResolutionContext::from_json(&bytes)
            .unwrap_err()
            .code(),
        "DOCUMENT_SIZE"
    );
    for bytes in [
        b"{} {}".as_slice(),
        b"version: 1",
        b"\xef\xbb\xbf{}",
        br#"{"x":1,"x":2}"#,
        br#"{"x":1.0}"#,
        br#"{"x":-0}"#,
        br#"{"x":"\ud800"}"#,
    ] {
        assert!(ValidatedResolutionContext::from_json(bytes).is_err());
    }
}

#[test]
fn diagnostics_do_not_echo_snapshot_or_parser_contents() {
    let mut config = configuration();
    config["identityProfiles"][0]["committer"]["name"] = json!("PRIVATE_VALUE_MARKER");
    let context = refreshed(&config);
    let checked = checked_context(&context).unwrap();
    let result = resolve(&config, &context).unwrap();
    assert!(!format!("{checked:?}").contains("PRIVATE_VALUE_MARKER"));
    assert!(!format!("{result:?}").contains("PRIVATE_VALUE_MARKER"));
    let error =
        ValidatedResolutionContext::from_json(br#"{"PRIVATE_VALUE_MARKER":1}"#).unwrap_err();
    assert!(!format!("{error} {error:?}").contains("PRIVATE_VALUE_MARKER"));
}

#[test]
fn historical_revision_authentication_is_not_implied_by_a_stateless_resolution() {
    let first = configuration();
    let mut second = first.clone();
    second["global"]["pollingInterval"] = json!("60s");
    let first_result = resolve(&first, &refreshed(&first)).unwrap();
    let second_result = resolve(&second, &refreshed(&second)).unwrap();
    // Both contexts reuse synthetic revision labels. A future trusted registry
    // must enforce immutable content across calls; retaining full provenance
    // here avoids pretending that syntax authenticates that historical fact.
    assert_ne!(
        first_result.configuration_digest(),
        second_result.configuration_digest()
    );
    assert_ne!(
        first_result.context().canonical_bytes(),
        second_result.context().canonical_bytes()
    );
    assert_eq!(
        first_result.policy().canonical_bytes(),
        second_result.policy().canonical_bytes()
    );
}

fn history_id(number: u32) -> String {
    format!("00000000-0000-4000-8000-{number:012x}")
}

fn second_history_context() -> Value {
    let mut document = context();
    document["binding_id"] = json!(history_id(300));
    document["policy_revision_id"] = json!(history_id(301));
    document["scopes"]["binding"]["revision_id"] = json!(history_id(302));
    document["source_ref"] = json!("refs/heads/AgentFix/second");
    document["destination_ref"] = json!("refs/heads/fix/second");
    document
}

#[test]
fn canonical_configuration_record_requires_exact_normalized_bytes_and_digest() {
    let checked = staged(&configuration());
    let record =
        ValidatedConfiguration::from_canonical_record(checked.canonical_bytes(), checked.digest())
            .unwrap();
    assert_eq!(record.canonical_bytes(), checked.canonical_bytes());
    let mut whitespace = checked.canonical_bytes().to_vec();
    whitespace.push(b'\n');
    assert_eq!(
        ValidatedConfiguration::from_canonical_record(&whitespace, checked.digest())
            .unwrap_err()
            .code(),
        "CONFIGURATION_RECORD_MISMATCH"
    );
    let raw = serde_json::to_vec(&configuration()).unwrap();
    assert!(ValidatedConfiguration::from_canonical_record(&raw, checked.digest()).is_err());
    let mut other = configuration();
    other["global"]["pollingInterval"] = json!("31s");
    let other = staged(&other);
    assert_eq!(
        ValidatedConfiguration::from_canonical_record(checked.canonical_bytes(), other.digest(),)
            .unwrap_err()
            .code(),
        "CONFIGURATION_RECORD_MISMATCH"
    );
}

#[test]
fn history_allows_exact_replay_and_shared_revisions_for_distinct_bindings() {
    let first = resolve(&configuration(), &context()).unwrap();
    let second = resolve(&configuration(), &second_history_context()).unwrap();
    gpgsign_config::validate_revision_history(&[first.clone(), second, first]).unwrap();
    gpgsign_config::validate_revision_history(&[]).unwrap();
}

#[test]
fn history_rejects_equal_binding_scope_bytes_with_a_different_owner() {
    let first = resolve(&configuration(), &context()).unwrap();
    let mut second = second_history_context();
    second["scopes"]["binding"]["revision_id"] =
        context()["scopes"]["binding"]["revision_id"].clone();
    let second = resolve(&configuration(), &second).unwrap();
    assert_eq!(
        gpgsign_config::validate_revision_history(&[first, second])
            .unwrap_err()
            .code(),
        "REGISTRATION_CONFLICT"
    );
}

#[test]
fn history_rejects_equal_repository_scope_bytes_with_a_different_registration() {
    let first = resolve(&configuration(), &context()).unwrap();
    let mut second = second_history_context();
    second["registration_id"] = json!(history_id(303));
    let second = resolve(&configuration(), &second).unwrap();
    assert_eq!(
        gpgsign_config::validate_revision_history(&[first, second])
            .unwrap_err()
            .code(),
        "REGISTRATION_CONFLICT"
    );
}

#[test]
fn history_rejects_policy_id_reuse_even_when_the_effective_policy_bytes_match() {
    let first = resolve(&configuration(), &context()).unwrap();
    let mut second = context();
    second["source_ref"] = json!("refs/heads/AgentFix/second");
    second["destination_ref"] = json!("refs/heads/fix/second");
    let second = resolve(&configuration(), &second).unwrap();
    assert_eq!(
        first.policy().canonical_bytes(),
        second.policy().canonical_bytes()
    );
    assert_eq!(
        gpgsign_config::validate_revision_history(&[first, second])
            .unwrap_err()
            .code(),
        "REGISTRATION_CONFLICT"
    );
}

#[test]
fn history_rejects_cross_document_revision_kind_collision() {
    let first = resolve(&configuration(), &context()).unwrap();
    let mut second = second_history_context();
    second["scopes"]["global"]["revision_id"] = context()["policy_revision_id"].clone();
    let second = resolve(&configuration(), &second).unwrap();
    assert_eq!(
        gpgsign_config::validate_revision_history(&[first, second])
            .unwrap_err()
            .code(),
        "REGISTRATION_CONFLICT"
    );
}

#[test]
fn history_rejects_same_profile_revision_with_changed_snapshot_and_accepts_new_revision() {
    let first = resolve(&configuration(), &context()).unwrap();
    let mut config = configuration();
    config["signingProfiles"][0]["fingerprint"] = json!("3333333333333333333333333333333333333333");
    let mut changed = refreshed(&config);
    changed["policy_revision_id"] = json!(history_id(304));
    let second = resolve(&config, &changed).unwrap();
    assert_eq!(
        gpgsign_config::validate_revision_history(&[first.clone(), second])
            .unwrap_err()
            .code(),
        "REGISTRATION_CONFLICT"
    );
    changed["signing_profile"]["revision_id"] = json!(history_id(305));
    let second = resolve(&config, &changed).unwrap();
    gpgsign_config::validate_revision_history(&[first, second]).unwrap();
}

#[test]
fn history_count_budget_is_inclusive_and_order_independent() {
    let first = resolve(&configuration(), &context()).unwrap();
    let mut history = vec![first.clone(); gpgsign_config::MAX_REVISION_HISTORY_POLICIES];
    gpgsign_config::validate_revision_history(&history).unwrap();
    history.push(first);
    assert_eq!(
        gpgsign_config::validate_revision_history(&history)
            .unwrap_err()
            .code(),
        "REVISION_HISTORY_BUDGET"
    );
}

#[test]
fn staged_registry_accepts_exact_routes_and_distinct_bindings() {
    let first = resolve(&configuration(), &context()).unwrap();
    let second = resolve(&configuration(), &second_history_context()).unwrap();
    gpgsign_config::validate_staged_registry(&[first.clone(), second, first]).unwrap();
}

#[test]
fn staged_registry_rejects_stable_identity_and_alias_changes() {
    let first = resolve(&configuration(), &context()).unwrap();
    for field in [
        "binding",
        "endpoint_owner",
        "endpoint_alias",
        "profile_alias",
    ] {
        let mut next = second_history_context();
        match field {
            "binding" => next["binding_id"] = context()["binding_id"].clone(),
            "endpoint_owner" => {
                next["source_endpoint"]["repository_id"] = json!(history_id(700));
                next["source_endpoint"]["revision_id"] = json!(history_id(701));
            }
            "endpoint_alias" => {
                next["destination_endpoint"]["endpoint_id"] = json!(history_id(702));
                next["destination_endpoint"]["revision_id"] = json!(history_id(703));
            }
            "profile_alias" => {
                next["signing_profile"]["profile_id"] = json!(history_id(704));
                next["signing_profile"]["revision_id"] = json!(history_id(705));
            }
            _ => unreachable!(),
        }
        let next = resolve(&configuration(), &next).unwrap();
        gpgsign_config::validate_revision_history(&[first.clone(), next.clone()]).unwrap();
        assert_eq!(
            gpgsign_config::validate_staged_registry(&[first.clone(), next])
                .unwrap_err()
                .code(),
            "REGISTRATION_CONFLICT",
            "{field}"
        );
    }
}

#[test]
fn staged_registry_reserves_case_folded_and_directory_conflicting_destinations() {
    let first = resolve(&configuration(), &context()).unwrap();
    for (source, destination) in [
        ("refs/heads/AgentFix/TOPIC", "refs/heads/fix/TOPIC"),
        (
            "refs/heads/AgentFix/topic/child",
            "refs/heads/fix/topic/child",
        ),
        ("refs/heads/AgentFix/topic", "refs/heads/fix/topic"),
    ] {
        let mut next = second_history_context();
        next["source_ref"] = json!(source);
        next["destination_ref"] = json!(destination);
        let next = resolve(&configuration(), &next).unwrap();
        assert_eq!(
            gpgsign_config::validate_staged_registry(&[first.clone(), next])
                .unwrap_err()
                .code(),
            "REGISTRATION_CONFLICT"
        );
    }
}

const LISTING_PRIMARY: &str = "A0C8329DC4D83A68E27BA7B0849346A580A96AE1";
const LISTING_SUBKEY: &str = "7A096786A05A92E871F7F8443CF0A077B4271AD3";
const PUBLIC_LISTING: &str = include_str!("fixtures/gnupg-public-listing-v1.txt");

fn observed_policy(subkey: bool) -> gpgsign_config::ResolvedPolicy {
    let mut config = configuration();
    config["signingProfiles"][0]["fingerprint"] = json!(LISTING_PRIMARY);
    if subkey {
        config["signingProfiles"][0]["signingSubkeyFingerprint"] = json!(LISTING_SUBKEY);
    } else {
        config["signingProfiles"][0]
            .as_object_mut()
            .unwrap()
            .remove("signingSubkeyFingerprint");
    }
    let context = refreshed(&config);
    resolve(&config, &context).unwrap()
}

#[test]
fn public_listing_matches_exact_primary_and_signing_subkey() {
    let policy = observed_policy(true);
    let now = gpgsign_domain::UtcSeconds::new(1_796_338_009).unwrap();
    let observed =
        gpgsign_config::check_public_key_listing(&policy, PUBLIC_LISTING.as_bytes(), now).unwrap();
    assert_eq!(observed.primary().as_str(), LISTING_PRIMARY);
    assert_eq!(observed.signer().as_str(), LISTING_SUBKEY);
}

#[test]
fn public_listing_never_falls_back_to_an_unselected_subkey() {
    let policy = observed_policy(false);
    let now = gpgsign_domain::UtcSeconds::new(1_796_338_009).unwrap();
    assert_eq!(
        gpgsign_config::check_public_key_listing(&policy, PUBLIC_LISTING.as_bytes(), now)
            .unwrap_err()
            .code(),
        "OPENPGP_KEY_UNUSABLE"
    );
    let signing_primary = PUBLIC_LISTING.replace(":::cSC:", ":::scSC:");
    let matched =
        gpgsign_config::check_public_key_listing(&policy, signing_primary.as_bytes(), now).unwrap();
    assert_eq!(matched.primary(), matched.signer());
}

#[test]
fn public_listing_checks_signing_capability_and_selected_key_lifetime() {
    let policy = observed_policy(true);
    let now = gpgsign_domain::UtcSeconds::new(1_796_338_009).unwrap();
    for listing in [
        PUBLIC_LISTING.replace("pub:-:", "pub:r:"),
        PUBLIC_LISTING.replace("sub:-:", "sub:e:"),
        PUBLIC_LISTING.replace("::::::s:", "::::::e:"),
        PUBLIC_LISTING.replace(":::cSC:", ":::cSCD:"),
        PUBLIC_LISTING.replace(
            "1796338008::::::s:",
            "1796338008:1796338009:::::s:",
        ),
    ] {
        assert_eq!(
            gpgsign_config::check_public_key_listing(&policy, listing.as_bytes(), now)
                .unwrap_err()
                .code(),
            "OPENPGP_KEY_UNUSABLE"
        );
    }
    let earlier = gpgsign_domain::UtcSeconds::new(1_796_338_007).unwrap();
    assert_eq!(
        gpgsign_config::check_public_key_listing(&policy, PUBLIC_LISTING.as_bytes(), earlier)
            .unwrap_err()
            .code(),
        "OPENPGP_KEY_UNUSABLE"
    );
}

#[test]
fn public_listing_rejects_wrong_fingerprint_and_malformed_record_sequences() {
    let policy = observed_policy(true);
    let now = gpgsign_domain::UtcSeconds::new(1_796_338_009).unwrap();
    let wrong = PUBLIC_LISTING.replace(LISTING_SUBKEY, "AAAAAAAAAAAAAAAAAAAAAAAA3CF0A077B4271AD3");
    assert_eq!(
        gpgsign_config::check_public_key_listing(&policy, wrong.as_bytes(), now)
            .unwrap_err()
            .code(),
        "OPENPGP_KEY_MISMATCH"
    );
    for malformed in [
        PUBLIC_LISTING.trim_end().to_owned(),
        PUBLIC_LISTING.replace("sub:-:", "ssb:-:"),
        PUBLIC_LISTING.replace("fpr:::::::::", "uid:::::::::"),
        format!("{PUBLIC_LISTING}{PUBLIC_LISTING}"),
        PUBLIC_LISTING.replace("849346A580A96AE1:", "0000000000000000:"),
        PUBLIC_LISTING.replace("Fixture <", "Fixture\0<"),
    ] {
        assert!(
            gpgsign_config::check_public_key_listing(&policy, malformed.as_bytes(), now).is_err()
        );
    }
}

#[test]
fn public_listing_is_bounded_and_accepts_windows_line_endings() {
    let policy = observed_policy(true);
    let now = gpgsign_domain::UtcSeconds::new(1_796_338_009).unwrap();
    let crlf = PUBLIC_LISTING.replace('\n', "\r\n");
    gpgsign_config::check_public_key_listing(&policy, crlf.as_bytes(), now).unwrap();
    let oversized = vec![b'x'; 1024 * 1024 + 1];
    assert_eq!(
        gpgsign_config::check_public_key_listing(&policy, &oversized, now)
            .unwrap_err()
            .code(),
        "OPENPGP_LISTING_BUDGET"
    );
}

#[test]
fn endpoint_observation_binds_exact_role_identity_revision_and_format() {
    use gpgsign_config::{EndpointObservation, EndpointRole, check_endpoint_observation};
    use gpgsign_domain::{
        EndpointId, EndpointLocator, EndpointRevisionId, GitObjectFormat, RepositoryId,
    };
    let resolved = resolve(&configuration(), &context()).unwrap();
    let snapshot = &resolved.context().document()["source_endpoint"];
    let repository = RepositoryId::parse(snapshot["repository_id"].as_str().unwrap()).unwrap();
    let endpoint = EndpointId::parse(snapshot["endpoint_id"].as_str().unwrap()).unwrap();
    let revision = EndpointRevisionId::parse(snapshot["revision_id"].as_str().unwrap()).unwrap();
    let locator = EndpointLocator::new(snapshot["value"]["url"].as_str().unwrap()).unwrap();
    let observation = EndpointObservation {
        repository: &repository,
        endpoint: &endpoint,
        revision: &revision,
        locator: &locator,
        object_format: GitObjectFormat::Sha1,
    };
    check_endpoint_observation(&resolved, EndpointRole::Source, &observation).unwrap();
    assert_eq!(
        check_endpoint_observation(&resolved, EndpointRole::Destination, &observation)
            .unwrap_err()
            .code(),
        "ENDPOINT_OBSERVATION_MISMATCH"
    );
    let wrong = EndpointLocator::new("https://example.invalid/unregistered.git").unwrap();
    let observation = EndpointObservation {
        locator: &wrong,
        ..observation
    };
    assert_eq!(
        check_endpoint_observation(&resolved, EndpointRole::Source, &observation)
            .unwrap_err()
            .code(),
        "ENDPOINT_OBSERVATION_MISMATCH"
    );
    let observation = EndpointObservation {
        object_format: GitObjectFormat::Sha256,
        ..observation
    };
    assert_eq!(
        check_endpoint_observation(&resolved, EndpointRole::Source, &observation)
            .unwrap_err()
            .code(),
        "ENDPOINT_FORMAT_UNSUPPORTED"
    );
}
