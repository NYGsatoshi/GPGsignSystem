//! Independent contract vectors and adversarial public-API checks. These tests
//! do not establish file ownership, enrollment, provider availability or live
//! authorization; all profiles and endpoint names are synthetic.

use std::collections::BTreeSet;

use gpgsign_config::{
    ConfigError, MAX_CONFIG_BYTES, ValidatedConfiguration, ValidatedEffectivePolicy,
};
use serde_json::{Value, json};

fn configuration() -> Value {
    serde_json::from_slice(include_bytes!("../../../examples/config.valid.json")).unwrap()
}

fn policy() -> Value {
    serde_json::from_slice(include_bytes!(
        "../../../contracts/fixtures/effective-policy-v1.json"
    ))
    .unwrap()
}

fn corpus() -> Value {
    serde_json::from_slice(include_bytes!("fixtures/configuration-policy-v1.json")).unwrap()
}

fn validate_configuration(value: &Value) -> Result<ValidatedConfiguration, ConfigError> {
    ValidatedConfiguration::from_json(&serde_json::to_vec(value).unwrap())
}

fn validate_policy(value: &Value) -> Result<ValidatedEffectivePolicy, ConfigError> {
    ValidatedEffectivePolicy::from_json(&serde_json::to_vec(value).unwrap())
}

fn changed(document: &Value, path: &str, replacement: Value) -> Value {
    let mut result = document.clone();
    *result.pointer_mut(path).expect("known fixture path") = replacement;
    result
}

fn rejected<T>(result: Result<T, ConfigError>, code: &str) {
    match result {
        Ok(_) => panic!("input accepted; expected {code}"),
        Err(error) => assert_eq!(error.code(), code),
    }
}

fn object_paths(value: &Value, path: &str, result: &mut Vec<String>) {
    match value {
        Value::Object(members) => {
            result.push(path.to_owned());
            for (key, child) in members {
                object_paths(child, &format!("{path}/{key}"), result);
            }
        }
        Value::Array(items) => {
            for (index, child) in items.iter().enumerate() {
                object_paths(child, &format!("{path}/{index}"), result);
            }
        }
        _ => {}
    }
}

#[test]
fn configuration_normalization_matches_independent_python_vectors() {
    let vectors = corpus();
    for case in vectors["configurations"].as_array().unwrap() {
        let normalized = validate_configuration(&case["input"])
            .unwrap_or_else(|error| panic!("{}: {error}", case["name"]));
        assert_eq!(
            normalized.canonical_bytes(),
            case["canonical"].as_str().unwrap().as_bytes(),
            "{}",
            case["name"]
        );
        assert_eq!(
            normalized.digest().as_str(),
            case["digest"].as_str().unwrap()
        );
        let second = ValidatedConfiguration::from_json(normalized.canonical_bytes()).unwrap();
        assert_eq!(second.canonical_bytes(), normalized.canonical_bytes());
        assert_eq!(second.digest(), normalized.digest());
        assert_eq!(
            normalized.document(),
            &serde_json::from_slice::<Value>(normalized.canonical_bytes()).unwrap()
        );
    }
}

#[test]
fn effective_policy_bytes_and_digests_match_independent_python_vectors() {
    let vectors = corpus();
    for case in vectors["policies"].as_array().unwrap() {
        let checked = validate_policy(&case["input"])
            .unwrap_or_else(|error| panic!("{}: {error}", case["name"]));
        assert_eq!(
            checked.canonical_bytes(),
            case["canonical"].as_str().unwrap().as_bytes()
        );
        assert_eq!(checked.digest().as_str(), case["digest"].as_str().unwrap());
        assert_eq!(checked.document(), &case["input"]);
    }
}

#[test]
fn published_phase_zero_canonical_documents_remain_unchanged() {
    let normalized = validate_configuration(&configuration()).unwrap();
    assert_eq!(
        normalized.canonical_bytes(),
        include_bytes!("../../../contracts/fixtures/configuration-v1.canonical.json")
    );
    assert_eq!(
        normalized.digest().as_str(),
        include_str!("../../../contracts/fixtures/configuration-v1.digest.txt").trim()
    );
    let checked = validate_policy(&policy()).unwrap();
    assert_eq!(
        checked.canonical_bytes(),
        include_bytes!("../../../contracts/fixtures/effective-policy-v1.canonical.json")
    );
    assert_eq!(
        checked.digest().as_str(),
        include_str!("../../../contracts/fixtures/effective-policy-v1.digest.txt").trim()
    );
}

#[test]
fn independent_python_rejection_vectors_are_also_rejected() {
    let vectors = corpus();
    for case in vectors["rejected_configurations"].as_array().unwrap() {
        assert!(
            validate_configuration(&case["input"]).is_err(),
            "{} was accepted",
            case["name"]
        );
    }
}

#[test]
fn normalization_preserves_missing_policy_fields_and_requested_mode() {
    let mut value = configuration();
    value["global"] = json!({"mode": "Automatic", "mandatoryManualApproval": true});
    value["repositories"][0]["policy"] = json!({});
    value["repositories"][0]["overrides"] = json!([{"branch": "AgentSecurity/*"}]);
    let normalized = validate_configuration(&value).unwrap();
    let document = normalized.document();
    assert_eq!(document["global"]["mode"], "Automatic");
    assert_eq!(document["global"]["mandatoryManualApproval"], true);
    assert_eq!(document["repositories"][0]["policy"], json!({}));
    assert!(
        document["repositories"][0]["overrides"][0]
            .get("mode")
            .is_none()
    );
    assert!(
        document["repositories"][0]["overrides"][0]
            .get("policy")
            .is_none()
    );
    assert_eq!(document["global"]["approvalExpiration"], "86400s");
    assert_eq!(document["repositories"][0]["limits"], json!({}));
}

#[test]
fn duration_equivalence_hashes_equally_and_semantic_changes_do_not() {
    let original = configuration();
    let baseline = validate_configuration(&original).unwrap();
    let equivalent = changed(&original, "/global/approvalExpiration", json!("86400s"));
    assert_eq!(
        validate_configuration(&equivalent).unwrap().digest(),
        baseline.digest()
    );
    for (path, value) in [
        ("/global/idleBackoff", json!(false)),
        ("/global/approvalExpiration", json!("23h")),
        (
            "/identityProfiles/0/committer/name",
            json!("Synthetic Changed Name"),
        ),
        ("/repositories/0/mappings/0/source", json!("AgentFIX/*")),
    ] {
        assert_ne!(
            validate_configuration(&changed(&original, path, value))
                .unwrap()
                .digest(),
            baseline.digest(),
            "{path} was not bound into the digest"
        );
    }
    let decomposed = changed(
        &original,
        "/identityProfiles/0/committer/name",
        json!("e\u{301}"),
    );
    let composed = changed(&original, "/identityProfiles/0/committer/name", json!("é"));
    assert_ne!(
        validate_configuration(&decomposed).unwrap().digest(),
        validate_configuration(&composed).unwrap().digest()
    );
}

#[test]
fn every_object_rejects_unknown_members_and_positional_array_representations() {
    let config: Value = serde_json::from_slice(include_bytes!(
        "../../../contracts/fixtures/configuration-v1.json"
    ))
    .unwrap();
    for (document, is_policy) in [(config, false), (policy(), true)] {
        let mut paths = Vec::new();
        object_paths(&document, "", &mut paths);
        for path in paths {
            let mut unknown = document.clone();
            unknown
                .pointer_mut(&path)
                .unwrap()
                .as_object_mut()
                .unwrap()
                .insert("synthetic_unknown_property".to_owned(), json!(true));
            let refuses = if is_policy {
                validate_policy(&unknown).is_err()
            } else {
                validate_configuration(&unknown).is_err()
            };
            assert!(refuses, "unknown member accepted at {path}");
            let fields: Vec<Value> = document
                .pointer(&path)
                .unwrap()
                .as_object()
                .unwrap()
                .values()
                .cloned()
                .collect();
            for invalid in [
                Value::Array(fields),
                json!(null),
                json!(false),
                json!("synthetic"),
            ] {
                let modified = changed(&document, &path, invalid);
                let refuses = if is_policy {
                    validate_policy(&modified).is_err()
                } else {
                    validate_configuration(&modified).is_err()
                };
                assert!(refuses, "object shape substitution accepted at {path}");
            }
        }
    }
}

#[test]
fn required_configuration_fields_cannot_be_omitted() {
    let original = configuration();
    for (path, fields) in [
        (
            "",
            vec![
                "version",
                "global",
                "signingProfiles",
                "identityProfiles",
                "repositories",
            ],
        ),
        ("/global", vec!["mode"]),
        ("/signingProfiles/0", vec!["id", "provider", "fingerprint"]),
        (
            "/identityProfiles/0",
            vec!["id", "committer", "allowedAuthors"],
        ),
        (
            "/repositories/0",
            vec![
                "id",
                "enabled",
                "source",
                "destination",
                "signingProfile",
                "identityProfile",
                "policy",
                "mappings",
            ],
        ),
        ("/repositories/0/mappings/0", vec!["source", "destination"]),
    ] {
        for field in fields {
            let mut value = original.clone();
            value
                .pointer_mut(path)
                .unwrap()
                .as_object_mut()
                .unwrap()
                .remove(field);
            assert!(
                validate_configuration(&value).is_err(),
                "missing {path}/{field} accepted"
            );
        }
    }
}

#[test]
fn enums_and_booleans_do_not_accept_tagged_or_scalar_substitutions() {
    let original = configuration();
    for path in [
        "/global/mode",
        "/signingProfiles/0/provider",
        "/repositories/0/policy/dco",
    ] {
        let spelling = original.pointer(path).unwrap().as_str().unwrap();
        for invalid in [
            json!({spelling: null}),
            json!([spelling]),
            json!(0),
            json!(true),
        ] {
            assert!(validate_configuration(&changed(&original, path, invalid)).is_err());
        }
    }
    for path in [
        "/repositories/0/enabled",
        "/global/idleBackoff",
        "/global/mandatoryManualApproval",
    ] {
        for invalid in [json!(0), json!(1), json!("false"), json!(null)] {
            assert!(validate_configuration(&changed(&original, path, invalid)).is_err());
        }
    }
}

#[test]
fn all_hard_resource_bounds_are_enforced_for_configurations_and_policies() {
    let limits: Value =
        serde_json::from_slice(include_bytes!("../../../contracts/limits.v1.json")).unwrap();
    for (name, bound) in limits.as_object().unwrap() {
        for invalid in [
            bound["minimum"].as_u64().unwrap() - 1,
            bound["maximum"].as_u64().unwrap() + 1,
        ] {
            assert!(
                validate_configuration(&changed(
                    &configuration(),
                    &format!("/global/limits/{name}"),
                    json!(invalid)
                ))
                .is_err(),
                "configuration {name}={invalid}"
            );
            assert!(
                validate_policy(&changed(
                    &policy(),
                    &format!("/limits/{name}"),
                    json!(invalid)
                ))
                .is_err(),
                "policy {name}={invalid}"
            );
        }
    }
}

#[test]
fn every_repository_budget_inherits_the_global_ceiling_or_reserve_floor() {
    let limits: Value =
        serde_json::from_slice(include_bytes!("../../../contracts/limits.v1.json")).unwrap();
    for (name, bound) in limits.as_object().unwrap() {
        let mut value = configuration();
        let global = if name == "cacheBytesTotal" {
            30 * 1024_u64.pow(3)
        } else {
            bound["default"]
                .as_u64()
                .unwrap()
                .min(bound["maximum"].as_u64().unwrap() - 1)
        };
        value["global"]["limits"][name] = json!(global);
        validate_configuration(&value).unwrap_or_else(|error| panic!("baseline {name}: {error}"));
        let replacement = if name == "minimumFreeDiskBytes" {
            global - 1
        } else {
            global + 1
        };
        value["repositories"][0]["limits"] = json!({name: replacement});
        rejected(validate_configuration(&value), "LIMIT_CEILING_EXCEEDED");
    }
}

#[test]
fn global_and_repository_cache_relationships_are_checked_independently() {
    let mut empty = configuration();
    empty["repositories"] = json!([]);
    empty["global"]["limits"]["cacheBytesPerRepository"] = json!(100_000_000_000_u64);
    rejected(validate_configuration(&empty), "LIMITS_CONTRADICTION");
    let mut local = configuration();
    local["repositories"][0]["limits"] = json!({"cacheBytesTotal": 8 * 1024_u64.pow(3)});
    rejected(validate_configuration(&local), "LIMITS_CONTRADICTION");
    local["repositories"][0]["limits"]["cacheBytesPerRepository"] = json!(8 * 1024_u64.pow(3));
    validate_configuration(&local).unwrap();
}

#[test]
fn duration_ranges_are_inclusive_and_invalid_spellings_are_rejected() {
    for (field, accepted, rejected_values) in [
        ("pollingInterval", ["5s", "1h"], ["4s", "3601s"]),
        ("approvalExpiration", ["1m", "7d"], ["59s", "604801s"]),
        (
            "operationalLogRetention",
            ["1d", "3650d"],
            ["86399s", "3651d"],
        ),
    ] {
        for duration in accepted {
            validate_configuration(&changed(
                &configuration(),
                &format!("/global/{field}"),
                json!(duration),
            ))
            .unwrap();
        }
        for duration in rejected_values {
            rejected(
                validate_configuration(&changed(
                    &configuration(),
                    &format!("/global/{field}"),
                    json!(duration),
                )),
                "DURATION_RANGE",
            );
        }
    }
    for invalid in [
        "0s",
        "01s",
        "-1s",
        "+1s",
        "1S",
        "1.0s",
        "1 ms",
        "1w",
        "1s\n",
        "999999999999d",
    ] {
        assert!(
            validate_configuration(&changed(
                &configuration(),
                "/global/pollingInterval",
                json!(invalid)
            ))
            .is_err()
        );
    }
    let mut value = configuration();
    value["global"]["retryInitialDelay"] = json!("1h");
    value["global"]["retryMaximumDelay"] = json!("3600s");
    validate_configuration(&value).unwrap();
    value["global"]["retryMaximumDelay"] = json!("3599s");
    rejected(validate_configuration(&value), "RETRY_ORDER_INVALID");
}

#[test]
fn future_capabilities_and_relaxed_hard_denials_are_rejected() {
    let config: Value = serde_json::from_slice(include_bytes!(
        "../../../contracts/fixtures/configuration-v1.json"
    ))
    .unwrap();
    for (path, invalid) in [
        ("/global/security/executeRepositoryCode", json!(true)),
        ("/global/security/allowUnconditionalForcePush", json!(true)),
        (
            "/global/security/allowUnregisteredRepositories",
            json!(true),
        ),
        (
            "/global/security/requireSignatureVerification",
            json!(false),
        ),
        ("/global/security/requireTreeEquality", json!(false)),
        ("/global/startupReconciliation", json!(false)),
        ("/global/telemetry", json!(true)),
        ("/signingProfiles/0/provider", json!("x509")),
        ("/repositories/0/policy/dco", json!("ExternalPolicy")),
        (
            "/repositories/0/policy/historyRewrite",
            json!("CreateNewBranch"),
        ),
        (
            "/repositories/0/publication/autoCreatePullRequest",
            json!(true),
        ),
        ("/repositories/0/publication/autoMerge", json!(true)),
    ] {
        assert!(
            validate_configuration(&changed(&config, path, invalid)).is_err(),
            "{path}"
        );
    }
}

#[test]
fn all_identity_positions_reject_controls_and_preserve_unicode_scalars() {
    for position in ["committer", "allowedAuthors/0", "dcoIdentity"] {
        for field in ["name", "email"] {
            let path = format!("/identityProfiles/0/{position}/{field}");
            let original = configuration();
            let spelling = original.pointer(&path).unwrap().as_str().unwrap();
            for control in ['\0', '\t', '\r', '\n', '\u{1f}', '\u{7f}'] {
                assert!(
                    validate_configuration(&changed(
                        &original,
                        &path,
                        json!(format!("{spelling}{control}"))
                    ))
                    .is_err(),
                    "{path}"
                );
            }
        }
    }
    let path = "/identityProfiles/0/committer/name";
    let value = changed(&configuration(), path, json!("🦀".repeat(256)));
    assert_eq!(
        validate_configuration(&value)
            .unwrap()
            .document()
            .pointer(path)
            .unwrap(),
        value.pointer(path).unwrap()
    );
    assert!(validate_configuration(&changed(&value, path, json!("🦀".repeat(257)))).is_err());
}

#[test]
fn aliases_and_fingerprints_require_complete_strings() {
    for path in [
        "/signingProfiles/0/id",
        "/identityProfiles/0/id",
        "/repositories/0/id",
    ] {
        for value in ["Alias", "alias_underscore", "alias\n", ""] {
            assert!(
                validate_configuration(&changed(&configuration(), path, json!(value))).is_err()
            );
        }
    }
    for path in [
        "/signingProfiles/0/fingerprint",
        "/signingProfiles/0/signingSubkeyFingerprint",
    ] {
        for value in [
            "a".repeat(39),
            "a".repeat(41),
            "g".repeat(40),
            format!("{}\n", "a".repeat(40)),
        ] {
            assert!(
                validate_configuration(&changed(&configuration(), path, json!(value))).is_err()
            );
        }
    }
}

#[test]
fn selected_profiles_and_author_requirements_follow_override_inheritance() {
    let mut value = configuration();
    value["repositories"][0]["enabled"] = json!(true);
    let mut other = value["identityProfiles"][0].clone();
    other["id"] = json!("empty-authors");
    other["allowedAuthors"] = json!([]);
    value["identityProfiles"]
        .as_array_mut()
        .unwrap()
        .push(other);
    value["repositories"][0]["overrides"][0]["identityProfile"] = json!("empty-authors");
    rejected(validate_configuration(&value), "AUTHOR_ALLOWLIST_REQUIRED");
    value["repositories"][0]["overrides"][0]["policy"] = json!({"requireKnownAuthor": false});
    validate_configuration(&value).unwrap();
    value["repositories"][0]["overrides"][0]["policy"]["requireKnownAuthor"] = json!(true);
    rejected(validate_configuration(&value), "AUTHOR_ALLOWLIST_REQUIRED");
}

#[test]
fn source_overlap_destination_file_directory_conflicts_and_self_cycles_are_rejected() {
    let mut value = configuration();
    value["repositories"][0]["mappings"]
        .as_array_mut()
        .unwrap()
        .push(json!({"source": "AgentFix/a*", "destination": "feature/*"}));
    rejected(validate_configuration(&value), "SOURCE_PATTERN_OVERLAP");
    value["repositories"][0]["mappings"][1] = json!({"source": "literal", "destination": "fix"});
    rejected(
        validate_configuration(&value),
        "DESTINATION_NAMESPACE_CONFLICT",
    );
    value = configuration();
    value["repositories"][0]["destination"] = value["repositories"][0]["source"].clone();
    value["repositories"][0]["mappings"][0]["destination"] = json!("AgentFix/*");
    rejected(validate_configuration(&value), "MAPPING_CYCLE");
}

#[test]
fn full_unicode_casefold_is_used_for_protected_targets_and_mapping_cycles() {
    for (base, target) in [("Straße", "STRASSE/*"), ("Σ", "ς/*"), ("main", "MAIN/*")] {
        let mut value = configuration();
        value["repositories"][0]["upstream"]["baseBranch"] = json!(base);
        value["repositories"][0]["mappings"][0]["destination"] = json!(target);
        rejected(validate_configuration(&value), "PROTECTED_DESTINATION");
    }
    let mut value = configuration();
    value["repositories"][0]["destination"] = value["repositories"][0]["source"].clone();
    value["repositories"][0]["mappings"] =
        json!([{"source": "Straße/*", "destination": "STRASSE/*"}]);
    rejected(validate_configuration(&value), "MAPPING_CYCLE");
}

#[test]
fn collection_bounds_allow_the_last_item_and_reject_the_next() {
    let mut value = configuration();
    let template = value["signingProfiles"][0].clone();
    for index in 1..64 {
        let mut item = template.clone();
        item["id"] = json!(format!("synthetic-profile-{index}"));
        value["signingProfiles"].as_array_mut().unwrap().push(item);
    }
    validate_configuration(&value).unwrap();
    let mut extra = template;
    extra["id"] = json!("synthetic-profile-64");
    value["signingProfiles"].as_array_mut().unwrap().push(extra);
    assert!(validate_configuration(&value).is_err());

    value = configuration();
    value["repositories"][0]["mappings"] = Value::Array((0..128).map(|index| {
        json!({"source": format!("Agent/topic-{index}/*"), "destination": format!("signed/topic-{index}/*")})
    }).collect());
    validate_configuration(&value).unwrap();
    value["repositories"][0]["mappings"]
        .as_array_mut()
        .unwrap()
        .push(json!({"source":"Agent/last/*", "destination":"signed/last/*"}));
    assert!(validate_configuration(&value).is_err());
}

#[test]
fn input_byte_limit_is_enforced_before_both_json_decoders() {
    let mut config_bytes = serde_json::to_vec(&configuration()).unwrap();
    config_bytes.resize(MAX_CONFIG_BYTES, b' ');
    ValidatedConfiguration::from_json(&config_bytes).unwrap();
    config_bytes.push(b' ');
    rejected(
        ValidatedConfiguration::from_json(&config_bytes),
        "DOCUMENT_SIZE",
    );
    let mut policy_bytes = serde_json::to_vec(&policy()).unwrap();
    policy_bytes.resize(MAX_CONFIG_BYTES, b' ');
    ValidatedEffectivePolicy::from_json(&policy_bytes).unwrap();
    policy_bytes.push(b' ');
    rejected(
        ValidatedEffectivePolicy::from_json(&policy_bytes),
        "DOCUMENT_SIZE",
    );
}

#[test]
fn normalization_cannot_expand_a_valid_input_beyond_the_configuration_byte_limit() {
    // Independently measured by the Python canonical oracle: 1,047,689 input
    // bytes expand to 1,048,773 bytes after required defaults are supplied.
    let mut value = configuration();
    value["global"] = json!({"mode": "ManualApproval"});
    let committer = value["identityProfiles"][0]["committer"].clone();
    let person =
        json!({"name": "a".repeat(256), "email": format!("{}@example.invalid", "b".repeat(238))});
    value["identityProfiles"] = Value::Array((0..8).map(|index| {
        json!({
            "id": if index == 0 { "example-developer".to_owned() } else { format!("padding-{index}") },
            "committer": committer,
            "allowedAuthors": vec![person.clone(); if index == 7 { 170 } else { 256 }],
        })
    }).collect());
    let input = serde_json::to_vec(&value).unwrap();
    assert_eq!(input.len(), 1_047_689);
    assert!(input.len() < MAX_CONFIG_BYTES);
    rejected(ValidatedConfiguration::from_json(&input), "DOCUMENT_SIZE");
}

#[test]
fn strict_json_failures_are_shared_without_yaml_fallback() {
    let cases: Vec<(&[u8], &str)> = vec![
        (b"\xef\xbb\xbf{}", "BOM_FORBIDDEN"),
        (b"{\"x\":1.0}", "FLOAT_FORBIDDEN"),
        (b"{\"x\":NaN}", "NONFINITE_FORBIDDEN"),
        (b"{\"x\":-0}", "NONCANONICAL_INTEGER"),
        (b"{\"x\":9007199254740992}", "INTEGER_RANGE"),
        (b"{\"x\":\"\\ud800\"}", "UNICODE_SCALAR_REQUIRED"),
        (b"{\"version\":1,\"\\u0076ersion\":1}", "DUPLICATE_MEMBER"),
        (b"{\"\\u00e9\":1}", "ASCII_MEMBER_REQUIRED"),
        (b"{} {}", "INVALID_JSON"),
        (b"version: 1\nglobal: {}\n", "INVALID_JSON"),
    ];
    for (input, code) in cases {
        rejected(ValidatedConfiguration::from_json(input), code);
        rejected(ValidatedEffectivePolicy::from_json(input), code);
    }
    let at_limit = format!("{}null{}", "[".repeat(31), "]".repeat(31));
    rejected(
        ValidatedConfiguration::from_json(at_limit.as_bytes()),
        "SCHEMA_INVALID",
    );
    let too_deep = format!("{}null{}", "[".repeat(32), "]".repeat(32));
    rejected(
        ValidatedConfiguration::from_json(too_deep.as_bytes()),
        "DOCUMENT_DEPTH",
    );
    rejected(
        ValidatedEffectivePolicy::from_json(too_deep.as_bytes()),
        "DOCUMENT_DEPTH",
    );
}

#[test]
fn errors_and_checked_debug_output_do_not_echo_input_values() {
    let marker = "synthetic-private-marker";
    let invalid_endpoint = format!("https://{marker}@example.invalid/project.git");
    let invalid = changed(
        &configuration(),
        "/repositories/0/source/url",
        json!(invalid_endpoint),
    );
    let first = validate_configuration(&invalid).err().unwrap();
    let second = validate_policy(&changed(&policy(), "/revision_id", json!(marker)))
        .err()
        .unwrap();
    for error in [first, second] {
        assert!(!error.to_string().contains(marker));
        assert!(!format!("{error:?}").contains(marker));
        assert!(error.to_string().len() < 128);
        assert!(format!("{error:?}").len() < 160);
    }
    let valid = changed(
        &configuration(),
        "/identityProfiles/0/committer/name",
        json!(marker),
    );
    assert!(!format!("{:?}", validate_configuration(&valid).unwrap()).contains(marker));
}

#[test]
fn effective_mode_gate_cartesian_product_matches_the_independent_allowed_pairs() {
    let vectors = corpus();
    let allowed: BTreeSet<(String, String, String)> = vectors["policies"]
        .as_array()
        .unwrap()
        .iter()
        .map(|case| {
            let value = &case["input"];
            (
                value["mode"].as_str().unwrap().to_owned(),
                value["signing_gate"].as_str().unwrap().to_owned(),
                value["publication_gate"].as_str().unwrap().to_owned(),
            )
        })
        .collect();
    for mode in [
        "Automatic",
        "ManualApproval",
        "ManualPublication",
        "FullyManual",
        "SignOnly",
        "MonitorOnly",
        "Disabled",
    ] {
        for signing in ["manual", "automatic", "disabled"] {
            for publication in [
                "covered_by_signing_approval",
                "manual",
                "automatic",
                "disabled",
            ] {
                let mut value = policy();
                value["mode"] = json!(mode);
                value["signing_gate"] = json!(signing);
                value["publication_gate"] = json!(publication);
                value["enrolled"] = json!(true);
                value["automatic_scope_authorized"] = json!(true);
                if allowed.contains(&(mode.to_owned(), signing.to_owned(), publication.to_owned()))
                {
                    validate_policy(&value).unwrap();
                } else {
                    rejected(validate_policy(&value), "POLICY_GATE_MISMATCH");
                }
            }
        }
    }
}

#[test]
fn enabled_effective_gates_require_enrollment_and_automatic_scope_claims() {
    let vectors = corpus();
    for case in vectors["policies"].as_array().unwrap() {
        let mut value = case["input"].clone();
        if value["signing_gate"] != "disabled" {
            value["enrolled"] = json!(false);
            rejected(validate_policy(&value), "ENROLLMENT_REQUIRED");
        }
        value = case["input"].clone();
        if value["signing_gate"] == "automatic" || value["publication_gate"] == "automatic" {
            value["automatic_scope_authorized"] = json!(false);
            rejected(validate_policy(&value), "AUTOMATIC_SCOPE_REQUIRED");
        }
    }
}

#[test]
fn effective_policy_scope_revisions_are_ordered_unique_and_bounded() {
    let original = policy();
    for field in original
        .as_object()
        .unwrap()
        .keys()
        .filter(|key| key.ends_with("_id"))
    {
        for invalid in [
            "00000000-0000-4000-8000-000000000001\n",
            "ABCDEFAB-CDEF-4000-8000-ABCDEFABCDEF",
            "00000000-0000-0000-0000-000000000000",
        ] {
            assert!(
                validate_policy(&changed(&original, &format!("/{field}"), json!(invalid))).is_err(),
                "{field}"
            );
        }
    }
    let baseline = validate_policy(&original).unwrap();
    let mut value = original.clone();
    value["scope_revision_ids"]
        .as_array_mut()
        .unwrap()
        .reverse();
    assert_ne!(validate_policy(&value).unwrap().digest(), baseline.digest());
    let first = original["scope_revision_ids"][0].clone();
    for invalid in [
        json!([]),
        json!([first, first]),
        json!([first, "00000000-0000-0000-0000-000000000000"]),
        json!(["00000000-0000-4000-8000-000000000001\n"]),
        json!(["ABCDEFAB-CDEF-4000-8000-ABCDEFABCDEF"]),
    ] {
        assert!(validate_policy(&changed(&original, "/scope_revision_ids", invalid)).is_err());
    }
    let four: Vec<Value> = (1..=4)
        .map(|index| json!(format!("00000000-0000-4000-8000-{index:012x}")))
        .collect();
    validate_policy(&changed(&original, "/scope_revision_ids", json!(four))).unwrap();
    let mut five = four;
    five.push(json!("00000000-0000-4000-8000-000000000005"));
    assert!(validate_policy(&changed(&original, "/scope_revision_ids", json!(five))).is_err());
}

#[test]
fn effective_policy_is_complete_and_cannot_relax_any_hard_denial() {
    let original = policy();
    for field in original.as_object().unwrap().keys() {
        let mut value = original.clone();
        value.as_object_mut().unwrap().remove(field);
        assert!(validate_policy(&value).is_err(), "missing {field} accepted");
    }
    for field in original["hard_denials"].as_object().unwrap().keys() {
        assert!(
            validate_policy(&changed(
                &original,
                &format!("/hard_denials/{field}"),
                json!(false)
            ))
            .is_err()
        );
    }
    for field in original["limits"].as_object().unwrap().keys() {
        let mut value = original.clone();
        value["limits"].as_object_mut().unwrap().remove(field);
        assert!(
            validate_policy(&value).is_err(),
            "missing limit {field} accepted"
        );
    }
    for (path, invalid) in [
        ("/pending_manual_hold", json!(false)),
        ("/author_policy", json!("rewrite")),
        ("/merge_commits", json!("Allow")),
        ("/ci", json!({"kind":"disabled", "extra":true})),
        ("/host_verification", json!("required")),
        ("/dco_mode", json!("ExternalPolicy")),
        ("/history_rewrite", json!("CreateNewBranch")),
    ] {
        assert!(
            validate_policy(&changed(&original, path, invalid)).is_err(),
            "{path}"
        );
    }
}
