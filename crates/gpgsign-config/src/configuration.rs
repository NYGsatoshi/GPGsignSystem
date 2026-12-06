use std::collections::{BTreeMap, BTreeSet};

use gpgsign_domain::{EndpointLocator, EndpointTransport};
use serde_json::{Map, Value, json};

use crate::{ConfigError, Result, limits, mapping, shape};

const POLICY_FIELDS: &[&str] = &[
    "mode",
    "enrollment",
    "historyRewrite",
    "destinationConflict",
    "mergeCommits",
    "dco",
    "signOnlyApproval",
    "requireKnownAuthor",
    "approvalExpiration",
];
const GLOBAL_FIELDS: &[&str] = &[
    "mode",
    "pollingInterval",
    "maxConcurrentFetches",
    "maxConcurrentSigningJobs",
    "maxConcurrentPublications",
    "approvalExpiration",
    "retryInitialDelay",
    "retryMaximumDelay",
    "operationalLogRetention",
    "startupReconciliation",
    "idleBackoff",
    "telemetry",
    "security",
    "limits",
    "mandatoryManualApproval",
];
const SECURITY: &[(&str, bool)] = &[
    ("executeRepositoryCode", false),
    ("allowUnconditionalForcePush", false),
    ("allowUnregisteredRepositories", false),
    ("requireSignatureVerification", true),
    ("requireTreeEquality", true),
];

pub(crate) fn policy_shape(value: &Value) -> Result<()> {
    let value = shape::object(value, POLICY_FIELDS, &[])?;
    for (name, choices) in [
        ("mode", shape::MODES),
        ("enrollment", shape::ENROLLMENTS),
        (
            "historyRewrite",
            &[
                "Reject",
                "RequireApproval",
                "CreateNewBranch",
                "AllowControlledRewrite",
            ],
        ),
        ("destinationConflict", &["Block"]),
        ("mergeCommits", &["Block"]),
        (
            "dco",
            &[
                "Disabled",
                "Preserve",
                "RequireExisting",
                "AttestOnApproval",
                "ExternalPolicy",
            ],
        ),
        ("signOnlyApproval", &["Manual", "Automatic"]),
    ] {
        if let Some(value) = value.get(name) {
            shape::choice(value, choices)?;
        }
    }
    if let Some(value) = value.get("requireKnownAuthor") {
        shape::boolean(value)?;
    }
    if let Some(value) = value.get("approvalExpiration") {
        shape::duration(value, 60, 604800)?;
    }
    shape::require(
        value.get("dco").and_then(Value::as_str) != Some("ExternalPolicy")
            && !matches!(
                value.get("historyRewrite").and_then(Value::as_str),
                Some("CreateNewBranch" | "AllowControlledRewrite")
            ),
        "CAPABILITY_UNSUPPORTED",
    )
}

pub(crate) fn endpoint_shape(value: &Value, upstream: bool) -> Result<()> {
    let allowed: &[&str] = if upstream {
        &["url", "credentialRef", "baseBranch"]
    } else {
        &["url", "credentialRef"]
    };
    let required: &[&str] = if upstream {
        &["url", "baseBranch"]
    } else {
        &["url"]
    };
    let value = shape::object(value, allowed, required)?;
    let url = shape::string(&value["url"], 1, 2048)?;
    EndpointLocator::new(url).map_err(|_| ConfigError::new("ENDPOINT_INVALID"))?;
    if let Some(value) = value.get("credentialRef") {
        shape::alias(value)?;
    }
    if upstream {
        shape::string(&value["baseBranch"], 1, 1024)?;
    }
    Ok(())
}

pub(crate) fn global_shape(value: &Value) -> Result<()> {
    let value = shape::object(value, GLOBAL_FIELDS, &["mode"])?;
    shape::choice(&value["mode"], shape::MODES)?;
    for (name, maximum) in [
        ("maxConcurrentFetches", 8),
        ("maxConcurrentSigningJobs", 4),
        ("maxConcurrentPublications", 8),
    ] {
        if let Some(value) = value.get(name) {
            shape::integer(value, 1, maximum)?;
        }
    }
    for (name, minimum, maximum) in [
        ("pollingInterval", 5, 3600),
        ("approvalExpiration", 60, 604800),
        ("retryInitialDelay", 1, 3600),
        ("retryMaximumDelay", 1, 3600),
        ("operationalLogRetention", 86400, 315360000),
    ] {
        if let Some(value) = value.get(name) {
            shape::duration(value, minimum, maximum)?;
        }
    }
    for name in ["idleBackoff", "mandatoryManualApproval"] {
        if let Some(value) = value.get(name) {
            shape::boolean(value)?;
        }
    }
    for (name, expected) in [("startupReconciliation", true), ("telemetry", false)] {
        if let Some(value) = value.get(name) {
            shape::require(shape::boolean(value)? == expected, "SCHEMA_INVALID")?;
        }
    }
    if let Some(security) = value.get("security") {
        let fields: Vec<&str> = SECURITY.iter().map(|(name, _)| *name).collect();
        let security = shape::object(security, &fields, &[])?;
        for (name, expected) in SECURITY {
            if let Some(value) = security.get(*name) {
                shape::require(shape::boolean(value)? == *expected, "SCHEMA_INVALID")?;
            }
        }
    }
    limits::resolved(value.get("limits"), None)?;
    let initial = value
        .get("retryInitialDelay")
        .map(shape::seconds)
        .transpose()?
        .unwrap_or(10);
    let maximum = value
        .get("retryMaximumDelay")
        .map(shape::seconds)
        .transpose()?
        .unwrap_or(300);
    shape::require(initial <= maximum, "RETRY_ORDER_INVALID")
}

fn profiles(value: &Value) -> Result<()> {
    for profile in shape::array(&value["signingProfiles"], 0, 64)? {
        signing_profile_shape(profile)?;
    }
    for profile in shape::array(&value["identityProfiles"], 0, 64)? {
        identity_profile_shape(profile)?;
    }
    Ok(())
}

pub(crate) fn signing_profile_shape(profile: &Value) -> Result<()> {
    let profile = shape::object(
        profile,
        &["id", "provider", "fingerprint", "signingSubkeyFingerprint"],
        &["id", "provider", "fingerprint"],
    )?;
    shape::alias(&profile["id"])?;
    shape::choice(&profile["provider"], &["openpgp"])?;
    shape::fingerprint(&profile["fingerprint"])?;
    if let Some(value) = profile.get("signingSubkeyFingerprint") {
        shape::fingerprint(value)?;
    }
    Ok(())
}

pub(crate) fn identity_profile_shape(profile: &Value) -> Result<()> {
    let profile = shape::object(
        profile,
        &["id", "committer", "allowedAuthors", "dcoIdentity"],
        &["id", "committer", "allowedAuthors"],
    )?;
    shape::alias(&profile["id"])?;
    shape::person(&profile["committer"])?;
    for author in shape::array(&profile["allowedAuthors"], 0, 256)? {
        shape::person(author)?;
    }
    if let Some(value) = profile.get("dcoIdentity") {
        shape::person(value)?;
    }
    Ok(())
}

pub(crate) fn override_shape(value: &Value, pattern: bool) -> Result<()> {
    let fields: &[&str] = if pattern {
        &[
            "branch",
            "mode",
            "signingProfile",
            "identityProfile",
            "policy",
        ]
    } else {
        &["mode", "signingProfile", "identityProfile", "policy"]
    };
    let value = shape::object(value, fields, if pattern { &["branch"] } else { &[] })?;
    if pattern {
        shape::string(&value["branch"], 1, 1024)?;
    }
    if let Some(value) = value.get("mode") {
        shape::choice(value, shape::MODES)?;
    }
    for name in ["signingProfile", "identityProfile"] {
        if let Some(value) = value.get(name) {
            shape::alias(value)?;
        }
    }
    if let Some(value) = value.get("policy") {
        policy_shape(value)?;
    }
    shape::require(
        !(value.contains_key("mode")
            && value
                .get("policy")
                .is_some_and(|policy| policy.get("mode").is_some())),
        "OVERRIDE_AMBIGUOUS",
    )
}

pub(crate) fn repository_shape(repository: &Value) -> Result<()> {
    let repository = shape::object(
        repository,
        &[
            "id",
            "enabled",
            "source",
            "destination",
            "upstream",
            "signingProfile",
            "identityProfile",
            "policy",
            "mappings",
            "publication",
            "overrides",
            "limits",
        ],
        &[
            "id",
            "enabled",
            "source",
            "destination",
            "signingProfile",
            "identityProfile",
            "policy",
            "mappings",
        ],
    )?;
    shape::alias(&repository["id"])?;
    shape::boolean(&repository["enabled"])?;
    endpoint_shape(&repository["source"], false)?;
    endpoint_shape(&repository["destination"], false)?;
    if let Some(value) = repository.get("upstream") {
        endpoint_shape(value, true)?;
    }
    shape::alias(&repository["signingProfile"])?;
    shape::alias(&repository["identityProfile"])?;
    policy_shape(&repository["policy"])?;
    for rule in shape::array(&repository["mappings"], 1, 128)? {
        let rule = shape::object(rule, &["source", "destination"], &["source", "destination"])?;
        shape::string(&rule["source"], 1, 1024)?;
        shape::string(&rule["destination"], 1, 1024)?;
    }
    if let Some(publication) = repository.get("publication") {
        let publication = shape::object(publication, &["autoCreatePullRequest", "autoMerge"], &[])?;
        for value in publication.values() {
            shape::require(!shape::boolean(value)?, "SCHEMA_INVALID")?;
        }
    }
    if let Some(overrides) = repository.get("overrides") {
        for rule in shape::array(overrides, 0, 128)? {
            override_shape(rule, true)?;
        }
    }
    if let Some(value) = repository.get("limits") {
        limits::validate(value, false)?;
    }
    Ok(())
}

fn index(values: &[Value]) -> Result<BTreeMap<&str, &Value>> {
    let mut result = BTreeMap::new();
    for value in values {
        let id = shape::alias(&value["id"])?;
        shape::require(result.insert(id, value).is_none(), "DUPLICATE_ALIAS")?;
    }
    Ok(result)
}

fn selected_profiles(
    repository: &Value,
    override_value: Option<&Value>,
    signing: &BTreeMap<&str, &Value>,
    identities: &BTreeMap<&str, &Value>,
) -> Result<()> {
    let selection = |name: &str| -> Result<&str> {
        shape::alias(
            override_value
                .and_then(|rule| rule.get(name))
                .unwrap_or(&repository[name]),
        )
    };
    let signing = signing
        .get(selection("signingProfile")?)
        .ok_or(ConfigError::new("PROFILE_UNKNOWN"))?;
    let identity = identities
        .get(selection("identityProfile")?)
        .ok_or(ConfigError::new("PROFILE_UNKNOWN"))?;
    if repository["enabled"].as_bool() == Some(true) {
        for name in ["fingerprint", "signingSubkeyFingerprint"] {
            if let Some(value) = signing.get(name) {
                shape::require(
                    shape::fingerprint(value)?.len() == 40,
                    "FINGERPRINT_UNSUPPORTED",
                )?;
            }
        }
        let require_known = override_value
            .and_then(|rule| rule.get("policy"))
            .and_then(|policy| policy.get("requireKnownAuthor"))
            .or_else(|| repository["policy"].get("requireKnownAuthor"))
            .and_then(Value::as_bool)
            .unwrap_or(true);
        if require_known {
            shape::require(
                !shape::array(&identity["allowedAuthors"], 0, 256)?.is_empty(),
                "AUTHOR_ALLOWLIST_REQUIRED",
            )?;
        }
    }
    Ok(())
}

pub(crate) fn validate(value: &Value) -> Result<()> {
    let root = [
        "version",
        "global",
        "signingProfiles",
        "identityProfiles",
        "repositories",
    ];
    shape::object(value, &root, &root)?;
    shape::integer(&value["version"], 1, 1)?;
    global_shape(&value["global"])?;
    profiles(value)?;
    let repositories = shape::array(&value["repositories"], 0, 64)?;
    for repository in repositories {
        repository_shape(repository)?;
    }
    let signing = index(shape::array(&value["signingProfiles"], 0, 64)?)?;
    let identities = index(shape::array(&value["identityProfiles"], 0, 64)?)?;
    let mut aliases = BTreeSet::new();
    for repository in repositories {
        shape::require(
            aliases.insert(shape::alias(&repository["id"])?),
            "DUPLICATE_ALIAS",
        )?;
        selected_profiles(repository, None, &signing, &identities)?;
        if let Some(overrides) = repository.get("overrides") {
            for rule in shape::array(overrides, 0, 128)? {
                selected_profiles(repository, Some(rule), &signing, &identities)?;
            }
        }
        limits::resolved(value["global"].get("limits"), repository.get("limits"))?;
    }
    mapping::validate(repositories)
}

pub(crate) fn normalize(mut value: Value) -> Result<Value> {
    let global = value["global"]
        .as_object_mut()
        .expect("validated global object");
    for (name, default) in [
        ("mode", json!("ManualApproval")),
        ("pollingInterval", json!("30s")),
        ("maxConcurrentFetches", json!(2)),
        ("maxConcurrentSigningJobs", json!(1)),
        ("maxConcurrentPublications", json!(2)),
        ("approvalExpiration", json!("24h")),
        ("retryInitialDelay", json!("10s")),
        ("retryMaximumDelay", json!("5m")),
        ("operationalLogRetention", json!("90d")),
        ("startupReconciliation", json!(true)),
        ("idleBackoff", json!(true)),
        ("telemetry", json!(false)),
        ("mandatoryManualApproval", json!(false)),
    ] {
        global.entry(name).or_insert(default);
    }
    let security = global
        .entry("security")
        .or_insert_with(|| json!({}))
        .as_object_mut()
        .expect("validated security object");
    for (name, default) in SECURITY {
        security.entry(*name).or_insert(Value::Bool(*default));
    }
    let budgets = limits::resolved(global.get("limits"), None)?;
    global.insert("limits".to_owned(), Value::Object(budgets));
    for name in [
        "pollingInterval",
        "approvalExpiration",
        "retryInitialDelay",
        "retryMaximumDelay",
        "operationalLogRetention",
    ] {
        normalize_duration(global, name)?;
    }
    for profile in value["signingProfiles"]
        .as_array_mut()
        .expect("validated profile array")
    {
        let profile = profile.as_object_mut().expect("validated profile");
        for name in ["fingerprint", "signingSubkeyFingerprint"] {
            if let Some(value) = profile.get_mut(name) {
                *value = Value::String(shape::fingerprint(value)?.to_ascii_uppercase());
            }
        }
    }
    for repository in value["repositories"]
        .as_array_mut()
        .expect("validated repository array")
    {
        let repository = repository.as_object_mut().expect("validated repository");
        for role in ["source", "destination", "upstream"] {
            if let Some(endpoint) = repository.get_mut(role) {
                let locator = EndpointLocator::new(shape::string(&endpoint["url"], 1, 2048)?)
                    .map_err(|_| ConfigError::new("ENDPOINT_INVALID"))?;
                if locator.transport() != EndpointTransport::Local {
                    endpoint["url"] = Value::String(locator.as_str().to_owned());
                }
            }
        }
        repository.entry("limits").or_insert_with(|| json!({}));
        repository.entry("overrides").or_insert_with(|| json!([]));
        let publication = repository
            .entry("publication")
            .or_insert_with(|| json!({}))
            .as_object_mut()
            .expect("validated publication");
        for name in ["autoCreatePullRequest", "autoMerge"] {
            publication.entry(name).or_insert(Value::Bool(false));
        }
        for rule in repository["mappings"]
            .as_array_mut()
            .expect("validated mappings")
        {
            for name in ["source", "destination"] {
                rule[name] = Value::String(mapping::pattern(shape::string(&rule[name], 1, 1024)?)?);
            }
        }
        if let Some(upstream) = repository.get_mut("upstream") {
            upstream["baseBranch"] = Value::String(mapping::pattern(shape::string(
                &upstream["baseBranch"],
                1,
                1024,
            )?)?);
        }
        normalize_duration(
            repository
                .get_mut("policy")
                .expect("required policy")
                .as_object_mut()
                .expect("validated policy"),
            "approvalExpiration",
        )?;
        for rule in repository["overrides"]
            .as_array_mut()
            .expect("validated overrides")
        {
            rule["branch"] =
                Value::String(mapping::pattern(shape::string(&rule["branch"], 1, 1024)?)?);
            if let Some(policy) = rule.get_mut("policy") {
                normalize_duration(
                    policy.as_object_mut().expect("validated policy"),
                    "approvalExpiration",
                )?;
            }
        }
    }
    Ok(value)
}

fn normalize_duration(value: &mut Map<String, Value>, name: &str) -> Result<()> {
    if let Some(duration) = value.get_mut(name) {
        *duration = Value::String(format!("{}s", shape::seconds(duration)?));
    }
    Ok(())
}
