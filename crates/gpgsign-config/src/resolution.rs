//! Deterministic resolution over checked configuration and snapshot claims.
//! Nothing in this module authenticates a registry, actor or enrollment event.

use std::collections::{BTreeMap, BTreeSet};
use std::fmt;

use gpgsign_contracts::canonicalize;
use gpgsign_domain::{ConfigurationDigest, EndpointLocator, HeadRef};
use serde_json::{Map, Value, json};

use crate::{
    ConfigError, MAX_CONFIG_BYTES, Result, ValidatedConfiguration, ValidatedEffectivePolicy,
    casefold::fold, configuration, limits, mapping, shape,
};

/// A bounded, immutable snapshot document with checked syntax. Its identifiers,
/// revision ownership, binding state and automatic-scope flag are caller claims.
/// Resolving it checks consistency with a configuration, not live registry trust.
#[derive(Clone)]
pub struct ValidatedResolutionContext {
    document: Value,
    canonical: Vec<u8>,
    configuration_digest: ConfigurationDigest,
}

impl ValidatedResolutionContext {
    pub fn from_json(input: &[u8]) -> Result<Self> {
        let document = crate::parse(input)?;
        context_shape(&document)?;
        let canonical = canonicalize(&document)?;
        shape::require(canonical.len() <= MAX_CONFIG_BYTES, "DOCUMENT_SIZE")?;
        let configuration_digest = ConfigurationDigest::parse(
            document["configuration_digest"]
                .as_str()
                .expect("validated configuration digest"),
        )
        .map_err(|_| ConfigError::new("SCHEMA_INVALID"))?;
        Ok(Self {
            document,
            canonical,
            configuration_digest,
        })
    }

    pub fn document(&self) -> &Value {
        &self.document
    }

    pub fn canonical_bytes(&self) -> &[u8] {
        &self.canonical
    }

    pub fn configuration_digest(&self) -> &ConfigurationDigest {
        &self.configuration_digest
    }
}

impl fmt::Debug for ValidatedResolutionContext {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter
            .debug_struct("ValidatedResolutionContext")
            .field("bytes", &self.canonical.len())
            .field("configuration_digest", &self.configuration_digest)
            .finish_non_exhaustive()
    }
}

/// A derived policy with its configuration digest and complete context retained.
/// This is not activation, an authenticated registry result or a dispatch token.
#[derive(Clone)]
pub struct ResolvedPolicy {
    policy: ValidatedEffectivePolicy,
    configuration_digest: ConfigurationDigest,
    context: ValidatedResolutionContext,
}

impl ResolvedPolicy {
    pub fn policy(&self) -> &ValidatedEffectivePolicy {
        &self.policy
    }

    pub fn configuration_digest(&self) -> &ConfigurationDigest {
        &self.configuration_digest
    }

    pub fn context(&self) -> &ValidatedResolutionContext {
        &self.context
    }
}

impl fmt::Debug for ResolvedPolicy {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter
            .debug_struct("ResolvedPolicy")
            .field("configuration_digest", &self.configuration_digest)
            .field("policy_digest", self.policy.digest())
            .finish_non_exhaustive()
    }
}

fn snapshot(value: &Value, fields: &[&str]) -> Result<()> {
    let value = shape::object(value, fields, fields)?;
    for name in fields.iter().filter(|name| **name != "value") {
        shape::uuid(&value[*name])?;
    }
    Ok(())
}

fn context_shape(document: &Value) -> Result<()> {
    let fields = [
        "contract_version",
        "configuration_digest",
        "policy_revision_id",
        "repository_alias",
        "registration_id",
        "binding_id",
        "source_ref",
        "destination_ref",
        "source_endpoint",
        "destination_endpoint",
        "signing_profile",
        "identity_profile",
        "scopes",
        "binding_state",
        "automatic_scope_authorized",
    ];
    shape::object(document, &fields, &fields)?;
    shape::integer(&document["contract_version"], 1, 1)?;
    ConfigurationDigest::parse(shape::string(&document["configuration_digest"], 71, 71)?)
        .map_err(|_| ConfigError::new("SCHEMA_INVALID"))?;
    for name in ["policy_revision_id", "registration_id", "binding_id"] {
        shape::uuid(&document[name])?;
    }
    shape::alias(&document["repository_alias"])?;
    for name in ["source_ref", "destination_ref"] {
        HeadRef::new(shape::string(&document[name], 1, 1024)?)
            .map_err(|_| ConfigError::new("REF_PATTERN_INVALID"))?;
    }
    for name in ["source_endpoint", "destination_endpoint"] {
        snapshot(
            &document[name],
            &["repository_id", "endpoint_id", "revision_id", "value"],
        )?;
        configuration::endpoint_shape(&document[name]["value"], false)?;
    }
    for name in ["signing_profile", "identity_profile"] {
        snapshot(&document[name], &["profile_id", "revision_id", "value"])?;
    }
    configuration::signing_profile_shape(&document["signing_profile"]["value"])?;
    configuration::identity_profile_shape(&document["identity_profile"]["value"])?;
    let scope_fields = ["global", "repository", "pattern", "binding"];
    shape::object(&document["scopes"], &scope_fields, &scope_fields)?;
    let scopes = &document["scopes"];
    for name in scope_fields {
        if matches!(name, "pattern" | "binding") && scopes[name].is_null() {
            continue;
        }
        snapshot(&scopes[name], &["revision_id", "value"])?;
        let value = &scopes[name]["value"];
        match name {
            "global" => configuration::global_shape(value)?,
            "repository" => configuration::repository_shape(value)?,
            "pattern" => {
                configuration::override_shape(value, true)?;
                mapping::pattern(shape::string(&value["branch"], 1, 1024)?)?;
            }
            "binding" => configuration::override_shape(value, false)?,
            _ => unreachable!("fixed scope roles"),
        }
    }
    shape::choice(
        &document["binding_state"],
        &["pending", "enrolled", "suspended", "retired"],
    )?;
    shape::boolean(&document["automatic_scope_authorized"])?;
    Ok(())
}

fn endpoint_relations(context: &Value) -> Result<()> {
    let source = &context["source_endpoint"];
    let destination = &context["destination_endpoint"];
    let locator = |endpoint: &Value| {
        EndpointLocator::new(endpoint["value"]["url"].as_str().expect("checked endpoint"))
            .map_err(|_| ConfigError::new("ENDPOINT_INVALID"))
    };
    let same_identity =
        locator(source)?.canonical_identity() == locator(destination)?.canonical_identity();
    let same_endpoint = source["endpoint_id"] == destination["endpoint_id"];
    shape::require(
        same_identity == same_endpoint
            && (!same_endpoint || source["repository_id"] == destination["repository_id"]),
        "REGISTRATION_CONFLICT",
    )?;
    // One resource may have different role-specific access revisions and
    // credentials. Reusing the access revision itself requires exact equality.
    if source["revision_id"] == destination["revision_id"] {
        shape::require(source == destination, "REGISTRATION_CONFLICT")?;
    }
    if same_endpoint {
        let source_ref = context["source_ref"].as_str().expect("checked source ref");
        let destination_ref = context["destination_ref"]
            .as_str()
            .expect("checked destination ref");
        shape::require(
            fold(source_ref) != fold(destination_ref),
            "BINDING_ROUTE_MISMATCH",
        )?;
    }
    Ok(())
}

fn add_revision<'a>(
    revisions: &mut BTreeMap<&'a str, (&'static str, &'a Value)>,
    id: &'a str,
    kind: &'static str,
    snapshot: &'a Value,
) -> Result<()> {
    if let Some((old_kind, old_snapshot)) = revisions.insert(id, (kind, snapshot)) {
        shape::require(
            old_kind == kind && old_snapshot == snapshot,
            "REGISTRATION_CONFLICT",
        )?;
    }
    Ok(())
}

fn revision_relations(context: &Value) -> Result<Vec<Value>> {
    // A UUID labels one snapshot kind/owner/value within this context. Exact
    // reuse of an endpoint access revision by both roles remains permitted.
    let mut revisions = BTreeMap::new();
    for (name, kind) in [
        ("source_endpoint", "endpoint"),
        ("destination_endpoint", "endpoint"),
        ("signing_profile", "signing_profile"),
        ("identity_profile", "identity_profile"),
    ] {
        add_revision(
            &mut revisions,
            context[name]["revision_id"]
                .as_str()
                .expect("checked revision"),
            kind,
            &context[name],
        )?;
    }
    add_revision(
        &mut revisions,
        context["policy_revision_id"]
            .as_str()
            .expect("checked policy revision"),
        "effective_policy",
        &context["policy_revision_id"],
    )?;
    let mut ids = Vec::new();
    let mut unique = BTreeSet::new();
    for name in ["global", "repository", "pattern", "binding"] {
        let scope = &context["scopes"][name];
        if scope.is_null() {
            continue;
        }
        let id = scope["revision_id"]
            .as_str()
            .expect("checked scope revision");
        shape::require(unique.insert(id), "SCOPE_MISMATCH")?;
        add_revision(&mut revisions, id, name, scope)?;
        ids.push(Value::String(id.to_owned()));
    }
    Ok(ids)
}

fn selected_pattern<'a>(repository: &'a Value, source: &str) -> Result<Option<&'a Value>> {
    let mut selected = None;
    for rule in repository["overrides"]
        .as_array()
        .expect("normalized overrides")
    {
        if mapping::capture(rule["branch"].as_str().expect("normalized pattern"), source).is_some()
        {
            shape::require(selected.is_none(), "SCOPE_MISMATCH")?;
            selected = Some(rule);
        }
    }
    Ok(selected)
}

fn check_route(repository: &Value, source: &str, destination: &str) -> Result<()> {
    let mut selected = None;
    for rule in repository["mappings"]
        .as_array()
        .expect("normalized mappings")
    {
        let pattern = rule["source"].as_str().expect("normalized source pattern");
        if let Some(suffix) = mapping::capture(pattern, source) {
            shape::require(selected.is_none(), "BINDING_ROUTE_MISMATCH")?;
            let target = rule["destination"]
                .as_str()
                .expect("normalized destination pattern");
            let mapped = if let Some(prefix) = target.strip_suffix('*') {
                format!("{prefix}{suffix}")
            } else {
                target.to_owned()
            };
            mapping::concrete_destination(repository, &mapped)?;
            selected = Some(mapped);
        }
    }
    shape::require(
        selected.as_deref() == Some(destination),
        "BINDING_ROUTE_MISMATCH",
    )
}

fn apply_policy(target: &mut Map<String, Value>, policy: &Value) {
    target.extend(policy.as_object().expect("checked policy object").clone());
}

fn apply_override(
    policy: &mut Map<String, Value>,
    signing: &mut String,
    identity: &mut String,
    value: &Value,
) {
    if let Some(value) = value.get("policy") {
        apply_policy(policy, value);
    }
    if let Some(mode) = value.get("mode") {
        policy.insert("mode".to_owned(), mode.clone());
    }
    if let Some(profile) = value.get("signingProfile") {
        *signing = profile.as_str().expect("checked profile alias").to_owned();
    }
    if let Some(profile) = value.get("identityProfile") {
        *identity = profile.as_str().expect("checked profile alias").to_owned();
    }
}

fn profile<'a>(configuration: &'a Value, collection: &str, alias: &str) -> Result<&'a Value> {
    configuration[collection]
        .as_array()
        .expect("normalized profiles")
        .iter()
        .find(|profile| profile["id"].as_str() == Some(alias))
        .ok_or(ConfigError::new("PROFILE_UNKNOWN"))
}

/// Resolve global, repository, matching pattern and explicit binding settings.
/// The final mandatory manual gate and disabled-repository floor cannot be
/// relaxed by any lower scope. Successful resolution authenticates no claim.
pub fn resolve_policy(
    configuration: &ValidatedConfiguration,
    context: &ValidatedResolutionContext,
) -> Result<ResolvedPolicy> {
    shape::require(
        configuration.digest() == context.configuration_digest(),
        "CONFIGURATION_MISMATCH",
    )?;
    let config = configuration.document();
    let document = context.document();
    shape::require(
        !matches!(
            document["binding_state"].as_str(),
            Some("suspended" | "retired")
        ),
        "BINDING_INACTIVE",
    )?;
    let repository = config["repositories"]
        .as_array()
        .expect("normalized repositories")
        .iter()
        .find(|repository| repository["id"] == document["repository_alias"])
        .ok_or(ConfigError::new("REPOSITORY_UNKNOWN"))?;
    shape::require(
        document["scopes"]["global"]["value"] == config["global"],
        "SNAPSHOT_MISMATCH",
    )?;
    shape::require(
        document["scopes"]["repository"]["value"] == *repository,
        "SNAPSHOT_MISMATCH",
    )?;
    for (role, snapshot) in [
        ("source", "source_endpoint"),
        ("destination", "destination_endpoint"),
    ] {
        shape::require(
            document[snapshot]["value"] == repository[role],
            "SNAPSHOT_MISMATCH",
        )?;
    }
    let source = document["source_ref"].as_str().expect("checked source ref");
    let destination = document["destination_ref"]
        .as_str()
        .expect("checked destination ref");
    check_route(repository, source, destination)?;
    endpoint_relations(document)?;
    let pattern = selected_pattern(repository, source)?;
    let pattern_scope = &document["scopes"]["pattern"];
    match pattern {
        Some(rule) => shape::require(
            !pattern_scope.is_null() && pattern_scope["value"] == *rule,
            "SCOPE_MISMATCH",
        )?,
        None => shape::require(pattern_scope.is_null(), "SCOPE_MISMATCH")?,
    }
    let scope_ids = revision_relations(document)?;
    let global = &config["global"];
    let mut policy = json!({
        "mode": global["mode"],
        "enrollment": "PatternDiscovery",
        "historyRewrite": "RequireApproval",
        "destinationConflict": "Block",
        "mergeCommits": "Block",
        "dco": "Preserve",
        "signOnlyApproval": "Manual",
        "requireKnownAuthor": true,
        "approvalExpiration": global["approvalExpiration"],
    })
    .as_object()
    .expect("fixed policy object")
    .clone();
    apply_policy(&mut policy, &repository["policy"]);
    let mut signing_alias = repository["signingProfile"]
        .as_str()
        .expect("normalized alias")
        .to_owned();
    let mut identity_alias = repository["identityProfile"]
        .as_str()
        .expect("normalized alias")
        .to_owned();
    if let Some(pattern) = pattern {
        apply_override(
            &mut policy,
            &mut signing_alias,
            &mut identity_alias,
            pattern,
        );
    }
    let binding = &document["scopes"]["binding"];
    if !binding.is_null() {
        apply_override(
            &mut policy,
            &mut signing_alias,
            &mut identity_alias,
            &binding["value"],
        );
    }
    let signing = profile(config, "signingProfiles", &signing_alias)?;
    let identity = profile(config, "identityProfiles", &identity_alias)?;
    shape::require(
        document["signing_profile"]["value"] == *signing,
        "SNAPSHOT_MISMATCH",
    )?;
    shape::require(
        document["identity_profile"]["value"] == *identity,
        "SNAPSHOT_MISMATCH",
    )?;
    let enabled = repository["enabled"]
        .as_bool()
        .expect("normalized enabled flag");
    let require_known = policy["requireKnownAuthor"]
        .as_bool()
        .expect("checked author requirement");
    if enabled {
        for name in ["fingerprint", "signingSubkeyFingerprint"] {
            if let Some(value) = signing.get(name) {
                shape::require(
                    shape::fingerprint(value)?.len() == 40,
                    "FINGERPRINT_UNSUPPORTED",
                )?;
            }
        }
        if require_known {
            shape::require(
                !identity["allowedAuthors"]
                    .as_array()
                    .expect("checked authors")
                    .is_empty(),
                "AUTHOR_ALLOWLIST_REQUIRED",
            )?;
        }
    }
    let mut mode = policy["mode"].as_str().expect("checked mode");
    let mandatory = global["mandatoryManualApproval"]
        .as_bool()
        .expect("normalized mandatory flag");
    if !enabled {
        mode = "Disabled";
    } else if mandatory {
        mode = match mode {
            "Automatic" => "ManualApproval",
            "ManualPublication" => "FullyManual",
            mode => mode,
        };
    }
    let (signing_gate, publication_gate) = match mode {
        "Automatic" => ("automatic", "automatic"),
        "ManualApproval" => ("manual", "covered_by_signing_approval"),
        "ManualPublication" => ("automatic", "manual"),
        "FullyManual" => ("manual", "manual"),
        "SignOnly" => (
            if !mandatory && policy["signOnlyApproval"] == "Automatic" {
                "automatic"
            } else {
                "manual"
            },
            "disabled",
        ),
        "MonitorOnly" | "Disabled" => ("disabled", "disabled"),
        _ => unreachable!("validated mode vocabulary"),
    };
    let resolved = json!({
        "contract_version": 1,
        "revision_id": document["policy_revision_id"],
        "binding_id": document["binding_id"],
        "source_endpoint_revision_id": document["source_endpoint"]["revision_id"],
        "destination_endpoint_revision_id": document["destination_endpoint"]["revision_id"],
        "signing_profile_revision_id": document["signing_profile"]["revision_id"],
        "identity_profile_revision_id": document["identity_profile"]["revision_id"],
        "scope_revision_ids": scope_ids,
        "mode": mode,
        "signing_gate": signing_gate,
        "publication_gate": publication_gate,
        "enrollment": policy["enrollment"],
        "enrolled": document["binding_state"] == "enrolled",
        "automatic_scope_authorized": document["automatic_scope_authorized"],
        "dco_mode": policy["dco"],
        "history_rewrite": policy["historyRewrite"],
        "require_known_author": require_known,
        "approval_expiration_seconds": shape::seconds(&policy["approvalExpiration"])?,
        "author_policy": "preserve",
        "merge_commits": "Block",
        "pending_manual_hold": true,
        "ci": {"kind": "disabled"},
        "host_verification": "report_only",
        "hard_denials": {
            "repository_code_execution": true,
            "unconditional_force": true,
            "unregistered_signing": true,
            "unsigned_publication": true,
            "tree_mutation": true,
            "auto_merge": true,
        },
        "limits": limits::resolved(global.get("limits"), repository.get("limits"))?,
    });
    let policy = ValidatedEffectivePolicy::from_json(&canonicalize(&resolved)?)?;
    Ok(ResolvedPolicy {
        policy,
        configuration_digest: configuration.digest().clone(),
        context: context.clone(),
    })
}
