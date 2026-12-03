//! Stable resource identity and exclusive route checks for staged claims.
//!
//! Lexical endpoint equality is not physical identity. This deliberately
//! conservative staging profile retains reservations until retirement exists.

use std::collections::{BTreeMap, btree_map::Entry};

use gpgsign_domain::EndpointLocator;
use serde_json::Value;

use crate::{ConfigError, ResolvedPolicy, Result, casefold::fold, validate_revision_history};

fn remember<K: Ord, V: Eq>(map: &mut BTreeMap<K, V>, key: K, value: V) -> Result<()> {
    match map.entry(key) {
        Entry::Vacant(entry) => {
            entry.insert(value);
            Ok(())
        }
        Entry::Occupied(entry) if entry.get() == &value => Ok(()),
        Entry::Occupied(_) => Err(ConfigError::new("REGISTRATION_CONFLICT")),
    }
}

fn field<'a>(value: &'a Value, name: &str) -> &'a str {
    value[name].as_str().expect("validated context")
}

#[derive(PartialEq, Eq)]
struct Route<'a> {
    registration: &'a str,
    source_endpoint: &'a str,
    source_ref: &'a str,
    destination_endpoint: &'a str,
    destination_ref: &'a str,
    folded_source: String,
    folded_destination: String,
}

fn overlaps(left: &str, right: &str) -> bool {
    left == right
        || left
            .strip_prefix(right)
            .is_some_and(|rest| rest.starts_with('/'))
        || right
            .strip_prefix(left)
            .is_some_and(|rest| rest.starts_with('/'))
}

fn route_conflicts(first: &Route<'_>, second: &Route<'_>) -> bool {
    // Destination reservations include case and file/directory collisions.
    // The staged profile has no retirement or shared-output chaining.
    (first.destination_endpoint == second.destination_endpoint
        && overlaps(&first.folded_destination, &second.folded_destination))
        || (first.destination_endpoint == second.source_endpoint
            && overlaps(&first.folded_destination, &second.folded_source))
        || (second.destination_endpoint == first.source_endpoint
            && overlaps(&second.folded_destination, &first.folded_source))
        || (first.registration == second.registration
            && first.source_endpoint == second.source_endpoint
            && overlaps(&first.folded_source, &second.folded_source))
}

/// Check all revision claims and stable IDs across a bounded staging history.
/// This reserves nothing outside the supplied history and authenticates no
/// endpoint, profile, binding, enrollment or actor. A binding ID has one exact
/// route; an endpoint ID has one lexical identity and repository owner.
pub fn validate_staged_registry(history: &[ResolvedPolicy]) -> Result<()> {
    validate_revision_history(history)?;
    let mut endpoints = BTreeMap::new();
    let mut locators = BTreeMap::new();
    let mut registrations = BTreeMap::new();
    let mut aliases = BTreeMap::new();
    let mut reverse_aliases = BTreeMap::new();
    let mut routes = BTreeMap::new();
    for resolved in history {
        let context = resolved.context().document();
        let configuration = field(context, "configuration_digest");
        let registration = field(context, "registration_id");
        let source = &context["source_endpoint"];
        let destination = &context["destination_endpoint"];
        let source_id = field(source, "endpoint_id");
        let destination_id = field(destination, "endpoint_id");
        remember(
            &mut registrations,
            registration,
            (source_id, destination_id),
        )?;
        let alias = field(context, "repository_alias");
        remember(
            &mut aliases,
            (configuration, "repository", alias),
            registration,
        )?;
        remember(
            &mut reverse_aliases,
            (configuration, "repository", registration),
            alias,
        )?;
        for snapshot in [source, destination] {
            let endpoint = field(snapshot, "endpoint_id");
            let repository = field(snapshot, "repository_id");
            let locator = EndpointLocator::new(field(&snapshot["value"], "url"))
                .map_err(|_| ConfigError::new("REGISTRATION_CONFLICT"))?;
            let identity = locator.canonical_identity().to_owned();
            remember(&mut endpoints, endpoint, (repository, identity.clone()))?;
            remember(&mut locators, identity, endpoint)?;
        }
        for kind in ["signing_profile", "identity_profile"] {
            let profile = &context[kind];
            let alias = field(&profile["value"], "id");
            let owner = field(profile, "profile_id");
            remember(&mut aliases, (configuration, kind, alias), owner)?;
            remember(&mut reverse_aliases, (configuration, kind, owner), alias)?;
        }
        let source_ref = field(context, "source_ref");
        let destination_ref = field(context, "destination_ref");
        let route = Route {
            registration,
            source_endpoint: source_id,
            source_ref,
            destination_endpoint: destination_id,
            destination_ref,
            folded_source: fold(source_ref),
            folded_destination: fold(destination_ref),
        };
        if source_id == destination_id && overlaps(&route.folded_source, &route.folded_destination)
        {
            return Err(ConfigError::new("REGISTRATION_CONFLICT"));
        }
        remember(&mut routes, field(context, "binding_id"), route)?;
    }
    for (index, first) in routes.values().enumerate() {
        for second in routes.values().skip(index + 1) {
            if route_conflicts(first, second) {
                return Err(ConfigError::new("REGISTRATION_CONFLICT"));
            }
        }
    }
    Ok(())
}
