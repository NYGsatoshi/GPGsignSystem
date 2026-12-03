use std::collections::BTreeMap;

use gpgsign_domain::{EndpointLocator, HeadRef};
use serde_json::Value;

use crate::{ConfigError, Result, casefold::fold, shape};

const MAX_ROUTES: usize = 64 * 128;
const MAX_COMPARISONS: usize = 134_217_728;

/// One literal head ref or a single terminal wildcard. The captured suffix is
/// nonempty and can contain slashes; actual discovered refs still need checks.
pub(crate) fn pattern(value: &str) -> Result<String> {
    let full = if value.starts_with("refs/heads/") {
        value.to_owned()
    } else {
        format!("refs/heads/{value}")
    };
    let wildcard = full.ends_with('*');
    shape::require(
        full.bytes().filter(|byte| *byte == b'*').count() == usize::from(wildcard),
        "REF_PATTERN_INVALID",
    )?;
    let probe = if wildcard {
        format!("{}probe", &full[..full.len() - 1])
    } else {
        full.clone()
    };
    HeadRef::new(&probe).map_err(|_| ConfigError::new("REF_PATTERN_INVALID"))?;
    Ok(full)
}

fn overlaps(a: &str, b: &str) -> bool {
    match (a.strip_suffix('*'), b.strip_suffix('*')) {
        (Some(a), Some(b)) => a.starts_with(b) || b.starts_with(a),
        (Some(a), None) => b.starts_with(a) && b.len() > a.len(),
        (None, Some(b)) => a.starts_with(b) && a.len() > b.len(),
        (None, None) => a == b,
    }
}

fn directory_prefix(parent: &str, child: &str) -> bool {
    child
        .strip_prefix(parent)
        .is_some_and(|tail| tail.starts_with('/'))
}

fn namespace_conflict(a: &str, b: &str) -> bool {
    if overlaps(a, b) {
        return true;
    }
    let a = a.strip_suffix('*').unwrap_or(a).trim_end_matches('/');
    let b = b.strip_suffix('*').unwrap_or(b).trim_end_matches('/');
    a == b || directory_prefix(a, b) || directory_prefix(b, a)
}

/// Match the normalized terminal-capture grammar without rewriting the source.
/// Literal rules return an empty capture; wildcard rules require a nonempty one.
pub(crate) fn capture<'a>(pattern: &str, head: &'a str) -> Option<&'a str> {
    if let Some(prefix) = pattern.strip_suffix('*') {
        head.strip_prefix(prefix)
            .filter(|suffix| !suffix.is_empty())
    } else if pattern == head {
        Some("")
    } else {
        None
    }
}

fn protected_names(repository: &Value) -> Result<Vec<String>> {
    let mut protected = vec![
        "refs/heads/main".to_owned(),
        "refs/heads/master".to_owned(),
        "refs/heads/development".to_owned(),
    ];
    if let Some(upstream) = repository.get("upstream") {
        let base = pattern(shape::string(&upstream["baseBranch"], 1, 1024)?)?;
        shape::require(!base.ends_with('*'), "REF_PATTERN_INVALID")?;
        protected.push(fold(&base));
    }
    Ok(protected)
}

/// Recheck the concrete destination after substituting an actual capture.
pub(crate) fn concrete_destination(repository: &Value, destination: &str) -> Result<()> {
    HeadRef::new(destination).map_err(|_| ConfigError::new("REF_PATTERN_INVALID"))?;
    let folded = fold(destination);
    for protected in protected_names(repository)? {
        shape::require(
            !namespace_conflict(&folded, &protected),
            "PROTECTED_DESTINATION",
        )?;
    }
    Ok(())
}

struct Route {
    source_endpoint: usize,
    destination_endpoint: usize,
    folded_source: String,
    folded_destination: String,
}

struct WorkBudget(usize);

impl WorkBudget {
    fn comparison(&mut self) -> Result<()> {
        self.0 = self
            .0
            .checked_add(1)
            .ok_or(ConfigError::new("BUDGET_EXCEEDED"))?;
        shape::require(self.0 <= MAX_COMPARISONS, "BUDGET_EXCEEDED")
    }
}

fn endpoint_id(value: &Value, endpoints: &mut BTreeMap<String, usize>) -> Result<usize> {
    let locator = EndpointLocator::new(shape::string(&value["url"], 1, 2048)?)
        .map_err(|_| ConfigError::new("ENDPOINT_INVALID"))?;
    let next = endpoints.len();
    Ok(*endpoints
        .entry(locator.canonical_identity().to_owned())
        .or_insert(next))
}

pub(crate) fn validate(repositories: &[Value]) -> Result<()> {
    let mut routes: Vec<Route> = Vec::new();
    let mut endpoints = BTreeMap::new();
    let mut budget = WorkBudget(0);
    for repository in repositories {
        let source_endpoint = endpoint_id(&repository["source"], &mut endpoints)?;
        let destination_endpoint = endpoint_id(&repository["destination"], &mut endpoints)?;
        let protected = protected_names(repository)?;
        let mut sources: Vec<String> = Vec::new();
        for mapping in shape::array(&repository["mappings"], 1, 128)? {
            shape::require(routes.len() < MAX_ROUTES, "BUDGET_EXCEEDED")?;
            let source = pattern(shape::string(&mapping["source"], 1, 1024)?)?;
            let destination = pattern(shape::string(&mapping["destination"], 1, 1024)?)?;
            shape::require(
                source.ends_with('*') == destination.ends_with('*'),
                "MAPPING_CAPTURE_MISMATCH",
            )?;
            let folded_destination = fold(&destination);
            for target in &protected {
                budget.comparison()?;
                shape::require(
                    !namespace_conflict(&folded_destination, target),
                    "PROTECTED_DESTINATION",
                )?;
            }
            for old in &sources {
                budget.comparison()?;
                shape::require(!overlaps(&source, old), "SOURCE_PATTERN_OVERLAP")?;
            }
            let folded_source = fold(&source);
            sources.push(source);
            routes.push(Route {
                source_endpoint,
                destination_endpoint,
                folded_source,
                folded_destination,
            });
        }
        if let Some(overrides) = repository.get("overrides") {
            let mut branches: Vec<String> = Vec::new();
            for rule in shape::array(overrides, 0, 128)? {
                let branch = pattern(shape::string(&rule["branch"], 1, 1024)?)?;
                for old in &branches {
                    budget.comparison()?;
                    shape::require(!overlaps(&branch, old), "OVERRIDE_AMBIGUOUS")?;
                }
                branches.push(branch);
            }
        }
    }
    for (index, route) in routes.iter().enumerate() {
        for old in &routes[..index] {
            budget.comparison()?;
            if route.destination_endpoint == old.destination_endpoint {
                shape::require(
                    !namespace_conflict(&route.folded_destination, &old.folded_destination),
                    "DESTINATION_NAMESPACE_CONFLICT",
                )?;
            }
        }
    }
    reject_cycles(&routes, &mut budget)
}

/// Iterative DFS scans potential edges on demand. At the schema maximum it
/// stores only 8,192 colors/stack entries, rather than a dense edge matrix or
/// recursively traversing an attacker-selected chain.
fn reject_cycles(routes: &[Route], budget: &mut WorkBudget) -> Result<()> {
    let mut colors = vec![0_u8; routes.len()];
    let mut stack: Vec<(usize, usize)> = Vec::new();
    for start in 0..routes.len() {
        if colors[start] != 0 {
            continue;
        }
        colors[start] = 1;
        stack.push((start, 0));
        while let Some((node, next)) = stack.last_mut() {
            if *next == routes.len() {
                colors[*node] = 2;
                stack.pop();
                continue;
            }
            let candidate = *next;
            *next += 1;
            budget.comparison()?;
            if routes[*node].destination_endpoint != routes[candidate].source_endpoint
                || !overlaps(
                    &routes[*node].folded_destination,
                    &routes[candidate].folded_source,
                )
            {
                continue;
            }
            shape::require(colors[candidate] != 1, "MAPPING_CYCLE")?;
            if colors[candidate] == 0 {
                colors[candidate] = 1;
                stack.push((candidate, 0));
            }
        }
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn terminal_capture_requires_a_nonempty_suffix_and_supports_slashes() {
        assert!(!overlaps("refs/heads/topic*", "refs/heads/topic"));
        assert!(overlaps("refs/heads/topic*", "refs/heads/topic/a/b"));
        assert!(!overlaps("refs/heads/AgentFix/*", "refs/heads/agentfix/a"));
    }

    #[test]
    fn iterative_traversal_detects_a_deep_cycle_without_recursion() {
        let size = 2048;
        let routes: Vec<Route> = (0..size)
            .map(|index| Route {
                source_endpoint: index,
                destination_endpoint: (index + 1) % size,
                folded_source: "refs/heads/topic/*".to_owned(),
                folded_destination: "refs/heads/topic/*".to_owned(),
            })
            .collect();
        assert_eq!(
            reject_cycles(&routes, &mut WorkBudget(0))
                .unwrap_err()
                .code(),
            "MAPPING_CYCLE"
        );
    }
}
