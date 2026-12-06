//! Match a host-supplied endpoint observation to an exact resolved role.
//! Lexical equality and typed IDs do not prove physical/provider identity.

use gpgsign_domain::{
    EndpointId, EndpointLocator, EndpointRevisionId, GitObjectFormat, RepositoryId,
};

use crate::{ConfigError, ResolvedPolicy, Result};

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum EndpointRole {
    Source,
    Destination,
}

/// Untrusted observation data, not a registration credential.
pub struct EndpointObservation<'a> {
    pub repository: &'a RepositoryId,
    pub endpoint: &'a EndpointId,
    pub revision: &'a EndpointRevisionId,
    pub locator: &'a EndpointLocator,
    pub object_format: GitObjectFormat,
}

pub fn check_endpoint_observation(
    resolved: &ResolvedPolicy,
    role: EndpointRole,
    observed: &EndpointObservation<'_>,
) -> Result<()> {
    observed
        .object_format
        .require_v1()
        .map_err(|_| ConfigError::new("ENDPOINT_FORMAT_UNSUPPORTED"))?;
    let name = match role {
        EndpointRole::Source => "source_endpoint",
        EndpointRole::Destination => "destination_endpoint",
    };
    let expected = &resolved.context().document()[name];
    let locator = EndpointLocator::new(
        expected["value"]["url"]
            .as_str()
            .ok_or(ConfigError::new("ENDPOINT_OBSERVATION_MISMATCH"))?,
    )
    .map_err(|_| ConfigError::new("ENDPOINT_OBSERVATION_MISMATCH"))?;
    if expected["repository_id"].as_str() != Some(observed.repository.as_str())
        || expected["endpoint_id"].as_str() != Some(observed.endpoint.as_str())
        || expected["revision_id"].as_str() != Some(observed.revision.as_str())
        || &locator != observed.locator
    {
        return Err(ConfigError::new("ENDPOINT_OBSERVATION_MISMATCH"));
    }
    Ok(())
}
