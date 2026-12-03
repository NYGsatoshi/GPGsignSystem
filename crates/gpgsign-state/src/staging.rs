//! Full reconstruction of the bounded non-authorizing v2 staging catalog.

use std::collections::{BTreeMap, BTreeSet};

use gpgsign_config::{
    MAX_CONFIG_BYTES, MAX_REVISION_HISTORY_BYTES, MAX_REVISION_HISTORY_POLICIES, ResolvedPolicy,
    ValidatedConfiguration, ValidatedResolutionContext, resolve_policy, validate_staged_registry,
};
use gpgsign_contracts::canonicalize;
use gpgsign_domain::{ConfigurationDigest, ContentDigest, UtcSeconds};
use rusqlite::{Connection, params};
use serde_json::{Value, json};
use sha2::{Digest, Sha256};

use crate::{ErrorCode, Result, StagingCheckpoint};

const MAX_CONFIGURATIONS: usize = 256;
const MAX_CONFIGURATION_BYTES: usize = 32 * 1024 * 1024;
const MAX_LINKS: usize = MAX_REVISION_HISTORY_POLICIES * 9;
type Identity = (String, String);
type Link = (String, String, String, String, String);

pub(crate) struct Catalog {
    pub(crate) configurations: BTreeMap<ConfigurationDigest, ValidatedConfiguration>,
    pub(crate) resolutions: Vec<ResolvedPolicy>,
    identities: BTreeMap<String, Identity>,
    links: BTreeSet<Link>,
    pub(crate) checkpoint: StagingCheckpoint,
}

fn add_bytes(total: &mut usize, length: usize, limit: usize) -> Result<()> {
    *total = total
        .checked_add(length)
        .filter(|size| *size <= limit)
        .ok_or(ErrorCode::BudgetExceeded)?;
    Ok(())
}

fn stored_time(value: i64) -> Result<()> {
    UtcSeconds::new(u64::try_from(value).map_err(|_| ErrorCode::CorruptState)?)
        .map_err(|_| ErrorCode::CorruptState)?;
    Ok(())
}

fn field<'a>(value: &'a Value, name: &str) -> &'a str {
    value[name].as_str().expect("validated context")
}

fn expected_links(resolved: &ResolvedPolicy) -> Vec<Link> {
    let context = resolved.context().document();
    let id = field(context, "policy_revision_id");
    let registration = field(context, "registration_id");
    let binding = field(context, "binding_id");
    let mut links = Vec::new();
    let mut push = |role: &str, kind: &str, revision: &str, owner: String| {
        links.push((
            id.to_owned(),
            role.to_owned(),
            revision.to_owned(),
            kind.to_owned(),
            owner,
        ));
    };
    for role in ["source_endpoint", "destination_endpoint"] {
        let snapshot = &context[role];
        push(
            role,
            "endpoint",
            field(snapshot, "revision_id"),
            format!(
                "{}/{}",
                field(snapshot, "repository_id"),
                field(snapshot, "endpoint_id")
            ),
        );
    }
    for role in ["signing_profile", "identity_profile"] {
        let snapshot = &context[role];
        push(
            role,
            role,
            field(snapshot, "revision_id"),
            field(snapshot, "profile_id").to_owned(),
        );
    }
    for role in ["global", "repository", "pattern", "binding"] {
        let snapshot = &context["scopes"][role];
        if snapshot.is_null() {
            continue;
        }
        let owner = match role {
            "global" => "singleton".to_owned(),
            "binding" => format!("{registration}/{binding}"),
            _ => registration.to_owned(),
        };
        push(role, role, field(snapshot, "revision_id"), owner);
    }
    push(
        "effective_policy",
        "effective_policy",
        id,
        format!("{registration}/{binding}"),
    );
    links
}

fn history_error(error: gpgsign_config::ConfigError) -> crate::StateError {
    if error.code() == "REVISION_HISTORY_BUDGET" {
        ErrorCode::BudgetExceeded.into()
    } else {
        ErrorCode::CorruptState.into()
    }
}

pub(crate) fn load(connection: &Connection) -> Result<Catalog> {
    let mut configurations = BTreeMap::new();
    let mut configuration_records = Vec::new();
    let mut resolution_records = Vec::new();
    let mut bytes = 0;
    {
        let mut statement = connection.prepare(
            "SELECT digest,contract_version,canonical_bytes,created_at FROM configuration_snapshot ORDER BY digest",
        )?;
        let mut rows = statement.query([])?;
        while let Some(row) = rows.next()? {
            if configurations.len() >= MAX_CONFIGURATIONS {
                return Err(ErrorCode::BudgetExceeded.into());
            }
            let digest = ConfigurationDigest::parse(&row.get::<_, String>(0)?)
                .map_err(|_| ErrorCode::CorruptState)?;
            if row.get::<_, i64>(1)? != 1 {
                return Err(ErrorCode::CorruptState.into());
            }
            let data: Vec<u8> = row.get(2)?;
            add_bytes(&mut bytes, data.len(), MAX_CONFIGURATION_BYTES)?;
            let created_at: i64 = row.get(3)?;
            stored_time(created_at)?;
            configuration_records.push(json!([digest.as_str(), created_at]));
            let config = ValidatedConfiguration::from_canonical_record(&data, &digest)
                .map_err(|_| ErrorCode::CorruptState)?;
            configurations.insert(digest, config);
        }
    }
    let mut resolutions = Vec::new();
    let mut total = 0;
    {
        let mut statement = connection.prepare(
            "SELECT id,configuration_digest,policy_digest,context_bytes,created_at FROM staged_policy_resolution ORDER BY id",
        )?;
        let mut rows = statement.query([])?;
        while let Some(row) = rows.next()? {
            if resolutions.len() >= MAX_REVISION_HISTORY_POLICIES {
                return Err(ErrorCode::BudgetExceeded.into());
            }
            let id: String = row.get(0)?;
            let configuration_digest = ConfigurationDigest::parse(&row.get::<_, String>(1)?)
                .map_err(|_| ErrorCode::CorruptState)?;
            let policy_digest: String = row.get(2)?;
            let data: Vec<u8> = row.get(3)?;
            if data.len() > MAX_CONFIG_BYTES {
                return Err(ErrorCode::BudgetExceeded.into());
            }
            add_bytes(&mut total, data.len(), MAX_REVISION_HISTORY_BYTES)?;
            let created_at: i64 = row.get(4)?;
            stored_time(created_at)?;
            let context_hash = ContentDigest::from_sha256(Sha256::digest(&data).into());
            let context = ValidatedResolutionContext::from_json(&data)
                .map_err(|_| ErrorCode::CorruptState)?;
            if context.canonical_bytes() != data
                || field(context.document(), "policy_revision_id") != id
                || context.configuration_digest() != &configuration_digest
            {
                return Err(ErrorCode::CorruptState.into());
            }
            let config = configurations
                .get(&configuration_digest)
                .ok_or(ErrorCode::CorruptState)?;
            let resolved = resolve_policy(config, &context).map_err(|_| ErrorCode::CorruptState)?;
            if resolved.policy().digest().as_str() != policy_digest {
                return Err(ErrorCode::CorruptState.into());
            }
            add_bytes(
                &mut total,
                resolved.policy().canonical_bytes().len(),
                MAX_REVISION_HISTORY_BYTES,
            )?;
            resolution_records.push(json!([
                id,
                configuration_digest.as_str(),
                policy_digest,
                context_hash.as_str(),
                created_at
            ]));
            resolutions.push(resolved);
        }
    }
    validate_staged_registry(&resolutions).map_err(history_error)?;
    let mut identities = BTreeMap::new();
    let mut links = BTreeSet::new();
    for resolved in &resolutions {
        for link in expected_links(resolved) {
            let identity = (link.3.clone(), link.4.clone());
            if let Some(previous) = identities.insert(link.2.clone(), identity.clone())
                && previous != identity
            {
                return Err(ErrorCode::CorruptState.into());
            }
            links.insert(link);
        }
    }
    // Compare every stored projection. Unknown/orphan rows or omitted links
    // must not be ignored, even when all individual documents are valid.
    {
        let mut statement = connection
            .prepare("SELECT id,kind,owner_key FROM staged_revision_identity ORDER BY id")?;
        let mut rows = statement.query([])?;
        let mut count = 0;
        while let Some(row) = rows.next()? {
            count += 1;
            if count > MAX_LINKS {
                return Err(ErrorCode::BudgetExceeded.into());
            }
            let id: String = row.get(0)?;
            let identity: Identity = (row.get(1)?, row.get(2)?);
            if identities.get(&id) != Some(&identity) {
                return Err(ErrorCode::CorruptState.into());
            }
        }
        if count != identities.len() {
            return Err(ErrorCode::CorruptState.into());
        }
    }
    {
        let mut statement = connection.prepare(
            "SELECT policy_id,role,revision_id,kind,owner_key FROM staged_revision_link ORDER BY policy_id,role",
        )?;
        let mut rows = statement.query([])?;
        let mut count = 0;
        while let Some(row) = rows.next()? {
            count += 1;
            if count > MAX_LINKS {
                return Err(ErrorCode::BudgetExceeded.into());
            }
            let link: Link = (
                row.get(0)?,
                row.get(1)?,
                row.get(2)?,
                row.get(3)?,
                row.get(4)?,
            );
            if !links.contains(&link) {
                return Err(ErrorCode::CorruptState.into());
            }
        }
        if count != links.len() {
            return Err(ErrorCode::CorruptState.into());
        }
    }
    // Both lists were read in primary-key order. Every row and projection
    // was checked above, so the manifest binds the complete staged catalog.
    let manifest = canonicalize(&json!({
        "contract_version": 1,
        "configuration_records": configuration_records,
        "resolution_records": resolution_records,
    }))?;
    let mut hash = Sha256::new();
    hash.update(b"GPGsignSystem\0staging-checkpoint\0v1\0");
    hash.update(&manifest);
    let checkpoint =
        StagingCheckpoint::from_content(ContentDigest::from_sha256(hash.finalize().into()));
    Ok(Catalog {
        configurations,
        resolutions,
        identities,
        links,
        checkpoint,
    })
}

pub(crate) fn insert_configuration(
    connection: &Connection,
    configuration: &ValidatedConfiguration,
    now: UtcSeconds,
) -> Result<bool> {
    let catalog = load(connection)?;
    if let Some(existing) = catalog.configurations.get(configuration.digest()) {
        if existing.canonical_bytes() != configuration.canonical_bytes() {
            return Err(ErrorCode::IdempotencyConflict.into());
        }
        return Ok(false);
    }
    if catalog.configurations.len() >= MAX_CONFIGURATIONS {
        return Err(ErrorCode::BudgetExceeded.into());
    }
    connection.execute(
        "INSERT INTO configuration_snapshot(digest,contract_version,canonical_bytes,created_at) VALUES (?1,1,?2,?3)",
        params![configuration.digest().as_str(), configuration.canonical_bytes(), now.as_u64() as i64],
    )?;
    Ok(true)
}

pub(crate) fn insert_resolution(
    connection: &Connection,
    context: &ValidatedResolutionContext,
    now: UtcSeconds,
) -> Result<bool> {
    let mut catalog = load(connection)?;
    let config = catalog
        .configurations
        .get(context.configuration_digest())
        .ok_or(ErrorCode::NotFound)?;
    let resolved = resolve_policy(config, context).map_err(|_| ErrorCode::InvalidInput)?;
    let id = field(context.document(), "policy_revision_id");
    if let Some(existing) = catalog
        .resolutions
        .iter()
        .find(|resolution| field(resolution.context().document(), "policy_revision_id") == id)
    {
        if existing.context().canonical_bytes() != context.canonical_bytes()
            || existing.policy().canonical_bytes() != resolved.policy().canonical_bytes()
        {
            return Err(ErrorCode::IdempotencyConflict.into());
        }
        return Ok(false);
    }
    let digest = resolved.policy().digest().as_str().to_owned();
    let links = expected_links(&resolved);
    catalog.resolutions.push(resolved);
    validate_staged_registry(&catalog.resolutions).map_err(|error| {
        if error.code() == "REVISION_HISTORY_BUDGET" {
            ErrorCode::BudgetExceeded
        } else {
            ErrorCode::IdempotencyConflict
        }
    })?;
    connection.execute(
        "INSERT INTO staged_policy_resolution VALUES (?1,?2,?3,?4,?5)",
        params![
            id,
            context.configuration_digest().as_str(),
            digest,
            context.canonical_bytes(),
            now.as_u64() as i64
        ],
    )?;
    for link in links {
        let identity = (link.3.clone(), link.4.clone());
        if let Some(previous) = catalog.identities.get(&link.2) {
            if previous != &identity {
                return Err(ErrorCode::IdempotencyConflict.into());
            }
        } else {
            connection.execute(
                "INSERT INTO staged_revision_identity VALUES (?1,?2,?3)",
                params![link.2, link.3, link.4],
            )?;
            catalog.identities.insert(link.2.clone(), identity);
        }
        if !catalog.links.insert(link.clone()) {
            return Err(ErrorCode::CorruptState.into());
        }
        connection.execute(
            "INSERT INTO staged_revision_link VALUES (?1,?2,?3,?4,?5)",
            params![link.0, link.1, link.2, link.3, link.4],
        )?;
    }
    Ok(true)
}
