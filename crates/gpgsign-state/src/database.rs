use std::{path::Path, sync::OnceLock, time::Duration};

use gpgsign_contracts::canonicalize;
use gpgsign_domain::{ContentDigest, UtcSeconds};
use rusqlite::{Connection, OpenFlags, config::DbConfig, limits::Limit};
use serde_json::{Value, json};
use sha2::{Digest, Sha256};

use crate::{ErrorCode, Result, RuntimeReport, StateError};

const MIGRATION: &str = include_str!("../../../contracts/sqlite/0001_initial.sql");
const MIGRATION_HASH: &str =
    "sha256:25e0bfc6b451991ea50c67422817de6a64c55264b8c98eb0898a90b26db5abbb";
const MIGRATION_V2: &str = include_str!("../../../contracts/sqlite/0002_staging.sql");
const MIGRATION_V2_HASH: &str =
    "sha256:ea093c2eb5436fbdaef8348f9f9670c0bc4b66344f88748971aa4a932e3f9987";
const MIGRATION_V3: &str = include_str!("../../../contracts/sqlite/0003_mapping_staging.sql");
const MIGRATION_V3_HASH: &str =
    "sha256:c868809b51f5b2d83270754fcc507a37de0a6743ecebb43948825fd7165dd312";
const MIGRATION_V4: &str = include_str!("../../../contracts/sqlite/0004_pin_staging.sql");
const MIGRATION_V4_HASH: &str =
    "sha256:ae83880bd8b0c967793a5d5ad1f30bd92822403ea02e25374305daa7ec6d8854";
const MIGRATION_V5: &str = include_str!("../../../contracts/sqlite/0005_evidence_staging.sql");
const MIGRATION_V5_HASH: &str =
    "sha256:9e3f216a8d3a22174a093f5d9e35817ef7487abfd5408496bba3adda3670709f";
const MIGRATION_V6: &str = include_str!("../../../contracts/sqlite/0006_intent_staging.sql");
const MIGRATION_V6_HASH: &str =
    "sha256:03120c2d386fc5ebd9e678f9aca5e09224c60f6672e9ff4dc20628578c7049ef";
const MIGRATION_V7: &str = include_str!("../../../contracts/sqlite/0007_revocation_staging.sql");
const MIGRATION_V7_HASH: &str =
    "sha256:3614b841b0b9a623c8bbe0a6f1a199e64f1ee0ab0222d8738d8b49a1729c987e";
const MIGRATION_V8: &str = include_str!("../../../contracts/sqlite/0008_renewal_staging.sql");
const MIGRATION_V8_HASH: &str =
    "sha256:d7be03e49368f7a301ba0922092dd97efc7d68cdb7682e20fd224dc5a3da7b4e";
const SQLITE_VERSION: i32 = 3_054_001;
const SQLITE_SOURCE_ID: &str =
    "2026-10-16 14:45:20 555e07ef33f69a0957d24d8e555b702464a131d6f1607f4c3c1e4551e8e6ca76";
const MIN_SQLITE_VERSION: i32 = 3_053_001;
const MAX_SCHEMA_BYTES: usize = 1024 * 1024;

struct TrustedSchema {
    schema: Vec<Value>,
    transitions: Vec<Value>,
    digest: ContentDigest,
}

static TRUSTED_SCHEMA: OnceLock<Result<TrustedSchema>> = OnceLock::new();
static TRUSTED_STAGING_SCHEMA: OnceLock<Result<TrustedSchema>> = OnceLock::new();
static TRUSTED_MAPPING_SCHEMA: OnceLock<Result<TrustedSchema>> = OnceLock::new();
static TRUSTED_PIN_SCHEMA: OnceLock<Result<TrustedSchema>> = OnceLock::new();
static TRUSTED_EVIDENCE_SCHEMA: OnceLock<Result<TrustedSchema>> = OnceLock::new();
static TRUSTED_INTENT_SCHEMA: OnceLock<Result<TrustedSchema>> = OnceLock::new();
static TRUSTED_REVOCATION_SCHEMA: OnceLock<Result<TrustedSchema>> = OnceLock::new();
static TRUSTED_RENEWAL_SCHEMA: OnceLock<Result<TrustedSchema>> = OnceLock::new();

#[derive(Clone, Copy, PartialEq, Eq)]
pub(crate) enum StorageProfile {
    V1,
    StagingV2,
    MappingStagingV3,
    PinStagingV4,
    EvidenceStagingV5,
    IntentStagingV6,
    RevocationStagingV7,
    RenewalStagingV8,
}

impl StorageProfile {
    pub(crate) fn has_staging(self) -> bool {
        self != Self::V1
    }

    pub(crate) fn has_mapping(self) -> bool {
        matches!(
            self,
            Self::MappingStagingV3
                | Self::PinStagingV4
                | Self::EvidenceStagingV5
                | Self::IntentStagingV6
                | Self::RevocationStagingV7
                | Self::RenewalStagingV8
        )
    }

    pub(crate) fn has_pins(self) -> bool {
        matches!(
            self,
            Self::PinStagingV4
                | Self::EvidenceStagingV5
                | Self::IntentStagingV6
                | Self::RevocationStagingV7
                | Self::RenewalStagingV8
        )
    }

    pub(crate) fn has_evidence(self) -> bool {
        matches!(
            self,
            Self::EvidenceStagingV5
                | Self::IntentStagingV6
                | Self::RevocationStagingV7
                | Self::RenewalStagingV8
        )
    }

    pub(crate) fn has_intents(self) -> bool {
        matches!(
            self,
            Self::IntentStagingV6 | Self::RevocationStagingV7 | Self::RenewalStagingV8
        )
    }

    pub(crate) fn has_revocations(self) -> bool {
        matches!(self, Self::RevocationStagingV7 | Self::RenewalStagingV8)
    }

    pub(crate) fn has_renewals(self) -> bool {
        self == Self::RenewalStagingV8
    }

    fn version(self) -> i64 {
        match self {
            Self::V1 => 1,
            Self::StagingV2 => 2,
            Self::MappingStagingV3 => 3,
            Self::PinStagingV4 => 4,
            Self::EvidenceStagingV5 => 5,
            Self::IntentStagingV6 => 6,
            Self::RevocationStagingV7 => 7,
            Self::RenewalStagingV8 => 8,
        }
    }
}

pub(crate) fn initialize_staging(connection: &Connection) -> Result<()> {
    if hash(MIGRATION_V2.as_bytes()).as_str() != MIGRATION_V2_HASH {
        return Err(ErrorCode::SchemaMismatch.into());
    }
    connection.execute_batch(MIGRATION_V2)?;
    Ok(())
}

pub(crate) fn initialize_mapping(connection: &Connection) -> Result<()> {
    if hash(MIGRATION_V3.as_bytes()).as_str() != MIGRATION_V3_HASH {
        return Err(ErrorCode::SchemaMismatch.into());
    }
    connection.execute_batch(MIGRATION_V3)?;
    Ok(())
}

pub(crate) fn initialize_pins(connection: &Connection) -> Result<()> {
    if hash(MIGRATION_V4.as_bytes()).as_str() != MIGRATION_V4_HASH {
        return Err(ErrorCode::SchemaMismatch.into());
    }
    connection.execute_batch(MIGRATION_V4)?;
    Ok(())
}

pub(crate) fn initialize_evidence(connection: &Connection) -> Result<()> {
    if hash(MIGRATION_V5.as_bytes()).as_str() != MIGRATION_V5_HASH {
        return Err(ErrorCode::SchemaMismatch.into());
    }
    connection.execute_batch(MIGRATION_V5)?;
    Ok(())
}

pub(crate) fn initialize_intents(connection: &Connection) -> Result<()> {
    if hash(MIGRATION_V6.as_bytes()).as_str() != MIGRATION_V6_HASH {
        return Err(ErrorCode::SchemaMismatch.into());
    }
    connection.execute_batch(MIGRATION_V6)?;
    Ok(())
}

pub(crate) fn initialize_revocations(connection: &Connection) -> Result<()> {
    if hash(MIGRATION_V7.as_bytes()).as_str() != MIGRATION_V7_HASH {
        return Err(ErrorCode::SchemaMismatch.into());
    }
    connection.execute_batch(MIGRATION_V7)?;
    Ok(())
}

pub(crate) fn initialize_renewals(connection: &Connection) -> Result<()> {
    if hash(MIGRATION_V8.as_bytes()).as_str() != MIGRATION_V8_HASH {
        return Err(ErrorCode::SchemaMismatch.into());
    }
    connection.execute_batch(MIGRATION_V8)?;
    Ok(())
}

fn hash(bytes: &[u8]) -> ContentDigest {
    ContentDigest::from_sha256(Sha256::digest(bytes).into())
}

pub(crate) fn check_build() -> Result<()> {
    let version = rusqlite::version_number();
    if version < MIN_SQLITE_VERSION || version != SQLITE_VERSION {
        return Err(ErrorCode::UnsupportedSqlite.into());
    }
    if hash(MIGRATION.as_bytes()).as_str() != MIGRATION_HASH {
        return Err(ErrorCode::SchemaMismatch.into());
    }
    Ok(())
}

fn flags(readonly: bool) -> OpenFlags {
    let mode = if readonly {
        OpenFlags::SQLITE_OPEN_READ_ONLY
    } else {
        OpenFlags::SQLITE_OPEN_READ_WRITE
    };
    mode | OpenFlags::SQLITE_OPEN_NO_MUTEX
        | OpenFlags::SQLITE_OPEN_PRIVATE_CACHE
        | OpenFlags::SQLITE_OPEN_NOFOLLOW
        | OpenFlags::SQLITE_OPEN_EXRESCODE
}

pub(crate) fn open_writer(path: &Path) -> Result<Connection> {
    let connection = Connection::open_with_flags(path, flags(false))?;
    configure(&connection)?;
    if connection.is_readonly(rusqlite::MAIN_DB)? {
        return Err(ErrorCode::PermissionDenied.into());
    }
    Ok(connection)
}

pub(crate) fn open_reader(path: &Path) -> Result<Connection> {
    let connection = Connection::open_with_flags(path, flags(true))?;
    configure(&connection)?;
    if !connection.is_readonly(rusqlite::MAIN_DB)? {
        return Err(ErrorCode::PermissionDenied.into());
    }
    connection.pragma_update(None, "query_only", true)?;
    if pragma_integer(&connection, "query_only")? != 1 {
        return Err(ErrorCode::Sqlite.into());
    }
    Ok(connection)
}

/// All options here are connection-local. No journal/schema write is performed
/// while preparing a reader of an unknown database.
fn configure(connection: &Connection) -> Result<()> {
    connection.load_extension_disable()?;
    for (limit, value) in [
        (Limit::SQLITE_LIMIT_LENGTH, 2 * 1024 * 1024),
        (Limit::SQLITE_LIMIT_SQL_LENGTH, 1024 * 1024),
        (Limit::SQLITE_LIMIT_COLUMN, 128),
        (Limit::SQLITE_LIMIT_EXPR_DEPTH, 128),
        (Limit::SQLITE_LIMIT_COMPOUND_SELECT, 64),
        (Limit::SQLITE_LIMIT_VDBE_OP, 100_000),
        (Limit::SQLITE_LIMIT_FUNCTION_ARG, 64),
        (Limit::SQLITE_LIMIT_ATTACHED, 0),
        (Limit::SQLITE_LIMIT_LIKE_PATTERN_LENGTH, 4096),
        (Limit::SQLITE_LIMIT_VARIABLE_NUMBER, 64),
        (Limit::SQLITE_LIMIT_TRIGGER_DEPTH, 16),
        (Limit::SQLITE_LIMIT_WORKER_THREADS, 0),
        (Limit::SQLITE_LIMIT_PARSER_DEPTH, 1000),
        (Limit::SQLITE_LIMIT_SCHEMA, 512),
        (Limit::SQLITE_LIMIT_TRIGGER_STEPS, 64),
    ] {
        connection.set_limit(limit, value)?;
        if connection.limit(limit)? != value {
            return Err(ErrorCode::UnsupportedSqlite.into());
        }
    }
    for (option, value) in [
        (DbConfig::SQLITE_DBCONFIG_DEFENSIVE, true),
        (DbConfig::SQLITE_DBCONFIG_WRITABLE_SCHEMA, false),
        (DbConfig::SQLITE_DBCONFIG_TRUSTED_SCHEMA, false),
        (DbConfig::SQLITE_DBCONFIG_ENABLE_TRIGGER, true),
        (DbConfig::SQLITE_DBCONFIG_DQS_DML, false),
        (DbConfig::SQLITE_DBCONFIG_DQS_DDL, false),
        (DbConfig::SQLITE_DBCONFIG_ENABLE_VIEW, false),
    ] {
        if connection.set_db_config(option, value)? != value
            || connection.db_config(option)? != value
        {
            return Err(ErrorCode::Sqlite.into());
        }
    }
    connection.pragma_update(None, "foreign_keys", true)?;
    connection.pragma_update(None, "recursive_triggers", true)?;
    connection.pragma_update(None, "trusted_schema", false)?;
    connection.pragma_update(None, "writable_schema", false)?;
    connection.pragma_update(None, "synchronous", "FULL")?;
    connection.busy_timeout(Duration::from_millis(5000))?;
    check_settings(connection)?;
    // This is a constant negative probe, never a caller-selected extension.
    // A successful disable call plus SQL denial is the evidence available to
    // the safe wrapper; no unsupported claim of raw C-flag readback is made.
    match connection.query_row(
        "SELECT load_extension('gpgsignsystem-extension-disabled-probe')",
        [],
        |_| Ok(()),
    ) {
        Err(rusqlite::Error::SqliteFailure(_, Some(message))) if message == "not authorized" => {}
        _ => return Err(ErrorCode::Sqlite.into()),
    }
    let source_id: String =
        connection.query_row("SELECT sqlite_source_id()", [], |row| row.get(0))?;
    if source_id != SQLITE_SOURCE_ID {
        return Err(ErrorCode::UnsupportedSqlite.into());
    }
    Ok(())
}

/// A logical database-page bound avoids committing data that the next reopen
/// would reject for main-file size. This does not bound WAL, physical storage,
/// filesystem usage by other processes, or the duration of any I/O.
pub(crate) fn bound_writes(connection: &Connection) -> Result<()> {
    let page_size = u64::try_from(pragma_integer(connection, "page_size")?)
        .map_err(|_| ErrorCode::CorruptState)?;
    if !(512..=65536).contains(&page_size) || !page_size.is_power_of_two() {
        return Err(ErrorCode::CorruptState.into());
    }
    let maximum = i64::try_from(crate::filesystem::MAX_DATABASE_BYTES / page_size)
        .map_err(|_| ErrorCode::BudgetExceeded)?;
    connection.pragma_update(None, "max_page_count", maximum)?;
    if pragma_integer(connection, "max_page_count")? != maximum {
        return Err(ErrorCode::BudgetExceeded.into());
    }
    Ok(())
}

fn pragma_integer(connection: &Connection, name: &str) -> Result<i64> {
    // All callers supply fixed internal pragma names, never caller input.
    Ok(connection.pragma_query_value(None, name, |row| row.get(0))?)
}

fn check_settings(connection: &Connection) -> Result<()> {
    for (name, value) in [
        ("foreign_keys", 1),
        ("recursive_triggers", 1),
        ("trusted_schema", 0),
        ("writable_schema", 0),
        ("synchronous", 2),
        ("busy_timeout", 5000),
    ] {
        if pragma_integer(connection, name)? != value {
            return Err(ErrorCode::Sqlite.into());
        }
    }
    if !connection.db_config(DbConfig::SQLITE_DBCONFIG_DEFENSIVE)?
        || connection.db_config(DbConfig::SQLITE_DBCONFIG_WRITABLE_SCHEMA)?
        || connection.db_config(DbConfig::SQLITE_DBCONFIG_TRUSTED_SCHEMA)?
    {
        return Err(ErrorCode::Sqlite.into());
    }
    Ok(())
}

pub(crate) fn initialize(connection: &Connection) -> Result<()> {
    // Caller has already exclusively created an empty file. Never invoke this
    // against open(), even if its user_version happens to be zero.
    connection.execute_batch(MIGRATION)?;
    let mode: String = connection.pragma_query_value(None, "journal_mode", |row| row.get(0))?;
    if mode != "delete" {
        return Err(ErrorCode::CorruptState.into());
    }
    connection.pragma_update(None, "journal_mode", "WAL")?;
    if connection.pragma_query_value::<String, _>(None, "journal_mode", |row| row.get(0))? != "wal"
    {
        return Err(ErrorCode::Sqlite.into());
    }
    Ok(())
}

fn schema(connection: &Connection) -> Result<Vec<Value>> {
    let mut statement = connection
        .prepare("SELECT type,name,tbl_name,sql FROM sqlite_schema ORDER BY type,name")?;
    let mut rows = statement.query([])?;
    let mut result = Vec::new();
    let mut bytes = 0_usize;
    while let Some(row) = rows.next()? {
        if result.len() >= 512 {
            return Err(ErrorCode::BudgetExceeded.into());
        }
        let kind: String = row.get(0)?;
        let name: String = row.get(1)?;
        let table: String = row.get(2)?;
        let sql: Option<String> = row.get(3)?;
        bytes = bytes
            .checked_add(
                kind.len() + name.len() + table.len() + sql.as_ref().map_or(0, String::len),
            )
            .ok_or(ErrorCode::BudgetExceeded)?;
        if bytes > MAX_SCHEMA_BYTES {
            return Err(ErrorCode::BudgetExceeded.into());
        }
        result.push(json!([kind, name, table, sql]));
    }
    Ok(result)
}

fn transitions(connection: &Connection) -> Result<Vec<Value>> {
    let mut statement = connection
        .prepare("SELECT old_state,new_state FROM job_transition ORDER BY old_state,new_state")?;
    let mut rows = statement.query([])?;
    let mut result = Vec::new();
    while let Some(row) = rows.next()? {
        if result.len() >= 256 {
            return Err(ErrorCode::BudgetExceeded.into());
        }
        let old: String = row.get(0)?;
        let new: String = row.get(1)?;
        if old.len() > 100 || new.len() > 100 {
            return Err(ErrorCode::SchemaMismatch.into());
        }
        result.push(json!([old, new]));
    }
    Ok(result)
}

fn trusted_schema(profile: StorageProfile) -> Result<&'static TrustedSchema> {
    let cache = match profile {
        StorageProfile::V1 => &TRUSTED_SCHEMA,
        StorageProfile::StagingV2 => &TRUSTED_STAGING_SCHEMA,
        StorageProfile::MappingStagingV3 => &TRUSTED_MAPPING_SCHEMA,
        StorageProfile::PinStagingV4 => &TRUSTED_PIN_SCHEMA,
        StorageProfile::EvidenceStagingV5 => &TRUSTED_EVIDENCE_SCHEMA,
        StorageProfile::IntentStagingV6 => &TRUSTED_INTENT_SCHEMA,
        StorageProfile::RevocationStagingV7 => &TRUSTED_REVOCATION_SCHEMA,
        StorageProfile::RenewalStagingV8 => &TRUSTED_RENEWAL_SCHEMA,
    };
    cache
        .get_or_init(|| {
            check_build()?;
            let memory = Connection::open_in_memory()?;
            configure(&memory)?;
            memory.execute_batch(MIGRATION)?;
            if profile.has_staging() {
                initialize_staging(&memory)?;
            }
            if profile.has_mapping() {
                initialize_mapping(&memory)?;
            }
            if profile.has_pins() {
                initialize_pins(&memory)?;
            }
            if profile.has_evidence() {
                initialize_evidence(&memory)?;
            }
            if profile.has_intents() {
                initialize_intents(&memory)?;
            }
            if profile.has_revocations() {
                initialize_revocations(&memory)?;
            }
            if profile.has_renewals() {
                initialize_renewals(&memory)?;
            }
            let schema = schema(&memory)?;
            let digest = hash(
                &canonicalize(&Value::Array(schema.clone()))
                    .map_err(|_| ErrorCode::SchemaMismatch)?,
            );
            Ok(TrustedSchema {
                schema,
                transitions: transitions(&memory)?,
                digest,
            })
        })
        .as_ref()
        .map_err(|error| *error)
}

pub(crate) fn validate_database(
    connection: &Connection,
    profile: StorageProfile,
) -> Result<RuntimeReport> {
    check_build()?;
    check_settings(connection)?;
    if pragma_integer(connection, "user_version")? != profile.version() {
        return Err(ErrorCode::UnsupportedSchema.into());
    }
    let expected = trusted_schema(profile)?;
    if schema(connection)? != expected.schema {
        return Err(ErrorCode::SchemaMismatch.into());
    }
    let mut statement = connection.prepare(
        "SELECT version,contract_name,applied_at FROM schema_migration ORDER BY version LIMIT 9",
    )?;
    let mut rows = statement.query([])?;
    for version in 1..=profile.version() {
        let row = rows.next()?.ok_or(ErrorCode::SchemaMismatch)?;
        let contract: String = row.get(1)?;
        let expected_contract = match version {
            1 => "gpgsignsystem.storage.v1",
            2 => "gpgsignsystem.storage.v2-staging",
            3 => "gpgsignsystem.storage.v3-mapping-staging",
            4 => "gpgsignsystem.storage.v4-pin-staging",
            5 => "gpgsignsystem.storage.v5-evidence-staging",
            6 => "gpgsignsystem.storage.v6-intent-staging",
            7 => "gpgsignsystem.storage.v7-revocation-staging",
            8 => "gpgsignsystem.storage.v8-renewal-staging",
            _ => return Err(ErrorCode::SchemaMismatch.into()),
        };
        let applied =
            u64::try_from(row.get::<_, i64>(2)?).map_err(|_| ErrorCode::SchemaMismatch)?;
        if row.get::<_, i64>(0)? != version
            || contract != expected_contract
            || UtcSeconds::new(applied).is_err()
        {
            return Err(ErrorCode::SchemaMismatch.into());
        }
    }
    if rows.next()?.is_some() {
        return Err(ErrorCode::SchemaMismatch.into());
    }
    let mut integrity = connection.prepare("PRAGMA integrity_check(1)")?;
    let mut checks = integrity.query([])?;
    if checks
        .next()?
        .ok_or(ErrorCode::CorruptState)?
        .get::<_, String>(0)?
        != "ok"
        || checks.next()?.is_some()
    {
        return Err(ErrorCode::CorruptState.into());
    }
    if connection
        .prepare("PRAGMA foreign_key_check")?
        .query([])?
        .next()?
        .is_some()
    {
        return Err(ErrorCode::CorruptState.into());
    }
    if transitions(connection)? != expected.transitions {
        return Err(ErrorCode::SchemaMismatch.into());
    }
    validate_supported_tables(connection)?;
    let journal_mode: String =
        connection.pragma_query_value(None, "journal_mode", |row| row.get(0))?;
    if journal_mode != "wal" {
        return Err(ErrorCode::UnsupportedState.into());
    }
    let sqlite_source_id: String =
        connection.query_row("SELECT sqlite_source_id()", [], |row| row.get(0))?;
    if sqlite_source_id != SQLITE_SOURCE_ID {
        return Err(ErrorCode::UnsupportedSqlite.into());
    }
    Ok(RuntimeReport {
        storage_version: profile.version() as u32,
        staging_migration_digest: profile.has_staging().then(|| hash(MIGRATION_V2.as_bytes())),
        mapping_migration_digest: profile.has_mapping().then(|| hash(MIGRATION_V3.as_bytes())),
        pin_migration_digest: profile.has_pins().then(|| hash(MIGRATION_V4.as_bytes())),
        evidence_migration_digest: profile
            .has_evidence()
            .then(|| hash(MIGRATION_V5.as_bytes())),
        intent_migration_digest: profile.has_intents().then(|| hash(MIGRATION_V6.as_bytes())),
        revocation_migration_digest: profile
            .has_revocations()
            .then(|| hash(MIGRATION_V7.as_bytes())),
        renewal_migration_digest: profile
            .has_renewals()
            .then(|| hash(MIGRATION_V8.as_bytes())),
        sqlite_version: rusqlite::version().to_owned(),
        sqlite_source_id,
        migration_digest: hash(MIGRATION.as_bytes()),
        schema_digest: expected.digest.clone(),
        foreign_keys: pragma_integer(connection, "foreign_keys")? == 1,
        recursive_triggers: pragma_integer(connection, "recursive_triggers")? == 1,
        trusted_schema: pragma_integer(connection, "trusted_schema")? != 0,
        defensive: connection.db_config(DbConfig::SQLITE_DBCONFIG_DEFENSIVE)?,
        writable_schema: pragma_integer(connection, "writable_schema")? != 0,
        extension_loading: false,
        journal_mode,
        synchronous: u32::try_from(pragma_integer(connection, "synchronous")?)
            .map_err(|_| ErrorCode::Sqlite)?,
        busy_timeout_ms: u32::try_from(pragma_integer(connection, "busy_timeout")?)
            .map_err(|_| ErrorCode::Sqlite)?,
    })
}

pub(crate) fn validate_supported_tables(connection: &Connection) -> Result<()> {
    for table in [
        "repository",
        "remote_endpoint",
        "policy_revision",
        "branch_binding",
        "history_epoch",
        "signing_plan",
        "plan_revocation",
        "verification_record",
        "publication_plan",
        "approval_record",
        "approval_revocation",
        "signing_job",
        "operation_intent",
        "operation_observation",
        "operation_result",
        "destination_claim",
        "commit_mapping",
        "recovery_pin",
    ] {
        // This static list is part of the compiled supported profile, not a SQL API.
        let present: bool = connection.query_row(
            &format!("SELECT EXISTS(SELECT 1 FROM {table} LIMIT 1)"),
            [],
            |row| row.get(0),
        )?;
        if present {
            return Err(ErrorCode::UnsupportedState.into());
        }
    }
    Ok(())
}

impl From<gpgsign_contracts::ContractError> for StateError {
    fn from(_: gpgsign_contracts::ContractError) -> Self {
        ErrorCode::CorruptState.into()
    }
}
