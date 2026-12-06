use base64::{Engine as _, engine::general_purpose::STANDARD};
use gpgsign_contracts::{canonicalize, digest, parse_strict};
use gpgsign_domain::{
    AuditDigest, ConfigurationDigest, DigestDomain, IpcRequestDigest, OperationId, RowVersion,
    UtcSeconds,
};
use rusqlite::{Connection, Row, params, types::ValueRef};
use serde_json::{Value, json};

use crate::{
    ActorId, AuditCheckpoint, ControlSnapshot, ErrorCode, MutationReceipt, PauseRequest, Result,
    database,
};

pub(crate) const MAX_AUDIT_EVENTS: u64 = 100_000;
pub(crate) const MAX_AUDIT_BYTES: u64 = 64 * 1024 * 1024;
const MAX_PAYLOAD_BYTES: usize = 1024 * 1024;
const MAX_RESPONSE_BYTES: usize = 1024;
const PAUSE_EVENT: &str = "service.paused";

pub(crate) fn request_document(request: &PauseRequest) -> Value {
    json!({
        "method":"service.pause",
        "params":{"scope":"all","reason":request.reason()},
        "expected_state_revision":request.expected_revision().as_u64(),
    })
}

pub(crate) fn request_digest(request: &PauseRequest) -> Result<IpcRequestDigest> {
    Ok(IpcRequestDigest::from_content(digest(
        &request_document(request),
        DigestDomain::IpcRequest,
    )?))
}

fn response(operation: &OperationId, revision: RowVersion) -> Result<Vec<u8>> {
    Ok(canonicalize(&json!({
        "kind":"operation", "operation_id":operation.as_str(), "status":"completed",
        "resource_id":null, "job_id":null, "state_revision":revision.as_u64(),
    }))?)
}

fn payload(request: &PauseRequest, revision: RowVersion, digest: &IpcRequestDigest) -> Value {
    json!({
        "contract_version":1,
        "operation_id":request.operation_id().as_str(),
        "request":request_document(request),
        "request_digest":digest.as_str(),
        "state_revision":revision.as_u64(),
    })
}

fn event_hash(
    sequence: u64,
    actor: &ActorId,
    payload: &[u8],
    previous_hash: &AuditDigest,
    occurred_at: UtcSeconds,
) -> Result<AuditDigest> {
    Ok(AuditDigest::from_content(digest(
        &json!({
            "contract_version":1, "sequence":sequence, "event_type":PAUSE_EVENT,
            "actor_id":actor.as_str(), "job_id":null, "payload_b64":STANDARD.encode(payload),
            "previous_hash":previous_hash.as_str(), "occurred_at":occurred_at.as_u64(),
        }),
        DigestDomain::AuditEvent,
    )?))
}

fn text(row: &Row<'_>, column: usize, maximum: usize) -> Result<String> {
    match row.get_ref(column)? {
        ValueRef::Text(value) if value.len() <= maximum => Ok(std::str::from_utf8(value)
            .map_err(|_| ErrorCode::CorruptState)?
            .to_owned()),
        _ => Err(ErrorCode::CorruptState.into()),
    }
}

fn blob(row: &Row<'_>, column: usize, maximum: usize) -> Result<Vec<u8>> {
    match row.get_ref(column)? {
        ValueRef::Blob(value) if !value.is_empty() && value.len() <= maximum => Ok(value.to_vec()),
        _ => Err(ErrorCode::CorruptState.into()),
    }
}

fn integer(row: &Row<'_>, column: usize) -> Result<u64> {
    let number = row.get::<_, i64>(column)?;
    u64::try_from(number).map_err(|_| ErrorCode::CorruptState.into())
}

fn sql_integer(value: u64) -> Result<i64> {
    i64::try_from(value).map_err(|_| ErrorCode::CorruptState.into())
}

pub(crate) fn control(connection: &Connection) -> Result<ControlSnapshot> {
    let mut statement = connection.prepare("SELECT singleton_id,state_revision,paused,active_configuration_digest FROM daemon_control LIMIT 2")?;
    let mut rows = statement.query([])?;
    let row = rows.next()?.ok_or(ErrorCode::CorruptState)?;
    if integer(row, 0)? != 1 {
        return Err(ErrorCode::CorruptState.into());
    }
    let state_revision = RowVersion::new(integer(row, 1)?).map_err(|_| ErrorCode::CorruptState)?;
    let paused = match integer(row, 2)? {
        0 => false,
        1 => true,
        _ => return Err(ErrorCode::CorruptState.into()),
    };
    let active_configuration_digest = match row.get_ref(3)? {
        ValueRef::Null => None,
        _ => Some(
            ConfigurationDigest::parse(&text(row, 3, 71)?).map_err(|_| ErrorCode::CorruptState)?,
        ),
    };
    if rows.next()?.is_some() {
        return Err(ErrorCode::CorruptState.into());
    }
    if !paused || active_configuration_digest.is_some() {
        return Err(ErrorCode::UnsupportedState.into());
    }
    Ok(ControlSnapshot {
        state_revision,
        paused,
        active_configuration_digest,
    })
}

pub(crate) fn receipt(
    connection: &Connection,
    actor: &ActorId,
    operation_id: &OperationId,
) -> Result<Option<MutationReceipt>> {
    let mut statement = connection.prepare(
        "SELECT method,expected_state_revision,request_digest,canonical_response,created_at FROM ipc_mutation_request WHERE actor_id=?1 AND operation_id=?2")?;
    let mut rows = statement.query(params![actor.as_str(), operation_id.as_str()])?;
    let Some(row) = rows.next()? else {
        return Ok(None);
    };
    if text(row, 0, 120)? != "service.pause" {
        return Err(ErrorCode::UnsupportedState.into());
    }
    let expected = RowVersion::new(integer(row, 1)?).map_err(|_| ErrorCode::CorruptState)?;
    let revision = expected.next().map_err(|_| ErrorCode::CorruptState)?;
    let request_digest =
        IpcRequestDigest::parse(&text(row, 2, 71)?).map_err(|_| ErrorCode::CorruptState)?;
    let canonical_response = blob(row, 3, MAX_RESPONSE_BYTES)?;
    // Exact construction checks both schema and denormalized operation/revision
    // projections, without accepting Serde's alternate representations.
    if canonical_response != response(operation_id, revision)? {
        return Err(ErrorCode::CorruptState.into());
    }
    let created_at = UtcSeconds::new(integer(row, 4)?).map_err(|_| ErrorCode::CorruptState)?;
    Ok(Some(MutationReceipt {
        operation_id: operation_id.clone(),
        state_revision: revision,
        request_digest,
        canonical_response,
        created_at,
    }))
}

fn request_from_payload(value: &Value) -> Result<PauseRequest> {
    let operation = value
        .get("operation_id")
        .and_then(Value::as_str)
        .ok_or(ErrorCode::AuditMismatch)?;
    let operation_id = OperationId::parse(operation).map_err(|_| ErrorCode::AuditMismatch)?;
    let document = value.get("request").ok_or(ErrorCode::AuditMismatch)?;
    let expected = document
        .get("expected_state_revision")
        .and_then(Value::as_u64)
        .ok_or(ErrorCode::AuditMismatch)?;
    let expected_revision = RowVersion::new(expected).map_err(|_| ErrorCode::AuditMismatch)?;
    let reason = document
        .get("params")
        .and_then(|params| params.get("reason"))
        .and_then(Value::as_str)
        .ok_or(ErrorCode::AuditMismatch)?;
    PauseRequest::new(operation_id, expected_revision, reason)
        .map_err(|_| ErrorCode::AuditMismatch.into())
}

/// Stream the chain and validate the supported state projection. The caller's
/// checkpoint anchors a prefix, not an independently authenticated database.
pub(crate) fn verify(
    connection: &Connection,
    checkpoint: Option<&AuditCheckpoint>,
) -> Result<AuditCheckpoint> {
    database::validate_supported_tables(connection)?;
    let control = control(connection)?;
    let mut head = AuditCheckpoint::genesis();
    let mut checkpoint_seen = checkpoint.is_none_or(|anchor| anchor.sequence() == 0);
    let mut total_payload = 0_u64;
    let mut statement = connection.prepare(
        "SELECT sequence,event_type,actor_id,job_id,canonical_payload,previous_hash,event_hash,occurred_at FROM audit_event ORDER BY sequence")?;
    let mut rows = statement.query([])?;
    while let Some(row) = rows.next()? {
        if head.sequence() >= MAX_AUDIT_EVENTS {
            return Err(ErrorCode::BudgetExceeded.into());
        }
        let sequence = integer(row, 0)?;
        if sequence != head.sequence() + 1 {
            return Err(ErrorCode::AuditMismatch.into());
        }
        if text(row, 1, 120)? != PAUSE_EVENT {
            return Err(ErrorCode::UnsupportedState.into());
        }
        let actor = ActorId::new(&text(row, 2, 800)?).map_err(|_| ErrorCode::AuditMismatch)?;
        if !matches!(row.get_ref(3)?, ValueRef::Null) {
            return Err(ErrorCode::UnsupportedState.into());
        }
        let bytes = blob(row, 4, MAX_PAYLOAD_BYTES)?;
        total_payload = total_payload
            .checked_add(bytes.len() as u64)
            .ok_or(ErrorCode::BudgetExceeded)?;
        if total_payload > MAX_AUDIT_BYTES {
            return Err(ErrorCode::BudgetExceeded.into());
        }
        let previous =
            AuditDigest::parse(&text(row, 5, 71)?).map_err(|_| ErrorCode::AuditMismatch)?;
        let stored_hash =
            AuditDigest::parse(&text(row, 6, 71)?).map_err(|_| ErrorCode::AuditMismatch)?;
        let occurred_at =
            UtcSeconds::new(integer(row, 7)?).map_err(|_| ErrorCode::AuditMismatch)?;
        let value = parse_strict(&bytes).map_err(|_| ErrorCode::AuditMismatch)?;
        let request = request_from_payload(&value)?;
        let digest = request_digest(&request)?;
        let revision = request
            .expected_revision()
            .next()
            .map_err(|_| ErrorCode::AuditMismatch)?;
        if revision.as_u64() != sequence
            || canonicalize(&payload(&request, revision, &digest))? != bytes
            || previous != head.event_hash
            || event_hash(sequence, &actor, &bytes, &previous, occurred_at)? != stored_hash
        {
            return Err(ErrorCode::AuditMismatch.into());
        }
        let receipt =
            receipt(connection, &actor, request.operation_id())?.ok_or(ErrorCode::AuditMismatch)?;
        if receipt.state_revision != revision
            || receipt.request_digest != digest
            || receipt.created_at != occurred_at
        {
            return Err(ErrorCode::AuditMismatch.into());
        }
        if let Some(anchor) = checkpoint.filter(|anchor| anchor.sequence() == sequence) {
            if anchor.event_hash() != &stored_hash {
                return Err(ErrorCode::CheckpointMismatch.into());
            }
            checkpoint_seen = true;
        }
        head = AuditCheckpoint::new(sequence, stored_hash).map_err(|_| ErrorCode::AuditMismatch)?;
    }
    let receipts: i64 =
        connection.query_row("SELECT count(*) FROM ipc_mutation_request", [], |row| {
            row.get(0)
        })?;
    if receipts != sql_integer(head.sequence())?
        || control.state_revision.as_u64() != head.sequence()
    {
        return Err(ErrorCode::AuditMismatch.into());
    }
    if !checkpoint_seen {
        return Err(ErrorCode::CheckpointMismatch.into());
    }
    Ok(head)
}

pub(crate) fn append_pause(
    connection: &Connection,
    actor: &ActorId,
    request: &PauseRequest,
    now: UtcSeconds,
    revision: RowVersion,
    head: &AuditCheckpoint,
    request_digest: IpcRequestDigest,
) -> Result<MutationReceipt> {
    let canonical_response = response(request.operation_id(), revision)?;
    let canonical_payload = canonicalize(&payload(request, revision, &request_digest))?;
    let total: i64 = connection.query_row(
        "SELECT coalesce(sum(length(canonical_payload)),0) FROM audit_event",
        [],
        |row| row.get(0),
    )?;
    let total = u64::try_from(total).map_err(|_| ErrorCode::CorruptState)?;
    if total
        .checked_add(canonical_payload.len() as u64)
        .is_none_or(|bytes| bytes > MAX_AUDIT_BYTES)
    {
        return Err(ErrorCode::BudgetExceeded.into());
    }
    let sequence = head
        .sequence()
        .checked_add(1)
        .ok_or(ErrorCode::RevisionExhausted)?;
    let hash = event_hash(sequence, actor, &canonical_payload, head.event_hash(), now)?;
    let updated = connection.execute("UPDATE daemon_control SET paused=1,state_revision=?1 WHERE singleton_id=1 AND state_revision=?2",
        params![sql_integer(revision.as_u64())?,sql_integer(request.expected_revision().as_u64())?])?;
    if updated != 1 {
        return Err(ErrorCode::StaleRevision.into());
    }
    connection.execute("INSERT INTO ipc_mutation_request(actor_id,operation_id,method,expected_state_revision,request_digest,canonical_response,created_at) VALUES(?1,?2,'service.pause',?3,?4,?5,?6)",
        params![actor.as_str(),request.operation_id().as_str(),sql_integer(request.expected_revision().as_u64())?,request_digest.as_str(),&canonical_response,sql_integer(now.as_u64())?])?;
    connection.execute("INSERT INTO audit_event(sequence,event_type,actor_id,job_id,canonical_payload,previous_hash,event_hash,occurred_at) VALUES(?1,'service.paused',?2,NULL,?3,?4,?5,?6)",
        params![sql_integer(sequence)?,actor.as_str(),&canonical_payload,head.event_hash().as_str(),hash.as_str(),sql_integer(now.as_u64())?])?;
    Ok(MutationReceipt {
        operation_id: request.operation_id().clone(),
        state_revision: revision,
        request_digest,
        canonical_response,
        created_at: now,
    })
}

#[cfg(test)]
mod tests {
    use super::*;
    use rusqlite::TransactionBehavior;

    #[test]
    fn failed_final_audit_insert_rolls_back_control_and_receipt() {
        let directory = tempfile::tempdir().unwrap();
        let mut store = crate::StateStore::create(directory.path().join("state")).unwrap();
        // Internal fault injection is test-only. The public API cannot add SQL
        // or bypass schema admission. The failure happens after both writes.
        store.connection.execute_batch("CREATE TEMP TRIGGER injected_failure BEFORE INSERT ON main.audit_event BEGIN SELECT RAISE(ABORT,'synthetic failure'); END;").unwrap();
        let actor = ActorId::new("synthetic-test").unwrap();
        let request = PauseRequest::new(
            OperationId::parse("00000000-0000-0000-0000-000000000001").unwrap(),
            RowVersion::new(0).unwrap(),
            "test",
        )
        .unwrap();
        assert!(
            store
                .pause(&actor, &request, UtcSeconds::new(1).unwrap())
                .is_err()
        );
        assert_eq!(
            control(&store.connection)
                .unwrap()
                .state_revision()
                .as_u64(),
            0
        );
        assert!(
            receipt(&store.connection, &actor, request.operation_id())
                .unwrap()
                .is_none()
        );
        assert_eq!(
            verify(&store.connection, None).unwrap(),
            AuditCheckpoint::genesis()
        );
        // Ensure the failed mutation released its SQLite transaction too.
        store
            .connection
            .transaction_with_behavior(TransactionBehavior::Immediate)
            .unwrap()
            .rollback()
            .unwrap();
    }

    #[test]
    fn failed_commit_blocks_handle_until_fully_verified_reopen() {
        let directory = tempfile::tempdir().unwrap();
        let root = directory.path().join("state");
        let mut store = crate::StateStore::create(&root).unwrap();
        // The deferred FK allows all three durable writes to execute and fails
        // only at COMMIT. This models commit failure deterministically without
        // exposing hooks/SQL or claiming to simulate physical I/O/power loss.
        store.connection.execute_batch(
            "CREATE TEMP TABLE injected_parent(id INTEGER PRIMARY KEY);\n\
             CREATE TEMP TABLE injected_child(parent_id INTEGER REFERENCES injected_parent(id) DEFERRABLE INITIALLY DEFERRED);\n\
             CREATE TEMP TRIGGER injected_commit_failure AFTER INSERT ON main.audit_event\n\
             BEGIN INSERT INTO injected_child(parent_id) VALUES(1); END;"
        ).unwrap();
        let actor = ActorId::new("synthetic-test").unwrap();
        let request = PauseRequest::new(
            OperationId::parse("00000000-0000-0000-0000-000000000002").unwrap(),
            RowVersion::new(0).unwrap(),
            "test commit failure",
        )
        .unwrap();
        assert_eq!(
            store
                .pause(&actor, &request, UtcSeconds::new(1).unwrap())
                .unwrap_err()
                .code(),
            ErrorCode::RecoveryRequired
        );
        assert_eq!(
            store.control().unwrap_err().code(),
            ErrorCode::RecoveryRequired
        );
        assert_eq!(
            store
                .receipt(&actor, request.operation_id())
                .unwrap_err()
                .code(),
            ErrorCode::RecoveryRequired
        );
        assert_eq!(
            store.verify_audit(None).unwrap_err().code(),
            ErrorCode::RecoveryRequired
        );
        assert_eq!(
            store
                .pause(&actor, &request, UtcSeconds::new(2).unwrap())
                .unwrap_err()
                .code(),
            ErrorCode::RecoveryRequired
        );
        drop(store);
        let reopened = crate::StateStore::open(&root, Some(&AuditCheckpoint::genesis())).unwrap();
        assert_eq!(reopened.control().unwrap().state_revision().as_u64(), 0);
        assert!(
            reopened
                .receipt(&actor, request.operation_id())
                .unwrap()
                .is_none()
        );
        assert_eq!(
            reopened.verify_audit(None).unwrap(),
            AuditCheckpoint::genesis()
        );
    }
}
