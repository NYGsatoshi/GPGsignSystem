//! Transport-neutral response validation for the narrow pause-only profile.
//! These projections establish representation and correlation, not identity,
//! authorization, human consent, a signature, or an independently verified
//! durable database receipt.

use std::fmt;

use gpgsign_domain::{OperationId, RowVersion, UuidId};
use serde_json::Value;

use crate::control_wire::{MAX_FRAME_BYTES, exact_fields, text, uuid};
use crate::{ErrorCode, StateError};

pub(crate) type ClientResult<T> = std::result::Result<T, ControlClientError>;

/// The narrow server's bounded error vocabulary. No remote prose is retained.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum ControlRemoteError {
    StaleRevision,
    IdempotencyConflict,
    NotFound,
    InvalidRequest,
    Forbidden,
    Busy,
    BudgetExceeded,
    RecoveryRequired,
    InternalError,
    UnsupportedVersion,
}

impl ControlRemoteError {
    fn parse(code: &str) -> Option<Self> {
        Some(match code {
            "STALE_REVISION" => Self::StaleRevision,
            "IDEMPOTENCY_CONFLICT" => Self::IdempotencyConflict,
            "NOT_FOUND" => Self::NotFound,
            "INVALID_REQUEST" => Self::InvalidRequest,
            "FORBIDDEN" => Self::Forbidden,
            "BUSY" => Self::Busy,
            "BUDGET_EXCEEDED" => Self::BudgetExceeded,
            "RECOVERY_REQUIRED" => Self::RecoveryRequired,
            "INTERNAL_ERROR" => Self::InternalError,
            "UNSUPPORTED_VERSION" => Self::UnsupportedVersion,
            _ => return None,
        })
    }

    pub(crate) fn closes_session(self) -> bool {
        matches!(
            self,
            Self::RecoveryRequired | Self::InternalError | Self::UnsupportedVersion
        )
    }
}

/// Local and protocol failures close the connection once an exchange begins.
/// An uncertain pause must be reconciled by operation ID; never invent a new
/// operation ID just because the response was lost.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum ControlClientError {
    Local(ErrorCode),
    InvalidResponse,
    Remote(ControlRemoteError),
    OutcomeUnknown,
}

impl From<StateError> for ControlClientError {
    fn from(error: StateError) -> Self {
        Self::Local(error.code())
    }
}

impl From<std::io::Error> for ControlClientError {
    fn from(error: std::io::Error) -> Self {
        StateError::from(error).into()
    }
}

impl fmt::Display for ControlClientError {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Local(code) => formatter.write_str(code.as_str()),
            Self::InvalidResponse => formatter.write_str("INVALID_CONTROL_RESPONSE"),
            Self::Remote(code) => write!(formatter, "CONTROL_REMOTE_{code:?}"),
            Self::OutcomeUnknown => formatter.write_str("CONTROL_OUTCOME_UNKNOWN"),
        }
    }
}

impl std::error::Error for ControlClientError {}

/// Paused-only status, not a statement of signing or publication readiness.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ControlStatus {
    state_revision: RowVersion,
}

impl ControlStatus {
    pub fn state_revision(&self) -> RowVersion {
        self.state_revision
    }
}

/// Correlated operation result. This is not a database receipt, signature,
/// authentication token, approval record or proof of current global state.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ControlReceipt {
    operation_id: OperationId,
    state_revision: RowVersion,
}

impl ControlReceipt {
    pub fn operation_id(&self) -> &OperationId {
        &self.operation_id
    }

    pub fn state_revision(&self) -> RowVersion {
        self.state_revision
    }
}

fn fields(value: &Value, expected: &[&str]) -> ClientResult<()> {
    exact_fields(value, expected).map_err(|_| ControlClientError::InvalidResponse)
}

fn checked_uuid(value: &Value, field: &str) -> ClientResult<UuidId> {
    uuid(value, field).map_err(|_| ControlClientError::InvalidResponse)
}

fn revision(value: &Value) -> ClientResult<RowVersion> {
    RowVersion::new(
        value["state_revision"]
            .as_u64()
            .ok_or(ControlClientError::InvalidResponse)?,
    )
    .map_err(|_| ControlClientError::InvalidResponse)
}

pub(crate) fn response_kind<'a>(
    value: &'a Value,
    request: &UuidId,
    session: Option<&UuidId>,
) -> ClientResult<&'a str> {
    if value["version"].as_u64() != Some(1) || checked_uuid(value, "request_id")? != *request {
        return Err(ControlClientError::InvalidResponse);
    }
    let kind = text(value, "type").map_err(|_| ControlClientError::InvalidResponse)?;
    match kind {
        "success" => fields(
            value,
            &["version", "type", "request_id", "session_id", "result"],
        )?,
        "error" => fields(
            value,
            &["version", "type", "request_id", "session_id", "error"],
        )?,
        _ => return Err(ControlClientError::InvalidResponse),
    }
    if let Some(expected) = session {
        if checked_uuid(value, "session_id")? != *expected {
            return Err(ControlClientError::InvalidResponse);
        }
    } else if kind == "error" && !value["session_id"].is_null() {
        return Err(ControlClientError::InvalidResponse);
    }
    Ok(kind)
}

pub(crate) fn remote_error(value: &Value) -> ClientResult<ControlRemoteError> {
    let error = &value["error"];
    fields(
        error,
        &[
            "code",
            "message",
            "retryable",
            "resource_id",
            "state_revision",
        ],
    )?;
    let code = ControlRemoteError::parse(
        text(error, "code").map_err(|_| ControlClientError::InvalidResponse)?,
    )
    .ok_or(ControlClientError::InvalidResponse)?;
    // The pause-only server always returns null resources and no free-form
    // diagnostics. Do not interpret a conflicting error as a known rejection.
    if error["message"]
        .as_str()
        .is_none_or(|message| message.chars().count() > 512)
        || error["retryable"].as_bool() != Some(code == ControlRemoteError::Busy)
        || !error["resource_id"].is_null()
        || !error["state_revision"].is_null()
    {
        return Err(ControlClientError::InvalidResponse);
    }
    Ok(code)
}

pub(crate) fn hello_response(
    value: &Value,
    request: &UuidId,
    expected_instance: &UuidId,
) -> ClientResult<UuidId> {
    if response_kind(value, request, None)? != "success" {
        return Err(ControlClientError::Remote(remote_error(value)?));
    }
    let session = checked_uuid(value, "session_id")?;
    let result = &value["result"];
    fields(
        result,
        &[
            "kind",
            "session_id",
            "instance_id",
            "protocol_version",
            "max_frame_bytes",
            "manual_authorization_boundary",
        ],
    )?;
    if result["kind"].as_str() != Some("hello")
        || checked_uuid(result, "session_id")? != session
        || checked_uuid(result, "instance_id")? != *expected_instance
        || session == *expected_instance
        || result["protocol_version"].as_u64() != Some(1)
        || result["max_frame_bytes"].as_u64() != Some(MAX_FRAME_BYTES as u64)
        || result["manual_authorization_boundary"].as_str() != Some("trusted_user_session")
    {
        return Err(ControlClientError::InvalidResponse);
    }
    Ok(session)
}

pub(crate) enum Reply {
    Status,
    Operation {
        id: OperationId,
        expected: Option<RowVersion>,
    },
}

pub(crate) enum Checked {
    Status(ControlStatus),
    Operation(ControlReceipt),
}

impl Reply {
    pub(crate) fn mutating(&self) -> bool {
        matches!(
            self,
            Self::Operation {
                expected: Some(_),
                ..
            }
        )
    }

    pub(crate) fn check(&self, result: &Value) -> ClientResult<Checked> {
        match self {
            Self::Status => {
                fields(
                    result,
                    &[
                        "kind",
                        "worker_state",
                        "state_revision",
                        "pending_jobs",
                        "signed_commits",
                    ],
                )?;
                if result["kind"].as_str() != Some("status")
                    || result["worker_state"].as_str() != Some("paused")
                    || result["pending_jobs"].as_u64() != Some(0)
                    || result["signed_commits"].as_u64() != Some(0)
                {
                    return Err(ControlClientError::InvalidResponse);
                }
                Ok(Checked::Status(ControlStatus {
                    state_revision: revision(result)?,
                }))
            }
            Self::Operation { id, expected } => {
                fields(
                    result,
                    &[
                        "kind",
                        "operation_id",
                        "status",
                        "resource_id",
                        "job_id",
                        "state_revision",
                    ],
                )?;
                let actual = revision(result)?;
                if result["kind"].as_str() != Some("operation")
                    || result["operation_id"].as_str() != Some(id.as_str())
                    || result["status"].as_str() != Some("completed")
                    || !result["resource_id"].is_null()
                    || !result["job_id"].is_null()
                    || actual.as_u64() == 0
                    || expected.is_some_and(|required| required != actual)
                {
                    return Err(ControlClientError::InvalidResponse);
                }
                Ok(Checked::Operation(ControlReceipt {
                    operation_id: id.clone(),
                    state_revision: actual,
                }))
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::json;

    fn id(n: u32) -> UuidId {
        UuidId::parse(&format!("00000000-0000-4000-8000-{n:012}")).unwrap()
    }

    fn success(result: Value) -> Value {
        json!({
            "version":1,"type":"success","request_id":id(1),"session_id":id(2),
            "result":result
        })
    }

    #[test]
    fn portable_reply_hello_checks_every_identity_and_profile() {
        let reply = success(json!({
            "kind":"hello","session_id":id(2),"instance_id":id(3),
            "protocol_version":1,"max_frame_bytes":MAX_FRAME_BYTES,
            "manual_authorization_boundary":"trusted_user_session"
        }));
        assert_eq!(hello_response(&reply, &id(1), &id(3)).unwrap(), id(2));
        assert!(hello_response(&reply, &id(9), &id(3)).is_err());
        assert!(hello_response(&reply, &id(1), &id(9)).is_err());
        assert!(response_kind(&reply, &id(1), Some(&id(9))).is_err());

        for (field, replacement) in [
            ("kind", json!("status")),
            ("session_id", json!(id(9))),
            ("instance_id", json!(id(2))),
            ("protocol_version", json!(2)),
            ("max_frame_bytes", json!(4097)),
            ("manual_authorization_boundary", json!("untrusted")),
            ("actor_id", json!("forged")),
        ] {
            let mut changed = reply.clone();
            changed["result"][field] = replacement;
            assert!(hello_response(&changed, &id(1), &id(3)).is_err());
        }
        let mut changed = reply.clone();
        changed["version"] = json!(2);
        assert!(hello_response(&changed, &id(1), &id(3)).is_err());
        let mut changed = reply.clone();
        changed["unexpected"] = json!(true);
        assert!(hello_response(&changed, &id(1), &id(3)).is_err());
    }

    #[test]
    fn portable_reply_status_and_receipts_are_closed_and_exact() {
        let status = json!({
            "kind":"status","worker_state":"paused","state_revision":7,
            "pending_jobs":0,"signed_commits":0
        });
        assert!(!Reply::Status.mutating());
        match Reply::Status.check(&status).unwrap() {
            Checked::Status(value) => assert_eq!(value.state_revision().as_u64(), 7),
            Checked::Operation(_) => panic!("unexpected operation projection"),
        }
        for (field, replacement) in [
            ("worker_state", json!("running")),
            ("pending_jobs", json!(1)),
            ("signed_commits", json!(1)),
            ("state_revision", json!(-1)),
            ("signing_authorized", json!(true)),
        ] {
            let mut changed = status.clone();
            changed[field] = replacement;
            assert!(Reply::Status.check(&changed).is_err());
        }

        let operation = OperationId::parse(id(4).as_str()).unwrap();
        let reply = Reply::Operation {
            id: operation.clone(),
            expected: Some(RowVersion::new(8).unwrap()),
        };
        assert!(reply.mutating());
        let lookup = Reply::Operation {
            id: operation.clone(),
            expected: None,
        };
        assert!(!lookup.mutating());
        let result = json!({
            "kind":"operation","operation_id":operation,"status":"completed",
            "resource_id":null,"job_id":null,"state_revision":8
        });
        for expected in [&reply, &lookup] {
            match expected.check(&result).unwrap() {
                Checked::Operation(value) => {
                    assert_eq!(value.operation_id(), &operation);
                    assert_eq!(value.state_revision().as_u64(), 8);
                }
                Checked::Status(_) => panic!("unexpected status projection"),
            }
        }
        let mut earlier = result.clone();
        earlier["state_revision"] = json!(7);
        assert!(reply.check(&earlier).is_err());
        assert!(lookup.check(&earlier).is_ok());
        for (field, replacement) in [
            ("kind", json!("status")),
            ("operation_id", json!(id(9))),
            ("status", json!("pending")),
            ("resource_id", json!(id(9))),
            ("job_id", json!(id(9))),
            ("state_revision", json!(0)),
            ("authorized", json!(true)),
        ] {
            let mut changed = result.clone();
            changed[field] = replacement;
            assert!(reply.check(&changed).is_err());
            assert!(lookup.check(&changed).is_err());
        }
    }

    #[test]
    fn portable_reply_error_vocabulary_and_retry_flags_are_exact() {
        for (code, closes) in [
            ("STALE_REVISION", false),
            ("IDEMPOTENCY_CONFLICT", false),
            ("NOT_FOUND", false),
            ("INVALID_REQUEST", false),
            ("FORBIDDEN", false),
            ("BUSY", false),
            ("BUDGET_EXCEEDED", false),
            ("RECOVERY_REQUIRED", true),
            ("INTERNAL_ERROR", true),
            ("UNSUPPORTED_VERSION", true),
        ] {
            let reply = json!({
                "version":1,"type":"error","request_id":id(1),"session_id":id(2),
                "error":{"code":code,"message":code,"retryable":code == "BUSY",
                    "resource_id":null,"state_revision":null}
            });
            assert_eq!(
                response_kind(&reply, &id(1), Some(&id(2))).unwrap(),
                "error"
            );
            assert_eq!(remote_error(&reply).unwrap().closes_session(), closes);
            let mut changed = reply.clone();
            changed["error"]["retryable"] = json!(code != "BUSY");
            assert!(remote_error(&changed).is_err());
            let mut changed = reply.clone();
            changed["error"]["code"] = json!("UNKNOWN");
            assert!(remote_error(&changed).is_err());
            let mut changed = reply.clone();
            changed["error"]["message"] = json!("x".repeat(513));
            assert!(remote_error(&changed).is_err());
            let mut changed = reply.clone();
            changed["error"]["state_revision"] = json!(1);
            assert!(remote_error(&changed).is_err());
            let mut changed = reply.clone();
            changed["error"]["resource_id"] = json!(id(9));
            assert!(remote_error(&changed).is_err());
            assert!(hello_response(&reply, &id(1), &id(3)).is_err());
            let mut hello_error = reply;
            hello_error["session_id"] = Value::Null;
            assert_eq!(
                hello_response(&hello_error, &id(1), &id(3)).unwrap_err(),
                ControlClientError::Remote(ControlRemoteError::parse(code).unwrap())
            );
        }
        assert_eq!(
            ControlClientError::OutcomeUnknown.to_string(),
            "CONTROL_OUTCOME_UNKNOWN"
        );
    }
}
