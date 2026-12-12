//! Narrow, fail-closed client for the admitted Linux owner-control profile.
//! A successful hello is correlation, not independent human authentication.

use std::{
    collections::BTreeSet,
    fmt,
    os::unix::net::UnixStream,
    path::{Path, PathBuf},
    time::Instant,
};

use gpgsign_contracts::canonicalize;
use gpgsign_domain::{OperationId, RowVersion, UuidId};
use rustix::net::{AddressFamily, SocketAddrUnix, SocketFlags, SocketType};
use serde_json::{Value, json};

use super::{
    CONTROL_TIMEOUT, FileIdentity, HELLO_TIMEOUT, MAX_FRAME_BYTES, MAX_REQUESTS, SOCKET_NAME,
    exact_fields, owner_uid, peer_actor, random_id, read_frame, remaining, runtime_identity,
    socket_identity, text, uuid, write_frame,
};
use crate::{ErrorCode, PauseRequest, StateError};

type ClientResult<T> = std::result::Result<T, ControlClientError>;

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

    fn closes_session(self) -> bool {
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

#[derive(Clone, Copy)]
struct Endpoint {
    owner: u32,
    root_identity: FileIdentity,
    socket_identity: FileIdentity,
}

impl Endpoint {
    fn capture(root: &Path) -> ClientResult<Self> {
        let owner = owner_uid()?;
        let root_identity = runtime_identity(root, owner)?;
        let socket_identity = socket_identity(&root.join(SOCKET_NAME), owner)?;
        Ok(Self {
            owner,
            root_identity,
            socket_identity,
        })
    }

    fn verify(self, root: &Path, stream: &UnixStream) -> ClientResult<()> {
        if owner_uid()? != self.owner
            || runtime_identity(root, self.owner)? != self.root_identity
            || socket_identity(&root.join(SOCKET_NAME), self.owner)? != self.socket_identity
        {
            return Err(ControlClientError::Local(ErrorCode::UnsafePath));
        }
        peer_actor(stream, self.owner)?;
        Ok(())
    }
}

// A full UNIX listen backlog can otherwise block connect indefinitely.
// Linux's nonblocking UNIX connect either establishes the connection now
// or returns an error; this client deliberately does not wait/retry.
fn connect_now(path: &Path) -> ClientResult<UnixStream> {
    let address =
        SocketAddrUnix::new(path).map_err(|_| ControlClientError::Local(ErrorCode::UnsafePath))?;
    let socket = rustix::net::socket_with(
        AddressFamily::UNIX,
        SocketType::STREAM,
        SocketFlags::CLOEXEC | SocketFlags::NONBLOCK,
        None,
    )
    .map_err(|_| ControlClientError::Local(ErrorCode::Io))?;
    rustix::net::connect(&socket, &address).map_err(|error| {
        ControlClientError::Local(if error == rustix::io::Errno::AGAIN {
            ErrorCode::Busy
        } else {
            ErrorCode::Io
        })
    })?;
    let stream = UnixStream::from(socket);
    stream.set_nonblocking(false)?;
    Ok(stream)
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

fn response_kind<'a>(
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

fn remote_error(value: &Value) -> ClientResult<ControlRemoteError> {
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

fn hello_response(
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

enum Reply {
    Status,
    Operation {
        id: OperationId,
        expected: Option<RowVersion>,
    },
}

enum Checked {
    Status(ControlStatus),
    Operation(ControlReceipt),
}

impl Reply {
    fn mutating(&self) -> bool {
        matches!(
            self,
            Self::Operation {
                expected: Some(_),
                ..
            }
        )
    }

    fn check(&self, result: &Value) -> ClientResult<Checked> {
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

/// A single synchronous client connection to the Linux pause-only service.
/// The host must supply the trusted runtime path and independently obtained
/// expected instance ID. This check is not proof against same-UID compromise
/// or passed file descriptors. No request exposes arbitrary Git or signing.
pub struct OwnerControlClient {
    stream: Option<UnixStream>,
    root: PathBuf,
    endpoint: Endpoint,
    instance: UuidId,
    session: UuidId,
    seen: BTreeSet<UuidId>,
    requests: usize,
}

impl OwnerControlClient {
    pub fn connect(root: &Path, expected_instance: &UuidId) -> ClientResult<Self> {
        let endpoint = Endpoint::capture(root)?;
        let mut stream = connect_now(&root.join(SOCKET_NAME))?;
        endpoint.verify(root, &stream)?;
        let request = random_id()?;
        let deadline = Instant::now() + HELLO_TIMEOUT;
        write_frame(
            &mut stream,
            &json!({
                "version":1,"type":"request","request_id":request,"method":"hello",
                "params":{"client_name":"gpgsign-owner-control","client_version":env!("CARGO_PKG_VERSION")}
            }),
            deadline,
        )?;
        let reply = read_frame(&mut stream, deadline)?
            .ok_or(ControlClientError::InvalidResponse)?;
        endpoint.verify(root, &stream)?;
        let session = hello_response(&reply, &request, expected_instance)?;
        remaining(deadline)?;
        let mut seen = BTreeSet::new();
        seen.insert(request);
        Ok(Self {
            stream: Some(stream),
            root: root.to_path_buf(),
            endpoint,
            instance: expected_instance.clone(),
            session,
            seen,
            requests: 0,
        })
    }

    pub fn instance_id(&self) -> &UuidId {
        &self.instance
    }

    pub fn session_id(&self) -> &UuidId {
        &self.session
    }

    pub fn is_connected(&self) -> bool {
        self.stream.is_some()
    }

    /// Obtain a new operation identity from the OS RNG. A caller must retain
    /// it and the exact request before sending; no automatic replay occurs.
    pub fn new_operation_id() -> ClientResult<OperationId> {
        OperationId::parse(random_id()?.as_str())
            .map_err(|_| ControlClientError::Local(ErrorCode::Io))
    }

    pub fn status(&mut self) -> ClientResult<ControlStatus> {
        match self.exchange("status.get", json!({}), None, Reply::Status)? {
            Checked::Status(status) => Ok(status),
            Checked::Operation(_) => Err(ControlClientError::InvalidResponse),
        }
    }

    pub fn operation(&mut self, id: &OperationId) -> ClientResult<ControlReceipt> {
        match self.exchange(
            "operation.get",
            json!({"operation_id":id}),
            None,
            Reply::Operation {
                id: id.clone(),
                expected: None,
            },
        )? {
            Checked::Operation(receipt) => Ok(receipt),
            Checked::Status(_) => Err(ControlClientError::InvalidResponse),
        }
    }

    pub fn pause(&mut self, pause: &PauseRequest) -> ClientResult<ControlReceipt> {
        let expected = pause
            .expected_revision()
            .next()
            .map_err(|_| ControlClientError::Local(ErrorCode::RevisionExhausted))?;
        match self.exchange(
            "service.pause",
            json!({"scope":"all","reason":pause.reason()}),
            Some(pause),
            Reply::Operation {
                id: pause.operation_id().clone(),
                expected: Some(expected),
            },
        )? {
            Checked::Operation(receipt) => Ok(receipt),
            Checked::Status(_) => Err(ControlClientError::OutcomeUnknown),
        }
    }

    fn exchange(
        &mut self,
        method: &str,
        params: Value,
        pause: Option<&PauseRequest>,
        expected: Reply,
    ) -> ClientResult<Checked> {
        if self.requests >= MAX_REQUESTS {
            self.stream = None;
            return Err(ControlClientError::Local(ErrorCode::BudgetExceeded));
        }
        let request = random_id()?;
        if !self.seen.insert(request.clone()) {
            self.stream = None;
            return Err(ControlClientError::Local(ErrorCode::Io));
        }
        let mut body = json!({
            "version":1,"type":"request","request_id":request,"session_id":self.session,
            "method":method,"params":params,
        });
        if let Some(pause) = pause {
            body["operation_id"] = json!(pause.operation_id());
            body["expected_state_revision"] = json!(pause.expected_revision());
        }
        if canonicalize(&body)
            .map_err(|_| ControlClientError::Local(ErrorCode::InvalidInput))?
            .len()
            > MAX_FRAME_BYTES
        {
            // Reject before taking the connection or writing a single byte.
            self.seen.remove(&request);
            return Err(ControlClientError::Local(ErrorCode::BudgetExceeded));
        }
        let mut stream = self
            .stream
            .take()
            .ok_or(ControlClientError::Local(ErrorCode::UnsupportedState))?;
        self.endpoint.verify(&self.root, &stream)?;
        self.requests += 1;
        let deadline = Instant::now() + CONTROL_TIMEOUT;
        let result = (|| {
            write_frame(&mut stream, &body, deadline)?;
            let response =
                read_frame(&mut stream, deadline)?.ok_or(ControlClientError::InvalidResponse)?;
            self.endpoint.verify(&self.root, &stream)?;
            if response_kind(&response, &request, Some(&self.session))? == "error" {
                let error = remote_error(&response)?;
                remaining(deadline)?;
                return Err(ControlClientError::Remote(error));
            }
            let checked = expected.check(&response["result"])?;
            remaining(deadline)?;
            Ok(checked)
        })();
        match result {
            Ok(checked) => {
                self.stream = Some(stream);
                Ok(checked)
            }
            Err(ControlClientError::Remote(code)) if !code.closes_session() => {
                self.stream = Some(stream);
                Err(ControlClientError::Remote(code))
            }
            Err(_) if expected.mutating() => Err(ControlClientError::OutcomeUnknown),
            Err(error) => Err(error),
        }
    }
}
