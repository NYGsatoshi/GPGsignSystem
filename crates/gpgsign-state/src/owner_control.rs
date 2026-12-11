//! Linux-only owner-session control transport. Only hello, status, pause and
//! receipt lookup are admitted. No activation, resume, approval or signing.

mod client;
pub use client::{
    ControlClientError, ControlReceipt, ControlRemoteError, ControlStatus, OwnerControlClient,
};

use std::{
    collections::BTreeSet,
    fs,
    io::{self, Read, Write},
    os::unix::{
        fs::{FileTypeExt, MetadataExt, PermissionsExt},
        net::{UnixListener, UnixStream},
    },
    path::{Path, PathBuf},
    time::{Duration, Instant, SystemTime, UNIX_EPOCH},
};

use gpgsign_contracts::{canonicalize, parse_strict};
use gpgsign_domain::{OperationId, RowVersion, UtcSeconds, UuidId};
use serde_json::{Value, json};

use crate::{ActorId, ErrorCode, PauseRequest, Result, StateError, StateStore, filesystem};

pub const SOCKET_NAME: &str = "control.sock";
pub const MAX_FRAME_BYTES: usize = 4096;
const MAX_REQUESTS: usize = 64;
const MAX_SESSIONS: usize = 4096;
const HELLO_TIMEOUT: Duration = Duration::from_secs(10);
const IDLE_TIMEOUT: Duration = Duration::from_secs(10);
const FRAME_TIMEOUT: Duration = Duration::from_secs(5);
const WRITE_TIMEOUT: Duration = Duration::from_secs(5);
const CONTROL_TIMEOUT: Duration = Duration::from_secs(30);

#[derive(Clone, Copy, PartialEq, Eq)]
struct FileIdentity {
    device: u64,
    inode: u64,
}

impl FileIdentity {
    fn of(metadata: &fs::Metadata) -> Self {
        Self {
            device: metadata.dev(),
            inode: metadata.ino(),
        }
    }
}

fn owner_uid() -> Result<u32> {
    let effective = rustix::process::geteuid().as_raw();
    if effective != rustix::process::getuid().as_raw() {
        return Err(ErrorCode::PermissionDenied.into());
    }
    Ok(effective)
}

fn runtime_identity(root: &Path, owner: u32) -> Result<FileIdentity> {
    filesystem::validate_spelling(root)?;
    filesystem::check_ancestors(root)?;
    // A root-owned sticky ancestor (e.g. /tmp) is permitted; a writable
    // non-sticky or foreign-owned ancestor is not. The runtime directory
    // itself must be exact 0700 and must not be a symlink.
    for ancestor in root.ancestors() {
        let metadata = fs::symlink_metadata(ancestor)?;
        if metadata.mode() & 0o022 != 0 && !(metadata.uid() == 0 && metadata.mode() & 0o1000 != 0) {
            return Err(ErrorCode::PermissionDenied.into());
        }
    }
    let metadata = fs::symlink_metadata(root)?;
    if !metadata.is_dir() || metadata.uid() != owner || metadata.mode() & 0o7777 != 0o700 {
        return Err(ErrorCode::UnsafePath.into());
    }
    Ok(FileIdentity::of(&metadata))
}

fn socket_identity(path: &Path, owner: u32) -> Result<FileIdentity> {
    let metadata = fs::symlink_metadata(path)?;
    if !metadata.file_type().is_socket()
        || metadata.uid() != owner
        || metadata.mode() & 0o7777 != 0o600
        || metadata.nlink() != 1
    {
        return Err(ErrorCode::UnsafePath.into());
    }
    Ok(FileIdentity::of(&metadata))
}

fn peer_actor(stream: &UnixStream, owner: u32) -> Result<ActorId> {
    let credentials =
        rustix::net::sockopt::socket_peercred(stream).map_err(|_| ErrorCode::PermissionDenied)?;
    if credentials.uid.as_raw() != owner {
        return Err(ErrorCode::PermissionDenied.into());
    }
    // Never use client metadata, a request's claimed actor, or its PID.
    ActorId::new(&format!("unix-uid:{owner}"))
}

fn random_id() -> Result<UuidId> {
    let mut bytes = [0_u8; 16];
    getrandom::fill(&mut bytes).map_err(|_| ErrorCode::Io)?;
    bytes[6] = (bytes[6] & 0x0f) | 0x40;
    bytes[8] = (bytes[8] & 0x3f) | 0x80;
    let mut text = String::with_capacity(36);
    use std::fmt::Write as _;
    for (index, byte) in bytes.iter().enumerate() {
        if matches!(index, 4 | 6 | 8 | 10) {
            text.push('-');
        }
        write!(&mut text, "{byte:02x}").map_err(|_| ErrorCode::Io)?;
    }
    UuidId::parse(&text).map_err(|_| ErrorCode::Io.into())
}

fn clock() -> Result<UtcSeconds> {
    let seconds = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map_err(|_| ErrorCode::UnsupportedState)?
        .as_secs();
    UtcSeconds::new(seconds).map_err(|_| ErrorCode::UnsupportedState.into())
}

fn remaining(deadline: Instant) -> Result<Duration> {
    let left = deadline.saturating_duration_since(Instant::now());
    if left.is_zero() {
        return Err(ErrorCode::Io.into());
    }
    Ok(left)
}

fn read_some(stream: &mut UnixStream, bytes: &mut [u8], deadline: Instant) -> Result<usize> {
    loop {
        stream.set_read_timeout(Some(remaining(deadline)?))?;
        match stream.read(bytes) {
            Ok(count) => {
                remaining(deadline)?;
                return Ok(count);
            }
            Err(error) if error.kind() == io::ErrorKind::Interrupted => {}
            Err(error) => return Err(error.into()),
        }
    }
}

fn read_exact_until(
    stream: &mut UnixStream,
    mut bytes: &mut [u8],
    deadline: Instant,
) -> Result<()> {
    while !bytes.is_empty() {
        let count = read_some(stream, bytes, deadline)?;
        if count == 0 {
            return Err(ErrorCode::InvalidInput.into());
        }
        bytes = &mut bytes[count..];
    }
    Ok(())
}

fn read_frame(stream: &mut UnixStream, start_deadline: Instant) -> Result<Option<Value>> {
    let mut header = [0; 4];
    if read_some(stream, &mut header[..1], start_deadline)? == 0 {
        return Ok(None);
    }
    // Bound the whole frame, not just each read. Fragmented frames cannot
    // keep resetting the deadline. The first frame also obeys hello's cap.
    let deadline = start_deadline.min(Instant::now() + FRAME_TIMEOUT);
    read_exact_until(stream, &mut header[1..], deadline)?;
    let length = u32::from_be_bytes(header) as usize;
    if !(1..=MAX_FRAME_BYTES).contains(&length) {
        return Err(ErrorCode::BudgetExceeded.into());
    }
    let mut body = vec![0; length];
    read_exact_until(stream, &mut body, deadline)?;
    let value = parse_strict(&body).map_err(|_| ErrorCode::InvalidInput)?;
    if !value.is_object() {
        return Err(ErrorCode::InvalidInput.into());
    }
    Ok(Some(value))
}

fn write_frame(stream: &mut UnixStream, value: &Value) -> Result<()> {
    let body = canonicalize(value)?;
    if !(1..=MAX_FRAME_BYTES).contains(&body.len()) {
        return Err(ErrorCode::BudgetExceeded.into());
    }
    let mut frame = Vec::with_capacity(4 + body.len());
    frame.extend_from_slice(&(body.len() as u32).to_be_bytes());
    frame.extend_from_slice(&body);
    let deadline = Instant::now() + WRITE_TIMEOUT;
    let mut pending = frame.as_slice();
    while !pending.is_empty() {
        stream.set_write_timeout(Some(remaining(deadline)?))?;
        match stream.write(pending) {
            Ok(0) => return Err(ErrorCode::Io.into()),
            Ok(count) => pending = &pending[count..],
            Err(error) if error.kind() == io::ErrorKind::Interrupted => {}
            Err(error) => return Err(error.into()),
        }
    }
    remaining(deadline)?;
    Ok(())
}

fn exact_fields(value: &Value, fields: &[&str]) -> Result<()> {
    let object = value.as_object().ok_or(ErrorCode::InvalidInput)?;
    if object.len() != fields.len() || fields.iter().any(|name| !object.contains_key(*name)) {
        return Err(ErrorCode::InvalidInput.into());
    }
    Ok(())
}

fn text<'a>(value: &'a Value, name: &str) -> Result<&'a str> {
    value[name].as_str().ok_or(ErrorCode::InvalidInput.into())
}

fn uuid(value: &Value, name: &str) -> Result<UuidId> {
    UuidId::parse(text(value, name)?).map_err(|_| ErrorCode::InvalidInput.into())
}

fn display_metadata(value: &Value, name: &str) -> Result<()> {
    if !(1..=64).contains(&text(value, name)?.chars().count()) {
        return Err(ErrorCode::InvalidInput.into());
    }
    Ok(())
}

fn request_id(value: &Value) -> Result<UuidId> {
    if value["type"].as_str() != Some("request") {
        return Err(ErrorCode::InvalidInput.into());
    }
    uuid(value, "request_id")
}

fn success(request: &UuidId, session: &UuidId, result: Value) -> Value {
    json!({"version":1,"type":"success","request_id":request,"session_id":session,"result":result})
}

fn failure(request: &UuidId, session: Option<&UuidId>, code: &str, retryable: bool) -> Value {
    // Never echo source text, parser errors, paths or database details.
    json!({
        "version":1,"type":"error","request_id":request,"session_id":session,
        "error":{"code":code,"message":code,"retryable":retryable,"resource_id":null,"state_revision":null}
    })
}

fn state_error(error: StateError) -> (&'static str, bool) {
    match error.code() {
        ErrorCode::StaleRevision => ("STALE_REVISION", false),
        ErrorCode::IdempotencyConflict => ("IDEMPOTENCY_CONFLICT", false),
        ErrorCode::NotFound => ("NOT_FOUND", false),
        ErrorCode::InvalidInput => ("INVALID_REQUEST", false),
        ErrorCode::PermissionDenied => ("FORBIDDEN", false),
        ErrorCode::Busy => ("BUSY", true),
        ErrorCode::BudgetExceeded => ("BUDGET_EXCEEDED", false),
        ErrorCode::RecoveryRequired => ("RECOVERY_REQUIRED", false),
        _ => ("INTERNAL_ERROR", false),
    }
}

enum Request {
    Status,
    Receipt(OperationId),
    Pause(PauseRequest),
}

fn parse_control(value: &Value) -> Result<Request> {
    let fields = [
        "version",
        "type",
        "request_id",
        "method",
        "params",
        "session_id",
    ];
    let params = &value["params"];
    match text(value, "method")? {
        "status.get" => {
            exact_fields(value, &fields)?;
            exact_fields(params, &[])?;
            Ok(Request::Status)
        }
        "operation.get" => {
            exact_fields(value, &fields)?;
            exact_fields(params, &["operation_id"])?;
            Ok(Request::Receipt(
                OperationId::parse(text(params, "operation_id")?)
                    .map_err(|_| ErrorCode::InvalidInput)?,
            ))
        }
        "service.pause" => {
            exact_fields(
                value,
                &[
                    "version",
                    "type",
                    "request_id",
                    "method",
                    "params",
                    "session_id",
                    "operation_id",
                    "expected_state_revision",
                ],
            )?;
            exact_fields(params, &["scope", "reason"])?;
            if params["scope"].as_str() != Some("all") {
                return Err(ErrorCode::InvalidInput.into());
            }
            let operation = OperationId::parse(text(value, "operation_id")?)
                .map_err(|_| ErrorCode::InvalidInput)?;
            let revision = RowVersion::new(
                value["expected_state_revision"]
                    .as_u64()
                    .ok_or(ErrorCode::InvalidInput)?,
            )
            .map_err(|_| ErrorCode::InvalidInput)?;
            Ok(Request::Pause(PauseRequest::new(
                operation,
                revision,
                text(params, "reason")?,
            )?))
        }
        // The remaining v1 methods, including resume and approval, are
        // intentionally unavailable in this implementation. Fail closed.
        _ => Err(ErrorCode::InvalidInput.into()),
    }
}

/// Owns the v1 state writer and one pathname Unix listener. No constructor
/// accepts an actor claim or client-selected signing parameters. The trusted
/// host must arrange a private runtime root and independently anchor state.
///
/// One accepted connection is processed at a time; this is a synchronous
/// pause-only control increment, not a general production daemon.
pub struct OwnerControlServer {
    state: StateStore,
    listener: UnixListener,
    root: PathBuf,
    path: PathBuf,
    owner: u32,
    root_identity: FileIdentity,
    socket_identity: FileIdentity,
    instance: UuidId,
    sessions: BTreeSet<UuidId>,
}

impl OwnerControlServer {
    pub fn bind(root: &Path, state: StateStore) -> Result<Self> {
        if state.runtime().storage_version() != 1 {
            return Err(ErrorCode::UnsupportedSchema.into());
        }
        state.control()?;
        let owner = owner_uid()?;
        let root_identity = runtime_identity(root, owner)?;
        let root = root.to_path_buf();
        let path = root.join(SOCKET_NAME);
        // Never unlink or adopt an unexpected existing endpoint.
        match fs::symlink_metadata(&path) {
            Ok(_) => return Err(ErrorCode::AlreadyExists.into()),
            Err(error) if error.kind() == io::ErrorKind::NotFound => {}
            Err(error) => return Err(error.into()),
        }
        let instance = random_id()?;
        let listener = UnixListener::bind(&path)?;
        // The private 0700 directory protects the endpoint even between
        // bind and chmod. A failed admission leaves a stale endpoint; it
        // must not be silently removed on next startup.
        if runtime_identity(&root, owner)? != root_identity {
            return Err(ErrorCode::UnsafePath.into());
        }
        fs::set_permissions(&path, fs::Permissions::from_mode(0o600))?;
        let socket_identity = socket_identity(&path, owner)?;
        Ok(Self {
            state,
            listener,
            root,
            path,
            owner,
            root_identity,
            socket_identity,
            instance,
            sessions: BTreeSet::new(),
        })
    }

    pub fn instance_id(&self) -> &UuidId {
        &self.instance
    }

    pub fn state(&self) -> &StateStore {
        &self.state
    }

    fn check_endpoint(&self) -> Result<()> {
        if owner_uid()? != self.owner
            || runtime_identity(&self.root, self.owner)? != self.root_identity
            || socket_identity(&self.path, self.owner)? != self.socket_identity
        {
            return Err(ErrorCode::UnsafePath.into());
        }
        Ok(())
    }

    fn new_session(&mut self) -> Result<UuidId> {
        if self.sessions.len() >= MAX_SESSIONS {
            return Err(ErrorCode::BudgetExceeded.into());
        }
        let session = random_id()?;
        if session == self.instance || !self.sessions.insert(session.clone()) {
            return Err(ErrorCode::Io.into());
        }
        Ok(session)
    }

    /// Wait for one local connection, authenticate its kernel peer UID, and
    /// process a bounded correlated session. A malformed session closes with
    /// a bounded diagnostic; no data is returned before peer admission.
    pub fn serve_one(&mut self) -> Result<()> {
        self.check_endpoint()?;
        if self.sessions.len() >= MAX_SESSIONS {
            return Err(ErrorCode::BudgetExceeded.into());
        }
        let (mut stream, _) = self.listener.accept()?;
        self.check_endpoint()?;
        let actor = peer_actor(&stream, self.owner)?;
        let hello = read_frame(&mut stream, Instant::now() + HELLO_TIMEOUT)?
            .ok_or(ErrorCode::InvalidInput)?;
        let request = request_id(&hello)?;
        if hello["version"].as_u64() != Some(1) {
            write_frame(
                &mut stream,
                &failure(&request, None, "UNSUPPORTED_VERSION", false),
            )?;
            return Err(ErrorCode::InvalidInput.into());
        }
        exact_fields(
            &hello,
            &["version", "type", "request_id", "method", "params"],
        )?;
        if hello["method"].as_str() != Some("hello") {
            return Err(ErrorCode::InvalidInput.into());
        }
        let params = &hello["params"];
        exact_fields(params, &["client_name", "client_version"])?;
        display_metadata(params, "client_name")?;
        display_metadata(params, "client_version")?;
        let session = self.new_session()?;
        let mut seen = BTreeSet::new();
        seen.insert(request.clone());
        write_frame(
            &mut stream,
            &success(
                &request,
                &session,
                json!({
                    "kind":"hello","session_id":session,"instance_id":self.instance,
                    "protocol_version":1,"max_frame_bytes":MAX_FRAME_BYTES,
                    "manual_authorization_boundary":"trusted_user_session"
                }),
            ),
        )?;

        for _ in 0..MAX_REQUESTS {
            let Some(value) = read_frame(&mut stream, Instant::now() + IDLE_TIMEOUT)? else {
                return Ok(());
            };
            let request = request_id(&value)?;
            if uuid(&value, "session_id")? != session || !seen.insert(request.clone()) {
                return Err(ErrorCode::InvalidInput.into());
            }
            if value["version"].as_u64() != Some(1) {
                write_frame(
                    &mut stream,
                    &failure(&request, Some(&session), "UNSUPPORTED_VERSION", false),
                )?;
                return Err(ErrorCode::InvalidInput.into());
            }
            let control = parse_control(&value)?;
            self.check_endpoint()?;
            if peer_actor(&stream, self.owner)? != actor {
                return Err(ErrorCode::PermissionDenied.into());
            }
            let deadline = Instant::now() + CONTROL_TIMEOUT;
            let response = match self.handle(&actor, control) {
                Ok(result) => success(&request, &session, result),
                Err(error) => {
                    let (code, retryable) = state_error(error);
                    failure(&request, Some(&session), code, retryable)
                }
            };
            // A slow SQLite operation is not canceled or repeated. If the
            // deadline elapsed, disconnect; operation.get or same-ID replay
            // can recover the durable receipt on a fresh connection.
            remaining(deadline)?;
            write_frame(&mut stream, &response)?;
        }
        Ok(())
    }

    fn handle(&mut self, actor: &ActorId, request: Request) -> Result<Value> {
        // Existing v1 admission is deliberately paused-only.
        match request {
            Request::Status => {
                let state = self.state.control()?;
                Ok(json!({
                    "kind":"status","worker_state":"paused","state_revision":state.state_revision(),
                    "pending_jobs":0,"signed_commits":0
                }))
            }
            Request::Receipt(operation) => {
                let receipt = self
                    .state
                    .receipt(actor, &operation)?
                    .ok_or(ErrorCode::NotFound)?;
                Ok(parse_strict(receipt.canonical_response())?)
            }
            Request::Pause(request) => {
                let receipt = self.state.pause(actor, &request, clock()?)?;
                Ok(parse_strict(receipt.canonical_response())?)
            }
        }
    }

    /// Explicit normal shutdown only. Never unlink an unverified stale name.
    /// Unexpected termination leaves the socket name for owner investigation.
    pub fn shutdown(self) -> Result<StateStore> {
        self.check_endpoint()?;
        fs::remove_file(&self.path)?;
        Ok(self.state)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn linux_peer_credentials_not_caller_claims() {
        let (left, right) = UnixStream::pair().unwrap();
        let owner = owner_uid().unwrap();
        let actor = peer_actor(&left, owner).unwrap();
        assert_eq!(actor.as_str(), format!("unix-uid:{owner}"));
        assert_eq!(
            peer_actor(&right, owner ^ 1).unwrap_err().code(),
            ErrorCode::PermissionDenied
        );
    }

    #[test]
    fn linux_frame_deadline_is_absolute_and_length_is_bounded() {
        let (mut left, mut right) = UnixStream::pair().unwrap();
        right.write_all(&[0]).unwrap();
        let result = read_frame(&mut left, Instant::now() + Duration::from_millis(80));
        assert!(result.is_err());
        let (mut left, mut right) = UnixStream::pair().unwrap();
        right
            .write_all(&((MAX_FRAME_BYTES + 1) as u32).to_be_bytes())
            .unwrap();
        assert_eq!(
            read_frame(&mut left, Instant::now() + HELLO_TIMEOUT)
                .unwrap_err()
                .code(),
            ErrorCode::BudgetExceeded
        );
        let (mut left, mut right) = UnixStream::pair().unwrap();
        right.write_all(&2_u32.to_be_bytes()).unwrap();
        right.write_all(b"{").unwrap();
        drop(right);
        assert!(read_frame(&mut left, Instant::now() + HELLO_TIMEOUT).is_err());
    }
}
