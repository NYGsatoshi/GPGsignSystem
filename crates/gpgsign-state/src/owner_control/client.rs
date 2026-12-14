//! Narrow, fail-closed client for the admitted Linux owner-control profile.
//! A successful hello is correlation, not independent human authentication.

use std::{
    collections::BTreeSet,
    os::unix::net::UnixStream,
    path::{Path, PathBuf},
    time::Instant,
};

use gpgsign_contracts::canonicalize;
use gpgsign_domain::{OperationId, UuidId};
use rustix::net::{AddressFamily, SocketAddrUnix, SocketFlags, SocketType};
use serde_json::{Value, json};

use super::{
    CONTROL_TIMEOUT, FileIdentity, HELLO_TIMEOUT, MAX_FRAME_BYTES, MAX_REQUESTS, SOCKET_NAME,
    owner_uid, peer_actor, random_id, read_frame, remaining, runtime_identity, socket_identity,
    write_frame,
};
use crate::control_reply::{
    Checked, ClientResult, Reply, hello_response, remote_error, response_kind,
};
pub use crate::control_reply::{
    ControlClientError, ControlReceipt, ControlRemoteError, ControlStatus,
};
use crate::{ErrorCode, PauseRequest};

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
        let reply =
            read_frame(&mut stream, deadline)?.ok_or(ControlClientError::InvalidResponse)?;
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
