#![cfg(target_os = "linux")]

use std::{
    fs,
    io::{Read, Write},
    os::unix::{
        fs::{DirBuilderExt, PermissionsExt, symlink},
        net::{UnixListener, UnixStream},
    },
    path::Path,
    thread,
    time::Duration,
};

use gpgsign_domain::{OperationId, RowVersion, UuidId};
use gpgsign_state::{
    ErrorCode, PauseRequest, StateStore,
    owner_control::{
        ControlClientError, ControlRemoteError, MAX_FRAME_BYTES, OwnerControlClient,
        OwnerControlServer, SOCKET_NAME,
    },
};
use serde_json::{Value, json};

fn root(dir: &tempfile::TempDir) -> std::path::PathBuf {
    let root = dir.path().join("runtime");
    fs::DirBuilder::new().mode(0o700).create(&root).unwrap();
    root
}

fn id(n: u32) -> UuidId {
    UuidId::parse(&format!("00000000-0000-4000-8000-{n:012}")).unwrap()
}

fn read(stream: &mut UnixStream) -> Value {
    stream
        .set_read_timeout(Some(Duration::from_secs(5)))
        .unwrap();
    let mut header = [0; 4];
    stream.read_exact(&mut header).unwrap();
    let size = u32::from_be_bytes(header) as usize;
    assert!((1..=MAX_FRAME_BYTES).contains(&size));
    let mut body = vec![0; size];
    stream.read_exact(&mut body).unwrap();
    serde_json::from_slice(&body).unwrap()
}

fn write(stream: &mut UnixStream, value: &Value) {
    let bytes = serde_json::to_vec(value).unwrap();
    stream
        .write_all(&(bytes.len() as u32).to_be_bytes())
        .unwrap();
    stream.write_all(&bytes).unwrap();
}

fn listener(root: &Path) -> UnixListener {
    let path = root.join(SOCKET_NAME);
    let listener = UnixListener::bind(&path).unwrap();
    fs::set_permissions(path, fs::Permissions::from_mode(0o600)).unwrap();
    listener
}

fn hello_reply(request: &Value, instance: &UuidId, session: &UuidId) -> Value {
    json!({
        "version":1,"type":"success","request_id":request["request_id"],"session_id":session,
        "result":{"kind":"hello","session_id":session,"instance_id":instance,"protocol_version":1,
        "max_frame_bytes":MAX_FRAME_BYTES,"manual_authorization_boundary":"trusted_user_session"}
    })
}

#[test]
fn linux_client_roundtrip_and_durable_receipt_after_reconnect() {
    let dir = tempfile::tempdir().unwrap();
    let root = root(&dir);
    let state_path = dir.path().join("state");
    let mut server =
        OwnerControlServer::bind(&root, StateStore::create(&state_path).unwrap()).unwrap();
    let instance = server.instance_id().clone();
    let worker = thread::spawn(move || {
        for _ in 0..2 {
            server.serve_one().unwrap();
        }
        server.shutdown().unwrap().verify_audit(None).unwrap()
    });
    let mut client = OwnerControlClient::connect(&root, &instance).unwrap();
    let session = client.session_id().clone();
    assert_eq!(client.instance_id(), &instance);
    let operation = OwnerControlClient::new_operation_id().unwrap();
    let initial = client.status().unwrap().state_revision();
    assert_eq!(initial.as_u64(), 0);
    let request = PauseRequest::new(operation.clone(), initial, "maintenance").unwrap();
    let receipt = client.pause(&request).unwrap();
    assert_eq!(receipt.operation_id(), &operation);
    assert_eq!(receipt.state_revision().as_u64(), 1);
    let stale = PauseRequest::new(
        OwnerControlClient::new_operation_id().unwrap(),
        initial,
        "stale",
    )
    .unwrap();
    assert_eq!(
        client.pause(&stale).unwrap_err(),
        ControlClientError::Remote(ControlRemoteError::StaleRevision)
    );
    assert!(client.is_connected());
    drop(client);
    let mut client = OwnerControlClient::connect(&root, &instance).unwrap();
    assert_ne!(client.session_id(), &session);
    assert_eq!(client.operation(&operation).unwrap(), receipt);
    assert_eq!(client.pause(&request).unwrap(), receipt);
    let conflict = PauseRequest::new(operation.clone(), initial, "different").unwrap();
    assert_eq!(
        client.pause(&conflict).unwrap_err(),
        ControlClientError::Remote(ControlRemoteError::IdempotencyConflict)
    );
    let missing = OperationId::parse(id(999).as_str()).unwrap();
    assert_eq!(
        client.operation(&missing).unwrap_err(),
        ControlClientError::Remote(ControlRemoteError::NotFound)
    );
    assert_eq!(client.status().unwrap().state_revision().as_u64(), 1);
    drop(client);
    let anchor = worker.join().unwrap();
    assert_eq!(anchor.sequence(), 1);
    assert_eq!(
        StateStore::open(&state_path, Some(&anchor))
            .unwrap()
            .control()
            .unwrap()
            .state_revision()
            .as_u64(),
        1
    );
}

#[test]
fn linux_client_rejects_unadmitted_endpoints_before_hello() {
    let dir = tempfile::tempdir().unwrap();
    let root = root(&dir);
    let instance = id(1);
    assert!(OwnerControlClient::connect(&root, &instance).is_err());
    let target = dir.path().join("unrelated");
    fs::write(&target, b"untouched").unwrap();
    symlink(&target, root.join(SOCKET_NAME)).unwrap();
    assert_eq!(
        OwnerControlClient::connect(&root, &instance).err().unwrap(),
        ControlClientError::Local(ErrorCode::UnsafePath)
    );
    fs::remove_file(root.join(SOCKET_NAME)).unwrap();
    let listener = listener(&root);
    listener.set_nonblocking(true).unwrap();
    fs::set_permissions(root.join(SOCKET_NAME), fs::Permissions::from_mode(0o666)).unwrap();
    assert_eq!(
        OwnerControlClient::connect(&root, &instance).err().unwrap(),
        ControlClientError::Local(ErrorCode::UnsafePath)
    );
    fs::set_permissions(root.join(SOCKET_NAME), fs::Permissions::from_mode(0o600)).unwrap();
    fs::set_permissions(&root, fs::Permissions::from_mode(0o755)).unwrap();
    assert_eq!(
        OwnerControlClient::connect(&root, &instance).err().unwrap(),
        ControlClientError::Local(ErrorCode::UnsafePath)
    );
    assert_eq!(
        listener.accept().unwrap_err().kind(),
        std::io::ErrorKind::WouldBlock
    );
    assert_eq!(fs::read(target).unwrap(), b"untouched");
}

#[test]
fn linux_client_rejects_wrong_hello_instance_and_correlation() {
    for scenario in 0..5 {
        let dir = tempfile::tempdir().unwrap();
        let root = root(&dir);
        let listener = listener(&root);
        let instance = id(1);
        let peer_instance = instance.clone();
        let worker = thread::spawn(move || {
            let (mut stream, _) = listener.accept().unwrap();
            let request = read(&mut stream);
            let mut reply = hello_reply(&request, &peer_instance, &id(2));
            match scenario {
                0 => reply["result"]["instance_id"] = json!(id(9)),
                1 => reply["request_id"] = json!(id(9)),
                2 => reply["result"]["session_id"] = json!(id(9)),
                3 => reply["result"]["max_frame_bytes"] = json!(8192),
                4 => reply["result"]["extra"] = json!(true),
                _ => unreachable!(),
            }
            write(&mut stream, &reply);
            let mut byte = [0; 1];
            assert_eq!(stream.read(&mut byte).unwrap(), 0);
        });
        assert_eq!(
            OwnerControlClient::connect(&root, &instance).err().unwrap(),
            ControlClientError::InvalidResponse
        );
        worker.join().unwrap();
    }
}

#[test]
fn linux_client_never_retries_an_uncertain_pause_or_accepts_a_false_receipt() {
    for scenario in 0..7 {
        let dir = tempfile::tempdir().unwrap();
        let root = root(&dir);
        let listener = listener(&root);
        let instance = id(1);
        let peer_instance = instance.clone();
        let worker = thread::spawn(move || {
            let (mut stream, _) = listener.accept().unwrap();
            let hello = read(&mut stream);
            let session = id(2);
            write(&mut stream, &hello_reply(&hello, &peer_instance, &session));
            let request = read(&mut stream);
            assert_eq!(request["method"], "service.pause");
            if scenario == 0 {
                // Lost reply, potentially committed effect.
                return;
            }
            let mut reply = json!({
                "version":1,"type":"success","request_id":request["request_id"],"session_id":session,
                "result":{"kind":"operation","operation_id":request["operation_id"],
                "status":"completed","resource_id":null,"job_id":null,"state_revision":1}
            });
            match scenario {
                1 => reply["result"]["operation_id"] = json!(id(9)),
                2 => reply["result"]["state_revision"] = json!(2),
                3 => reply["session_id"] = json!(id(9)),
                4 => reply["result"]["kind"] = json!("status"),
                5 => reply["result"]["extra"] = json!(true),
                6 => {
                    reply = json!({"version":1,"type":"error","request_id":request["request_id"],"session_id":session,
                    "error":{"code":"RECOVERY_REQUIRED","message":"bounded","retryable":false,"resource_id":null,"state_revision":null}})
                }
                _ => unreachable!(),
            }
            write(&mut stream, &reply);
            let mut byte = [0; 1];
            assert_eq!(stream.read(&mut byte).unwrap(), 0);
        });
        let mut client = OwnerControlClient::connect(&root, &instance).unwrap();
        let request = PauseRequest::new(
            OwnerControlClient::new_operation_id().unwrap(),
            RowVersion::new(0).unwrap(),
            "maintenance",
        )
        .unwrap();
        assert_eq!(
            client.pause(&request).unwrap_err(),
            ControlClientError::OutcomeUnknown
        );
        assert!(!client.is_connected());
        assert!(client.pause(&request).is_err());
        worker.join().unwrap();
    }
}
