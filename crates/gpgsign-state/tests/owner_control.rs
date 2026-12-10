#![cfg(target_os = "linux")]

use std::{
    fs,
    io::{Read, Write},
    os::unix::{
        fs::{DirBuilderExt, PermissionsExt, symlink},
        net::UnixStream,
    },
    path::Path,
    thread,
    time::Duration,
};

use gpgsign_domain::OperationId;
use gpgsign_state::{
    ActorId, ErrorCode, StateStore,
    owner_control::{MAX_FRAME_BYTES, OwnerControlServer, SOCKET_NAME},
};
use serde_json::{Value, json};

fn private_dir(path: &Path) {
    fs::DirBuilder::new().mode(0o700).create(path).unwrap();
}

fn id(n: u32) -> String {
    format!("00000000-0000-4000-8000-{n:012}")
}

fn connect(root: &Path) -> UnixStream {
    let stream = UnixStream::connect(root.join(SOCKET_NAME)).unwrap();
    stream
        .set_read_timeout(Some(Duration::from_secs(15)))
        .unwrap();
    stream
        .set_write_timeout(Some(Duration::from_secs(15)))
        .unwrap();
    stream
}

fn send(stream: &mut UnixStream, value: &Value) {
    let bytes = serde_json::to_vec(value).unwrap();
    stream
        .write_all(&(bytes.len() as u32).to_be_bytes())
        .unwrap();
    stream.write_all(&bytes).unwrap();
}

fn receive(stream: &mut UnixStream) -> Value {
    let mut header = [0; 4];
    stream.read_exact(&mut header).unwrap();
    let length = u32::from_be_bytes(header) as usize;
    assert!((1..=MAX_FRAME_BYTES).contains(&length));
    let mut bytes = vec![0; length];
    stream.read_exact(&mut bytes).unwrap();
    serde_json::from_slice(&bytes).unwrap()
}

fn hello(stream: &mut UnixStream, number: u32) -> String {
    // Intentionally fragmented frame header and body.
    let value = json!({"version":1,"type":"request","request_id":id(number),"method":"hello","params":{"client_name":"not-an-actor","client_version":"1"}});
    let body = serde_json::to_vec(&value).unwrap();
    let header = (body.len() as u32).to_be_bytes();
    for byte in header {
        stream.write_all(&[byte]).unwrap();
    }
    stream.write_all(&body[..7]).unwrap();
    stream.write_all(&body[7..]).unwrap();
    let response = receive(stream);
    assert_eq!(response["type"], "success");
    assert_eq!(response["request_id"], id(number));
    assert_eq!(response["result"]["kind"], "hello");
    assert_eq!(
        response["result"]["manual_authorization_boundary"],
        "trusted_user_session"
    );
    assert_eq!(response["result"]["session_id"], response["session_id"]);
    response["session_id"].as_str().unwrap().to_owned()
}

fn pause(session: &str, request: u32, operation: u32, revision: u64, reason: &str) -> Value {
    json!({
        "version":1,"type":"request","request_id":id(request),"session_id":session,
        "method":"service.pause","operation_id":id(operation),"expected_state_revision":revision,
        "params":{"scope":"all","reason":reason}
    })
}

fn status(session: &str, request: u32) -> Value {
    json!({"version":1,"type":"request","request_id":id(request),"session_id":session,"method":"status.get","params":{}})
}

fn receipt(session: &str, request: u32, operation: u32) -> Value {
    json!({"version":1,"type":"request","request_id":id(request),"session_id":session,"method":"operation.get","params":{"operation_id":id(operation)}})
}

#[test]
fn linux_owner_control_persists_os_actor_pause_and_replay() {
    let dir = tempfile::tempdir().unwrap();
    let state_path = dir.path().join("state");
    let root = dir.path().join("runtime");
    private_dir(&root);
    let state = StateStore::create(&state_path).unwrap();
    let mut server = OwnerControlServer::bind(&root, state).unwrap();
    let instance = server.instance_id().clone();
    let worker = thread::spawn(move || {
        for _ in 0..2 {
            server.serve_one().unwrap();
        }
        let state = server.shutdown().unwrap();
        let anchor = state.verify_audit(None).unwrap();
        drop(state);
        anchor
    });
    let mut first = connect(&root);
    let session = hello(&mut first, 1);
    send(&mut first, &status(&session, 2));
    let response = receive(&mut first);
    assert_eq!(response["result"]["worker_state"], "paused");
    assert_eq!(response["result"]["state_revision"], 0);
    send(
        &mut first,
        &pause(&session, 3, 500, 0, "synthetic maintenance"),
    );
    let original = receive(&mut first);
    assert_eq!(original["result"]["state_revision"], 1);
    send(&mut first, &pause(&session, 4, 501, 0, "stale"));
    assert_eq!(receive(&mut first)["error"]["code"], "STALE_REVISION");
    send(&mut first, &pause(&session, 5, 501, 1, "second"));
    assert_eq!(receive(&mut first)["result"]["state_revision"], 2);
    drop(first);

    let mut second = connect(&root);
    let new_session = hello(&mut second, 1);
    assert_ne!(new_session, session);
    assert_ne!(new_session, instance.as_str());
    send(
        &mut second,
        &pause(&new_session, 2, 500, 0, "synthetic maintenance"),
    );
    let replay = receive(&mut second);
    assert_eq!(replay["result"], original["result"]);
    assert_eq!(replay["session_id"], new_session);
    send(&mut second, &pause(&new_session, 3, 500, 0, "different"));
    assert_eq!(
        receive(&mut second)["error"]["code"],
        "IDEMPOTENCY_CONFLICT"
    );
    send(&mut second, &receipt(&new_session, 4, 500));
    assert_eq!(receive(&mut second)["result"], original["result"]);
    send(&mut second, &receipt(&new_session, 5, 999));
    assert_eq!(receive(&mut second)["error"]["code"], "NOT_FOUND");
    send(&mut second, &status(&new_session, 6));
    assert_eq!(receive(&mut second)["result"]["state_revision"], 2);
    drop(second);
    let anchor = worker.join().unwrap();
    assert_eq!(anchor.sequence(), 2);
    assert!(!root.join(SOCKET_NAME).exists());
    let reopened = StateStore::open(&state_path, Some(&anchor)).unwrap();
    let actor = ActorId::new(&format!("unix-uid:{}", rustix::process::geteuid().as_raw())).unwrap();
    let operation = OperationId::parse(&id(500)).unwrap();
    assert_eq!(
        reopened
            .receipt(&actor, &operation)
            .unwrap()
            .unwrap()
            .state_revision()
            .as_u64(),
        1
    );
    assert!(
        reopened
            .receipt(&ActorId::new("not-an-actor").unwrap(), &operation)
            .unwrap()
            .is_none()
    );
}

#[test]
fn linux_owner_control_rejects_forged_and_unavailable_requests_without_mutation() {
    let dir = tempfile::tempdir().unwrap();
    let root = dir.path().join("runtime");
    private_dir(&root);
    let state = StateStore::create(dir.path().join("state")).unwrap();
    let mut server = OwnerControlServer::bind(&root, state).unwrap();
    let worker = thread::spawn(move || {
        for _ in 0..7 {
            assert!(server.serve_one().is_err());
        }
        let state = server.shutdown().unwrap();
        assert_eq!(state.verify_audit(None).unwrap().sequence(), 0);
    });
    for scenario in 0..7 {
        let mut stream = connect(&root);
        if scenario == 0 {
            send(&mut stream, &status(&id(99), 1));
        } else if scenario == 1 {
            let body = br#"{"version":1,"version":1,"type":"request"}"#;
            stream
                .write_all(&(body.len() as u32).to_be_bytes())
                .unwrap();
            stream.write_all(body).unwrap();
        } else {
            let session = hello(&mut stream, 1);
            let mut value = pause(&session, 2, 500, 0, "synthetic");
            match scenario {
                2 => value["actor_id"] = json!("forged"),
                3 => value["session_id"] = json!(id(99)),
                4 => value["request_id"] = json!(id(1)),
                5 => value["method"] = json!("approval.decide"),
                6 => value["method"] = json!("service.resume"),
                _ => unreachable!(),
            }
            send(&mut stream, &value);
        }
        let mut byte = [0_u8; 1];
        assert_eq!(stream.read(&mut byte).unwrap(), 0);
    }
    worker.join().unwrap();
}

#[test]
fn linux_owner_control_rejects_insecure_and_existing_endpoints() {
    let dir = tempfile::tempdir().unwrap();
    let root = dir.path().join("runtime");
    private_dir(&root);
    fs::set_permissions(&root, fs::Permissions::from_mode(0o755)).unwrap();
    let state = StateStore::create(dir.path().join("state")).unwrap();
    assert_eq!(
        OwnerControlServer::bind(&root, state).err().unwrap().code(),
        ErrorCode::UnsafePath
    );
    fs::set_permissions(&root, fs::Permissions::from_mode(0o700)).unwrap();
    let target = dir.path().join("unrelated");
    fs::write(&target, b"unchanged").unwrap();
    symlink(&target, root.join(SOCKET_NAME)).unwrap();
    let state = StateStore::open(dir.path().join("state"), None).unwrap();
    assert_eq!(
        OwnerControlServer::bind(&root, state).err().unwrap().code(),
        ErrorCode::AlreadyExists
    );
    assert_eq!(fs::read(&target).unwrap(), b"unchanged");
    fs::remove_file(root.join(SOCKET_NAME)).unwrap();
    let state = StateStore::open(dir.path().join("state"), None).unwrap();
    let mut server = OwnerControlServer::bind(&root, state).unwrap();
    // Same-user substitution is outside the trust boundary, but still
    // detect a replaced endpoint rather than accepting or deleting it.
    fs::remove_file(root.join(SOCKET_NAME)).unwrap();
    fs::write(root.join(SOCKET_NAME), b"replacement").unwrap();
    assert!(server.serve_one().is_err());
    assert!(server.shutdown().is_err());
    assert_eq!(fs::read(root.join(SOCKET_NAME)).unwrap(), b"replacement");
}
